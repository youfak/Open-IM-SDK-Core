// Copyright © 2023 OpenIM SDK. All rights reserved.
//
// Licensed under the GNU Affero General Public License, version 3.

//go:build e2ee_cgo

package e2eeattachment

import (
	"bytes"
	"context"
	cryptorand "crypto/rand"
	"crypto/sha256"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/openimsdk/openim-sdk-core/v3/pkg/attachmentaad"
	sdkcrypto "github.com/openimsdk/openim-sdk-core/v3/pkg/crypto"
	pbattachment "github.com/openimsdk/protocol/attachment"
)

const (
	downloadTestObjectID     = "download-object-0123456789abcdefghijkl"
	downloadTestConversation = "download-conversation-1"
	downloadTestUser         = "download-user-1"
	downloadTestDevice       = "download-device-1"
	downloadTestChunk        = uint32(4096)
	downloadTestIndex        = uint64(2)
	downloadTestExpire       = int64(1893456000000)
	downloadTestKeyLen       = 32
)

// downloadContainerLength is the container framing written out by hand, so the
// test never asks the code under test what the answer is.
func downloadContainerLength(plaintextLen, chunkSize int) int {
	chunks := plaintextLen/chunkSize + 1
	return 16 + plaintextLen + chunks*16
}

func downloadPlaintext() []byte {
	return bytes.Repeat([]byte("openim-download-attachment-plaintext-"), 300)
}

func downloadAAD(t *testing.T, objectID string, chunkSize uint32, ciphertextLength int) []byte {
	t.Helper()
	aad, err := attachmentaad.AAD{
		ObjectID:         objectID,
		ContainerVersion: 1,
		ChunkSize:        chunkSize,
		CiphertextLength: uint64(ciphertextLength),
		ConversationID:   downloadTestConversation,
		SenderUserID:     downloadTestUser,
		SenderDeviceID:   downloadTestDevice,
		AttachmentIndex:  downloadTestIndex,
	}.Encode()
	if err != nil {
		t.Fatalf("encode the bound aad: %v", err)
	}
	return aad
}

func sealDownloadContainer(t *testing.T, key, aad, plaintext []byte, chunkSize uint32) []byte {
	t.Helper()
	var container bytes.Buffer
	sealer, err := sdkcrypto.NewAttachmentSealer(key, aad, chunkSize, &container)
	if err != nil {
		t.Fatalf("new attachment sealer: %v", err)
	}
	if _, err := sealer.Write(plaintext); err != nil {
		t.Fatalf("seal the plaintext: %v", err)
	}
	if err := sealer.Close(); err != nil {
		t.Fatalf("finish the container: %v", err)
	}
	return container.Bytes()
}

func freshDownloadKey(t *testing.T) []byte {
	t.Helper()
	key := make([]byte, downloadTestKeyLen)
	if _, err := cryptorand.Read(key); err != nil {
		t.Fatalf("generate a key: %v", err)
	}
	return key
}

func newSealedDownloadFixture(t *testing.T) (key, container, plaintext []byte, ciphertextLength int) {
	t.Helper()
	plaintext = downloadPlaintext()
	ciphertextLength = downloadContainerLength(len(plaintext), int(downloadTestChunk))
	key = freshDownloadKey(t)
	aad := downloadAAD(t, downloadTestObjectID, downloadTestChunk, ciphertextLength)
	container = sealDownloadContainer(t, key, aad, plaintext, downloadTestChunk)
	if len(container) != ciphertextLength {
		t.Fatalf("the sealed container is %d bytes, want %d", len(container), ciphertextLength)
	}
	return key, container, plaintext, ciphertextLength
}

func downloadRequestFor(key []byte, ciphertextLength int, dst io.Writer) DownloadRequest {
	return DownloadRequest{
		ObjectID:         downloadTestObjectID,
		Key:              key,
		ContainerVersion: 1,
		ChunkSize:        downloadTestChunk,
		CiphertextLength: uint64(ciphertextLength),
		ConversationID:   downloadTestConversation,
		SenderUserID:     downloadTestUser,
		SenderDeviceID:   downloadTestDevice,
		AttachmentIndex:  downloadTestIndex,
		Destination:      dst,
	}
}

func credentialFor(objectID, url string, ciphertextLength int) *pbattachment.GetE2EEAttachmentURLResp {
	return &pbattachment.GetE2EEAttachmentURLResp{
		ObjectID:         objectID,
		Url:              url,
		ExpireTime:       downloadTestExpire,
		CiphertextLength: int64(ciphertextLength),
	}
}

// --------------------------------------------------------------------------
// Test doubles. They stand in for the server, the credential endpoint and the
// object storage only: the container itself is produced by the real crypto
// core.
// --------------------------------------------------------------------------

type testCredentialTransport struct {
	mu       sync.Mutex
	calls    int
	requests []*pbattachment.GetE2EEAttachmentURLReq
	resp     *pbattachment.GetE2EEAttachmentURLResp
	err      error
}

func (f *testCredentialTransport) GetE2EEAttachmentURL(_ context.Context, req *pbattachment.GetE2EEAttachmentURLReq) (*pbattachment.GetE2EEAttachmentURLResp, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	f.requests = append(f.requests, req)
	if f.err != nil {
		return nil, f.err
	}
	return f.resp, nil
}

func (f *testCredentialTransport) callCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls
}

type testObjectSource struct {
	mu       sync.Mutex
	opens    int
	urls     []string
	lengths  []int64
	data     []byte
	readSize int
	openErr  error
}

func (f *testObjectSource) Open(_ context.Context, url string, expectedLength int64) (io.ReadCloser, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.opens++
	f.urls = append(f.urls, url)
	f.lengths = append(f.lengths, expectedLength)
	if f.openErr != nil {
		return nil, f.openErr
	}
	var r io.Reader = bytes.NewReader(f.data)
	if f.readSize > 0 {
		r = &downloadStepReader{r: r, n: f.readSize}
	}
	return io.NopCloser(r), nil
}

func (f *testObjectSource) openCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.opens
}

type downloadStepReader struct {
	r io.Reader
	n int
}

func (s *downloadStepReader) Read(p []byte) (int, error) {
	if len(p) > s.n {
		p = p[:s.n]
	}
	return s.r.Read(p)
}

func mustNewDownloader(t *testing.T, tr CredentialTransport, src ObjectSource) *Downloader {
	t.Helper()
	d, err := NewDownloader(DownloadOptions{EnableDownload: true, Transport: tr, Source: src})
	if err != nil {
		t.Fatalf("NewDownloader: %v", err)
	}
	return d
}

// --------------------------------------------------------------------------
// Tests
// --------------------------------------------------------------------------

// TestDownloadFetchesVerifiesAndDecryptsOverHTTP is the whole path: a
// credential is obtained, the container is fetched over HTTP, and the
// plaintext written to the destination is verified against the expected
// checksum and length.
func TestDownloadFetchesVerifiesAndDecryptsOverHTTP(t *testing.T) {
	key, container, plaintext, ciphertextLength := newSealedDownloadFixture(t)
	var (
		methodMu  sync.Mutex
		gotMethod string
	)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		methodMu.Lock()
		gotMethod = r.Method
		methodMu.Unlock()
		w.Header().Set("Content-Length", strconv.Itoa(len(container)))
		_, _ = w.Write(container)
	}))
	defer server.Close()

	signedURL := server.URL + "/object?X-Amz-Signature=" + canarySignature
	tr := &testCredentialTransport{resp: credentialFor(downloadTestObjectID, signedURL, ciphertextLength)}
	d := mustNewDownloader(t, tr, HTTPObjectSource{Client: server.Client()})

	var dst bytes.Buffer
	req := downloadRequestFor(key, ciphertextLength, &dst)
	sum := sha256.Sum256(plaintext)
	req.PlaintextSHA256 = sum[:]
	req.PlaintextLength = uint64(len(plaintext))

	res, err := d.Download(context.Background(), req)
	if err != nil {
		t.Fatalf("Download: %v", err)
	}
	methodMu.Lock()
	method := gotMethod
	methodMu.Unlock()
	if method != http.MethodGet {
		t.Fatalf("the object was fetched with %q, want GET", method)
	}
	if !bytes.Equal(dst.Bytes(), plaintext) {
		t.Fatal("the destination is not the original plaintext")
	}
	if res.PlaintextLength != uint64(len(plaintext)) {
		t.Fatalf("PlaintextLength = %d, want %d", res.PlaintextLength, len(plaintext))
	}
	if !bytes.Equal(res.PlaintextSHA256, sum[:]) {
		t.Fatal("the reported plaintext checksum is not the checksum of the plaintext")
	}
	if res.CredentialExpire != downloadTestExpire {
		t.Fatalf("CredentialExpire = %d, want %d", res.CredentialExpire, downloadTestExpire)
	}
	if tr.callCount() != 1 {
		t.Fatalf("the credential was requested %d times, want 1", tr.callCount())
	}
	if tr.requests[0].GetObjectID() != downloadTestObjectID {
		t.Fatal("the credential request does not name the object")
	}
}

// TestTheDownloadPathIsOffUntilItIsEnabled pins the rule of the AAD
// specification: no download path may run before the specification is
// approved.
func TestTheDownloadPathIsOffUntilItIsEnabled(t *testing.T) {
	tr := &testCredentialTransport{resp: credentialFor(downloadTestObjectID, "https://storage.invalid/object?X-Amz-Signature="+canarySignature, 32)}
	src := &testObjectSource{data: make([]byte, 32)}
	if _, err := NewDownloader(DownloadOptions{Transport: tr, Source: src}); !errors.Is(err, ErrDownloadNotEnabled) {
		t.Fatalf("a downloader without the explicit switch must be refused, got %v", err)
	}
	if _, err := NewDownloader(DownloadOptions{EnableDownload: false, Transport: tr, Source: src}); !errors.Is(err, ErrDownloadNotEnabled) {
		t.Fatalf("a downloader disabled explicitly must be refused, got %v", err)
	}
	if tr.callCount() != 0 {
		t.Fatalf("a refused downloader requested %d credentials", tr.callCount())
	}
	if src.openCount() != 0 {
		t.Fatalf("a refused downloader opened the source %d times", src.openCount())
	}
	if _, err := NewDownloader(DownloadOptions{EnableDownload: true}); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("an enabled downloader without a transport and a source must be refused, got %v", err)
	}
}

// TestDownloadRefusesAnInvalidRequestBeforeAnyNetworkRequest checks that an
// invalid request never reaches the credential endpoint or the object storage.
func TestDownloadRefusesAnInvalidRequestBeforeAnyNetworkRequest(t *testing.T) {
	key, container, _, ciphertextLength := newSealedDownloadFixture(t)
	cases := []struct {
		name   string
		mutate func(*DownloadRequest)
	}{
		{"missing object reference", func(r *DownloadRequest) { r.ObjectID = "" }},
		{"malformed object reference", func(r *DownloadRequest) { r.ObjectID = "short" }},
		{"missing conversation", func(r *DownloadRequest) { r.ConversationID = "" }},
		{"missing sender", func(r *DownloadRequest) { r.SenderUserID = "" }},
		{"missing device", func(r *DownloadRequest) { r.SenderDeviceID = "" }},
		{"short key", func(r *DownloadRequest) { r.Key = key[:downloadTestKeyLen-1] }},
		{"long key", func(r *DownloadRequest) { r.Key = append(append([]byte(nil), key...), 0) }},
		{"missing key", func(r *DownloadRequest) { r.Key = nil }},
		{"zero chunk size", func(r *DownloadRequest) { r.ChunkSize = 0 }},
		{"chunk size above the maximum", func(r *DownloadRequest) { r.ChunkSize = 1048577 }},
		{"unsupported container version", func(r *DownloadRequest) { r.ContainerVersion = 2 }},
		{"zero container version", func(r *DownloadRequest) { r.ContainerVersion = 0 }},
		{"ciphertext below a header and a tag", func(r *DownloadRequest) { r.CiphertextLength = 31 }},
		{"missing destination", func(r *DownloadRequest) { r.Destination = nil }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tr := &testCredentialTransport{resp: credentialFor(downloadTestObjectID, "https://storage.invalid/object?X-Amz-Signature="+canarySignature, ciphertextLength)}
			src := &testObjectSource{data: container}
			d := mustNewDownloader(t, tr, src)
			var dst bytes.Buffer
			req := downloadRequestFor(key, ciphertextLength, &dst)
			tc.mutate(&req)
			if _, err := d.Download(context.Background(), req); !errors.Is(err, ErrInvalidRequest) {
				t.Fatalf("the invalid request must be refused with ErrInvalidRequest, got %v", err)
			}
			if tr.callCount() != 0 {
				t.Fatalf("an invalid request requested %d credentials", tr.callCount())
			}
			if src.openCount() != 0 {
				t.Fatalf("an invalid request opened the source %d times", src.openCount())
			}
			if dst.Len() != 0 {
				t.Fatal("an invalid request wrote to the destination")
			}
		})
	}
}

// TestDownloadRefusesACredentialThatDoesNotMatchTheRequest checks that a
// credential for another object or another length is refused before the
// ciphertext is ever fetched or decrypted.
func TestDownloadRefusesACredentialThatDoesNotMatchTheRequest(t *testing.T) {
	key, container, _, ciphertextLength := newSealedDownloadFixture(t)
	url := "https://storage.invalid/object?X-Amz-Signature=" + canarySignature
	cases := []struct {
		name string
		resp *pbattachment.GetE2EEAttachmentURLResp
		err  error
	}{
		{"another object", credentialFor("another-object-0123456789abcdefghijkl", url, ciphertextLength), nil},
		{"another length", credentialFor(downloadTestObjectID, url, ciphertextLength+1), nil},
		{"shorter length", credentialFor(downloadTestObjectID, url, ciphertextLength-1), nil},
		{"empty url", credentialFor(downloadTestObjectID, "", ciphertextLength), nil},
		{"transport failure", nil, errors.New("the server refused the credential")},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tr := &testCredentialTransport{resp: tc.resp, err: tc.err}
			src := &testObjectSource{data: container}
			d := mustNewDownloader(t, tr, src)
			var dst bytes.Buffer
			_, err := d.Download(context.Background(), downloadRequestFor(key, ciphertextLength, &dst))
			if err == nil {
				t.Fatal("a credential that does not match the request must be refused")
			}
			assertNoSignedDestination(t, err)
			if tr.callCount() != 1 {
				t.Fatalf("the credential was requested %d times, want 1", tr.callCount())
			}
			if src.openCount() != 0 {
				t.Fatalf("the ciphertext was opened %d times, want 0", src.openCount())
			}
			if dst.Len() != 0 {
				t.Fatal("a refused credential wrote to the destination")
			}
		})
	}
}

// TestDownloadRefusesTruncatedOrOversizedCiphertext checks that the stream
// length must exactly equal the declared ciphertext length.
func TestDownloadRefusesTruncatedOrOversizedCiphertext(t *testing.T) {
	key, container, _, ciphertextLength := newSealedDownloadFixture(t)
	url := "https://storage.invalid/object?X-Amz-Signature=" + canarySignature
	oversized := append(append([]byte(nil), container...), 0x00)
	cases := []struct {
		name string
		data []byte
	}{
		{"truncated by one byte", container[:len(container)-1]},
		{"oversized by one byte", oversized},
		{"shorter than the header", container[:8]},
		{"only the header", container[:16]},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tr := &testCredentialTransport{resp: credentialFor(downloadTestObjectID, url, ciphertextLength)}
			src := &testObjectSource{data: tc.data, readSize: 777}
			d := mustNewDownloader(t, tr, src)
			var dst bytes.Buffer
			_, err := d.Download(context.Background(), downloadRequestFor(key, ciphertextLength, &dst))
			if err == nil {
				t.Fatal("a ciphertext whose length differs from the declared length must be refused")
			}
			assertNoSignedDestination(t, err)
			if src.openCount() != 1 {
				t.Fatalf("the source was opened %d times, want 1", src.openCount())
			}
		})
	}
}

// TestDownloadRefusesWrongKeyBindingAndTamperedContainers checks that only
// the exact key and binding that sealed the container open it.
func TestDownloadRefusesWrongKeyBindingAndTamperedContainers(t *testing.T) {
	key, container, _, ciphertextLength := newSealedDownloadFixture(t)
	tamperedBody := append([]byte(nil), container...)
	tamperedBody[len(tamperedBody)/2] ^= 0x40
	tamperedHeader := append([]byte(nil), container...)
	tamperedHeader[0] ^= 0xFF
	wrongKey := append([]byte(nil), key...)
	wrongKey[0] ^= 0xFF
	otherObjectID := "another-object-id-0123456789abcdefghijkl"

	cases := []struct {
		name   string
		mutate func(*DownloadRequest)
		data   []byte
	}{
		{"wrong key", func(r *DownloadRequest) { r.Key = wrongKey }, container},
		{"another conversation binding", func(r *DownloadRequest) { r.ConversationID = "download-conversation-2" }, container},
		{"another sender binding", func(r *DownloadRequest) { r.SenderUserID = "download-user-2" }, container},
		{"another device binding", func(r *DownloadRequest) { r.SenderDeviceID = "download-device-2" }, container},
		{"another attachment index binding", func(r *DownloadRequest) { r.AttachmentIndex = downloadTestIndex + 1 }, container},
		{"another object id binding", func(r *DownloadRequest) { r.ObjectID = otherObjectID }, container},
		{"tampered body byte", func(*DownloadRequest) {}, tamperedBody},
		{"tampered header byte", func(*DownloadRequest) {}, tamperedHeader},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var dst bytes.Buffer
			req := downloadRequestFor(key, ciphertextLength, &dst)
			tc.mutate(&req)
			url := "https://storage.invalid/object?X-Amz-Signature=" + canarySignature
			tr := &testCredentialTransport{resp: credentialFor(req.ObjectID, url, ciphertextLength)}
			src := &testObjectSource{data: tc.data}
			d := mustNewDownloader(t, tr, src)
			_, err := d.Download(context.Background(), req)
			if err == nil {
				t.Fatal("a container bound to another context or tampered with must be refused")
			}
			assertNoSignedDestination(t, err)
			if src.openCount() != 1 {
				t.Fatalf("the source was opened %d times, want 1", src.openCount())
			}
		})
	}
}

// TestDownloadRefusesPlaintextChecksumOrLengthMismatch checks the optional
// plaintext verification of the request.
func TestDownloadRefusesPlaintextChecksumOrLengthMismatch(t *testing.T) {
	key, container, plaintext, ciphertextLength := newSealedDownloadFixture(t)
	url := "https://storage.invalid/object?X-Amz-Signature=" + canarySignature
	goodSum := sha256.Sum256(plaintext)
	wrongChecksum := goodSum
	wrongChecksum[0] ^= 0xFF
	cases := []struct {
		name   string
		mutate func(*DownloadRequest)
	}{
		{"wrong checksum", func(r *DownloadRequest) { r.PlaintextSHA256 = wrongChecksum[:] }},
		{"short checksum", func(r *DownloadRequest) { r.PlaintextSHA256 = []byte{0x01, 0x02} }},
		{"wrong length", func(r *DownloadRequest) { r.PlaintextLength = uint64(len(plaintext)) + 1 }},
		{"shorter length", func(r *DownloadRequest) { r.PlaintextLength = uint64(len(plaintext)) - 1 }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tr := &testCredentialTransport{resp: credentialFor(downloadTestObjectID, url, ciphertextLength)}
			src := &testObjectSource{data: container}
			d := mustNewDownloader(t, tr, src)
			var dst bytes.Buffer
			req := downloadRequestFor(key, ciphertextLength, &dst)
			tc.mutate(&req)
			_, err := d.Download(context.Background(), req)
			if err == nil {
				t.Fatal("a plaintext that does not match the expected checksum or length must be refused")
			}
			assertNoSignedDestination(t, err)
		})
	}
}

// TestDownloadProgressNeverGoesBackwardsAndEndsAtTheCiphertextLength checks
// the progress a platform callback sees.
func TestDownloadProgressNeverGoesBackwardsAndEndsAtTheCiphertextLength(t *testing.T) {
	key, container, plaintext, ciphertextLength := newSealedDownloadFixture(t)
	var dst bytes.Buffer
	tr := &testCredentialTransport{resp: credentialFor(downloadTestObjectID, "https://storage.invalid/object?X-Amz-Signature="+canarySignature, ciphertextLength)}
	src := &testObjectSource{data: container, readSize: 512}
	d := mustNewDownloader(t, tr, src)
	var seen []DownloadProgress
	req := downloadRequestFor(key, ciphertextLength, &dst)
	req.Progress = func(p DownloadProgress) { seen = append(seen, p) }
	res, err := d.Download(context.Background(), req)
	if err != nil {
		t.Fatalf("Download: %v", err)
	}
	if !bytes.Equal(dst.Bytes(), plaintext) {
		t.Fatal("the destination is not the original plaintext")
	}
	if len(seen) < 2 {
		t.Fatalf("the download reported progress %d times, want several reports", len(seen))
	}
	last := int64(0)
	for i, p := range seen {
		if p.TotalBytes != int64(ciphertextLength) {
			t.Fatalf("progress %d reports a total of %d, want %d", i, p.TotalBytes, ciphertextLength)
		}
		if p.DownloadedBytes < last {
			t.Fatalf("progress %d went backwards: %d after %d", i, p.DownloadedBytes, last)
		}
		last = p.DownloadedBytes
	}
	if last != int64(ciphertextLength) {
		t.Fatalf("the final progress is %d bytes, want %d", last, ciphertextLength)
	}
	if res.PlaintextLength != uint64(len(plaintext)) {
		t.Fatalf("PlaintextLength = %d, want %d", res.PlaintextLength, len(plaintext))
	}
}

// TestDownloadLeavesTheDestinationEmptyWhenTheContainerHeaderIsInvalid checks
// that a refused header writes nothing to the destination.
func TestDownloadLeavesTheDestinationEmptyWhenTheContainerHeaderIsInvalid(t *testing.T) {
	key := bytes.Repeat([]byte{0x11}, downloadTestKeyLen)
	container := make([]byte, 0, 32)
	container = append(container, bytes.Repeat([]byte{0xFF}, 16)...)
	container = append(container, make([]byte, 16)...)
	ciphertextLength := len(container)
	if ciphertextLength != 32 {
		t.Fatalf("the fixture is %d bytes, want 32", ciphertextLength)
	}
	var dst bytes.Buffer
	url := "https://storage.invalid/object?X-Amz-Signature=" + canarySignature
	tr := &testCredentialTransport{resp: credentialFor(downloadTestObjectID, url, ciphertextLength)}
	src := &testObjectSource{data: container}
	d := mustNewDownloader(t, tr, src)
	_, err := d.Download(context.Background(), downloadRequestFor(key, ciphertextLength, &dst))
	if err == nil {
		t.Fatal("a container with an invalid header must be refused")
	}
	assertNoSignedDestination(t, err)
	if dst.Len() != 0 {
		t.Fatalf("the destination received %d bytes from a refused header", dst.Len())
	}
}

// TestDownloadRefusesANonSuccessResponseWithoutLeakingTheSignedURL checks
// that a refusal of the object storage reaches the caller without the URL,
// the signature or the response body.
func TestDownloadRefusesANonSuccessResponseWithoutLeakingTheSignedURL(t *testing.T) {
	key, _, _, ciphertextLength := newSealedDownloadFixture(t)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "denied "+canarySignature, http.StatusForbidden)
	}))
	defer server.Close()

	signedURL := server.URL + "/object?X-Amz-Signature=" + canarySignature
	tr := &testCredentialTransport{resp: credentialFor(downloadTestObjectID, signedURL, ciphertextLength)}
	d := mustNewDownloader(t, tr, HTTPObjectSource{Client: server.Client()})
	var dst bytes.Buffer
	_, err := d.Download(context.Background(), downloadRequestFor(key, ciphertextLength, &dst))
	assertNoSignedDestination(t, err)
	if !strings.Contains(err.Error(), "403") {
		t.Fatalf("the refusal lost the status: %v", err)
	}
	if dst.Len() != 0 {
		t.Fatal("a refused download wrote to the destination")
	}
}

// TestHTTPObjectSourceRedactsATransportFailure checks the errors net/http
// builds itself, which embed the whole URL.
func TestHTTPObjectSourceRedactsATransportFailure(t *testing.T) {
	closed := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	signedURL := closed.URL + "/object?X-Amz-Signature=" + canarySignature
	client := closed.Client()
	closed.Close()

	_, err := (HTTPObjectSource{Client: client}).Open(context.Background(), signedURL, 32)
	assertNoSignedDestination(t, err)
}

// TestHTTPObjectSourceRefusesADeclaredLengthMismatch checks the response
// length the object storage declared.
func TestHTTPObjectSourceRefusesADeclaredLengthMismatch(t *testing.T) {
	body := bytes.Repeat([]byte{0x7A}, 64)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", strconv.Itoa(len(body)))
		_, _ = w.Write(body)
	}))
	defer server.Close()

	signedURL := server.URL + "/object?X-Amz-Signature=" + canarySignature
	_, err := (HTTPObjectSource{Client: server.Client()}).Open(context.Background(), signedURL, int64(len(body))+1)
	assertNoSignedDestination(t, err)
}

// TestHTTPObjectSourceRejectsAStreamThatIsShorterOrLongerThanExpected checks
// a chunked answer whose body is not the expected number of bytes.
func TestHTTPObjectSourceRejectsAStreamThatIsShorterOrLongerThanExpected(t *testing.T) {
	body := bytes.Repeat([]byte{0x7A}, 64)
	expected := int64(len(body))
	cases := []struct {
		name string
		body []byte
	}{
		{"short stream", body[:len(body)-1]},
		{"long stream", append(append([]byte(nil), body...), 0x7A)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				// Flush the headers before writing so the server cannot derive a
				// Content-Length and the body arrives chunked.
				w.(http.Flusher).Flush()
				_, _ = w.Write(tc.body)
			}))
			defer server.Close()

			signedURL := server.URL + "/object?X-Amz-Signature=" + canarySignature
			reader, err := (HTTPObjectSource{Client: server.Client()}).Open(context.Background(), signedURL, expected)
			if err != nil {
				t.Fatalf("Open: %v", err)
			}
			defer reader.Close()
			if _, err := io.ReadAll(reader); err == nil {
				t.Fatal("a stream whose length differs from expectedLength must be reported")
			} else {
				assertNoSignedDestination(t, err)
			}
		})
	}
}
