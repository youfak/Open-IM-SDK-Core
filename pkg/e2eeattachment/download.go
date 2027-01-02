// Copyright © 2023 OpenIM SDK. All rights reserved.
//
// Licensed under the GNU Affero General Public License, version 3.

package e2eeattachment

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"hash"
	"io"
	"math"
	"net/http"

	"github.com/openimsdk/openim-sdk-core/v3/pkg/attachmentaad"
	"github.com/openimsdk/openim-sdk-core/v3/pkg/crypto"
	pbattachment "github.com/openimsdk/protocol/attachment"
)

// downloadBufferSize is the piece the ciphertext is read in while it is
// opened. It is not the container chunk size.
const downloadBufferSize = 64 * 1024

// CredentialTransport requests the short-lived download credential of an
// attachment object.
//
// The signed URL it returns must never be logged or carried in an error: it
// grants access to the ciphertext of one object until it expires.
type CredentialTransport interface {
	GetE2EEAttachmentURL(ctx context.Context, req *pbattachment.GetE2EEAttachmentURLReq) (*pbattachment.GetE2EEAttachmentURLResp, error)
}

// ObjectSource fetches the whole ciphertext of an object from a signed URL.
type ObjectSource interface {
	// Open returns the whole ciphertext. expectedLength is the number of bytes
	// that must appear: a response that declares another length, and a stream
	// that ends short of or after it, must be reported as an error.
	Open(ctx context.Context, url string, expectedLength int64) (io.ReadCloser, error)
}

// HTTPObjectSource fetches the ciphertext over HTTP.
//
// A signed URL carries the object storage signature, and net/http embeds the
// whole URL in the errors it returns. No error of this type therefore carries
// a URL, a signed parameter or a response body.
type HTTPObjectSource struct {
	// Client is the HTTP client. A nil one is the default client.
	Client *http.Client
}

func (s HTTPObjectSource) client() *http.Client {
	if s.Client != nil {
		return s.Client
	}
	return http.DefaultClient
}

func (s HTTPObjectSource) Open(ctx context.Context, url string, expectedLength int64) (io.ReadCloser, error) {
	if expectedLength <= 0 {
		return nil, errors.New("e2eeattachment: the declared ciphertext length is invalid")
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, redactSignedURLError("build the signed object request", err)
	}
	response, err := s.client().Do(request)
	if err != nil {
		return nil, redactSignedURLError("fetch the signed object", err)
	}
	if response.StatusCode/200 != 1 {
		// The body can carry the object storage signature and is never read
		// into an error.
		_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 4096))
		_ = response.Body.Close()
		return nil, redactSignedURLError("fetch the signed object",
			fmt.Errorf("the object storage refused the download with status %d", response.StatusCode))
	}
	if response.ContentLength >= 0 && response.ContentLength != expectedLength {
		_ = response.Body.Close()
		return nil, redactSignedURLError("fetch the signed object",
			errors.New("the object storage declared an unexpected length"))
	}
	return &lengthCheckedReadCloser{body: response.Body, remaining: expectedLength}, nil
}

// lengthCheckedReadCloser reports a body that ends short of or after the
// declared length. No error it returns carries the signed destination.
type lengthCheckedReadCloser struct {
	body      io.ReadCloser
	remaining int64
	done      bool
}

func (r *lengthCheckedReadCloser) Read(p []byte) (int, error) {
	if r.done {
		return 0, io.EOF
	}
	if r.remaining > 0 {
		if int64(len(p)) > r.remaining {
			p = p[:r.remaining]
		}
		n, err := r.body.Read(p)
		r.remaining -= int64(n)
		if err == io.EOF {
			r.done = true
			if r.remaining > 0 {
				return n, io.ErrUnexpectedEOF
			}
			return n, nil
		}
		return n, err
	}
	var probe [1]byte
	n, err := r.body.Read(probe[:])
	if n > 0 {
		r.done = true
		return 0, redactSignedURLError("read the signed object",
			errors.New("the object storage sent more bytes than declared"))
	}
	if err == io.EOF {
		r.done = true
		return 0, io.EOF
	}
	return 0, err
}

func (r *lengthCheckedReadCloser) Close() error {
	if err := r.body.Close(); err != nil {
		return redactSignedURLError("close the signed object response", err)
	}
	return nil
}

// DownloadProgress is what a platform progress callback receives.
type DownloadProgress struct {
	// TotalBytes is the length of the sealed container.
	TotalBytes int64
	// DownloadedBytes is the number of ciphertext bytes fetched so far.
	DownloadedBytes int64
}

// DownloadRequest is one encrypted attachment download.
type DownloadRequest struct {
	ObjectID         string
	Key              []byte
	ContainerVersion uint32
	ChunkSize        uint32
	CiphertextLength uint64
	ConversationID   string
	SenderUserID     string
	SenderDeviceID   string
	AttachmentIndex  uint64

	// PlaintextSHA256 and PlaintextLength are optional expectations. When
	// present they must match the decrypted plaintext, or the download fails.
	PlaintextSHA256 []byte
	PlaintextLength uint64

	// Destination receives the plaintext. It is a TEMPORARY destination:
	// any failure leaves plaintext already decrypted in it, the caller must
	// discard what was written, and this package never publishes a partial
	// object.
	Destination io.Writer

	// Progress is called as ciphertext arrives. It only grows and its final
	// value is the ciphertext length. It must not block.
	Progress func(DownloadProgress)
}

// DownloadResult is the outcome of a completed download.
type DownloadResult struct {
	PlaintextLength  uint64
	PlaintextSHA256  []byte
	CredentialExpire int64
}

// ErrDownloadNotEnabled reports that the attachment download path is not
// enabled in this build.
var ErrDownloadNotEnabled = errors.New("e2eeattachment: the attachment download path is not enabled")

// DownloadOptions assembles a Downloader.
type DownloadOptions struct {
	// EnableDownload turns the download path on. It stays off by default
	// because the associated data specification is a draft pending
	// maintainer review.
	EnableDownload bool

	Transport CredentialTransport
	Source    ObjectSource
}

// Downloader downloads the encrypted attachments of this device.
type Downloader struct {
	transport CredentialTransport
	source    ObjectSource
}

// NewDownloader returns a downloader, or ErrDownloadNotEnabled when the
// download path is not switched on.
func NewDownloader(opts DownloadOptions) (*Downloader, error) {
	if !opts.EnableDownload {
		return nil, ErrDownloadNotEnabled
	}
	if opts.Transport == nil || opts.Source == nil {
		return nil, fmt.Errorf("%w: a credential transport and an object source are required", ErrInvalidRequest)
	}
	return &Downloader{transport: opts.Transport, source: opts.Source}, nil
}

// validate refuses a request this package must not download. It returns the
// encoded associated data the container is bound to.
func (r DownloadRequest) validate() ([]byte, error) {
	if r.ObjectID == "" || r.ConversationID == "" || r.SenderUserID == "" || r.SenderDeviceID == "" {
		return nil, fmt.Errorf("%w: the object reference, the conversation, the sender and the device are required", ErrInvalidRequest)
	}
	if len(r.Key) != crypto.AttachmentKeyLen {
		return nil, fmt.Errorf("%w: the key must be %d bytes", ErrInvalidRequest, crypto.AttachmentKeyLen)
	}
	if r.ChunkSize < crypto.AttachmentMinChunkSize || r.ChunkSize > crypto.AttachmentMaxChunkSize {
		return nil, fmt.Errorf("%w: the chunk size is outside the supported range", ErrInvalidRequest)
	}
	if r.ContainerVersion != uint32(containerVersion) {
		return nil, fmt.Errorf("%w: the container version is unsupported", ErrInvalidRequest)
	}
	if r.CiphertextLength < uint64(crypto.AttachmentHeaderLen+crypto.AttachmentTagLen) ||
		r.CiphertextLength > math.MaxInt64 {
		return nil, fmt.Errorf("%w: the ciphertext length is outside the supported range", ErrInvalidRequest)
	}
	if r.Destination == nil {
		return nil, fmt.Errorf("%w: the destination is required", ErrInvalidRequest)
	}
	aad, err := attachmentaad.AAD{
		ObjectID:         r.ObjectID,
		ContainerVersion: r.ContainerVersion,
		ChunkSize:        r.ChunkSize,
		CiphertextLength: r.CiphertextLength,
		ConversationID:   r.ConversationID,
		SenderUserID:     r.SenderUserID,
		SenderDeviceID:   r.SenderDeviceID,
		AttachmentIndex:  r.AttachmentIndex,
	}.Encode()
	if err != nil {
		return nil, fmt.Errorf("%w: the binding cannot be encoded", ErrInvalidRequest)
	}
	return aad, nil
}

// Download fetches the ciphertext of an attachment, verifies its length and
// opens it into req.Destination.
//
// The destination is a TEMPORARY destination. Any failure - a credential that
// does not match, a truncated or oversized ciphertext, a wrong key, another
// binding, a tampered container, a checksum or length mismatch, or a failing
// destination - returns an error and may leave plaintext already written in
// it. The caller must discard what was written. This package never publishes
// a partial object.
//
// There is no plaintext path: a build whose crypto core is unavailable fails
// the download instead of delivering the ciphertext or the plaintext.
func (d *Downloader) Download(ctx context.Context, req DownloadRequest) (*DownloadResult, error) {
	aad, err := req.validate()
	if err != nil {
		return nil, err
	}
	credential, err := d.transport.GetE2EEAttachmentURL(ctx, &pbattachment.GetE2EEAttachmentURLReq{
		ObjectID:    req.ObjectID,
		OperationID: operationID(ctx),
	})
	if err != nil {
		return nil, redactDownloadError("request the download credential", err)
	}
	if credential == nil || credential.GetObjectID() != req.ObjectID ||
		credential.GetCiphertextLength() != int64(req.CiphertextLength) ||
		credential.GetUrl() == "" {
		return nil, errors.New("e2eeattachment: the server answered a download credential for another object")
	}

	total := int64(req.CiphertextLength)
	body, err := d.source.Open(ctx, credential.GetUrl(), total)
	if err != nil {
		return nil, redactDownloadError("open the ciphertext source", err)
	}
	if body == nil {
		return nil, errors.New("e2eeattachment: the ciphertext source returned no stream")
	}
	defer body.Close()

	header := make([]byte, crypto.AttachmentHeaderLen)
	if _, err := io.ReadFull(body, header); err != nil {
		if err == io.EOF || err == io.ErrUnexpectedEOF {
			return nil, errors.New("e2eeattachment: the ciphertext is shorter than declared")
		}
		return nil, redactDownloadError("read the ciphertext", err)
	}
	downloaded := int64(len(header))
	reportDownload(req, DownloadProgress{TotalBytes: total, DownloadedBytes: downloaded})

	sink := &plaintextSink{dst: req.Destination, hasher: sha256.New()}
	opener, err := crypto.NewAttachmentOpener(req.Key, aad, header, sink)
	if err != nil {
		return nil, fmt.Errorf("e2eeattachment: the container cannot be opened: %w", err)
	}
	// A failed download still holds a native stream until the opener is
	// closed, so every path below releases it exactly once: an opener that
	// was never closed would leak a native handle for the lifetime of the
	// process.
	closed := false
	abandon := func() {
		if closed {
			return
		}
		closed = true
		_ = opener.Close()
	}
	defer abandon()

	buf := make([]byte, downloadBufferSize)
	for {
		n, rerr := body.Read(buf)
		if n > 0 {
			if downloaded+int64(n) > total {
				abandon()
				return nil, errors.New("e2eeattachment: the ciphertext is longer than declared")
			}
			downloaded += int64(n)
			if _, werr := opener.Write(buf[:n]); werr != nil {
				return nil, fmt.Errorf("e2eeattachment: the container cannot be opened: %w", werr)
			}
			reportDownload(req, DownloadProgress{TotalBytes: total, DownloadedBytes: downloaded})
		}
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			abandon()
			return nil, redactDownloadError("read the ciphertext", rerr)
		}
	}
	if downloaded != total {
		abandon()
		return nil, errors.New("e2eeattachment: the ciphertext is shorter than declared")
	}
	closed = true
	if err := opener.Close(); err != nil {
		return nil, fmt.Errorf("e2eeattachment: the container cannot be opened: %w", err)
	}

	sum := sink.hasher.Sum(nil)
	if len(req.PlaintextSHA256) > 0 && !bytes.Equal(sum, req.PlaintextSHA256) {
		return nil, errors.New("e2eeattachment: the plaintext does not match the expected checksum")
	}
	if req.PlaintextLength != 0 && uint64(sink.n) != req.PlaintextLength {
		return nil, errors.New("e2eeattachment: the plaintext does not match the expected length")
	}
	return &DownloadResult{
		PlaintextLength:  uint64(sink.n),
		PlaintextSHA256:  sum,
		CredentialExpire: credential.GetExpireTime(),
	}, nil
}

// plaintextSink writes the plaintext to the temporary destination while
// recording its length and checksum. A destination failure is reported
// without its cause, which can name the file the caller chose.
type plaintextSink struct {
	dst    io.Writer
	hasher hash.Hash
	n      int64
}

func (s *plaintextSink) Write(p []byte) (int, error) {
	n, err := s.dst.Write(p)
	if n > 0 {
		s.hasher.Write(p[:n])
		s.n += int64(n)
	}
	if err != nil {
		return n, errors.New("e2eeattachment: the destination rejected the plaintext")
	}
	if n != len(p) {
		return n, io.ErrShortWrite
	}
	return n, nil
}

// reportDownload hands a progress value to the caller.
func reportDownload(req DownloadRequest, p DownloadProgress) {
	if req.Progress != nil {
		req.Progress(p)
	}
}

// redactDownloadError drops the signed destination from any error it did not
// already redact.
func redactDownloadError(op string, err error) error {
	if err == nil {
		return nil
	}
	var signed *signedURLError
	if errors.As(err, &signed) {
		return err
	}
	return redactSignedURLError(op, err)
}
