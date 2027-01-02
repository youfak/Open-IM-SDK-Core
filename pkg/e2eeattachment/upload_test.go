// Copyright © 2023 OpenIM SDK. All rights reserved.
//
// Licensed under the GNU Affero General Public License, version 3.
//
//go:build e2ee_cgo

package e2eeattachment

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"sync"
	"testing"

	"github.com/openimsdk/openim-sdk-core/v3/pkg/attachmentaad"
	sdkcrypto "github.com/openimsdk/openim-sdk-core/v3/pkg/crypto"
	pbattachment "github.com/openimsdk/protocol/attachment"
)

// --------------------------------------------------------------------------
// Test doubles. They stand in for the object storage and the network only:
// the container itself is produced by the real crypto core.
// --------------------------------------------------------------------------

type memContainer struct {
	buf    []byte
	closed bool
}

func (m *memContainer) Write(p []byte) (int, error) {
	m.buf = append(m.buf, p...)
	return len(p), nil
}

func (m *memContainer) ReadAt(p []byte, off int64) (int, error) {
	if off < 0 || off > int64(len(m.buf)) {
		return 0, errors.New("offset out of range")
	}
	n := copy(p, m.buf[off:])
	if n < len(p) {
		return n, io.EOF
	}
	return n, nil
}

func (m *memContainer) Size() (int64, error) { return int64(len(m.buf)), nil }

func (m *memContainer) Close() error {
	m.closed = true
	return nil
}

type memScratch struct {
	mu         sync.Mutex
	containers map[string]*memContainer
	created    int
	discarded  []string
}

func newMemScratch() *memScratch {
	return &memScratch{containers: map[string]*memContainer{}}
}

func (s *memScratch) Create(context.Context) (string, Container, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.created++
	handle := fmt.Sprintf("container-%d", s.created)
	c := &memContainer{}
	s.containers[handle] = c
	return handle, c, nil
}

func (s *memScratch) Open(_ context.Context, handle string) (Container, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	c, ok := s.containers[handle]
	if !ok {
		return nil, ErrContainerLost
	}
	return c, nil
}

func (s *memScratch) Discard(_ context.Context, handle string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.containers, handle)
	s.discarded = append(s.discarded, handle)
	return nil
}

func (s *memScratch) has(handle string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.containers[handle]
	return ok
}

type fakeTransport struct {
	mu       sync.Mutex
	partSize int64

	initiated []*pbattachment.InitiateE2EEUploadReq
	signed    [][]int32
	completed []*pbattachment.CompleteE2EEUploadReq
	aborted   []string

	sessions     map[string]string
	nextUploadID int

	failInitiate error
	failSign     error
	failComplete error
}

func newFakeTransport(partSize int64) *fakeTransport {
	return &fakeTransport{partSize: partSize, sessions: map[string]string{}}
}

func (f *fakeTransport) InitiateE2EEUpload(_ context.Context, req *pbattachment.InitiateE2EEUploadReq) (*pbattachment.InitiateE2EEUploadResp, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failInitiate != nil {
		return nil, f.failInitiate
	}
	if req.GetContainerVersion() != pbattachment.AttachmentContainerVersion_ATTACHMENT_CONTAINER_VERSION_E2AT_V1 {
		return nil, errors.New("unsupported container version")
	}
	if req.GetCiphertextLength() <= 0 || req.GetChunkSize() == 0 {
		return nil, errors.New("bad length or chunk size")
	}
	f.initiated = append(f.initiated, req)
	f.nextUploadID++
	uploadID := fmt.Sprintf("upload-%d", f.nextUploadID)
	f.sessions[uploadID] = req.GetObjectID()
	partCount := req.GetCiphertextLength() / f.partSize
	if req.GetCiphertextLength()%f.partSize > 0 {
		partCount++
	}
	return &pbattachment.InitiateE2EEUploadResp{
		ObjectID:         req.GetObjectID(),
		UploadID:         uploadID,
		PartSize:         f.partSize,
		Sign:             &pbattachment.AttachmentAuthSignParts{Parts: f.signParts(int(partCount))},
		ExpireTime:       1,
		StorageExpiresAt: 2,
	}, nil
}

func (f *fakeTransport) signParts(count int) []*pbattachment.AttachmentSignPart {
	parts := make([]*pbattachment.AttachmentSignPart, 0, count)
	for i := 1; i <= count; i++ {
		parts = append(parts, &pbattachment.AttachmentSignPart{
			PartNumber: int32(i),
			Url:        fmt.Sprintf("https://storage.invalid/part/%d", i),
		})
	}
	return parts
}

func (f *fakeTransport) SignE2EEUploadParts(_ context.Context, req *pbattachment.SignE2EEUploadPartsReq) (*pbattachment.SignE2EEUploadPartsResp, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failSign != nil {
		return nil, f.failSign
	}
	f.signed = append(f.signed, append([]int32(nil), req.GetPartNumbers()...))
	parts := make([]*pbattachment.AttachmentSignPart, 0, len(req.GetPartNumbers()))
	for _, n := range req.GetPartNumbers() {
		parts = append(parts, &pbattachment.AttachmentSignPart{
			PartNumber: n,
			Url:        fmt.Sprintf("https://storage.invalid/part/%d", n),
		})
	}
	return &pbattachment.SignE2EEUploadPartsResp{Parts: parts, ExpireTime: 1}, nil
}

func (f *fakeTransport) CompleteE2EEUpload(_ context.Context, req *pbattachment.CompleteE2EEUploadReq) (*pbattachment.CompleteE2EEUploadResp, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failComplete != nil {
		return nil, f.failComplete
	}
	f.completed = append(f.completed, req)
	return &pbattachment.CompleteE2EEUploadResp{
		ObjectID:              f.sessions[req.GetUploadID()],
		CompletedAt:           3,
		UnreferencedExpiresAt: 4,
		StorageExpiresAt:      5,
	}, nil
}

func (f *fakeTransport) AbortE2EEUpload(_ context.Context, req *pbattachment.AbortE2EEUploadReq) (*pbattachment.AbortE2EEUploadResp, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.aborted = append(f.aborted, req.GetUploadID())
	return &pbattachment.AbortE2EEUploadResp{}, nil
}

type fakeTransfer struct {
	mu      sync.Mutex
	parts   map[int32][]byte
	etags   map[int32]string
	calls   map[int32]int
	failAt  int32
	failErr error
}

func newFakeTransfer() *fakeTransfer {
	return &fakeTransfer{parts: map[int32][]byte{}, etags: map[int32]string{}, calls: map[int32]int{}}
}

func (f *fakeTransfer) PutPart(_ context.Context, dst SignedPart, body io.Reader, size int64) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls[dst.PartNumber]++
	if f.failAt != 0 && dst.PartNumber == f.failAt {
		return "", f.failErr
	}
	b, err := io.ReadAll(body)
	if err != nil {
		return "", err
	}
	if int64(len(b)) != size {
		return "", fmt.Errorf("part %d carries %d bytes, want %d", dst.PartNumber, len(b), size)
	}
	f.parts[dst.PartNumber] = b
	etag := fmt.Sprintf("etag-%d", dst.PartNumber)
	f.etags[dst.PartNumber] = etag
	return etag, nil
}

func (f *fakeTransfer) uploaded() []byte {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []byte
	for i := int32(1); i <= int32(len(f.parts)); i++ {
		out = append(out, f.parts[i]...)
	}
	return out
}

func (f *fakeTransfer) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.parts)
}

// --------------------------------------------------------------------------
// Helpers
// --------------------------------------------------------------------------

const testChunkSize = 4096

func newTestUploader(t *testing.T) (*Uploader, *fakeTransport, *fakeTransfer, *memScratch) {
	t.Helper()
	tr := newFakeTransport(8192)
	tf := newFakeTransfer()
	sc := newMemScratch()
	u, err := NewUploader(Options{EnableUpload: true, Transport: tr, Transfer: tf, Scratch: sc})
	if err != nil {
		t.Fatalf("NewUploader: %v", err)
	}
	return u, tr, tf, sc
}

func testPlaintext() []byte {
	return bytes.Repeat([]byte("openim-attachment-plaintext-"), 3000)
}

func testRequest(plaintext []byte) Request {
	return Request{
		Source:          bytes.NewReader(plaintext),
		PlaintextLength: int64(len(plaintext)),
		ConversationID:  "conversation-1",
		SenderUserID:    "user-1",
		SenderDeviceID:  "device-1",
		AttachmentIndex: 0,
		ChunkSize:       testChunkSize,
	}
}

// expectedContainerLength is the container framing written out by hand, so the
// test never asks the code under test what the answer is.
func expectedContainerLength(plaintextLen, chunkSize int) int {
	chunks := plaintextLen/chunkSize + 1
	return 16 + plaintextLen + chunks*16
}

func expectedAAD(t *testing.T, objectID string, ciphertextLength int) []byte {
	t.Helper()
	aad, err := attachmentaad.AAD{
		ObjectID:         objectID,
		ContainerVersion: 1,
		ChunkSize:        testChunkSize,
		CiphertextLength: uint64(ciphertextLength),
		ConversationID:   "conversation-1",
		SenderUserID:     "user-1",
		SenderDeviceID:   "device-1",
		AttachmentIndex:  0,
	}.Encode()
	if err != nil {
		t.Fatalf("encode the expected aad: %v", err)
	}
	return aad
}

// --------------------------------------------------------------------------
// Tests
// --------------------------------------------------------------------------

// TestUploadSealsSignsAndCompletes is the whole path: the plaintext is sealed
// into a container, the container travels in parts, and the object the server
// completes opens with the key the caller is handed.
func TestUploadSealsSignsAndCompletes(t *testing.T) {
	plaintext := testPlaintext()
	u, tr, tf, _ := newTestUploader(t)

	res, err := u.Upload(context.Background(), testRequest(plaintext))
	if err != nil {
		t.Fatalf("Upload: %v", err)
	}
	if len(res.ObjectID) < 32 || len(res.ObjectID) > 128 {
		t.Fatalf("the object reference is %d bytes, want 32 to 128", len(res.ObjectID))
	}
	if len(res.Key) != 32 {
		t.Fatalf("the key is %d bytes, want 32", len(res.Key))
	}
	wantLen := expectedContainerLength(len(plaintext), testChunkSize)
	if res.CiphertextLength != uint64(wantLen) {
		t.Fatalf("ciphertextLength = %d, want %d", res.CiphertextLength, wantLen)
	}
	if res.PlaintextLength != uint64(len(plaintext)) {
		t.Fatalf("plaintextLength = %d, want %d", res.PlaintextLength, len(plaintext))
	}
	sum := sha256.Sum256(plaintext)
	if !bytes.Equal(res.PlaintextSHA256, sum[:]) {
		t.Fatal("the reported plaintext checksum is not the checksum of the source")
	}

	container := tf.uploaded()
	if len(container) != wantLen {
		t.Fatalf("the transfer received %d bytes, want %d", len(container), wantLen)
	}
	if bytes.Contains(container, []byte("openim-attachment-plaintext-")) {
		t.Fatal("the plaintext reached the transfer")
	}

	opened, err := sdkcrypto.OpenAttachment(res.Key, expectedAAD(t, res.ObjectID, wantLen), container)
	if err != nil {
		t.Fatalf("the uploaded container does not open: %v", err)
	}
	if !bytes.Equal(opened, plaintext) {
		t.Fatal("the opened container is not the source")
	}

	if len(tr.initiated) != 1 {
		t.Fatalf("the upload was initiated %d times, want 1", len(tr.initiated))
	}
	containerSum := sha256.Sum256(container)
	if !bytes.Equal(tr.initiated[0].GetCiphertextChecksum(), containerSum[:]) {
		t.Fatal("the declared checksum is not the checksum of the container")
	}
	if tr.initiated[0].GetChecksumAlgorithm() != "sha256" {
		t.Fatalf("the declared checksum algorithm is %q", tr.initiated[0].GetChecksumAlgorithm())
	}
	if len(tr.completed) != 1 {
		t.Fatalf("the upload was completed %d times, want 1", len(tr.completed))
	}
	parts := tr.completed[0].GetParts()
	if len(parts) != tf.count() {
		t.Fatalf("the completion carries %d parts, want %d", len(parts), tf.count())
	}
	for i, etag := range parts {
		want := fmt.Sprintf("etag-%d", i+1)
		if etag != want {
			t.Fatalf("part %d was completed with %q, want %q", i+1, etag, want)
		}
	}
	if len(tr.aborted) != 0 {
		t.Fatal("a completed upload must not be aborted")
	}
}

// TestTheUploadPathIsOffUntilItIsEnabled pins the rule of the AAD
// specification: no upload path may run before the specification is approved.
func TestTheUploadPathIsOffUntilItIsEnabled(t *testing.T) {
	tr := newFakeTransport(8192)
	tf := newFakeTransfer()
	sc := newMemScratch()
	if _, err := NewUploader(Options{Transport: tr, Transfer: tf, Scratch: sc}); !errors.Is(err, ErrUploadNotEnabled) {
		t.Fatalf("an uploader without the explicit switch must be refused, got %v", err)
	}
	if sc.created != 0 {
		t.Fatal("a refused uploader must not create a container")
	}
}

// TestAnUploadWithoutTheWholeBindingIsRefusedBeforeAnythingIsSealed checks
// that an unbound object never reaches the crypto core.
func TestAnUploadWithoutTheWholeBindingIsRefusedBeforeAnythingIsSealed(t *testing.T) {
	plaintext := testPlaintext()
	u, tr, _, sc := newTestUploader(t)
	req := testRequest(plaintext)
	req.ConversationID = ""
	if _, err := u.Upload(context.Background(), req); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("an upload without a conversation must be refused, got %v", err)
	}
	if sc.created != 0 {
		t.Fatal("a refused upload must not create a container")
	}
	if len(tr.initiated) != 0 {
		t.Fatal("a refused upload must not reach the server")
	}
}

// TestASourceShorterThanDeclaredIsRefusedAndDiscarded checks that an object
// whose real length differs from the declared one never leaves the device.
func TestASourceShorterThanDeclaredIsRefusedAndDiscarded(t *testing.T) {
	plaintext := testPlaintext()
	u, tr, _, sc := newTestUploader(t)
	req := testRequest(plaintext)
	req.Source = bytes.NewReader(plaintext[:len(plaintext)-1])
	if _, err := u.Upload(context.Background(), req); !errors.Is(err, ErrSourceLengthMismatch) {
		t.Fatalf("a short source must be refused, got %v", err)
	}
	if len(tr.initiated) != 0 {
		t.Fatal("a refused upload must not reach the server")
	}
	if len(sc.discarded) != 1 {
		t.Fatalf("%d containers were discarded, want 1", len(sc.discarded))
	}
}

// TestAServerThatRefusesTheInitiationDiscardsTheContainer checks that a
// refused initiation leaves no container behind and no session to abort.
func TestAServerThatRefusesTheInitiationDiscardsTheContainer(t *testing.T) {
	plaintext := testPlaintext()
	u, tr, _, sc := newTestUploader(t)
	tr.failInitiate = errors.New("the deployment does not offer attachments")
	if _, err := u.Upload(context.Background(), testRequest(plaintext)); err == nil {
		t.Fatal("a refused initiation must fail the upload")
	}
	if len(sc.discarded) != 1 {
		t.Fatalf("%d containers were discarded, want 1", len(sc.discarded))
	}
	if len(tr.aborted) != 0 {
		t.Fatal("an upload that never started must not be aborted")
	}
}

// TestProgressNeverGoesBackwards checks the progress a platform callback sees.
func TestProgressNeverGoesBackwards(t *testing.T) {
	plaintext := testPlaintext()
	u, _, _, _ := newTestUploader(t)
	var seen []Progress
	req := testRequest(plaintext)
	req.Progress = func(p Progress) { seen = append(seen, p) }
	res, err := u.Upload(context.Background(), req)
	if err != nil {
		t.Fatalf("Upload: %v", err)
	}
	if len(seen) == 0 {
		t.Fatal("an upload that transferred parts must report progress")
	}
	var last int64
	for i, p := range seen {
		if p.UploadedBytes < last {
			t.Fatalf("progress %d went backwards: %d after %d", i, p.UploadedBytes, last)
		}
		last = p.UploadedBytes
	}
	final := seen[len(seen)-1]
	if final.UploadedBytes != int64(res.CiphertextLength) {
		t.Fatalf("the final progress is %d bytes, want %d", final.UploadedBytes, res.CiphertextLength)
	}
	if final.PartsDone != final.PartsTotal {
		t.Fatalf("the final progress is %d of %d parts", final.PartsDone, final.PartsTotal)
	}
}

// TestAnInterruptedUploadKeepsItsContainerAndReturnsACheckpoint checks the
// resume contract: an interrupted transfer leaves the sealed container in
// place, does not abort the session and hands back a checkpoint.
func TestAnInterruptedUploadKeepsItsContainerAndReturnsACheckpoint(t *testing.T) {
	plaintext := testPlaintext()
	u, tr, tf, sc := newTestUploader(t)
	tf.failAt = 3
	tf.failErr = errors.New("the connection dropped")

	_, err := u.Upload(context.Background(), testRequest(plaintext))
	var interrupted *InterruptedError
	if !errors.As(err, &interrupted) {
		t.Fatalf("an interrupted upload must report a checkpoint, got %v", err)
	}
	cp := interrupted.Checkpoint
	if cp.UploadID == "" || cp.ObjectID == "" || cp.ContainerHandle == "" {
		t.Fatalf("the checkpoint is incomplete: %+v", cp)
	}
	if !sc.has(cp.ContainerHandle) {
		t.Fatal("an interrupted upload must keep its sealed container")
	}
	if len(tr.aborted) != 0 {
		t.Fatal("an interrupted upload must not abort its session")
	}
	if len(cp.ETags) == 0 || cp.ETags[0] == "" {
		t.Fatal("the checkpoint must record the parts that were uploaded")
	}
	if len(cp.ETags) > 0 && cp.ETags[len(cp.ETags)-1] != "" {
		t.Fatal("the checkpoint must not claim a part that was never uploaded")
	}
}

// TestAResumedUploadSendsOnlyTheMissingParts checks that a resume re-sends
// nothing that already arrived and completes with every part in order.
func TestAResumedUploadSendsOnlyTheMissingParts(t *testing.T) {
	plaintext := testPlaintext()
	u, tr, tf, sc := newTestUploader(t)
	tf.failAt = 3
	tf.failErr = errors.New("the connection dropped")
	_, err := u.Upload(context.Background(), testRequest(plaintext))
	var interrupted *InterruptedError
	if !errors.As(err, &interrupted) {
		t.Fatalf("the first attempt must be interrupted, got %v", err)
	}
	cp := interrupted.Checkpoint
	uploadedBefore := tf.count()
	key := interrupted.Key
	if len(key) != 32 {
		t.Fatalf("an interrupted upload must hand back the key of its container, got %d bytes", len(key))
	}
	recorded := 0
	for _, etag := range cp.ETags {
		if etag != "" {
			recorded++
		}
	}
	if recorded != uploadedBefore {
		t.Fatalf("the checkpoint records %d uploaded parts, want %d", recorded, uploadedBefore)
	}
	containersBefore := sc.created

	tf.failAt = 0
	tf.calls = map[int32]int{}
	req := testRequest(plaintext)
	req.Resume = &cp
	req.Key = key
	res, err := u.Upload(context.Background(), req)
	if err != nil {
		t.Fatalf("the resume failed: %v", err)
	}
	if sc.created != containersBefore {
		t.Fatal("a resume must not seal a second container")
	}
	if tf.calls[1] != 0 || tf.calls[2] != 0 {
		t.Fatalf("the parts the server already holds were sent again: %v", tf.calls)
	}
	for n := int32(3); n <= int32(tf.count()); n++ {
		if tf.calls[n] != 1 {
			t.Fatalf("part %d was sent %d times during the resume, want 1", n, tf.calls[n])
		}
	}
	if res.ObjectID != cp.ObjectID {
		t.Fatal("a resume must complete the object it started")
	}
	if len(tr.completed) != 1 {
		t.Fatalf("the object was completed %d times, want 1", len(tr.completed))
	}
	if len(tr.completed[0].GetParts()) != tf.count() {
		t.Fatalf("the completion carries %d parts, want %d", len(tr.completed[0].GetParts()), tf.count())
	}
	opened, err := sdkcrypto.OpenAttachment(key, expectedAAD(t, cp.ObjectID, expectedContainerLength(len(plaintext), testChunkSize)), tf.uploaded())
	if err != nil {
		t.Fatalf("the resumed object does not open: %v", err)
	}
	if !bytes.Equal(opened, plaintext) {
		t.Fatal("the resumed object is not the source")
	}
}

// TestAResumeRefusesACheckpointOfAnotherBinding checks that a checkpoint can
// never be replayed for another conversation, sender or position.
func TestAResumeRefusesACheckpointOfAnotherBinding(t *testing.T) {
	plaintext := testPlaintext()
	u, _, tf, _ := newTestUploader(t)
	tf.failAt = 2
	tf.failErr = errors.New("the connection dropped")
	_, err := u.Upload(context.Background(), testRequest(plaintext))
	var interrupted *InterruptedError
	if !errors.As(err, &interrupted) {
		t.Fatalf("the first attempt must be interrupted, got %v", err)
	}
	cp := interrupted.Checkpoint
	cp.ConversationID = "conversation-2"
	req := testRequest(plaintext)
	req.Resume = &cp
	req.Key = interrupted.Key
	if _, err := u.Upload(context.Background(), req); !errors.Is(err, ErrResumeUnavailable) {
		t.Fatalf("a checkpoint of another conversation must be refused, got %v", err)
	}
}

// TestAResumeRefusesAContainerThatNoLongerExists checks that a lost container
// is reported instead of uploading something nobody can open.
func TestAResumeRefusesAContainerThatNoLongerExists(t *testing.T) {
	plaintext := testPlaintext()
	u, _, tf, sc := newTestUploader(t)
	tf.failAt = 2
	tf.failErr = errors.New("the connection dropped")
	_, err := u.Upload(context.Background(), testRequest(plaintext))
	var interrupted *InterruptedError
	if !errors.As(err, &interrupted) {
		t.Fatalf("the first attempt must be interrupted, got %v", err)
	}
	cp := interrupted.Checkpoint
	if err := sc.Discard(context.Background(), cp.ContainerHandle); err != nil {
		t.Fatalf("discard: %v", err)
	}
	req := testRequest(plaintext)
	req.Resume = &cp
	req.Key = interrupted.Key
	if _, err := u.Upload(context.Background(), req); !errors.Is(err, ErrResumeUnavailable) {
		t.Fatalf("a lost container must be refused, got %v", err)
	}
}

// TestAbortEndsTheSessionAndDiscardsTheContainer checks the way out of an
// upload the caller gives up on.
func TestAbortEndsTheSessionAndDiscardsTheContainer(t *testing.T) {
	plaintext := testPlaintext()
	u, tr, tf, sc := newTestUploader(t)
	tf.failAt = 2
	tf.failErr = errors.New("the connection dropped")
	_, err := u.Upload(context.Background(), testRequest(plaintext))
	var interrupted *InterruptedError
	if !errors.As(err, &interrupted) {
		t.Fatalf("the first attempt must be interrupted, got %v", err)
	}
	cp := interrupted.Checkpoint
	if err := u.Abort(context.Background(), cp); err != nil {
		t.Fatalf("Abort: %v", err)
	}
	if len(tr.aborted) != 1 || tr.aborted[0] != cp.UploadID {
		t.Fatalf("the session was not aborted: %v", tr.aborted)
	}
	if sc.has(cp.ContainerHandle) {
		t.Fatal("an aborted upload must not keep its container")
	}
}

// TestAResumeRefusesAKeyThatDoesNotOpenTheContainer checks that a checkpoint
// alone is never enough: the sealed container must still open with the key
// the caller kept.
func TestAResumeRefusesAKeyThatDoesNotOpenTheContainer(t *testing.T) {
	plaintext := testPlaintext()
	u, _, tf, _ := newTestUploader(t)
	tf.failAt = 2
	tf.failErr = errors.New("the connection dropped")
	_, err := u.Upload(context.Background(), testRequest(plaintext))
	var interrupted *InterruptedError
	if !errors.As(err, &interrupted) {
		t.Fatalf("the first attempt must be interrupted, got %v", err)
	}
	cp := interrupted.Checkpoint
	wrong := make([]byte, 32)
	for i := range wrong {
		wrong[i] = byte(i + 1)
	}
	req := testRequest(plaintext)
	req.Resume = &cp
	req.Key = wrong
	if _, err := u.Upload(context.Background(), req); !errors.Is(err, ErrResumeUnavailable) {
		t.Fatalf("a key that does not open the container must be refused, got %v", err)
	}
}

// TestAResumeRefusesAContainerThatWasReplaced checks that bytes which are no
// longer the ones that were sealed are never uploaded.
func TestAResumeRefusesAContainerThatWasReplaced(t *testing.T) {
	plaintext := testPlaintext()
	u, _, tf, sc := newTestUploader(t)
	tf.failAt = 2
	tf.failErr = errors.New("the connection dropped")
	_, err := u.Upload(context.Background(), testRequest(plaintext))
	var interrupted *InterruptedError
	if !errors.As(err, &interrupted) {
		t.Fatalf("the first attempt must be interrupted, got %v", err)
	}
	cp := interrupted.Checkpoint
	container, err := sc.Open(context.Background(), cp.ContainerHandle)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	mem, ok := container.(*memContainer)
	if !ok {
		t.Fatal("the scratch storage returned an unexpected container")
	}
	mem.buf[len(mem.buf)-1] ^= 0xFF

	req := testRequest(plaintext)
	req.Resume = &cp
	req.Key = interrupted.Key
	if _, err := u.Upload(context.Background(), req); !errors.Is(err, ErrResumeUnavailable) {
		t.Fatalf("a replaced container must be refused, got %v", err)
	}
}
