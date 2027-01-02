// Copyright © 2023 OpenIM SDK. All rights reserved.
//
// Licensed under the GNU Affero General Public License, version 3.
//
// Package e2eeattachment uploads and resumes the encrypted attachment of one
// message.
//
// The plaintext never leaves this device: it is sealed into the attachment
// container of the crypto core under a fresh random key per object, bound to
// the conversation, the sender, the device and the position of the attachment
// by the associated data of pkg/attachmentaad, and only the container is ever
// handed to a transfer. The key travels nowhere but in the encrypted message
// body the caller builds from the Result.
//
// # The upload path is off by default
//
// docs/protocol/attachment-aad-v1.md is a draft pending maintainer review, and
// it forbids enabling any attachment upload path before it is approved. An
// Uploader therefore refuses to exist unless the caller passes EnableUpload,
// and nothing in this SDK wires one up on its own.
//
// # Resume
//
// An upload that is interrupted after the server accepted it keeps its sealed
// container and returns an *InterruptedError. The caller stores the Checkpoint
// and the Key it carries, and calls Upload again with both: the upload then
// re-sends only the parts the server does not have yet, and it verifies that
// the container still opens with that key before it sends anything.
//
// A checkpoint never carries the key, so it can be written to an ordinary
// file. A container that is lost, that no longer opens, or that belongs to
// another binding is refused: the caller must then start a new upload, which
// seals a new container under a new key and a new object reference.
//
// # No downgrade
//
// There is no plaintext path here. A build whose crypto core is unavailable
// fails the upload instead of uploading the plaintext.
package e2eeattachment

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"hash"
	"io"

	"github.com/openimsdk/openim-sdk-core/v3/pkg/attachmentaad"
	"github.com/openimsdk/openim-sdk-core/v3/pkg/crypto"
	pbattachment "github.com/openimsdk/protocol/attachment"
)

// Errors of this package. None of them carries an object reference, an upload
// session, a key, a checksum, a file name or a signed URL.
var (
	// ErrUploadNotEnabled reports that the attachment upload path is not
	// enabled in this build.
	ErrUploadNotEnabled = errors.New("e2eeattachment: the attachment upload path is not enabled")
	// ErrInvalidRequest reports a request this package refuses to seal.
	ErrInvalidRequest = errors.New("e2eeattachment: the upload request is invalid")
	// ErrSourceLengthMismatch reports a source that does not carry the number
	// of bytes the request declared.
	ErrSourceLengthMismatch = errors.New("e2eeattachment: the source does not carry the declared number of bytes")
	// ErrResumeUnavailable reports an interrupted upload that cannot be
	// resumed. The caller must start a new upload.
	ErrResumeUnavailable = errors.New("e2eeattachment: the interrupted upload cannot be resumed")
	// ErrContainerLost reports a sealed container the scratch storage no
	// longer holds.
	ErrContainerLost = errors.New("e2eeattachment: the sealed container is gone")
)

// checksumAlgorithm is the only transport checksum this package declares. It
// is a check of the CIPHERTEXT and never a plaintext hash.
const checksumAlgorithm = "sha256"

// containerVersion is the only container version this package seals.
const containerVersion = pbattachment.AttachmentContainerVersion_ATTACHMENT_CONTAINER_VERSION_E2AT_V1

// copyBufferSize is the piece the source is read in while it is sealed.
const copyBufferSize = 64 * 1024

// KeyValue is one query parameter or one header of a signed transfer.
type KeyValue struct {
	Key    string
	Values []string
}

// SignedPart is the transfer parameter the server signed for one part.
type SignedPart struct {
	PartNumber int32
	URL        string
	Query      []KeyValue
	Header     []KeyValue
}

// Transport is the server side of the encrypted attachment upload protocol.
//
// It is the attachment service of the protocol, reached through whatever
// transport the platform uses. It never sees a key, a file name, a MIME type
// or a plaintext hash.
type Transport interface {
	InitiateE2EEUpload(ctx context.Context, req *pbattachment.InitiateE2EEUploadReq) (*pbattachment.InitiateE2EEUploadResp, error)
	SignE2EEUploadParts(ctx context.Context, req *pbattachment.SignE2EEUploadPartsReq) (*pbattachment.SignE2EEUploadPartsResp, error)
	CompleteE2EEUpload(ctx context.Context, req *pbattachment.CompleteE2EEUploadReq) (*pbattachment.CompleteE2EEUploadResp, error)
	AbortE2EEUpload(ctx context.Context, req *pbattachment.AbortE2EEUploadReq) (*pbattachment.AbortE2EEUploadResp, error)
}

// PartTransfer sends one sealed part to the destination the server signed.
type PartTransfer interface {
	// PutPart uploads exactly size bytes of body and returns the part
	// identifier the object storage reported. It must never log the signed
	// URL, the signed headers or the response body.
	PutPart(ctx context.Context, dst SignedPart, body io.Reader, size int64) (string, error)
}

// Container is the sealed container of an upload that is still in flight.
//
// It is written once, in order, and then read back in pieces. It holds
// ciphertext only.
type Container interface {
	io.Writer
	io.ReaderAt
	// Size returns the number of bytes written so far.
	Size() (int64, error)
	Close() error
}

// Scratch keeps the sealed container of an upload that is still in flight.
//
// A handle must survive the process that created it, so that an upload
// interrupted by a restart can be resumed.
type Scratch interface {
	// Create returns the handle of a new empty container.
	Create(ctx context.Context) (handle string, container Container, err error)
	// Open returns the container a handle names, or ErrContainerLost.
	Open(ctx context.Context, handle string) (Container, error)
	// Discard removes a container. Removing one that is gone succeeds.
	Discard(ctx context.Context, handle string) error
}

// Progress is what a platform progress callback receives.
type Progress struct {
	// TotalBytes is the length of the sealed container.
	TotalBytes int64
	// UploadedBytes is the number of container bytes the server holds.
	UploadedBytes int64
	PartsDone     int
	PartsTotal    int
}

// Checkpoint is what a caller keeps so that an interrupted upload can resume.
//
// It carries no key and no signed URL, so it may be written to an ordinary
// file. It carries the object reference and the upload session, which are
// identifiers of this upload and nothing else.
type Checkpoint struct {
	ObjectID         string `json:"objectID"`
	UploadID         string `json:"uploadID"`
	PartSize         int64  `json:"partSize"`
	ContainerHandle  string `json:"containerHandle"`
	ContainerVersion uint32 `json:"containerVersion"`
	ChunkSize        uint32 `json:"chunkSize"`
	CiphertextLength uint64 `json:"ciphertextLength"`
	Checksum         []byte `json:"checksum"`
	// ETags holds one entry per part, in part order. An empty entry is a part
	// the server does not hold yet.
	ETags []string `json:"etags"`

	ConversationID  string `json:"conversationID"`
	SenderUserID    string `json:"senderUserID"`
	SenderDeviceID  string `json:"senderDeviceID"`
	AttachmentIndex uint64 `json:"attachmentIndex"`

	StoragePolicy              int32 `json:"storagePolicy"`
	RequestedStorageTTLSeconds int64 `json:"requestedStorageTTLSeconds"`
}

// Request is one encrypted attachment upload.
type Request struct {
	// Source is the plaintext. It is read exactly PlaintextLength times.
	Source io.Reader
	// PlaintextLength is the length of the source. The container length is a
	// function of it and of the chunk size, and the associated data that binds
	// the object to its message must exist before the container does.
	PlaintextLength int64

	ConversationID  string
	SenderUserID    string
	SenderDeviceID  string
	AttachmentIndex uint64

	// ChunkSize is the plaintext bytes per non-final container chunk. Zero
	// means the default of the crypto core.
	ChunkSize uint32

	StoragePolicy              pbattachment.AttachmentStoragePolicy
	RequestedStorageTTLSeconds int64

	// Resume and Key continue an interrupted upload. Both are required
	// together: the checkpoint names the container, and the key is what proves
	// the container still opens. The source is not read again.
	Resume *Checkpoint
	Key    []byte

	// Progress is called after every part. It must not block.
	Progress func(Progress)
}

// Result is the outcome of a completed upload.
type Result struct {
	ObjectID         string
	ContainerVersion uint32
	ChunkSize        uint32
	CiphertextLength uint64

	// Key is the key of this object. It belongs in the encrypted message body
	// and in the protected storage of this device, and nowhere else.
	Key []byte

	PlaintextSHA256  []byte
	PlaintextLength  uint64
	StorageExpiresAt int64
	CompletedAt      int64

	UnreferencedExpiresAt int64
}

// InterruptedError reports an upload that stopped after the server accepted
// it. The container and the session are still in place, so the caller may
// resume with Checkpoint and Key, or give up with Uploader.Abort.
type InterruptedError struct {
	Checkpoint Checkpoint
	// Key is the key of the sealed container. It is deliberately not part of
	// the checkpoint: the caller must keep it in protected storage.
	Key []byte
	Err error
}

func (e *InterruptedError) Error() string {
	return "e2eeattachment: the upload was interrupted and can be resumed: " + e.Err.Error()
}

func (e *InterruptedError) Unwrap() error { return e.Err }

// Options assembles an Uploader.
type Options struct {
	// EnableUpload turns the upload path on. It stays off by default because
	// the associated data specification is a draft pending maintainer review.
	EnableUpload bool

	Transport Transport
	Transfer  PartTransfer
	Scratch   Scratch

	// Rand is the source of the object reference and of the key. A nil one is
	// the operating system generator.
	Rand io.Reader
}

// Uploader uploads the encrypted attachments of this device.
type Uploader struct {
	transport Transport
	transfer  PartTransfer
	scratch   Scratch
	rand      io.Reader
}

// NewUploader returns an uploader, or ErrUploadNotEnabled when the upload
// path is not switched on.
func NewUploader(opts Options) (*Uploader, error) {
	if !opts.EnableUpload {
		return nil, ErrUploadNotEnabled
	}
	if opts.Transport == nil || opts.Transfer == nil || opts.Scratch == nil {
		return nil, fmt.Errorf("%w: a transport, a transfer and a scratch storage are required", ErrInvalidRequest)
	}
	source := opts.Rand
	if source == nil {
		source = rand.Reader
	}
	return &Uploader{transport: opts.Transport, transfer: opts.Transfer, scratch: opts.Scratch, rand: source}, nil
}

// NewObjectID returns a fresh, unpredictable object reference.
//
// It is 32 random bytes in the URL alphabet, so it is 43 characters of
// [A-Za-z0-9_-]. It is never derived from the file, its name, its size, its
// type or any other property of the attachment.
func NewObjectID(source io.Reader) (string, error) {
	buf := make([]byte, 32)
	if _, err := io.ReadFull(source, buf); err != nil {
		return "", fmt.Errorf("e2eeattachment: the random source failed: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

// chunkSize returns the container chunk size of a request.
func (r Request) chunkSize() uint32 {
	if r.ChunkSize == 0 {
		return uint32(crypto.AttachmentDefaultChunkSize)
	}
	return r.ChunkSize
}

// validate refuses a request this package must not seal.
func (r Request) validate() error {
	if r.ConversationID == "" || r.SenderUserID == "" || r.SenderDeviceID == "" {
		return fmt.Errorf("%w: the conversation, the sender and the device are required", ErrInvalidRequest)
	}
	if r.PlaintextLength < 0 {
		return fmt.Errorf("%w: the plaintext length is negative", ErrInvalidRequest)
	}
	chunk := r.chunkSize()
	if chunk < crypto.AttachmentMinChunkSize || chunk > crypto.AttachmentMaxChunkSize {
		return fmt.Errorf("%w: the chunk size is outside the supported range", ErrInvalidRequest)
	}
	if r.Resume != nil {
		if len(r.Key) != crypto.AttachmentKeyLen {
			return fmt.Errorf("%w: a resume requires the key of the container", ErrInvalidRequest)
		}
		return nil
	}
	if r.Source == nil {
		return fmt.Errorf("%w: the source is required", ErrInvalidRequest)
	}
	return nil
}

// operationID returns the operation identifier the transport carries.
func operationID(ctx context.Context) string {
	id, _ := ctx.Value("operationID").(string)
	return id
}

// sealSink seals what it is given and records the plaintext checksum.
type sealSink struct {
	sealer *crypto.AttachmentSealer
	hasher hash.Hash
	n      int64
}

func (s *sealSink) Write(p []byte) (int, error) {
	if _, err := s.sealer.Write(p); err != nil {
		return 0, err
	}
	s.hasher.Write(p)
	s.n += int64(len(p))
	return len(p), nil
}

// Upload seals the source, sends the container in parts and completes the
// object.
func (u *Uploader) Upload(ctx context.Context, req Request) (*Result, error) {
	if err := req.validate(); err != nil {
		return nil, err
	}
	if req.Resume != nil {
		return u.resume(ctx, req)
	}
	return u.fresh(ctx, req)
}

// fresh seals a new container under a new key and uploads it.
func (u *Uploader) fresh(ctx context.Context, req Request) (*Result, error) {
	objectID, err := NewObjectID(u.rand)
	if err != nil {
		return nil, err
	}
	key := make([]byte, crypto.AttachmentKeyLen)
	if _, err := io.ReadFull(u.rand, key); err != nil {
		return nil, fmt.Errorf("e2eeattachment: the random source failed: %w", err)
	}
	chunk := req.chunkSize()
	ciphertextLength, err := crypto.AttachmentSealedLength(uint64(req.PlaintextLength), chunk)
	if err != nil {
		return nil, err
	}
	aad, err := attachmentaad.AAD{
		ObjectID:         objectID,
		ContainerVersion: uint32(containerVersion),
		ChunkSize:        chunk,
		CiphertextLength: ciphertextLength,
		ConversationID:   req.ConversationID,
		SenderUserID:     req.SenderUserID,
		SenderDeviceID:   req.SenderDeviceID,
		AttachmentIndex:  req.AttachmentIndex,
	}.Encode()
	if err != nil {
		return nil, err
	}

	handle, container, err := u.scratch.Create(ctx)
	if err != nil {
		return nil, fmt.Errorf("e2eeattachment: the scratch storage failed: %w", err)
	}
	discard := func() {
		_ = container.Close()
		_ = u.scratch.Discard(ctx, handle)
	}

	sealer, err := crypto.NewAttachmentSealer(key, aad, chunk, container)
	if err != nil {
		discard()
		return nil, err
	}
	sink := &sealSink{sealer: sealer, hasher: sha256.New()}
	written, err := io.CopyBuffer(sink, req.Source, make([]byte, copyBufferSize))
	if err != nil {
		discard()
		return nil, fmt.Errorf("e2eeattachment: sealing the source failed: %w", err)
	}
	if written != req.PlaintextLength {
		discard()
		return nil, ErrSourceLengthMismatch
	}
	if err := sealer.Close(); err != nil {
		discard()
		return nil, fmt.Errorf("e2eeattachment: sealing the source failed: %w", err)
	}

	size, err := container.Size()
	if err != nil {
		discard()
		return nil, fmt.Errorf("e2eeattachment: the scratch storage failed: %w", err)
	}
	if uint64(size) != ciphertextLength {
		discard()
		return nil, errors.New("e2eeattachment: the sealed container is not the declared length")
	}
	checksum, err := checksumOf(container, size)
	if err != nil {
		discard()
		return nil, err
	}

	checkpoint := Checkpoint{
		ObjectID:                   objectID,
		ContainerHandle:            handle,
		ContainerVersion:           uint32(containerVersion),
		ChunkSize:                  chunk,
		CiphertextLength:           ciphertextLength,
		Checksum:                   checksum,
		ConversationID:             req.ConversationID,
		SenderUserID:               req.SenderUserID,
		SenderDeviceID:             req.SenderDeviceID,
		AttachmentIndex:            req.AttachmentIndex,
		StoragePolicy:              int32(req.StoragePolicy),
		RequestedStorageTTLSeconds: req.RequestedStorageTTLSeconds,
	}

	resp, err := u.transport.InitiateE2EEUpload(ctx, &pbattachment.InitiateE2EEUploadReq{
		ObjectID:                   objectID,
		ContainerVersion:           containerVersion,
		CiphertextLength:           int64(ciphertextLength),
		ChunkSize:                  chunk,
		CiphertextChecksum:         checksum,
		ChecksumAlgorithm:          checksumAlgorithm,
		OperationID:                operationID(ctx),
		StoragePolicy:              req.StoragePolicy,
		RequestedStorageTTLSeconds: req.RequestedStorageTTLSeconds,
	})
	if err != nil {
		discard()
		return nil, fmt.Errorf("e2eeattachment: the server refused the upload: %w", err)
	}
	if resp.GetObjectID() != objectID || resp.GetUploadID() == "" || resp.GetPartSize() <= 0 {
		discard()
		return nil, errors.New("e2eeattachment: the server answered an upload it cannot honour")
	}
	checkpoint.UploadID = resp.GetUploadID()
	checkpoint.PartSize = resp.GetPartSize()

	result, err := u.transferParts(ctx, req, checkpoint, container, key, signedParts(resp.GetSign().GetUrl(), resp.GetSign().GetQuery(), resp.GetSign().GetHeader(), resp.GetSign().GetParts()))
	if err != nil {
		return nil, err
	}
	result.PlaintextSHA256 = sink.hasher.Sum(nil)
	result.PlaintextLength = uint64(written)
	return result, nil
}

// resume continues an interrupted upload.
//
// It verifies the binding, the length, the checksum and that the container
// still opens with the key before it sends anything.
func (u *Uploader) resume(ctx context.Context, req Request) (*Result, error) {
	cp := *req.Resume
	chunk := req.chunkSize()
	if cp.ConversationID != req.ConversationID || cp.SenderUserID != req.SenderUserID ||
		cp.SenderDeviceID != req.SenderDeviceID || cp.AttachmentIndex != req.AttachmentIndex ||
		cp.ChunkSize != chunk || cp.ContainerVersion != uint32(containerVersion) {
		return nil, fmt.Errorf("%w: the checkpoint belongs to another binding", ErrResumeUnavailable)
	}
	wantLength, err := crypto.AttachmentSealedLength(uint64(req.PlaintextLength), chunk)
	if err != nil {
		return nil, err
	}
	if cp.CiphertextLength != wantLength || cp.UploadID == "" || cp.PartSize <= 0 ||
		len(cp.Checksum) != sha256.Size {
		return nil, fmt.Errorf("%w: the checkpoint does not describe this source", ErrResumeUnavailable)
	}

	container, err := u.scratch.Open(ctx, cp.ContainerHandle)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrResumeUnavailable, ErrContainerLost)
	}
	size, err := container.Size()
	if err != nil || uint64(size) != cp.CiphertextLength {
		_ = container.Close()
		return nil, fmt.Errorf("%w: the container is not the declared length", ErrResumeUnavailable)
	}
	checksum, err := checksumOf(container, size)
	if err != nil {
		_ = container.Close()
		return nil, fmt.Errorf("%w: the container cannot be read", ErrResumeUnavailable)
	}
	if string(checksum) != string(cp.Checksum) {
		_ = container.Close()
		return nil, fmt.Errorf("%w: the container is not the one that was sealed", ErrResumeUnavailable)
	}
	aad, err := attachmentaad.AAD{
		ObjectID:         cp.ObjectID,
		ContainerVersion: cp.ContainerVersion,
		ChunkSize:        cp.ChunkSize,
		CiphertextLength: cp.CiphertextLength,
		ConversationID:   cp.ConversationID,
		SenderUserID:     cp.SenderUserID,
		SenderDeviceID:   cp.SenderDeviceID,
		AttachmentIndex:  cp.AttachmentIndex,
	}.Encode()
	if err != nil {
		_ = container.Close()
		return nil, fmt.Errorf("%w: the binding cannot be encoded", ErrResumeUnavailable)
	}
	if err := verifyContainer(container, size, req.Key, aad); err != nil {
		_ = container.Close()
		return nil, fmt.Errorf("%w: the container no longer opens", ErrResumeUnavailable)
	}

	result, err := u.transferParts(ctx, req, cp, container, req.Key, nil)
	if err != nil {
		return nil, err
	}
	result.PlaintextLength = uint64(req.PlaintextLength)
	return result, nil
}

// transferParts sends the parts the server does not hold yet and completes
// the object. A failure after the initiation keeps the container and returns
// an *InterruptedError.
func (u *Uploader) transferParts(
	ctx context.Context,
	req Request,
	cp Checkpoint,
	container Container,
	key []byte,
	signed map[int32]SignedPart,
) (*Result, error) {
	interrupted := func(err error) error {
		// The container stays in the scratch storage, but the handle is
		// released: a resume opens it again.
		_ = container.Close()
		return &InterruptedError{Checkpoint: cp, Key: key, Err: err}
	}

	total := int64(cp.CiphertextLength)
	partCount := int(total / cp.PartSize)
	if total%cp.PartSize > 0 {
		partCount++
	}
	if len(cp.ETags) < partCount {
		etags := make([]string, partCount)
		copy(etags, cp.ETags)
		cp.ETags = etags
	}

	var missing []int32
	for i := 1; i <= partCount; i++ {
		if cp.ETags[i-1] == "" {
			missing = append(missing, int32(i))
		}
	}
	if signed == nil {
		signed = map[int32]SignedPart{}
	}
	needSign := make([]int32, 0, len(missing))
	for _, n := range missing {
		if _, ok := signed[n]; !ok {
			needSign = append(needSign, n)
		}
	}
	if len(needSign) > 0 {
		resp, err := u.transport.SignE2EEUploadParts(ctx, &pbattachment.SignE2EEUploadPartsReq{
			UploadID:    cp.UploadID,
			PartNumbers: needSign,
			OperationID: operationID(ctx),
		})
		if err != nil {
			return nil, interrupted(fmt.Errorf("the server refused to sign the remaining parts: %w", err))
		}
		for number, part := range signedParts(resp.GetUrl(), resp.GetQuery(), resp.GetHeader(), resp.GetParts()) {
			signed[number] = part
		}
	}

	uploaded := int64(0)
	done := 0
	for i := 0; i < partCount; i++ {
		partNumber := int32(i + 1)
		offset := int64(i) * cp.PartSize
		size := cp.PartSize
		if offset+size > total {
			size = total - offset
		}
		if cp.ETags[i] != "" {
			uploaded += size
			done++
			report(req, Progress{TotalBytes: total, UploadedBytes: uploaded, PartsDone: done, PartsTotal: partCount})
			continue
		}
		dst, ok := signed[partNumber]
		if !ok {
			return nil, interrupted(errors.New("the server signed no transfer parameter for a part"))
		}
		etag, err := u.transfer.PutPart(ctx, dst, io.NewSectionReader(container, offset, size), size)
		if err != nil {
			return nil, interrupted(fmt.Errorf("a part could not be transferred: %w", err))
		}
		cp.ETags[i] = etag
		uploaded += size
		done++
		report(req, Progress{TotalBytes: total, UploadedBytes: uploaded, PartsDone: done, PartsTotal: partCount})
	}

	resp, err := u.transport.CompleteE2EEUpload(ctx, &pbattachment.CompleteE2EEUploadReq{
		UploadID:           cp.UploadID,
		Parts:              cp.ETags,
		CiphertextChecksum: cp.Checksum,
		OperationID:        operationID(ctx),
	})
	if err != nil {
		return nil, interrupted(fmt.Errorf("the server refused to complete the upload: %w", err))
	}
	if resp.GetObjectID() != cp.ObjectID {
		return nil, interrupted(errors.New("the server completed another object"))
	}

	_ = container.Close()
	_ = u.scratch.Discard(ctx, cp.ContainerHandle)

	return &Result{
		ObjectID:              cp.ObjectID,
		ContainerVersion:      cp.ContainerVersion,
		ChunkSize:             cp.ChunkSize,
		CiphertextLength:      cp.CiphertextLength,
		Key:                   key,
		StorageExpiresAt:      resp.GetStorageExpiresAt(),
		CompletedAt:           resp.GetCompletedAt(),
		UnreferencedExpiresAt: resp.GetUnreferencedExpiresAt(),
	}, nil
}

// Abort gives up an interrupted upload: it ends the session and discards the
// sealed container.
func (u *Uploader) Abort(ctx context.Context, cp Checkpoint) error {
	_, sessionErr := u.transport.AbortE2EEUpload(ctx, &pbattachment.AbortE2EEUploadReq{
		UploadID:    cp.UploadID,
		OperationID: operationID(ctx),
	})
	discardErr := u.scratch.Discard(ctx, cp.ContainerHandle)
	return errors.Join(sessionErr, discardErr)
}

// Discard removes the sealed container of an interrupted upload without
// touching the server session.
func (u *Uploader) Discard(ctx context.Context, cp Checkpoint) error {
	return u.scratch.Discard(ctx, cp.ContainerHandle)
}

// report hands a progress value to the caller.
func report(req Request, p Progress) {
	if req.Progress != nil {
		req.Progress(p)
	}
}

// checksumOf returns the transport checksum of a whole container.
func checksumOf(container Container, size int64) ([]byte, error) {
	hasher := sha256.New()
	if _, err := io.Copy(hasher, io.NewSectionReader(container, 0, size)); err != nil {
		return nil, fmt.Errorf("e2eeattachment: the sealed container cannot be read: %w", err)
	}
	return hasher.Sum(nil), nil
}

// verifyContainer opens a whole container with a key and its binding, and
// discards the plaintext it produces.
func verifyContainer(container Container, size int64, key, aad []byte) error {
	header := make([]byte, crypto.AttachmentHeaderLen)
	if _, err := container.ReadAt(header, 0); err != nil {
		return err
	}
	opener, err := crypto.NewAttachmentOpener(key, aad, header, io.Discard)
	if err != nil {
		return err
	}
	buf := make([]byte, copyBufferSize)
	reader := io.NewSectionReader(container, int64(crypto.AttachmentHeaderLen), size-int64(crypto.AttachmentHeaderLen))
	for {
		n, rerr := reader.Read(buf)
		if n > 0 {
			if _, werr := opener.Write(buf[:n]); werr != nil {
				return werr
			}
		}
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			return rerr
		}
	}
	return opener.Close()
}

// toSignedParts converts the signed transfer parameters of the protocol.
// signedParts merges one signing answer into the transfer parameter of every
// part it signed.
//
// The answer carries parameters of its own next to the ones of each part, and
// a part that drops either of them is refused by the object storage.
func signedParts(
	topURL string,
	topQuery, topHeader []*pbattachment.AttachmentKeyValues,
	parts []*pbattachment.AttachmentSignPart,
) map[int32]SignedPart {
	out := map[int32]SignedPart{}
	baseQuery := toKeyValues(topQuery)
	baseHeader := toKeyValues(topHeader)
	for _, part := range parts {
		if part == nil {
			continue
		}
		target := part.GetUrl()
		if target == "" {
			target = topURL
		}
		out[part.GetPartNumber()] = SignedPart{
			PartNumber: part.GetPartNumber(),
			URL:        target,
			Query:      append(append([]KeyValue(nil), baseQuery...), toKeyValues(part.GetQuery())...),
			Header:     append(append([]KeyValue(nil), baseHeader...), toKeyValues(part.GetHeader())...),
		}
	}
	return out
}

func toKeyValues(values []*pbattachment.AttachmentKeyValues) []KeyValue {
	if len(values) == 0 {
		return nil
	}
	out := make([]KeyValue, 0, len(values))
	for _, one := range values {
		if one == nil {
			continue
		}
		out = append(out, KeyValue{Key: one.GetKey(), Values: append([]string(nil), one.GetValues()...)})
	}
	return out
}
