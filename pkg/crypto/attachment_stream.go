// Copyright © 2023 OpenIM SDK. All rights reserved.
//
// Licensed under the GNU Affero General Public License, version 3.

package crypto

import (
	"errors"
	"io"
)

// The streaming attachment container.
//
// SealAttachment and OpenAttachment hold a whole object in memory, which a
// large video cannot afford. These streams seal and open an object in pieces
// while the caller streams the bytes somewhere: an upload writes the
// container to the transfer, a download writes the plaintext to a file.
//
// # Rules
//
//   - The container is the container the one-shot entry points produce: an
//     object sealed in pieces opens with OpenAttachment, and an object sealed
//     with SealAttachment opens in pieces.
//   - The destination must be a temporary one. Bytes that were already
//     written cannot be taken back, so a caller must discard what it wrote
//     when Write or Close reports an error, and must never publish a partial
//     object.
//   - A closed stream refuses every further call.

var (
	// ErrAttachmentStreamClosed reports a call on a stream that is already
	// closed.
	ErrAttachmentStreamClosed = errors.New("attachment: the stream is already closed")
	// ErrAttachmentNoDestination reports a stream without a destination.
	ErrAttachmentNoDestination = errors.New("attachment: the stream has no destination")
)

// AttachmentSealer seals everything written to it into an attachment
// container and writes the container bytes to the destination it was created
// with.
type AttachmentSealer struct {
	dst    io.Writer
	handle uint64
	closed bool
}

// NewAttachmentSealer returns a sealer that writes its container to dst.
//
// The key must be a fresh random key per object and aad must be the bytes
// produced by pkg/attachmentaad: the container does not bind itself to a
// conversation, a sender or an attachment.
func NewAttachmentSealer(key, aad []byte, chunkSize uint32, dst io.Writer) (*AttachmentSealer, error) {
	if err := checkAttachmentStream(key, dst); err != nil {
		return nil, errf("attachment sealer: %w", err)
	}
	if chunkSize < AttachmentMinChunkSize || chunkSize > AttachmentMaxChunkSize {
		return nil, errf("attachment sealer: %w", ErrAttachmentChunkSize)
	}
	handle, err := attachmentSealerOpen(key, aad, chunkSize)
	if err != nil {
		return nil, err
	}
	return &AttachmentSealer{dst: dst, handle: handle}, nil
}

// Write seals one piece of plaintext. The container bytes it produces reach
// the destination before Write returns.
func (s *AttachmentSealer) Write(p []byte) (int, error) {
	if s == nil || s.closed {
		return 0, ErrAttachmentStreamClosed
	}
	if len(p) == 0 {
		return 0, nil
	}
	if err := attachmentSealerUpdate(s.handle, p, s.dst); err != nil {
		s.abandon()
		return 0, err
	}
	return len(p), nil
}

// Close seals the final chunk and flushes the rest of the container. It must
// be called exactly once; a sealer that was never closed produced no
// container.
func (s *AttachmentSealer) Close() error {
	if s == nil || s.closed {
		return ErrAttachmentStreamClosed
	}
	s.closed = true
	return attachmentSealerFinish(s.handle, s.dst)
}

// abandon releases the native stream after a failure. What the destination
// already holds is incomplete and must be discarded by the caller.
func (s *AttachmentSealer) abandon() {
	s.closed = true
	attachmentStreamRelease(s.handle)
}

// AttachmentOpener opens an attachment container piece by piece and writes
// the plaintext to the destination it was created with.
type AttachmentOpener struct {
	dst    io.Writer
	handle uint64
	closed bool
}

// NewAttachmentOpener returns an opener for the container whose header is
// header. The caller writes the rest of the container to it in pieces.
func NewAttachmentOpener(key, aad, header []byte, dst io.Writer) (*AttachmentOpener, error) {
	if err := checkAttachmentStream(key, dst); err != nil {
		return nil, errf("attachment opener: %w", err)
	}
	if len(header) < AttachmentHeaderLen {
		return nil, errf("attachment opener: %w", ErrAttachmentFormat)
	}
	handle, err := attachmentOpenerOpen(key, aad, header)
	if err != nil {
		return nil, err
	}
	return &AttachmentOpener{dst: dst, handle: handle}, nil
}

// Write opens one piece of the container. The plaintext it produces reaches
// the destination before Write returns, so the destination must be a
// temporary one: a container that fails later leaves plaintext behind that
// the caller has to discard.
func (o *AttachmentOpener) Write(p []byte) (int, error) {
	if o == nil || o.closed {
		return 0, ErrAttachmentStreamClosed
	}
	if len(p) == 0 {
		return 0, nil
	}
	if err := attachmentOpenerUpdate(o.handle, p, o.dst); err != nil {
		o.abandon()
		return 0, err
	}
	return len(p), nil
}

// Close opens the final chunk. It must be called exactly once, and a failure
// means the whole object must be discarded.
func (o *AttachmentOpener) Close() error {
	if o == nil || o.closed {
		return ErrAttachmentStreamClosed
	}
	o.closed = true
	return attachmentOpenerFinish(o.handle, o.dst)
}

// abandon releases the native stream after a failure.
func (o *AttachmentOpener) abandon() {
	o.closed = true
	attachmentStreamRelease(o.handle)
}

// checkAttachmentStream refuses an argument no stream can use.
func checkAttachmentStream(key []byte, dst io.Writer) error {
	if len(key) != AttachmentKeyLen {
		return ErrAttachmentKeyLen
	}
	if dst == nil {
		return ErrAttachmentNoDestination
	}
	return nil
}
