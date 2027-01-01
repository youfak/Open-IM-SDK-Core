// Copyright © 2023 OpenIM SDK. All rights reserved.
//
// Licensed under the GNU Affero General Public License, version 3.

package crypto

import (
	"errors"
	"math"
)

// Attachment container constants. They mirror e2ee-crypto-core/src/attachment.rs
// and are pinned by tests on both sides. The container is the STREAM chunked
// AEAD of that module; nothing here re-implements it.
const (
	// AttachmentKeyLen is the length of a per-object attachment key.
	AttachmentKeyLen = 32
	// AttachmentHeaderLen is the length of the container header.
	AttachmentHeaderLen = 16
	// AttachmentTagLen is the length of the tag appended to every chunk.
	AttachmentTagLen = 16
	// AttachmentDefaultChunkSize is the plaintext bytes per non-final chunk
	// used when a caller does not choose one.
	AttachmentDefaultChunkSize = 64 * 1024
	// AttachmentMinChunkSize and AttachmentMaxChunkSize bound the chunk size.
	AttachmentMinChunkSize = 1
	AttachmentMaxChunkSize = 1024 * 1024
	// attachmentMaxChunks is the largest number of chunks a container may
	// hold: the STREAM counter is a u32 whose maximum value is reserved.
	attachmentMaxChunks = uint64(math.MaxUint32) - 1
)

// Attachment errors. None of them carries key material, plaintext, ciphertext
// or a field value.
var (
	// ErrAttachmentFormat reports a container that is malformed, truncated or
	// of an unsupported version. The library never says which field was wrong.
	ErrAttachmentFormat = errors.New("attachment: the container is malformed or of an unsupported version")
	// ErrAttachmentChunkSize reports a chunk size outside the supported range.
	ErrAttachmentChunkSize = errors.New("attachment: chunk size is outside [1, 1048576]")
	// ErrAttachmentKeyLen reports a key that is not 32 bytes.
	ErrAttachmentKeyLen = errors.New("attachment: key must be 32 bytes")
)

// AttachmentSealedLength returns the exact container length for a plaintext
// of plaintextLen bytes sealed with chunkSize.
//
// A caller needs it before sealing: the ciphertext length is part of the
// associated data that binds the object to its message
// (docs/protocol/attachment-aad-v1.md section 3), and the associated data must
// exist before the container does.
//
// The formula is the container framing: a container holds
// plaintextLen/chunkSize + 1 chunks, the last one always present, and every
// chunk carries a tag.
//
//	ciphertextLength = 16 + plaintextLen + chunks * 16
func AttachmentSealedLength(plaintextLen uint64, chunkSize uint32) (uint64, error) {
	if chunkSize < AttachmentMinChunkSize || chunkSize > AttachmentMaxChunkSize {
		return 0, errf("attachment sealed length: %w", ErrAttachmentChunkSize)
	}
	chunks := plaintextLen/uint64(chunkSize) + 1
	if chunks > attachmentMaxChunks {
		return 0, errf("attachment sealed length: %w: a container may hold at most %d chunks",
			ErrBufferTooSmall, attachmentMaxChunks)
	}
	total := uint64(AttachmentHeaderLen)
	if plaintextLen > math.MaxUint64-total {
		return 0, errf("attachment sealed length: %w: the length does not fit in the address space",
			ErrBufferTooSmall)
	}
	total += plaintextLen
	tags := chunks * uint64(AttachmentTagLen)
	if tags > math.MaxUint64-total {
		return 0, errf("attachment sealed length: %w: the length does not fit in the address space",
			ErrBufferTooSmall)
	}
	return total + tags, nil
}
