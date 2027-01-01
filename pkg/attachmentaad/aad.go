// Copyright © 2023 OpenIM SDK. All rights reserved.
//
// Licensed under the GNU Affero General Public License, version 3.

// Package attachmentaad builds the associated data that binds an encrypted
// attachment container to the message it belongs to.
//
// The bytes are defined by docs/protocol/attachment-aad-v1.md and pinned by
// the cross-language golden vectors in
// docs/protocol/attachment-aad-vectors.json. This package is an encoding
// helper, not cryptography: the container is sealed and opened by the crypto
// core, which receives these bytes as associated data.
//
// The specification is a draft pending maintainer review. Nothing in this
// package uploads, downloads or binds an attachment.
package attachmentaad

import (
	"errors"
	"fmt"
	"unicode/utf8"
)

// Version is the only AAD version this build writes and accepts. A different
// value is never negotiated and never downgraded.
const Version = "openim.attachment.aad.v1"

// aadElementCount is fixed by the specification: the outer array always holds
// exactly nine elements, in the order of section 3.
const aadElementCount = 9

// Container and framing constants. They mirror e2ee-crypto-core/src/attachment.rs
// and are pinned by tests on both sides.
const (
	// ContainerVersionV1 is the only container version v1 accepts.
	ContainerVersionV1 uint32 = 1
	// MinChunkSize and MaxChunkSize bound the plaintext bytes per non-final chunk.
	MinChunkSize uint32 = 1
	MaxChunkSize uint32 = 1024 * 1024
	// HeaderLen is the container header length and TagLen the per-chunk tag length.
	HeaderLen = 16
	TagLen    = 16
	// MinCiphertextLength is a header plus at least one tag: the last chunk
	// always exists, even when it is empty.
	MinCiphertextLength uint64 = HeaderLen + TagLen
	// MinObjectIDLen and MaxObjectIDLen bound the opaque object reference.
	MinObjectIDLen = 32
	MaxObjectIDLen = 128
)

// Errors reported for an AAD that must not be produced.
//
// None of them carries a field value: an error must not become a place where
// an identifier or a length leaks into a log.
var (
	ErrInvalidObjectID             = errors.New("attachment aad: object id is not an opaque reference of 32-128 bytes from [A-Za-z0-9_-]")
	ErrUnsupportedContainerVersion = errors.New("attachment aad: unsupported container version")
	ErrInvalidChunkSize            = errors.New("attachment aad: chunk size is outside [1, 1048576]")
	ErrInvalidCiphertextLength     = errors.New("attachment aad: ciphertext length is below a header plus one tag")
	ErrEmptyIdentifier             = errors.New("attachment aad: a required identifier is empty")
	ErrInvalidUTF8                 = errors.New("attachment aad: text is not valid UTF-8")
)

// AAD is the associated data of one attachment object.
//
// The field set is fixed by docs/protocol/attachment-aad-v1.md section 3. No
// lifecycle field, key, file name, MIME type, plaintext hash or media
// attribute may be added: TestAADCarriesOnlyTheReviewedFields fails when the
// struct grows a field.
type AAD struct {
	ObjectID         string
	ContainerVersion uint32
	ChunkSize        uint32
	CiphertextLength uint64
	ConversationID   string
	SenderUserID     string
	SenderDeviceID   string
	AttachmentIndex  uint64
}

// Validate reports whether the AAD may be encoded.
//
// Every rule of docs/protocol/attachment-aad-v1.md section 4 is enforced here.
// A violation is refused; nothing is trimmed, padded, defaulted or downgraded.
func (a AAD) Validate() error {
	if err := validateObjectID(a.ObjectID); err != nil {
		return err
	}
	if a.ContainerVersion != ContainerVersionV1 {
		return fmt.Errorf("%w: version field", ErrUnsupportedContainerVersion)
	}
	if a.ChunkSize < MinChunkSize || a.ChunkSize > MaxChunkSize {
		return fmt.Errorf("%w: chunk size field", ErrInvalidChunkSize)
	}
	if a.CiphertextLength < MinCiphertextLength {
		return fmt.Errorf("%w: ciphertext length field", ErrInvalidCiphertextLength)
	}
	if err := validateIdentifier("conversationID", a.ConversationID); err != nil {
		return err
	}
	if err := validateIdentifier("senderUserID", a.SenderUserID); err != nil {
		return err
	}
	if err := validateIdentifier("senderDeviceID", a.SenderDeviceID); err != nil {
		return err
	}
	return nil
}

// Encode returns the deterministic CBOR bytes of the AAD.
//
// The bytes are the associated data the crypto core authenticates together
// with the container header. An invalid AAD yields no bytes at all, so a
// caller can never seal or open an object with an unbound or malformed
// context.
func (a AAD) Encode() ([]byte, error) {
	if err := a.Validate(); err != nil {
		return nil, err
	}
	var e encoder
	e.array(aadElementCount)
	e.text(Version)
	e.text(a.ObjectID)
	e.unsigned(uint64(a.ContainerVersion))
	e.unsigned(uint64(a.ChunkSize))
	e.unsigned(a.CiphertextLength)
	e.text(a.ConversationID)
	e.text(a.SenderUserID)
	e.text(a.SenderDeviceID)
	e.unsigned(a.AttachmentIndex)
	return e.buf, nil
}

// validateObjectID enforces the opaque reference shape of ADR 0009 section
// 2.22 item 3. The byte-wise check also rejects anything that is not ASCII,
// so an object id can never smuggle a path separator, a space or a control
// character into the authenticated bytes.
func validateObjectID(id string) error {
	if len(id) < MinObjectIDLen || len(id) > MaxObjectIDLen {
		return ErrInvalidObjectID
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		switch {
		case c >= 'A' && c <= 'Z':
		case c >= 'a' && c <= 'z':
		case c >= '0' && c <= '9':
		case c == '-' || c == '_':
		default:
			return ErrInvalidObjectID
		}
	}
	return nil
}

// validateIdentifier enforces a non-empty, well formed UTF-8 text field.
func validateIdentifier(field, value string) error {
	if value == "" {
		return fmt.Errorf("%w: %s", ErrEmptyIdentifier, field)
	}
	if !utf8.ValidString(value) {
		return fmt.Errorf("%w: %s", ErrInvalidUTF8, field)
	}
	return nil
}
