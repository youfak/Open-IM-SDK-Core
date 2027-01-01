// Copyright © 2023 OpenIM SDK. All rights reserved.
//
// Licensed under the GNU Affero General Public License, version 3.

//go:build js && wasm

package crypto

// The wasm32 module of the crypto core exports the attachment container, but
// the JavaScript bridge in pkg/crypto/wasmjs/e2ee-crypto.js does not expose
// those entry points yet. Until it does, every attachment operation fails with
// ErrUnimplemented.
//
// This is deliberately not a fallback: a Web build that cannot encrypt an
// attachment must not be able to upload one, and must never look as if it
// could.

// GenerateAttachmentKey reports that the bridge cannot generate a key yet.
func GenerateAttachmentKey() ([]byte, error) {
	return nil, errf(
		"attachment key generate: %w: the JavaScript bridge does not expose the attachment container yet",
		ErrUnimplemented)
}

// SealAttachment reports that the bridge cannot encrypt an attachment yet.
func SealAttachment(key, aad, plaintext []byte, chunkSize uint32) ([]byte, error) {
	return nil, errf(
		"attachment seal: %w: the JavaScript bridge does not expose the attachment container yet",
		ErrUnimplemented)
}

// OpenAttachment reports that the bridge cannot decrypt an attachment yet.
func OpenAttachment(key, aad, container []byte) ([]byte, error) {
	return nil, errf(
		"attachment open: %w: the JavaScript bridge does not expose the attachment container yet",
		ErrUnimplemented)
}
