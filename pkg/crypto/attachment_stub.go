// Copyright © 2023 OpenIM SDK. All rights reserved.
//
// Licensed under the GNU Affero General Public License, version 3.

//go:build (!e2ee_cgo && !js) || (js && !wasm)

package crypto

// This build has no attachment backend: the native binding needs the e2ee_cgo
// tag and the static library, and the Web binding needs js/wasm and a bridge
// that exposes the container operations. Every operation therefore fails with
// ErrUnimplemented.
//
// This is deliberately not a fallback. A build without a crypto core must not
// be able to produce or open an attachment container, and must never look as if
// it could: an attachment that cannot be encrypted must not be uploaded.

// GenerateAttachmentKey reports that this build cannot generate a key.
func GenerateAttachmentKey() ([]byte, error) {
	return nil, errf(
		"attachment key generate: %w: no backend in this build (native needs -tags e2ee_cgo, web needs js/wasm)",
		ErrUnimplemented)
}

// SealAttachment reports that this build cannot encrypt an attachment.
func SealAttachment(key, aad, plaintext []byte, chunkSize uint32) ([]byte, error) {
	return nil, errf(
		"attachment seal: %w: no backend in this build (native needs -tags e2ee_cgo, web needs js/wasm)",
		ErrUnimplemented)
}

// OpenAttachment reports that this build cannot decrypt an attachment.
func OpenAttachment(key, aad, container []byte) ([]byte, error) {
	return nil, errf(
		"attachment open: %w: no backend in this build (native needs -tags e2ee_cgo, web needs js/wasm)",
		ErrUnimplemented)
}
