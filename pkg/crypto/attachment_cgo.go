// Copyright © 2023 OpenIM SDK. All rights reserved.
//
// Licensed under the GNU Affero General Public License, version 3.

//go:build e2ee_cgo && !js

package crypto

/*
#cgo CFLAGS: -I${SRCDIR}

// The library is deliberately NOT named here, for the same reason as in
// provider_cgo.go: on Windows "-le2ee_crypto_core" resolves to the import
// library and the binary then needs e2ee_crypto_core.dll at runtime. The
// caller passes the static archive through CGO_LDFLAGS, together with the
// system libraries the Rust standard library needs (-lws2_32 -lbcrypt
// -luserenv -lntdll on Windows).
#include <stdlib.h>
#include "capi.h"
*/
import "C"

import "unsafe"

// GenerateAttachmentKey returns a fresh 32 byte attachment key from the
// operating system CSPRNG.
//
// The caller owns the key. It must travel only inside the end-to-end
// encrypted message body, must never reach the object storage, a URL, a header
// or a log, and must be wiped with Wipe once it is no longer needed.
func GenerateAttachmentKey() ([]byte, error) {
	if err := checkNativeABI(); err != nil {
		return nil, err
	}
	out := make([]byte, AttachmentKeyLen)
	code := int32(C.e2ee_core_attachment_key_generate(
		(*C.uint8_t)(unsafe.Pointer(&out[0])), C.size_t(len(out)),
	))
	if err := ffiError("native attachment key generate", code); err != nil {
		Wipe(out)
		return nil, err
	}
	return out, nil
}

// SealAttachment encrypts plaintext into an attachment container.
//
// The container is the STREAM chunked AEAD of the crypto core; this function
// only marshals arguments. The key must be a fresh random key per object, and
// aad must be the bytes produced by pkg/attachmentaad: the container does not
// bind itself to a conversation, a sender or an attachment.
//
// The output buffer is sized by the library itself: the first call reports the
// exact container length without writing anything, so no second copy of the
// framing arithmetic exists on this side.
func SealAttachment(key, aad, plaintext []byte, chunkSize uint32) ([]byte, error) {
	if err := validateAttachmentKey(key); err != nil {
		return nil, err
	}
	if chunkSize < AttachmentMinChunkSize || chunkSize > AttachmentMaxChunkSize {
		return nil, errf("attachment seal: %w", ErrAttachmentChunkSize)
	}
	if err := checkNativeABI(); err != nil {
		return nil, err
	}

	var empty [1]byte
	var probe [1]byte
	var required C.size_t
	code := int32(C.e2ee_core_attachment_seal(
		attachmentPtr(key, &empty[0]), C.size_t(len(key)),
		attachmentPtr(aad, &empty[0]), C.size_t(len(aad)),
		attachmentPtr(plaintext, &empty[0]), C.size_t(len(plaintext)),
		C.size_t(chunkSize),
		(*C.uint8_t)(unsafe.Pointer(&probe[0])), 0,
		&required,
	))
	if code != ffiBufferTooSmall {
		return nil, ffiError("native attachment seal", code)
	}

	out := make([]byte, int(required))
	var outLen C.size_t
	code = int32(C.e2ee_core_attachment_seal(
		attachmentPtr(key, &empty[0]), C.size_t(len(key)),
		attachmentPtr(aad, &empty[0]), C.size_t(len(aad)),
		attachmentPtr(plaintext, &empty[0]), C.size_t(len(plaintext)),
		C.size_t(chunkSize),
		(*C.uint8_t)(unsafe.Pointer(&out[0])), C.size_t(len(out)),
		&outLen,
	))
	if err := ffiError("native attachment seal", code); err != nil {
		Wipe(out)
		return nil, err
	}
	return out[:int(outLen)], nil
}

// OpenAttachment decrypts an attachment container.
//
// A container that was sealed under another key or another associated data
// fails; a truncated, reordered, duplicated or tampered container fails; and a
// failure never returns a partial plaintext.
func OpenAttachment(key, aad, container []byte) ([]byte, error) {
	if err := validateAttachmentKey(key); err != nil {
		return nil, err
	}
	if err := checkNativeABI(); err != nil {
		return nil, err
	}

	var empty [1]byte
	var probe [1]byte
	var required C.size_t
	code := int32(C.e2ee_core_attachment_open(
		attachmentPtr(key, &empty[0]), C.size_t(len(key)),
		attachmentPtr(aad, &empty[0]), C.size_t(len(aad)),
		attachmentPtr(container, &empty[0]), C.size_t(len(container)),
		(*C.uint8_t)(unsafe.Pointer(&probe[0])), 0,
		&required,
	))
	if code == ffiOK {
		// The container holds no plaintext, so the sizing call already
		// decrypted it and wrote nothing.
		return []byte{}, nil
	}
	if code != ffiBufferTooSmall {
		return nil, ffiError("native attachment open", code)
	}

	out := make([]byte, int(required))
	var outLen C.size_t
	code = int32(C.e2ee_core_attachment_open(
		attachmentPtr(key, &empty[0]), C.size_t(len(key)),
		attachmentPtr(aad, &empty[0]), C.size_t(len(aad)),
		attachmentPtr(container, &empty[0]), C.size_t(len(container)),
		(*C.uint8_t)(unsafe.Pointer(&out[0])), C.size_t(len(out)),
		&outLen,
	))
	if err := ffiError("native attachment open", code); err != nil {
		Wipe(out)
		return nil, err
	}
	return out[:int(outLen)], nil
}

// validateAttachmentKey refuses a key the container cannot use.
func validateAttachmentKey(key []byte) error {
	if len(key) != AttachmentKeyLen {
		return errf("attachment: %w", ErrAttachmentKeyLen)
	}
	return nil
}

// attachmentPtr returns a non-null pointer for b.
//
// The boundary rejects a null pointer even for a zero length input, so an
// empty associated data or an empty plaintext is passed as a pointer to a one
// byte buffer together with length 0. The library reads nothing from it.
func attachmentPtr(b []byte, empty *byte) *C.uint8_t {
	if len(b) == 0 {
		return (*C.uint8_t)(unsafe.Pointer(empty))
	}
	return (*C.uint8_t)(unsafe.Pointer(&b[0]))
}
