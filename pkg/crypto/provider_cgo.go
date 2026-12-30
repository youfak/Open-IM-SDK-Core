//go:build e2ee_cgo && !js

package crypto

/*
#cgo CFLAGS: -I${SRCDIR}

// The library is deliberately NOT named here.
//
// On Windows "-le2ee_crypto_core" resolves to the import library
// libe2ee_crypto_core.dll.a rather than the static archive, so the test binary
// ends up depending on e2ee_crypto_core.dll at runtime and fails with
// STATUS_DLL_NOT_FOUND (0xc0000135). The caller must therefore pass the static
// archive explicitly:
//
//	CGO_ENABLED=1 //	CGO_LDFLAGS="<path>/e2ee-crypto-core/target/release/libe2ee_crypto_core.a" //	  go test -tags e2ee_cgo ./pkg/crypto/...
//
// A Rust staticlib does not carry the #[link] attributes of its dependencies
// over to the final link, so the system libraries the Rust standard library
// needs must be named as well. On Windows that is:
//
//	CGO_LDFLAGS="<archive> -lws2_32 -lbcrypt -luserenv -lntdll"
#include <stdlib.h>
#include "capi.h"
*/
import "C"

import (
	"fmt"
	"unsafe"
)

// NativeAEAD is the cgo binding to the e2ee-crypto-core AEAD.
//
// It is compiled only with the e2ee_cgo build tag, because cgo changes the
// cross-compilation and gomobile behaviour of the whole module. The default
// build therefore stays cgo-free, and a caller that wants the native provider
// must opt in explicitly.
type NativeAEAD struct{}

// NewNativeAEAD returns the native AEAD after checking the ABI version.
//
// A library that reports a different ABI version is rejected: a mismatch means
// struct layouts, buffer ownership or status codes may have changed, and
// continuing could read freed memory or misinterpret a status code as success.
func NewNativeAEAD() (*NativeAEAD, error) {
	got := uint32(C.e2ee_core_abi_version())
	if got != ffiABIVersion {
		return nil, fmt.Errorf("native aead: %w: library reports %d, this build expects %d",
			ErrABIMismatch, got, ffiABIVersion)
	}
	return &NativeAEAD{}, nil
}

// Version returns the crate version of the loaded library.
func (n *NativeAEAD) Version() (string, error) {
	buf := make([]byte, 64)
	code := int32(C.e2ee_core_version((*C.uint8_t)(unsafe.Pointer(&buf[0])), C.size_t(len(buf))))
	if code < 0 {
		return "", ffiError("version", code)
	}
	return string(buf[:code]), nil
}

// Seal encrypts plaintext and returns plaintext||tag.
//
// The nonce is supplied by the caller and must never be reused with the same
// key; this layer never generates one.
func (n *NativeAEAD) Seal(key, nonce, aad, plaintext []byte) ([]byte, error) {
	if len(key) != ffiKeyLen {
		return nil, fmt.Errorf("native seal: %w: key length %d", ErrProtocolMismatch, len(key))
	}
	if len(nonce) != ffiNonceLen {
		return nil, fmt.Errorf("native seal: %w: nonce length %d", ErrProtocolMismatch, len(nonce))
	}
	out := make([]byte, len(plaintext)+ffiTagLen)
	var outLen C.size_t
	code := int32(C.e2ee_core_aead_seal(
		slicePtr(key), C.size_t(len(key)),
		slicePtr(nonce), C.size_t(len(nonce)),
		slicePtr(aad), C.size_t(len(aad)),
		slicePtr(plaintext), C.size_t(len(plaintext)),
		(*C.uint8_t)(unsafe.Pointer(&out[0])), C.size_t(len(out)),
		&outLen,
	))
	if err := ffiError("native seal", code); err != nil {
		return nil, err
	}
	return out[:int(outLen)], nil
}

// Open decrypts ciphertext, which must be plaintext||tag.
//
// A truncated ciphertext, a modified ciphertext, a different key, a different
// nonce and different associated data all return ErrAuthenticationFailed. The
// reason is never reported: distinguishing the cases would tell an attacker
// how close a forgery attempt was.
func (n *NativeAEAD) Open(key, nonce, aad, ciphertext []byte) ([]byte, error) {
	if len(key) != ffiKeyLen {
		return nil, fmt.Errorf("native open: %w: key length %d", ErrProtocolMismatch, len(key))
	}
	if len(nonce) != ffiNonceLen {
		return nil, fmt.Errorf("native open: %w: nonce length %d", ErrProtocolMismatch, len(nonce))
	}
	if len(ciphertext) < ffiTagLen {
		return nil, fmt.Errorf("native open: %w", ErrAuthenticationFailed)
	}
	// The library rejects a null output pointer, and taking &out[0] of an empty
	// slice panics. A zero-length plaintext is legitimate (an empty message
	// still carries a tag), so the buffer is allocated with one spare byte and
	// the result is sliced back to the length the library reported.
	plaintextLen := len(ciphertext) - ffiTagLen
	out := make([]byte, plaintextLen)
	if len(out) == 0 {
		out = make([]byte, 1)
	}
	var outLen C.size_t
	code := int32(C.e2ee_core_aead_open(
		slicePtr(key), C.size_t(len(key)),
		slicePtr(nonce), C.size_t(len(nonce)),
		slicePtr(aad), C.size_t(len(aad)),
		slicePtr(ciphertext), C.size_t(len(ciphertext)),
		(*C.uint8_t)(unsafe.Pointer(&out[0])), C.size_t(plaintextLen),
		&outLen,
	))
	if err := ffiError("native open", code); err != nil {
		return nil, err
	}
	if int(outLen) > plaintextLen {
		return nil, errf("native open: %w: library reported %d bytes for a %d byte buffer",
			ErrNotReady, int(outLen), plaintextLen)
	}
	return out[:int(outLen)], nil
}

// RandomFill fills buf with cryptographically secure random bytes from the
// operating system.
func (n *NativeAEAD) RandomFill(buf []byte) error {
	if len(buf) == 0 {
		return nil
	}
	code := int32(C.e2ee_core_random_fill((*C.uint8_t)(unsafe.Pointer(&buf[0])), C.size_t(len(buf))))
	return ffiError("native random", code)
}

// slicePtr returns a pointer that is safe for a zero-length slice, because
// taking &s[0] of an empty slice panics.
func slicePtr(b []byte) *C.uint8_t {
	if len(b) == 0 {
		return nil
	}
	return (*C.uint8_t)(unsafe.Pointer(&b[0]))
}
