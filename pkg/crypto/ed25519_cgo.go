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

import (
	"fmt"
	"sync"
	"unsafe"
)

// nativeSigner is the cgo binding to an Ed25519 key that lives inside the
// crypto core. The handle is an opaque integer; the private key never crosses
// into Go.
type nativeSigner struct {
	mu     sync.RWMutex
	handle C.uint64_t
	closed bool
}

// checkNativeABI refuses a library that speaks another ABI version.
func checkNativeABI() error {
	got := uint32(C.e2ee_core_abi_version())
	if got != ffiABIVersion {
		return fmt.Errorf("native crypto core: %w: library reports %d, this build expects %d",
			ErrABIMismatch, got, ffiABIVersion)
	}
	return nil
}

// NewEd25519Signer generates a new device signing key from the operating
// system CSPRNG.
func NewEd25519Signer() (Signer, error) {
	if err := checkNativeABI(); err != nil {
		return nil, err
	}
	var handle C.uint64_t
	code := int32(C.e2ee_core_ed25519_keygen(&handle))
	if err := ffiError("native ed25519 keygen", code); err != nil {
		return nil, err
	}
	return &nativeSigner{handle: handle}, nil
}

// NewEd25519SignerFromSeed restores a key from a 32 byte secret seed.
func NewEd25519SignerFromSeed(seed []byte) (Signer, error) {
	if err := validateSeed(seed); err != nil {
		return nil, err
	}
	if err := checkNativeABI(); err != nil {
		return nil, err
	}
	var handle C.uint64_t
	code := int32(C.e2ee_core_ed25519_key_from_seed(
		slicePtr(seed), C.size_t(len(seed)), &handle))
	if err := ffiError("native ed25519 key from seed", code); err != nil {
		return nil, err
	}
	return &nativeSigner{handle: handle}, nil
}

// VerifyEd25519 verifies a signature over message.
func VerifyEd25519(publicKey, message, signature []byte) error {
	if err := validateVerify(publicKey, signature); err != nil {
		return err
	}
	code := int32(C.e2ee_core_ed25519_verify(
		slicePtr(publicKey), C.size_t(len(publicKey)),
		slicePtr(message), C.size_t(len(message)),
		slicePtr(signature), C.size_t(len(signature)),
	))
	return ffiError("native ed25519 verify", code)
}

// PublicKey implements Signer.
func (s *nativeSigner) PublicKey() ([]byte, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.closed {
		return nil, fmt.Errorf("native ed25519 public key: %w", ErrInvalidHandle)
	}
	out := make([]byte, Ed25519PublicKeyLen)
	var outLen C.size_t
	code := int32(C.e2ee_core_ed25519_public_key(
		s.handle,
		(*C.uint8_t)(unsafe.Pointer(&out[0])), C.size_t(len(out)),
		&outLen,
	))
	if err := ffiError("native ed25519 public key", code); err != nil {
		return nil, err
	}
	if int(outLen) != Ed25519PublicKeyLen {
		return nil, errf("native ed25519 public key: %w: library reported %d bytes",
			ErrNotReady, int(outLen))
	}
	return out, nil
}

// Sign implements Signer.
func (s *nativeSigner) Sign(message []byte) ([]byte, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.closed {
		return nil, fmt.Errorf("native ed25519 sign: %w", ErrInvalidHandle)
	}
	out := make([]byte, Ed25519SignatureLen)
	var outLen C.size_t
	code := int32(C.e2ee_core_ed25519_sign(
		s.handle,
		slicePtr(message), C.size_t(len(message)),
		(*C.uint8_t)(unsafe.Pointer(&out[0])), C.size_t(len(out)),
		&outLen,
	))
	if err := ffiError("native ed25519 sign", code); err != nil {
		return nil, err
	}
	if int(outLen) != Ed25519SignatureLen {
		return nil, errf("native ed25519 sign: %w: library reported %d bytes",
			ErrNotReady, int(outLen))
	}
	return out, nil
}

// ExportSeed implements Signer.
//
// The seed is returned to the caller, who must place it in protected storage
// and wipe the buffer. The library keeps no copy.
func (s *nativeSigner) ExportSeed() ([]byte, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.closed {
		return nil, fmt.Errorf("native ed25519 export seed: %w", ErrInvalidHandle)
	}
	out := make([]byte, Ed25519SeedLen)
	var outLen C.size_t
	code := int32(C.e2ee_core_ed25519_export_seed(
		s.handle,
		(*C.uint8_t)(unsafe.Pointer(&out[0])), C.size_t(len(out)),
		&outLen,
	))
	if err := ffiError("native ed25519 export seed", code); err != nil {
		return nil, err
	}
	if int(outLen) != Ed25519SeedLen {
		Wipe(out)
		return nil, errf("native ed25519 export seed: %w: library reported %d bytes",
			ErrNotReady, int(outLen))
	}
	return out, nil
}

// Close implements Signer. It is idempotent.
func (s *nativeSigner) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	s.closed = true
	code := int32(C.e2ee_core_ed25519_key_release(s.handle))
	return ffiError("native ed25519 release", code)
}
