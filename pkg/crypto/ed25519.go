package crypto

import (
	"errors"
	"fmt"
	"runtime"
)

// Ed25519 (RFC 8032) device identity signing, as decided by ADR 0004.
//
// The algorithm lives in e2ee-crypto-core (ed25519-dalek). This package only
// marshals across the boundary: it contains no signature, key derivation or
// hash code of its own.
//
// # Private material
//
// A key never leaves the crypto core. A Signer holds an opaque handle, and the
// only way to obtain the secret seed is Signer.ExportSeed, which exists for the
// secure storage adapter in pkg/identity. An application layer must never call
// it, and a caller that does must wipe the returned buffer.
//
// # Availability
//
// The native binding needs the e2ee_cgo build tag and the static library; the
// Web binding needs the js/wasm build and the JavaScript bridge. A build that
// has neither refuses every operation with ErrUnimplemented. There is no
// fallback: a missing backend is never replaced by a weaker one.

// Lengths fixed by Ed25519.
const (
	Ed25519SeedLen      = 32
	Ed25519PublicKeyLen = 32
	Ed25519SignatureLen = 64
)

// Errors of the Ed25519 surface. None of them ever carries key material.
var (
	ErrInvalidHandle       = errors.New("ed25519: unknown or already released key handle")
	ErrInvalidSeedLen      = errors.New("ed25519: secret seed must be 32 bytes")
	ErrInvalidPublicKeyLen = errors.New("ed25519: public key must be 32 bytes")
	ErrInvalidSignatureLen = errors.New("ed25519: signature must be 64 bytes")
	ErrSignatureInvalid    = errors.New("ed25519: signature verification failed")
	ErrKeyRegistryPoisoned = errors.New("ed25519: key registry is poisoned")
)

// Signer is one device signing key held by the crypto core.
//
// A Signer may be used from several goroutines. Close releases the key; it
// must not run while another goroutine is using the same Signer. Close is
// idempotent, so a deferred Close after an explicit one is harmless.
type Signer interface {
	// PublicKey returns the 32 byte public key.
	PublicKey() ([]byte, error)
	// Sign returns the 64 byte signature over message.
	Sign(message []byte) ([]byte, error)
	// ExportSeed returns the 32 byte secret seed.
	//
	// It exists for the secure storage adapter only. The caller must hand the
	// bytes to protected storage and wipe the buffer with Wipe before
	// returning; no application layer may keep a seed.
	ExportSeed() ([]byte, error)
	// Close releases the key and zeroizes it inside the crypto core.
	Close() error
}

// Wipe overwrites buf with zeros.
//
// The buffers this package hands out are Go slices, so they are zeroed here
// rather than through the C ABI: a write through a slice that is still
// reachable is not something the Go compiler removes, and runtime.KeepAlive
// keeps the buffer alive across the loop.
func Wipe(buf []byte) {
	for i := range buf {
		buf[i] = 0
	}
	runtime.KeepAlive(buf)
}

// validateSeed rejects a seed of the wrong length before any FFI call, so the
// error is the same in every build.
func validateSeed(seed []byte) error {
	if len(seed) != Ed25519SeedLen {
		return fmt.Errorf("ed25519 seed: %w: got %d bytes", ErrInvalidSeedLen, len(seed))
	}
	return nil
}

// validateVerify rejects malformed inputs before any FFI call.
//
// The two length errors describe the caller's own input, so they are reported
// precisely. Everything else is decided by the crypto core and is reported as
// ErrSignatureInvalid, so a forger learns nothing about how far it got.
func validateVerify(publicKey, signature []byte) error {
	if len(publicKey) != Ed25519PublicKeyLen {
		return fmt.Errorf("ed25519 verify: %w: got %d bytes", ErrInvalidPublicKeyLen, len(publicKey))
	}
	if len(signature) != Ed25519SignatureLen {
		return fmt.Errorf("ed25519 verify: %w: got %d bytes", ErrInvalidSignatureLen, len(signature))
	}
	return nil
}
