package crypto

import "fmt"

// errf builds an error. It lives in this always-compiled file so that both the
// cgo and the cgo-free build resolve it.
func errf(format string, args ...any) error {
	return fmt.Errorf(format, args...)
}

// Status codes of the e2ee-crypto-core C ABI (ABI version 1).
//
// They mirror e2ee-crypto-core/src/error.rs and must never be renumbered.
const (
	ffiOK              int32 = 0
	ffiNullPointer     int32 = -1
	ffiBufferTooSmall  int32 = -2
	ffiInvalidKeyLen   int32 = -3
	ffiInvalidNonceLen int32 = -4
	ffiAEADFailure     int32 = -5
	ffiRNGFailure      int32 = -6
	ffiPanic           int32 = -7
	ffiABIMismatch     int32 = -8
	ffiLengthOverflow  int32 = -9
)

// ffiABIVersion is the ABI version this build was written against. A library
// that reports a different version must be rejected, never used.
const ffiABIVersion uint32 = 1

// ffiKeyLen, ffiNonceLen and ffiTagLen are fixed by the AEAD the library
// implements.
const (
	ffiKeyLen   = 32
	ffiNonceLen = 12
	ffiTagLen   = 16
)

// ffiError maps a status code to a package error.
//
// It never carries key material, plaintext or ciphertext.
func ffiError(op string, code int32) error {
	switch code {
	case ffiOK:
		return nil
	case ffiNullPointer:
		return errf("%s: %w", op, ErrNullPointer)
	case ffiBufferTooSmall, ffiLengthOverflow:
		return errf("%s: %w", op, ErrBufferTooSmall)
	case ffiInvalidKeyLen, ffiInvalidNonceLen:
		return errf("%s: %w", op, ErrProtocolMismatch)
	case ffiAEADFailure:
		return errf("%s: %w", op, ErrAuthenticationFailed)
	case ffiRNGFailure, ffiPanic:
		return errf("%s: %w", op, ErrNotReady)
	case ffiABIMismatch:
		return errf("%s: %w", op, ErrABIMismatch)
	default:
		return errf("%s: unknown status %d", op, code)
	}
}
