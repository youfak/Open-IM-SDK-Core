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

	ffiInvalidHandle       int32 = -10
	ffiInvalidSeedLen      int32 = -11
	ffiInvalidPublicKeyLen int32 = -12
	ffiInvalidSignatureLen int32 = -13
	ffiSignatureInvalid    int32 = -14
	ffiRegistryPoisoned    int32 = -15

	ffiInvalidFormat    int32 = -16
	ffiInvalidChunkSize int32 = -17

	ffiSignalInvalidAddress    int32 = -18
	ffiSignalInvalidBundle     int32 = -19
	ffiSignalInvalidMessage    int32 = -20
	ffiSignalSessionNotFound   int32 = -21
	ffiSignalUntrustedIdentity int32 = -22
	ffiSignalDecryptionFailed  int32 = -23
	ffiSignalProtocolFailure   int32 = -24
	ffiSignalInvalidTimestamp  int32 = -25
	ffiSignalInvalidState      int32 = -26

	ffiMLSInvalidIdentity    int32 = -27
	ffiMLSInvalidGroupID     int32 = -28
	ffiMLSGroupNotFound      int32 = -29
	ffiMLSGroupExists        int32 = -30
	ffiMLSInvalidWelcome     int32 = -31
	ffiMLSMemberNotFound     int32 = -32
	ffiMLSInvalidMessage     int32 = -33
	ffiMLSMessageRejected    int32 = -34
	ffiMLSUnsupportedMessage int32 = -35
	ffiMLSProtocolFailure    int32 = -36
	ffiMLSInvalidState       int32 = -37
	ffiMLSLimitExceeded      int32 = -38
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
	case ffiInvalidHandle:
		return errf("%s: %w", op, ErrInvalidHandle)
	case ffiInvalidSeedLen:
		return errf("%s: %w", op, ErrInvalidSeedLen)
	case ffiInvalidPublicKeyLen:
		return errf("%s: %w", op, ErrInvalidPublicKeyLen)
	case ffiInvalidSignatureLen:
		return errf("%s: %w", op, ErrInvalidSignatureLen)
	case ffiSignatureInvalid:
		return errf("%s: %w", op, ErrSignatureInvalid)
	case ffiRegistryPoisoned:
		return errf("%s: %w", op, ErrKeyRegistryPoisoned)
	case ffiInvalidFormat:
		return errf("%s: %w", op, ErrAttachmentFormat)
	case ffiInvalidChunkSize:
		return errf("%s: %w", op, ErrAttachmentChunkSize)
	case ffiSignalUntrustedIdentity:
		return errf("%s: %w", op, ErrUntrustedIdentity)
	case ffiSignalSessionNotFound:
		return errf("%s: %w", op, ErrSessionNotFound)
	case ffiSignalDecryptionFailed:
		return errf("%s: %w", op, ErrAuthenticationFailed)
	case ffiSignalInvalidState:
		return errf("%s: %w", op, ErrSignalState)
	case ffiSignalInvalidAddress, ffiSignalInvalidBundle, ffiSignalInvalidMessage,
		ffiSignalProtocolFailure, ffiSignalInvalidTimestamp:
		return errf("%s: %w", op, ErrSignalProtocol)
	default:
		return errf("%s: unknown status %d", op, code)
	}
}
