package crypto

import (
	"errors"
	"fmt"
	"unicode/utf8"
)

// Signal 1:1 sessions over the e2ee-crypto-core C ABI.
//
// The protocol lives in e2ee-crypto-core (the pinned libsignal-protocol
// crate). This package only marshals arguments and results across the C ABI;
// it contains no Diffie-Hellman, KDF, ratchet, signature or encryption code of
// its own.
//
// # Scope and limits of this slice
//
//   - No persistence. Device and session state live in memory inside the
//     crypto core and are lost when the device is closed.
//   - Native only. The Rust Signal module is compiled for native targets only;
//     a wasm/js build has no Signal backend and refuses every operation with
//     ErrUnimplemented.
//   - No private key export. No entry point returns a private identity key or
//     a session secret.
//   - No pre-key directory. Generating a bundle and consuming a peer's bundle
//     is all this layer does; uploading, fetching and rotating bundles through
//     the server is later work.
//   - No third-party cryptographic audit for this use of libsignal, and this
//     slice has not passed production security acceptance.
//
// # Capacity rules
//
// PreKeyBundleGenerate and Seal are stateful: a call with a too-small output
// buffer has already generated keys or advanced the ratchet. The native
// binding therefore always supplies the documented upper bound in a single
// call and never performs a sizing call followed by a retry. Open uses the
// ciphertext length as its output capacity, because a decrypted plaintext can
// never be longer than the ciphertext; that removes buffer shortage as a way
// to lose a message.

// Signal device id range accepted by libsignal and enforced by the library.
const (
	SignalDeviceIDMin uint32 = 1
	SignalDeviceIDMax uint32 = 127
)

// SignalPreKeyBundleMaxLen is the maximum size of a version 1 pre-key bundle
// blob. It is also the fixed headroom the native binding adds on top of the
// plaintext when sealing, so the first seal call always has enough capacity.
const SignalPreKeyBundleMaxLen = 64 * 1024

// SignalMessageKind is the wire kind of a Signal message. It travels next to
// the ciphertext as metadata, the same way the transport carries a content
// type.
type SignalMessageKind uint8

const (
	// SignalMessageKindPreKey is a PreKeySignalMessage. The first message of
	// an initiated session is a PreKey message.
	SignalMessageKindPreKey SignalMessageKind = 1
	// SignalMessageKindWhisper is a SignalMessage on an established session.
	SignalMessageKindWhisper SignalMessageKind = 2
)

func (k SignalMessageKind) String() string {
	switch k {
	case SignalMessageKindPreKey:
		return "prekey"
	case SignalMessageKindWhisper:
		return "whisper"
	default:
		return "unknown"
	}
}

// Errors of the Signal surface. None of them ever carries key material,
// plaintext or ciphertext.
var (
	// ErrUntrustedIdentity means the remote identity key does not match the
	// one already recorded for that address.
	ErrUntrustedIdentity = errors.New("signal: remote identity is not trusted")
	// ErrSessionNotFound means no usable session exists for the remote
	// address.
	ErrSessionNotFound = errors.New("signal: no usable session for the remote address")
	// ErrSignalProtocol covers every other Signal failure: an invalid
	// address, a malformed bundle or message, a failed decryption, a negative
	// timestamp and any other protocol error. The cases are not distinguished
	// any further beyond the three more specific sentinels.
	ErrSignalProtocol = errors.New("signal: protocol operation failed")
)

// SignalDevice is one Signal device held by the crypto core.
//
// A SignalDevice may be used from several goroutines. Close releases the
// handle and its in-memory state; it must not run while another goroutine is
// using the same device. Close is idempotent.
type SignalDevice interface {
	// IdentityPublicKey returns the serialized public Signal identity key.
	IdentityPublicKey() ([]byte, error)
	// PreKeyBundleGenerate generates fresh pre-keys for the given ids, stores
	// them in this device and returns the encoded version 1 bundle blob.
	PreKeyBundleGenerate(nowMs int64, preKeyID, signedPreKeyID, kyberPreKeyID uint32) ([]byte, error)
	// InitiateSession establishes a session with the remote device from its
	// pre-key bundle blob.
	InitiateSession(remoteAccount string, remoteDeviceID uint32, bundle []byte, nowMs int64) error
	// Seal encrypts plaintext for the remote device. On success it returns
	// the ciphertext and the message kind that must travel with it.
	Seal(remoteAccount string, remoteDeviceID uint32, plaintext []byte, nowMs int64) (ciphertext []byte, kind SignalMessageKind, err error)
	// Open decrypts a message from the remote device. On failure it returns
	// no plaintext.
	Open(remoteAccount string, remoteDeviceID uint32, kind SignalMessageKind, ciphertext []byte) ([]byte, error)
	// Close releases the device and drops its in-memory state. It is
	// idempotent.
	Close() error
}

// validateSignalAccount rejects an empty or non-UTF-8 account id before any
// FFI call.
func validateSignalAccount(op, account string) error {
	if account == "" {
		return fmt.Errorf("%s: %w: signal account is empty", op, ErrSignalProtocol)
	}
	if !utf8.ValidString(account) {
		return fmt.Errorf("%s: %w: signal account is not valid UTF-8", op, ErrSignalProtocol)
	}
	return nil
}

// validateSignalDeviceID rejects a device id outside 1..=127 before any FFI
// call.
func validateSignalDeviceID(op string, deviceID uint32) error {
	if deviceID < SignalDeviceIDMin || deviceID > SignalDeviceIDMax {
		return fmt.Errorf("%s: %w: signal device id must be in %d..=%d",
			op, ErrSignalProtocol, SignalDeviceIDMin, SignalDeviceIDMax)
	}
	return nil
}

// validateSignalTimestamp rejects a negative timestamp before any FFI call.
// A value that is too large to represent is rejected by the library.
func validateSignalTimestamp(op string, nowMs int64) error {
	if nowMs < 0 {
		return fmt.Errorf("%s: %w: signal timestamp must not be negative", op, ErrSignalProtocol)
	}
	return nil
}

// validateSignalMessageKind accepts only the two kinds the ABI defines.
func validateSignalMessageKind(op string, kind SignalMessageKind) error {
	switch kind {
	case SignalMessageKindPreKey, SignalMessageKindWhisper:
		return nil
	default:
		return fmt.Errorf("%s: %w: unsupported signal message kind %d", op, ErrSignalProtocol, uint8(kind))
	}
}
