package crypto

import (
	"context"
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
	// ErrSignalProtocol covers the remaining Signal failures reported by the
	// crypto core: an invalid address, a malformed bundle or message, a
	// negative timestamp and any other protocol error, plus the argument
	// checks this package runs before an FFI call.
	//
	// Two Signal failures deliberately do not map to it. A failed decryption
	// is ErrAuthenticationFailed (native status -23), the same sentinel the
	// AEAD surface uses, so a caller cannot tell a forged message from a
	// truncated one. An unknown or already released device handle is
	// ErrSignalDeviceHandle.
	ErrSignalProtocol = errors.New("signal: protocol operation failed")

	// ErrSignalDeviceHandle means the Signal device handle is unknown to the
	// crypto core or has already been released.
	//
	// The native invalid-handle status is shared by the Ed25519 key registry
	// and the Signal device registry, so a handle error also matches
	// ErrInvalidHandle and callers that already test for it keep working.
	// The message names the Signal device, never an Ed25519 key.
	ErrSignalDeviceHandle = errors.New("signal: unknown or already released device handle")

	// ErrSignalState means a persisted state blob is malformed, of another
	// version, or bound to another account or device. A blob that cannot be
	// trusted must never be loaded into a device.
	ErrSignalState = errors.New("signal: the persisted state blob is refused")

	// ErrSignalStateNotFound means the protected storage holds no state for
	// this device. It is the only condition under which a fresh device may be
	// created.
	ErrSignalStateNotFound = errors.New("signal: no persisted state for this device")

	// ErrSignalStateNotPersisted means the protocol state could not be written
	// to protected storage. The device stops: its in-memory ratchet is ahead
	// of what a restart would restore, and continuing risks reusing a key or a
	// nonce.
	ErrSignalStateNotPersisted = errors.New("signal: the protocol state could not be persisted")
)

// SignalStateStore is the protected storage of the Signal protocol state of
// one device.
//
// An implementation must satisfy the same rules as a platform secure store:
// values are protected by the operating system, a write is atomic, values
// survive a restart, concurrent calls are safe, and nothing is ever logged or
// written to an unprotected place. A missing value is reported as
// ErrSignalStateNotFound and never as an empty value.
type SignalStateStore interface {
	// LoadSignalState returns the stored blob of one device.
	LoadSignalState(ctx context.Context, account string, deviceID uint32) ([]byte, error)
	// SaveSignalState atomically replaces the stored blob of one device.
	SaveSignalState(ctx context.Context, account string, deviceID uint32, state []byte) error
	// DeleteSignalState removes the stored blob of one device.
	DeleteSignalState(ctx context.Context, account string, deviceID uint32) error
}

// SignalPreKeyCounterStore keeps the pre-key identifiers one device already
// issued.
//
// A pre-key identifier must never be issued twice: a second record under an
// identifier a peer already fetched replaces the private half of that
// bundle, and the message the peer sealed with it can no longer be opened. An
// implementation must satisfy the rules of [SignalStateStore] and must report
// a missing value as ErrSignalStateNotFound.
type SignalPreKeyCounterStore interface {
	// LoadPreKeyCounter returns the last pre-key identifier this device
	// issued.
	LoadPreKeyCounter(ctx context.Context, account string, deviceID uint32) (uint32, error)
	// SavePreKeyCounter atomically replaces the last pre-key identifier this
	// device issued.
	SavePreKeyCounter(ctx context.Context, account string, deviceID uint32, last uint32) error
}

// signalHandleError reports an unknown or already released Signal device
// handle.
//
// It unwraps to ErrSignalDeviceHandle and additionally matches
// ErrInvalidHandle through errors.Is, so the shared native status code stays
// compatible while the text no longer claims an Ed25519 key handle. It
// carries no key material, plaintext or ciphertext.
type signalHandleError struct{ op string }

func (e *signalHandleError) Error() string {
	return e.op + ": " + ErrSignalDeviceHandle.Error()
}

// Unwrap exposes the Signal specific sentinel.
func (e *signalHandleError) Unwrap() error { return ErrSignalDeviceHandle }

// Is reports true for both handle sentinels: the Signal one this error
// unwraps to, and the shared Ed25519 one behind the same native status.
func (e *signalHandleError) Is(target error) bool {
	return target == ErrSignalDeviceHandle || target == ErrInvalidHandle
}

// errSignalHandle builds the handle error for one Signal operation.
func errSignalHandle(op string) error { return &signalHandleError{op: op} }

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
	// HasSession reports whether a usable session with the remote device
	// already exists.
	//
	// The query reads session state only: it never initiates a session,
	// never archives an existing one and never advances a ratchet, so a
	// caller may ask before deciding whether a pre-key bundle is needed
	// without consuming any key material.
	HasSession(remoteAccount string, remoteDeviceID uint32) (bool, error)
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

// SignalStateDevice is a SignalDevice whose whole protocol state can be
// written down and read back, so an application restart keeps the identity a
// device already published, its sessions, its pre-key inventory and its
// replay protection.
//
// A state blob contains the identity private key, every session secret and
// every pre-key private record. The caller owns it, must place it in protected
// storage and must never log it or send it anywhere.
type SignalStateDevice interface {
	SignalDevice
	// ExportState encodes the whole protocol state into one blob.
	//
	// It is a pure read: no ratchet, session or pre-key state is consumed, so
	// calling it twice produces the same bytes.
	ExportState() ([]byte, error)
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
