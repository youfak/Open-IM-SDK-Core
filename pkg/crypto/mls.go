package crypto

import "errors"

// MLS (RFC 9420) groups over the e2ee-crypto-core C ABI.
//
// The protocol lives in e2ee-crypto-core (the pinned openmls crate). This
// package only marshals arguments and results across the C ABI; it contains no
// TreeKEM, HPKE, key schedule, signature or encryption code of its own.
//
// # Scope and limits of this slice
//
//   - Native only. The Rust MLS module is compiled for native targets only; a
//     wasm/js build has no MLS backend and refuses every operation with
//     ErrUnimplemented.
//   - No private key or group secret export. ExportState is the single
//     exception: it returns the opaque device snapshot, which the caller must
//     place in protected storage and never log.
//   - No persistence wiring here. OpenMLSDevice in mls_state.go wraps a
//     device in protected storage: every mutating call is persisted before its
//     result is returned. The wrapper is not yet wired into the group message
//     path of the SDK.
//   - No third-party cryptographic audit for this use of openmls, and this
//     slice has not passed production security acceptance.
//
// # Capacity rules
//
// GroupJoin, AddMember, RemoveMember and Receive cannot be repeated: the
// crypto core checks the caller's capacity before it touches any state, so the
// binding always supplies the capacity NativeMLSLimits reports in a single
// call. Seal and KeyPackageGenerate are stateful, so the binding supplies the
// documented headroom in one call and never performs a sizing call followed by
// a retry.

// MLSMessageKind is what an incoming MLS message turned out to be.
type MLSMessageKind uint8

const (
	// MLSMessageKindApplication is a decrypted application message.
	MLSMessageKindApplication MLSMessageKind = 1
	// MLSMessageKindCommit is a Commit that was verified, applied and merged.
	MLSMessageKindCommit MLSMessageKind = 2
)

// MLSReceived is the result of processing one incoming MLS message.
//
// Plaintext is set only for MLSMessageKindApplication; Epoch is set only for
// MLSMessageKindCommit.
type MLSReceived struct {
	Kind      MLSMessageKind
	Plaintext []byte
	Epoch     uint64
}

// MLSLimits are the boundary limits the crypto core enforces.
type MLSLimits struct {
	// MaxPlaintextLen is the largest application plaintext accepted by Seal
	// and the capacity Receive requires.
	MaxPlaintextLen int
	// MaxControlLen is the capacity GroupJoin, AddMember and RemoveMember
	// require for their outputs.
	MaxControlLen int
	// MaxGroupIDLen is the largest accepted group id.
	MaxGroupIDLen int
	// MaxIdentityLen is the largest accepted device identity.
	MaxIdentityLen int
}

// Errors of the MLS surface. None of them ever carries key material,
// plaintext or ciphertext.
var (
	// ErrMLSProtocol covers the remaining MLS failures reported by the crypto
	// core: an invalid identity or group id, a malformed message, a missing
	// member and any other protocol error, plus the argument checks this
	// package runs before an FFI call.
	ErrMLSProtocol = errors.New("mls: protocol operation failed")
	// ErrMLSDeviceHandle means the MLS device handle is unknown to the crypto
	// core or has already been released. It also matches ErrInvalidHandle,
	// because the native invalid-handle status is shared with the Ed25519 key
	// registry.
	ErrMLSDeviceHandle = errors.New("mls: unknown or already released device handle")
	// ErrMLSState means a persisted device snapshot is malformed, of another
	// version, or does not contain the state it claims to contain. A snapshot
	// that cannot be trusted must never be loaded into a device.
	ErrMLSState = errors.New("mls: the persisted state blob is refused")
	// ErrMLSGroupNotFound means no local group state exists for the group id.
	ErrMLSGroupNotFound = errors.New("mls: no group state for this group id")
	// ErrMLSGroupExists means the device already holds state for the group id.
	ErrMLSGroupExists = errors.New("mls: group state already exists for this group id")
	// ErrMLSInvalidWelcome means a Welcome could not be validated or matched
	// to a KeyPackage this device holds.
	ErrMLSInvalidWelcome = errors.New("mls: the welcome could not be validated")
	// ErrMLSMessageRejected means a message was rejected: failed
	// authentication, wrong group, wrong epoch, a forgery or a replay.
	ErrMLSMessageRejected = errors.New("mls: the message was rejected")
	// ErrMLSLimitExceeded means an input or output exceeded a boundary limit.
	ErrMLSLimitExceeded = errors.New("mls: a boundary limit was exceeded")
)

// MLSDevice is one MLS device held by the crypto core.
//
// An MLSDevice may be used from several goroutines. Close releases the handle
// and its in-memory state; it must not run while another goroutine is using
// the same device. Close is idempotent.
type MLSDevice interface {
	// SignaturePublicKey returns the MLS signature public key of the device.
	SignaturePublicKey() ([]byte, error)
	// KeyPackageGenerate generates a fresh KeyPackage and stores its private
	// init key in this device.
	KeyPackageGenerate() ([]byte, error)
	// GroupCreate creates a group with this device as the only member.
	GroupCreate(groupID []byte) error
	// GroupJoin joins a group from a Welcome and returns the group id it
	// carries.
	GroupJoin(welcome []byte) ([]byte, error)
	// AddMember adds a member from its KeyPackage and returns the Commit that
	// existing members must process and the Welcome the new member joins from.
	AddMember(groupID, keyPackage []byte) (commit []byte, welcome []byte, err error)
	// RemoveMember removes the member with the given identity and returns the
	// Commit that the remaining members must process.
	RemoveMember(groupID, identity []byte) ([]byte, error)
	// Seal encrypts an application message in the group's current epoch.
	Seal(groupID, plaintext []byte) ([]byte, error)
	// Receive verifies and processes one incoming MLS message.
	Receive(groupID, message []byte) (MLSReceived, error)
	// Epoch returns the current epoch of the local group state.
	Epoch(groupID []byte) (uint64, error)
	// MemberCount returns the number of members currently in the group.
	MemberCount(groupID []byte) (int, error)
	// MemberIdentities returns the credential identities of the members
	// currently in the group, sorted. It is a pure read and exposes no key
	// material.
	MemberIdentities(groupID []byte) ([][]byte, error)
	// GroupIDs returns the ids of the groups this device currently holds state
	// for, sorted. A device that holds no group returns an empty list. It is a
	// pure read and exposes no key material.
	GroupIDs() ([][]byte, error)
	// ExportState returns the opaque device snapshot. It contains the MLS
	// signature private key and every group secret; the caller must place it
	// in protected storage and never log it.
	ExportState() ([]byte, error)
	// Close releases the device. It is idempotent.
	Close() error
}
