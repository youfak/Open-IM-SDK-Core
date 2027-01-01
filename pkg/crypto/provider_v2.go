package crypto

import (
	"context"
	"errors"
)

// ProviderV2 is the versioned incremental provider surface (ADR 0034 §11.1 C,
// DEC-96 and DEC-97).
//
// It exists next to [Provider] and does not replace it. The v1 surface seals
// one ciphertext for a list of recipient device ids and therefore cannot
// express the per-device result the approved multi-device policy requires, so
// a v2 provider is deliberately not reachable through it: nothing can use the
// compatibility surface to bypass the per-device rules below.
//
// What v2 adds over v1:
//
//  1. the local account and device context of the caller;
//  2. the peer account identity;
//  3. the conversation and a stable message identity;
//  4. the explicit set of target devices;
//  5. one ciphertext and one message kind per target device;
//  6. explicit protocol dispatch and internal error semantics;
//  7. the session state and the material needed to establish a session.
//
// Invariants: no plaintext fallback, no protocol switching, no downgrade, no
// secret in an error, and no silent omission of a target device.
type ProviderV2 interface {
	// Kind is the protocol this provider implements. It is always
	// KindSignal for this build.
	Kind() Kind
	// Ready reports why the provider cannot serve requests, or nil.
	Ready() error
	// IdentityPublicKey returns this device's serialized Signal identity
	// public key. The private half never leaves the crypto core.
	IdentityPublicKey() ([]byte, error)
	// PreKeyBundle generates fresh pre-keys, stores the private records in
	// this device and returns the encoded public bundle together with the
	// identifier the caller must publish it under. Every call returns a new
	// identifier: a bundle carries one-time material and must never be
	// published twice under the same identifier.
	PreKeyBundle(nowMs int64) (bundle []byte, keyID string, err error)
	// HasSession reports whether a usable session with the remote device
	// already exists. It consumes nothing.
	HasSession(remote SignalAddress) (bool, error)
	// SealV2 encrypts one message for an explicit set of target devices.
	SealV2(ctx context.Context, req *SealV2Request) (*SealV2Result, error)
	// OpenV2 decrypts one message received from one remote device.
	OpenV2(ctx context.Context, req *OpenV2Request) (*OpenV2Result, error)
	// Close releases the provider and its state.
	Close() error
}

// LocalContext is the account and device this provider acts for.
type LocalContext struct {
	UserID   string
	DeviceID string
}

// Address returns the internal composite address of the local context.
func (c LocalContext) Address() SignalAddress {
	return SignalAddress{UserID: c.UserID, DeviceID: c.DeviceID}
}

// TargetDevice is one authorized device that must receive this message: a
// device of the peer or another device of the sending account.
type TargetDevice struct {
	// Address is the peer's device.
	Address SignalAddress
	// IdentityPublicKey is the Signal identity public key the caller already
	// verified for this device. It is required whenever a bundle is used:
	// the bundle must carry exactly this identity, so a bundle that is
	// validly signed but for another identity can never install a session.
	IdentityPublicKey []byte
	// Bundle is the verified pre-key bundle of this device. It is used only
	// when no session exists yet, and is ignored once a session exists, so
	// key material is never consumed twice.
	Bundle []byte
	// KeyID is the identifier the bundle was published under. It travels
	// with the ciphertext when, and only when, this call established the
	// session from that bundle.
	KeyID string
}

// SealV2Request asks a provider to encrypt one message for a set of devices.
type SealV2Request struct {
	// Kind must be KindSignal.
	Kind Kind
	// ConversationID scopes the conversation.
	ConversationID string
	// MessageID is the stable identity of this message. It is required so a
	// retry can be recognised as the same message instead of a new one.
	MessageID string
	// Local is the account and device that sends.
	Local LocalContext
	// PeerUserID is the account of the peer. At least one target must
	// belong to it, and no target may belong to any other account.
	PeerUserID string
	// Targets is the set of authorized devices of the peer together with the
	// other authorized devices of the sending account. It must not be empty,
	// must not name the sending device itself and must not name a device id
	// twice.
	Targets []TargetDevice
	// Plaintext is the message body. It never leaves this process in clear
	// form.
	Plaintext []byte
	// NowMs is the sender clock in Unix milliseconds.
	NowMs int64
}

// SealedDevice is the ciphertext produced for exactly one target device.
type SealedDevice struct {
	// TargetDeviceID is the logical device identifier of the target.
	TargetDeviceID string
	// Ciphertext is opaque to every layer above the provider.
	Ciphertext []byte
	// Kind is the kind the Signal library actually returned for this device.
	// It is never guessed and never inferred from the ciphertext.
	Kind SignalMessageKind
	// KeyID is the bundle reference used for the handshake, empty when the
	// session already existed.
	KeyID string
}

// SealV2Result carries one entry per target device, in request order.
type SealV2Result struct {
	Devices []SealedDevice
}

// OpenV2Request asks a provider to decrypt one message of one remote device.
type OpenV2Request struct {
	// Kind must be KindSignal.
	Kind Kind
	// ConversationID scopes the conversation.
	ConversationID string
	// Local is this device.
	Local LocalContext
	// Sender is the device that sent the message.
	Sender SignalAddress
	// MessageKind is the explicit kind carried with the ciphertext. An
	// unknown or missing kind is rejected; it is never guessed and both kinds
	// are never tried.
	MessageKind SignalMessageKind
	// Ciphertext is opaque to every layer above the provider.
	Ciphertext []byte
}

// OpenV2Result carries the recovered plaintext. A failed Open returns an error
// and never a partial plaintext.
type OpenV2Result struct {
	Plaintext []byte
}

// Errors of the v2 surface. None of them ever carries key material, plaintext
// or ciphertext.
var (
	// ErrNoSessionMaterial means a required target device has neither a
	// usable session nor the material to establish one. The send must pause
	// and enter an explicit recovery state; it must never silently drop the
	// device and must never fall back to plaintext.
	ErrNoSessionMaterial = errors.New("seal: a required device has no session and no pre-key material")
	// ErrBundleIdentityMismatch means the pre-key bundle does not carry the
	// identity the caller already verified for that device, or carries
	// another libsignal device id.
	ErrBundleIdentityMismatch = errors.New("seal: the pre-key bundle does not match the verified identity of the device")
	// ErrDuplicateTarget means the same device was named twice. Silently
	// sealing it once would be a silent omission.
	ErrDuplicateTarget = errors.New("seal: the same target device was named twice")
	// ErrTargetAccountMismatch means a target device belongs neither to the
	// peer account of the request nor to the sending account.
	ErrTargetAccountMismatch = errors.New("seal: a target device belongs to another account")
	// ErrLocalDeviceMismatch means the request names another local device
	// than the one this provider holds.
	ErrLocalDeviceMismatch = errors.New("request does not name the local device of this provider")
	// ErrSelfTarget means the request names the sending device itself as a
	// target. A device never seals to itself: it already holds the plaintext
	// and a session with itself is not a delivery.
	ErrSelfTarget = errors.New("seal: the sending device must not be one of its own targets")
	// ErrNoPeerTarget means no target device belongs to the peer account, so
	// the peer could never read this message. Sealing it anyway would be a
	// silent omission of the peer.
	ErrNoPeerTarget = errors.New("seal: no target device belongs to the peer account")
)

// validateSealV2 checks a seal request without touching any key material.
func validateSealV2(req *SealV2Request) error {
	if req == nil {
		return errf("seal: %w", ErrUnknownKind)
	}
	if req.Kind != KindSignal {
		return errf("seal: %w: this provider implements %s", ErrProtocolMismatch, KindSignal)
	}
	if req.ConversationID == "" {
		return errf("seal: %w: the conversation id is empty", ErrSignalProtocol)
	}
	if req.MessageID == "" {
		return errf("seal: %w: the stable message id is empty", ErrSignalProtocol)
	}
	if err := req.Local.Address().Validate(); err != nil {
		return errf("seal: %w", err)
	}
	if req.PeerUserID == "" {
		return errf("seal: %w: the peer account is empty", ErrSignalProtocol)
	}
	if len(req.Targets) == 0 {
		return errf("seal: %w", ErrNoRecipient)
	}
	if req.NowMs < 0 {
		return errf("seal: %w: the timestamp must not be negative", ErrSignalProtocol)
	}
	local := req.Local.Address()
	peerTargets := 0
	seen := make(map[string]bool, len(req.Targets))
	for _, target := range req.Targets {
		if err := target.Address.Validate(); err != nil {
			return errf("seal: %w", err)
		}
		if target.Address == local {
			return errf("seal: %w", ErrSelfTarget)
		}
		// A target is either a device of the peer or another device of the
		// sending account, which keeps the account's own devices in step.
		// Every other account is refused.
		if target.Address.UserID != req.PeerUserID && target.Address.UserID != req.Local.UserID {
			return errf("seal: %w", ErrTargetAccountMismatch)
		}
		if target.Address.UserID == req.PeerUserID {
			peerTargets++
		}
		// The envelope names a target by device id alone, so two targets
		// that share a device id could not be told apart by the receiver.
		if seen[target.Address.DeviceID] {
			return errf("seal: %w", ErrDuplicateTarget)
		}
		seen[target.Address.DeviceID] = true
		if len(target.IdentityPublicKey) == 0 {
			return errf("seal: %w: a target device carries no verified identity", ErrSignalProtocol)
		}
	}
	if peerTargets == 0 {
		return errf("seal: %w", ErrNoPeerTarget)
	}
	return nil
}

// validateOpenV2 checks an open request without touching any key material.
func validateOpenV2(req *OpenV2Request) error {
	if req == nil {
		return errf("open: %w", ErrUnknownKind)
	}
	if req.Kind != KindSignal {
		return errf("open: %w: this provider implements %s", ErrProtocolMismatch, KindSignal)
	}
	if req.ConversationID == "" {
		return errf("open: %w: the conversation id is empty", ErrSignalProtocol)
	}
	if err := req.Local.Address().Validate(); err != nil {
		return errf("open: %w", err)
	}
	if err := req.Sender.Validate(); err != nil {
		return errf("open: %w", err)
	}
	if err := validateSignalMessageKind("open", req.MessageKind); err != nil {
		return err
	}
	if len(req.Ciphertext) == 0 {
		return errf("open: %w", ErrAuthenticationFailed)
	}
	return nil
}
