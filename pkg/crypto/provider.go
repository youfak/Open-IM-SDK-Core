package crypto

import (
	"context"
	"errors"
	"fmt"
)

// Kind identifies which protocol must handle a conversation.
//
// It is decided by the conversation type and is never inferred from a message,
// a client version or a platform name.
type Kind uint8

const (
	// KindUnspecified is never a valid routing target.
	KindUnspecified Kind = iota
	// KindSignal handles single chats only.
	KindSignal
	// KindMLS handles group chats only.
	KindMLS
)

func (k Kind) String() string {
	switch k {
	case KindSignal:
		return "signal"
	case KindMLS:
		return "mls"
	default:
		return "unspecified"
	}
}

// Errors returned by this package.
//
// None of them ever carries key material, plaintext or ciphertext.
var (
	// ErrNotReady means the provider cannot serve the request yet, for example
	// because the library is missing, the ABI does not match or the session
	// state is not established.
	ErrNotReady = errors.New("crypto provider is not ready")
	// ErrUnimplemented means this build does not implement the operation.
	ErrUnimplemented = errors.New("operation is not implemented by this provider")
	// ErrProtocolMismatch means the request does not match the protocol that
	// owns the conversation.
	ErrProtocolMismatch = errors.New("protocol kind does not match the conversation")
	// ErrUnknownKind means the caller did not state which protocol to use.
	ErrUnknownKind = errors.New("protocol kind is unspecified")
	// ErrABIMismatch means the loaded library speaks a different ABI version
	// than this build was compiled against.
	ErrABIMismatch = errors.New("crypto library ABI mismatch")
	// ErrAuthenticationFailed means the ciphertext did not authenticate. It is
	// deliberately indistinguishable from a truncated ciphertext: reporting the
	// difference would tell an attacker how close a forgery attempt was.
	ErrAuthenticationFailed = errors.New("authentication failed")
	// ErrNoRecipient means a single-chat request carried no target device.
	ErrNoRecipient = errors.New("no recipient device")
	// ErrNullPointer means a required pointer argument was null at the FFI
	// boundary. It never indicates which pointer, so it leaks nothing.
	ErrNullPointer = errors.New("null pointer at the ffi boundary")
	// ErrBufferTooSmall means the caller supplied an output buffer that cannot
	// hold the result.
	ErrBufferTooSmall = errors.New("output buffer too small")
)

// SealRequest asks a provider to encrypt one message.
type SealRequest struct {
	// Kind is the protocol that owns the conversation. It must match the
	// provider, otherwise ErrProtocolMismatch is returned.
	Kind Kind
	// ConversationID scopes the session state.
	ConversationID string
	// SenderDeviceID is the device that sends the message.
	SenderDeviceID string
	// RecipientDeviceIDs lists the authorized devices of the peer. It is
	// required for Signal, where every device is an independent cryptographic
	// participant, and must be empty for MLS, where the group state decides.
	RecipientDeviceIDs []string
	// Plaintext is the message body. It never leaves this process in clear form.
	Plaintext []byte
	// AAD is the authenticated additional data. It is produced by the crypto
	// layer from a reviewed versioned encoding and must never be a protobuf
	// serialization.
	AAD []byte
}

// SealResult carries the ciphertext produced by a provider.
//
// It contains no plaintext by construction.
type SealResult struct {
	// Ciphertext is opaque to every layer above the provider.
	Ciphertext []byte
	// Epoch is the MLS epoch the ciphertext belongs to. Zero for Signal.
	Epoch uint64
}

// OpenRequest asks a provider to decrypt one message.
type OpenRequest struct {
	Kind           Kind
	ConversationID string
	// SenderDeviceID identifies the sending device.
	SenderDeviceID string
	// RecipientDeviceID is this device. It is required for Signal.
	RecipientDeviceID string
	// Ciphertext is opaque to every layer above the provider.
	Ciphertext []byte
	AAD        []byte
	// Epoch is the MLS epoch the ciphertext claims. Zero for Signal.
	Epoch uint64
}

// OpenResult carries the recovered plaintext.
//
// A failed Open returns an error and never a partial plaintext.
type OpenResult struct {
	Plaintext []byte
}

// Provider is one protocol implementation.
//
// A Provider never returns plaintext for a failed Open, never switches to
// another protocol and never reports success for an operation it did not
// perform.
type Provider interface {
	// Kind is the protocol this provider implements.
	Kind() Kind
	// Ready reports why the provider cannot serve requests yet, or nil when it
	// can. A caller must not proceed when it returns an error.
	Ready() error
	// Seal encrypts one message.
	Seal(ctx context.Context, req *SealRequest) (*SealResult, error)
	// Open decrypts one message.
	Open(ctx context.Context, req *OpenRequest) (*OpenResult, error)
	// Close releases the provider's resources.
	Close() error
}

// validateSeal checks a seal request without touching any key material.
func validateSeal(req *SealRequest) error {
	if req == nil {
		return fmt.Errorf("seal: %w", ErrUnknownKind)
	}
	switch req.Kind {
	case KindSignal:
		if len(req.RecipientDeviceIDs) == 0 {
			return fmt.Errorf("seal: %w", ErrNoRecipient)
		}
	case KindMLS:
		if len(req.RecipientDeviceIDs) != 0 {
			return fmt.Errorf("seal: %w: MLS decides recipients from the group state", ErrProtocolMismatch)
		}
	default:
		return fmt.Errorf("seal: %w", ErrUnknownKind)
	}
	if req.ConversationID == "" {
		return fmt.Errorf("seal: conversation id is empty")
	}
	if req.SenderDeviceID == "" {
		return fmt.Errorf("seal: sender device id is empty")
	}
	return nil
}

// validateOpen checks an open request without touching any key material.
func validateOpen(req *OpenRequest) error {
	if req == nil {
		return fmt.Errorf("open: %w", ErrUnknownKind)
	}
	switch req.Kind {
	case KindSignal:
		if req.RecipientDeviceID == "" {
			return fmt.Errorf("open: %w", ErrNoRecipient)
		}
	case KindMLS:
		if req.RecipientDeviceID != "" {
			return fmt.Errorf("open: %w: MLS decides recipients from the group state", ErrProtocolMismatch)
		}
	default:
		return fmt.Errorf("open: %w", ErrUnknownKind)
	}
	if req.ConversationID == "" {
		return fmt.Errorf("open: conversation id is empty")
	}
	if len(req.Ciphertext) == 0 {
		return fmt.Errorf("open: %w", ErrAuthenticationFailed)
	}
	return nil
}
