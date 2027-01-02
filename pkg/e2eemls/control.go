package e2eemls

import (
	"context"
	"errors"
	"fmt"

	"github.com/openimsdk/openim-sdk-core/v3/pkg/constant"
	"github.com/openimsdk/openim-sdk-core/v3/pkg/crypto"
	"github.com/openimsdk/openim-sdk-core/v3/pkg/e2eepush"
	pbe2ee "github.com/openimsdk/protocol/e2ee"
	"github.com/openimsdk/protocol/sdkws"
)

// Control messages of a group.
//
// A change of the members of a group produces a Commit every existing member
// must apply and, when a device joins, a Welcome that device joins from. Both
// travel in the envelope of a group message, next to the application messages
// of the same conversation, so a group stays consistent without a second
// transport.
//
// # Rules
//
//   - Only a Commit and a Welcome travel this way. An application message and
//     a proposal are refused.
//   - The sending device must still be published by its account, exactly as
//     for an application message: a device that may no longer act cannot
//     change a group.
//   - A control message carries no body. Attaching one clears the content of
//     the wire message, and an inbound control message that carries a body is
//     refused before the group is touched.
//   - A Commit applies to the group this device already holds. A device that
//     holds no group state refuses it.
//   - A Commit may only remove a device its own account revoked or a device
//     of an account the server no longer lists as a member of the group, and
//     it may only add a device its own account publishes while the server
//     lists that account as a member of the group. Both are established on a
//     copy of the group before the group this device serves is touched.
//   - A Welcome joins the device that holds no state for the group, and only
//     while the server lists the account of that device as a member of the
//     group. A device that already holds the group is not addressed by it.
//
// # Known limit of this slice
//
//   - The group a Welcome names is known only after the crypto core accepted
//     it, so a Welcome that names another group than its envelope is refused
//     after the join.
//   - A control message this device already applied is refused when it arrives
//     again: a Welcome for a device that holds the group is not addressed to
//     it, and the crypto core keeps no past epoch, so a Commit that no longer
//     applies is rejected.

var (
	// ErrControlNotForThisDevice means the control message is not addressed to
	// this device: a Welcome for a device that already holds the group. It is
	// not a failure and it changes nothing.
	ErrControlNotForThisDevice = errors.New("e2eemls: the control message is not addressed to this device")
)

// ControlOutcome is what applying one control message produced.
type ControlOutcome struct {
	// Kind is the kind of the control message that was applied.
	Kind pbe2ee.MLSMessageKind
	// Epoch is the epoch of the group after the control message.
	Epoch uint64
	// ConversationID is the conversation whose group changed.
	ConversationID string
}

// ControlKind reports whether kind is a control message this package carries
// on the message path.
func ControlKind(kind pbe2ee.MLSMessageKind) bool {
	switch kind {
	case pbe2ee.MLSMessageKind_MLS_MESSAGE_KIND_COMMIT,
		pbe2ee.MLSMessageKind_MLS_MESSAGE_KIND_WELCOME:
		return true
	default:
		return false
	}
}

// ControlEnvelope builds the envelope of one control message of a
// conversation.
//
// It returns an envelope only when this device is still published by its own
// account and holds the group of the conversation.
func (e *Engine) ControlEnvelope(ctx context.Context, conversationID string, kind pbe2ee.MLSMessageKind, message []byte) (*pbe2ee.EncryptedEnvelope, error) {
	if conversationID == "" || len(message) == 0 {
		return nil, fmt.Errorf("e2eemls: %w: the conversation and the control message are required", ErrEnvelopeRejected)
	}
	if !ControlKind(kind) {
		return nil, fmt.Errorf("e2eemls: %w: kind %v is not a control message of this package", ErrEnvelopeRejected, kind)
	}
	if _, err := e.entryFor(ctx, e.local.UserID, e.local.DeviceID); err != nil {
		return nil, fmt.Errorf("e2eemls: device %q of %q: %w (%v)",
			e.local.DeviceID, e.local.UserID, ErrLocalDeviceNotEligible, err)
	}
	groupID, err := GroupID(conversationID)
	if err != nil {
		return nil, err
	}
	epoch, err := e.device.Epoch(groupID)
	if err != nil {
		return nil, err
	}
	return &pbe2ee.EncryptedEnvelope{
		EnvelopeVersion: EnvelopeVersion,
		Protocol:        pbe2ee.ProtocolKind_PROTOCOL_KIND_MLS,
		CipherSuite:     e.cipherSuite,
		SenderUserID:    e.local.UserID,
		SenderDeviceID:  e.local.DeviceID,
		ConversationID:  conversationID,
		Mls: &pbe2ee.MLSMessage{
			Message: message,
			GroupID: string(groupID),
			Epoch:   int64(epoch),
			Kind:    kind,
		},
		SentAt: e.nowMs(),
	}, nil
}

// ApplyControl applies one control message to the group of this device.
//
// Every refusal below happens before the crypto core is asked to change
// anything, except the group a Welcome names, which is known only after the
// join.
func (e *Engine) ApplyControl(ctx context.Context, env *pbe2ee.EncryptedEnvelope) (ControlOutcome, error) {
	var out ControlOutcome
	mls, err := checkControlEnvelope(env)
	if err != nil {
		return out, err
	}
	if env.CipherSuite != e.cipherSuite {
		return out, fmt.Errorf("e2eemls: %w: cipher suite %q", ErrEnvelopeRejected, env.CipherSuite)
	}
	sender := crypto.SignalAddress{UserID: env.SenderUserID, DeviceID: env.SenderDeviceID}
	if err := sender.Validate(); err != nil {
		return out, fmt.Errorf("e2eemls: %w: %v", ErrEnvelopeRejected, err)
	}
	groupID, err := GroupID(env.ConversationID)
	if err != nil {
		return out, err
	}
	// The sending device must still be published by its account. An
	// eligibility that cannot be established refuses the control message.
	if _, err := e.entryFor(ctx, env.SenderUserID, env.SenderDeviceID); err != nil {
		return out, fmt.Errorf("e2eemls: device %q of %q: %w (%v)",
			env.SenderDeviceID, env.SenderUserID, ErrSenderNotEligible, err)
	}

	switch mls.Kind {
	case pbe2ee.MLSMessageKind_MLS_MESSAGE_KIND_COMMIT:
		if _, err := e.device.Epoch(groupID); err != nil {
			return out, fmt.Errorf("e2eemls: %w: this device holds no group to apply a commit to (%v)",
				ErrEnvelopeRejected, err)
		}
		// What the commit would change is read before it is applied: a
		// membership change this device may not accept must never reach the
		// group it serves.
		before, after, err := e.inspectCommit(groupID, mls.Message)
		if err != nil {
			return out, err
		}
		if err := e.authorizeControl(ctx, env.ConversationID, before, after); err != nil {
			return out, err
		}
		epoch, err := e.ProcessCommit(ctx, env.ConversationID, mls.Message)
		if err != nil {
			return out, err
		}
		return ControlOutcome{Kind: mls.Kind, Epoch: epoch, ConversationID: env.ConversationID}, nil

	case pbe2ee.MLSMessageKind_MLS_MESSAGE_KIND_WELCOME:
		switch _, err := e.device.Epoch(groupID); {
		case err == nil:
			// This device already holds the group, so the Welcome is addressed
			// to another device. Joining again would replace the group this
			// device holds.
			return out, ErrControlNotForThisDevice
		case !errors.Is(err, crypto.ErrMLSGroupNotFound):
			return out, fmt.Errorf("e2eemls: %w: the group state of this device cannot be read (%v)",
				ErrDeviceNotReady, err)
		}
		// Joining makes this device a member of the group, so it is held to
		// the same rule as an addition: the server must list the account of
		// this device as a member of the group.
		if err := e.requireGroupMember(ctx, e.local.UserID, e.membershipOf(env.ConversationID)); err != nil {
			return out, fmt.Errorf("e2eemls: device %q of %q may not join: %w", e.local.DeviceID, e.local.UserID, err)
		}
		conversation, err := e.JoinGroup(ctx, mls.Message)
		if err != nil {
			return out, err
		}
		if conversation != env.ConversationID {
			return out, fmt.Errorf("e2eemls: %w: the welcome names another group than its envelope",
				ErrEnvelopeRejected)
		}
		epoch, err := e.device.Epoch(groupID)
		if err != nil {
			return out, err
		}
		return ControlOutcome{Kind: mls.Kind, Epoch: epoch, ConversationID: conversation}, nil
	}
	return out, fmt.Errorf("e2eemls: %w: kind %v is not a control message of this package",
		ErrEnvelopeRejected, mls.Kind)
}

// AttachControlEnvelope binds the envelope of a control message to a wire
// message and removes the plaintext body.
//
// MLS carries group chats only, so a single chat message is refused. A refused
// message is left untouched: nothing is bound and the body stays as it was.
func AttachControlEnvelope(msg *sdkws.MsgData, env *pbe2ee.EncryptedEnvelope) error {
	if msg == nil {
		return fmt.Errorf("e2eemls: %w: the message is missing", ErrEnvelopeRejected)
	}
	if env == nil {
		return fmt.Errorf("e2eemls: %w: the envelope is missing", ErrEnvelopeRejected)
	}
	if _, err := checkControlEnvelope(env); err != nil {
		return err
	}
	if msg.SessionType == constant.SingleChatType || msg.GroupID == "" {
		return fmt.Errorf("e2eemls: %w: mls carries group chats only", ErrEnvelopeRejected)
	}
	if msg.SendID != env.SenderUserID {
		return fmt.Errorf("e2eemls: %w: the envelope sender is not the sending account", ErrEnvelopeRejected)
	}
	if msg.E2EeEnvelope != nil {
		return fmt.Errorf("e2eemls: %w: the message already carries an envelope", ErrEnvelopeRejected)
	}
	msg.E2EeEnvelope = env
	// A message that carries an envelope must never carry a plaintext body.
	msg.Content = nil
	// It must never carry the text an application wrote for a push
	// notification either.
	msg.OfflinePushInfo = e2eepush.Sanitized(msg.OfflinePushInfo)
	return nil
}
