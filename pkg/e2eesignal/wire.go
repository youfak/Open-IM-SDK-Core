package e2eesignal

import (
	"fmt"

	"github.com/openimsdk/openim-sdk-core/v3/pkg/constant"
	"github.com/openimsdk/openim-sdk-core/v3/pkg/e2eepush"
	pbe2ee "github.com/openimsdk/protocol/e2ee"
	"github.com/openimsdk/protocol/sdkws"
)

// Binding between the encrypted envelope and the wire message that carries it.
//
// The envelope travels in the dedicated field of sdkws.MsgData. Two rules make
// that binding safe:
//
//   - a message that carries an envelope must never carry a plaintext body, so
//     attaching one clears the content field;
//   - it must never carry the text an application wrote for a push
//     notification either, so attaching one removes that text;
//   - the wire identity of the message must agree with the envelope, and a
//     message that already carries an envelope is never silently replaced.
//
// The server never decrypts the envelope and never rewrites it; carrying a
// well-formed envelope proves nothing about authenticity. Only the recipient's
// crypto layer can verify a message.

// AttachEnvelope binds an encrypted envelope to a wire message and removes the
// plaintext body.
//
// Signal carries single chats only, so a group message is refused. A refused
// message is left untouched: nothing is bound and the body stays as it was.
func AttachEnvelope(msg *sdkws.MsgData, env *pbe2ee.EncryptedEnvelope) error {
	if msg == nil {
		return fmt.Errorf("e2eesignal: %w: the message is missing", ErrEnvelopeRejected)
	}
	if env == nil {
		return fmt.Errorf("e2eesignal: %w: the envelope is missing", ErrEnvelopeRejected)
	}
	if err := checkWireEnvelope(env); err != nil {
		return err
	}
	if msg.SessionType != constant.SingleChatType || msg.GroupID != "" {
		return fmt.Errorf("e2eesignal: %w: signal carries single chats only", ErrEnvelopeRejected)
	}
	if msg.SendID != env.SenderUserID {
		return fmt.Errorf("e2eesignal: %w: the envelope sender is not the sending account", ErrEnvelopeRejected)
	}
	if msg.E2EeEnvelope != nil {
		return fmt.Errorf("e2eesignal: %w: the message already carries an envelope", ErrEnvelopeRejected)
	}
	msg.E2EeEnvelope = env
	// A message that carries an envelope must never carry a plaintext body.
	msg.Content = nil
	// It must never carry the text an application wrote for a push
	// notification either.
	msg.OfflinePushInfo = e2eepush.Sanitized(msg.OfflinePushInfo)
	return nil
}

// checkWireEnvelope refuses an envelope that must not reach the wire.
func checkWireEnvelope(env *pbe2ee.EncryptedEnvelope) error {
	if env.EnvelopeVersion != EnvelopeVersion {
		return fmt.Errorf("e2eesignal: %w: envelope version %d", ErrEnvelopeRejected, env.EnvelopeVersion)
	}
	if env.Protocol != pbe2ee.ProtocolKind_PROTOCOL_KIND_SIGNAL {
		return fmt.Errorf("e2eesignal: %w: protocol %v", ErrEnvelopeRejected, env.Protocol)
	}
	if env.CipherSuite == "" {
		return fmt.Errorf("e2eesignal: %w: the envelope names no cipher suite", ErrEnvelopeRejected)
	}
	if env.SenderUserID == "" || env.SenderDeviceID == "" {
		return fmt.Errorf("e2eesignal: %w: the envelope names no sender", ErrEnvelopeRejected)
	}
	if env.ConversationID == "" {
		return fmt.Errorf("e2eesignal: %w: the envelope names no conversation", ErrEnvelopeRejected)
	}
	if len(env.DeviceCiphertexts) == 0 {
		return fmt.Errorf("e2eesignal: %w: the envelope carries no device ciphertext", ErrEnvelopeRejected)
	}
	for _, dc := range env.DeviceCiphertexts {
		if dc == nil {
			return fmt.Errorf("e2eesignal: %w: the envelope carries an empty device entry", ErrEnvelopeRejected)
		}
		if dc.TargetDeviceID == "" {
			return fmt.Errorf("e2eesignal: %w: a device ciphertext names no device", ErrEnvelopeRejected)
		}
		if len(dc.Ciphertext) == 0 {
			return fmt.Errorf("e2eesignal: %w: a device ciphertext carries no bytes", ErrEnvelopeRejected)
		}
		if _, err := cryptoKind(dc.Kind); err != nil {
			return err
		}
	}
	return nil
}

// EnvelopeOf returns the envelope a wire message carries, or nil when it
// carries none. It is nil safe.
func EnvelopeOf(msg *sdkws.MsgData) *pbe2ee.EncryptedEnvelope {
	if msg == nil {
		return nil
	}
	return msg.GetE2EeEnvelope()
}

// HasEnvelope reports whether a wire message carries an encrypted envelope.
func HasEnvelope(msg *sdkws.MsgData) bool { return EnvelopeOf(msg) != nil }
