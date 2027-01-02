package e2eemls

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
// MLS carries group chats only, so a single chat message is refused. A refused
// message is left untouched: nothing is bound and the body stays as it was.
func AttachEnvelope(msg *sdkws.MsgData, env *pbe2ee.EncryptedEnvelope) error {
	if msg == nil {
		return fmt.Errorf("e2eemls: %w: the message is missing", ErrEnvelopeRejected)
	}
	if env == nil {
		return fmt.Errorf("e2eemls: %w: the envelope is missing", ErrEnvelopeRejected)
	}
	if err := checkWireEnvelope(env); err != nil {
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

// checkEnvelopeHeader refuses an envelope whose header may not reach the wire
// and returns the MLS message it carries.
func checkEnvelopeHeader(env *pbe2ee.EncryptedEnvelope) (*pbe2ee.MLSMessage, error) {
	if env == nil {
		return nil, fmt.Errorf("e2eemls: %w: the envelope is missing", ErrEnvelopeRejected)
	}
	if env.EnvelopeVersion != EnvelopeVersion {
		return nil, fmt.Errorf("e2eemls: %w: envelope version %d", ErrEnvelopeRejected, env.EnvelopeVersion)
	}
	if env.Protocol != pbe2ee.ProtocolKind_PROTOCOL_KIND_MLS {
		return nil, fmt.Errorf("e2eemls: %w: protocol %v", ErrEnvelopeRejected, env.Protocol)
	}
	if env.CipherSuite == "" {
		return nil, fmt.Errorf("e2eemls: %w: the envelope names no cipher suite", ErrEnvelopeRejected)
	}
	if env.SenderUserID == "" || env.SenderDeviceID == "" {
		return nil, fmt.Errorf("e2eemls: %w: the envelope names no sender", ErrEnvelopeRejected)
	}
	if env.ConversationID == "" {
		return nil, fmt.Errorf("e2eemls: %w: the envelope names no conversation", ErrEnvelopeRejected)
	}
	mls := env.Mls
	if mls == nil || len(mls.Message) == 0 {
		return nil, fmt.Errorf("e2eemls: %w: the envelope carries no MLS message", ErrEnvelopeRejected)
	}
	return mls, nil
}

// checkEnvelopeGroup refuses an envelope whose MLS message names another group
// than its conversation.
func checkEnvelopeGroup(env *pbe2ee.EncryptedEnvelope, mls *pbe2ee.MLSMessage) error {
	conversation, err := ConversationIDOf([]byte(mls.GroupID))
	if err != nil {
		return fmt.Errorf("e2eemls: %w: the envelope names no group of this package", ErrEnvelopeRejected)
	}
	if conversation != env.ConversationID {
		return fmt.Errorf("e2eemls: %w: the envelope group does not belong to its conversation", ErrEnvelopeRejected)
	}
	return nil
}

// checkWireEnvelope refuses an envelope that must not reach the wire.
func checkWireEnvelope(env *pbe2ee.EncryptedEnvelope) error {
	mls, err := checkEnvelopeHeader(env)
	if err != nil {
		return err
	}
	if mls.Kind != pbe2ee.MLSMessageKind_MLS_MESSAGE_KIND_APPLICATION {
		return fmt.Errorf("e2eemls: %w: only an application message travels on the message path", ErrEnvelopeRejected)
	}
	return checkEnvelopeGroup(env, mls)
}

// checkControlEnvelope refuses an envelope that does not carry a control
// message of this package and returns the MLS message it carries.
func checkControlEnvelope(env *pbe2ee.EncryptedEnvelope) (*pbe2ee.MLSMessage, error) {
	mls, err := checkEnvelopeHeader(env)
	if err != nil {
		return nil, err
	}
	if !ControlKind(mls.Kind) {
		return nil, fmt.Errorf("e2eemls: %w: the envelope does not carry a control message", ErrEnvelopeRejected)
	}
	if err := checkEnvelopeGroup(env, mls); err != nil {
		return nil, err
	}
	return mls, nil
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
