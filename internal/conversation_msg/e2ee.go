package conversation_msg

import (
	"context"
	"errors"
	"fmt"

	"github.com/openimsdk/openim-sdk-core/v3/pkg/constant"
	"github.com/openimsdk/openim-sdk-core/v3/pkg/db/model_struct"
	"github.com/openimsdk/openim-sdk-core/v3/pkg/e2eebody"
	"github.com/openimsdk/openim-sdk-core/v3/pkg/e2eemls"
	"github.com/openimsdk/openim-sdk-core/v3/pkg/e2eesignal"
	"github.com/openimsdk/openim-sdk-core/v3/sdk_struct"
	pbe2ee "github.com/openimsdk/protocol/e2ee"
	"github.com/openimsdk/protocol/sdkws"
	"github.com/openimsdk/tools/log"
)

// End-to-end encryption of the message path.
//
// This file is the only place where the conversation layer meets the Signal
// engine. It owns no cryptography and takes no trust decision: the engine of
// package e2eesignal verifies every signature and performs every key
// agreement, ratchet step and encryption.
//
// # Rules
//
//   - The engine is a controlled injection point. Without an engine and
//     without a requirement the message path behaves exactly as before.
//   - Once end-to-end encryption is active, a message that cannot be
//     encrypted is refused and never sent in plaintext. A message that
//     arrives without an envelope is refused and never delivered.
//   - Signal covers single chats and MLS covers group chats. A single chat
//     that carries an MLS envelope and a group that carries a Signal envelope
//     are both refused before any key material is touched.
//   - A group message is refused while no MLS engine is installed, instead of
//     being sent or delivered in plaintext.
//   - A refusal happens before any key material is touched: an envelope whose
//     sender or conversation disagrees with the wire message is refused
//     without asking the engine to decrypt.
//   - The receive paths never write a message body or a ciphertext to a log.
//     The log views of this file carry identifiers only, for every message,
//     so that a decrypted body can never reach a log.
var (
	// ErrE2EENotReady means encryption is active but no engine is installed.
	ErrE2EENotReady = errors.New("conversation_msg: end-to-end encryption is active but no engine is installed")
	// ErrE2EEPlaintextRefused means a message without an envelope arrived
	// while encryption is active. It is never delivered in plaintext.
	ErrE2EEPlaintextRefused = errors.New("conversation_msg: a plaintext message is refused")
	// ErrE2EERejected means the message itself may not be encrypted, sent or
	// delivered.
	ErrE2EERejected = errors.New("conversation_msg: the message is refused by end-to-end encryption")
)

// SignalEngine is what the conversation layer needs from the Signal engine.
//
// *e2eesignal.Engine satisfies it.
type SignalEngine interface {
	Encrypt(ctx context.Context, msg e2eesignal.Message) (*pbe2ee.EncryptedEnvelope, error)
	Decrypt(ctx context.Context, env *pbe2ee.EncryptedEnvelope) (*e2eesignal.Opened, error)
}

// MLSEngine is what the conversation layer needs from the MLS engine.
//
// *e2eemls.Engine satisfies it.
type MLSEngine interface {
	Encrypt(ctx context.Context, msg e2eemls.Message) (*pbe2ee.EncryptedEnvelope, error)
	Decrypt(ctx context.Context, env *pbe2ee.EncryptedEnvelope) (*e2eemls.Opened, error)
	ApplyControl(ctx context.Context, env *pbe2ee.EncryptedEnvelope) (e2eemls.ControlOutcome, error)
	ControlEnvelope(ctx context.Context, conversationID string, kind pbe2ee.MLSMessageKind, message []byte) (*pbe2ee.EncryptedEnvelope, error)
}

// E2EEPolicy is the injection point of the message path.
//
// The zero value keeps the legacy plaintext behaviour. An installed engine
// makes encryption mandatory for every single chat; an installed MLS engine
// makes it mandatory for every group chat; Required makes it mandatory even
// when no engine is installed, so that a misconfigured assembly refuses to
// send instead of sending plaintext.
type E2EEPolicy struct {
	Engine    SignalEngine
	MLSEngine MLSEngine
	Required  bool
}

func (p E2EEPolicy) active() bool { return p.Engine != nil || p.MLSEngine != nil || p.Required }

// SetE2EEPolicy installs the encryption policy of this conversation layer.
func (c *Conversation) SetE2EEPolicy(p E2EEPolicy) {
	c.e2eeMu.Lock()
	c.e2eePolicy = p
	c.e2eeMu.Unlock()
}

// E2EEPolicy returns the installed policy.
func (c *Conversation) E2EEPolicy() E2EEPolicy {
	c.e2eeMu.RLock()
	defer c.e2eeMu.RUnlock()
	return c.e2eePolicy
}

// sealOutbound encrypts one outgoing wire message before it leaves the
// process.
//
// It returns nil only when the message may be sent as it is: either
// encryption is not active, or the message was encrypted and its envelope was
// bound to it. Every other outcome returns an error and the caller must not
// send the message.
func (c *Conversation) sealOutbound(ctx context.Context, ws *sdkws.MsgData, conversationID string) error {
	if ws == nil {
		return fmt.Errorf("%w: the message is missing", ErrE2EERejected)
	}
	p := c.E2EEPolicy()
	if !p.active() {
		return nil
	}
	if ws.GetE2EeEnvelope() != nil {
		// Only this method may put an envelope on a message; one that is
		// already there was not built here and is never sent.
		return fmt.Errorf("%w: the message already carries an envelope", ErrE2EERejected)
	}
	isSingle := ws.SessionType == constant.SingleChatType && ws.GroupID == ""
	isGroup := ws.SessionType != constant.SingleChatType && ws.GroupID != ""
	if !isSingle && !isGroup {
		return fmt.Errorf("%w: the message is neither a single chat nor a group message", ErrE2EERejected)
	}
	if conversationID == "" || ws.ClientMsgID == "" || ws.SendID == "" {
		return fmt.Errorf("%w: the conversation, the message and the sender are required", ErrE2EERejected)
	}
	if len(ws.Content) == 0 {
		return fmt.Errorf("%w: the message carries no body", ErrE2EERejected)
	}

	// The attachment secrets of this message, when the caller registered any,
	// travel inside the encrypted body. They never reach the wire message.
	plaintext := ws.Content
	attachments, hasAttachments := c.outboundAttachments.peek(ws.ClientMsgID)
	// The server-visible references of the message are built from the same
	// descriptions that travel inside the body, so the two can never disagree.
	descriptors, err := outboundDescriptors(attachments)
	if err != nil {
		return fmt.Errorf("%w: message %q carries an attachment this build cannot reference: %w",
			ErrE2EERejected, ws.ClientMsgID, err)
	}
	if !hasAttachments && len(ws.GetAttachments()) > 0 {
		// A reference without a description would bind an object whose key
		// no recipient could ever receive.
		return fmt.Errorf("%w: message %q carries attachment references this device cannot describe",
			ErrE2EERejected, ws.ClientMsgID)
	}
	if hasAttachments {
		body, err := e2eebody.Encode(ws.Content, attachments)
		if err != nil {
			return fmt.Errorf("%w: the attachment secrets of message %q were not encoded: %w",
				ErrE2EERejected, ws.ClientMsgID, err)
		}
		plaintext = body
	}

	if isGroup {
		// A change of the members of this group that was not delivered yet
		// blocks the send: a member that never received the Commit refuses
		// every message of the new epoch, and a device that was removed must
		// stop receiving group messages.
		if c.GroupSendBlocked(conversationID) {
			return fmt.Errorf("%w: a change of the members of this group was not delivered", ErrGroupSendBlocked)
		}
		// A group message is MLS. Without an MLS engine it is refused instead
		// of being sent in the clear.
		if p.MLSEngine == nil {
			return fmt.Errorf("%w: mls carries group chats and no mls engine is installed", ErrE2EERejected)
		}
		env, err := p.MLSEngine.Encrypt(ctx, e2eemls.Message{
			ConversationID: conversationID,
			MessageID:      ws.ClientMsgID,
			Plaintext:      plaintext,
		})
		if err != nil {
			return fmt.Errorf("conversation_msg: the group message was not encrypted: %w", err)
		}
		if hasAttachments {
			if err := c.persistAttachmentSecrets(ctx, conversationID, ws.ClientMsgID, attachments, AttachmentBinding{SenderUserID: env.SenderUserID, SenderDeviceID: env.SenderDeviceID}); err != nil {
				return fmt.Errorf("%w: message %q carries attachment secrets this device could not keep: %w",
					ErrE2EERejected, ws.ClientMsgID, err)
			}
		}
		if err := e2eemls.AttachEnvelope(ws, env); err != nil {
			return fmt.Errorf("conversation_msg: the envelope was not bound: %w", err)
		}
		if hasAttachments {
			ws.Attachments = descriptors
			c.outboundAttachments.drop(ws.ClientMsgID)
		}
		return nil
	}

	if p.Engine == nil {
		return ErrE2EENotReady
	}
	if ws.RecvID == "" {
		return fmt.Errorf("%w: the receiver is required", ErrE2EERejected)
	}

	env, err := p.Engine.Encrypt(ctx, e2eesignal.Message{
		ConversationID: conversationID,
		MessageID:      ws.ClientMsgID,
		PeerUserID:     ws.RecvID,
		Plaintext:      plaintext,
	})
	if err != nil {
		return fmt.Errorf("conversation_msg: the message was not encrypted: %w", err)
	}
	if hasAttachments {
		if err := c.persistAttachmentSecrets(ctx, conversationID, ws.ClientMsgID, attachments, AttachmentBinding{SenderUserID: env.SenderUserID, SenderDeviceID: env.SenderDeviceID}); err != nil {
			return fmt.Errorf("%w: message %q carries attachment secrets this device could not keep: %w",
				ErrE2EERejected, ws.ClientMsgID, err)
		}
	}
	if err := e2eesignal.AttachEnvelope(ws, env); err != nil {
		return fmt.Errorf("conversation_msg: the envelope was not bound: %w", err)
	}
	if hasAttachments {
		ws.Attachments = descriptors
		c.outboundAttachments.drop(ws.ClientMsgID)
	}
	return nil
}

// inbound is the outcome of preparing one incoming wire message.
type inbound struct {
	// Skip means the message must not be delivered, stored or announced.
	Skip bool
	// Decrypted means the message arrived encrypted and was opened here.
	Decrypted bool
	// Control means the message was an MLS control message. It is never
	// delivered, stored or announced as a chat message.
	Control bool
	// Applied means the control message changed the group of this device.
	Applied bool
	// Attachments holds the attachment secrets that travelled inside the
	// encrypted body. They are never part of the wire message.
	Attachments []e2eebody.Attachment
	// Recoverable means this device may still open the message later: the
	// refusal waits for an engine or for state this device does not hold yet,
	// so the sync cursor must not walk over the message.
	Recoverable bool
	// Err is the reason of a refusal. It carries no body and no ciphertext.
	Err error
}

// openInbound decrypts one incoming wire message in place.
//
// A message that arrived encrypted is only delivered when the engine opened
// it. A message for another device of this account is skipped without being
// treated as a failure. Everything else is refused: an envelope is never
// delivered as an empty message and a plaintext message is never delivered
// while encryption is active.
func (c *Conversation) openInbound(ctx context.Context, conversationID string, v *sdkws.MsgData) inbound {
	if v == nil {
		return inbound{Skip: true, Err: fmt.Errorf("%w: the message is missing", ErrE2EERejected)}
	}
	p := c.E2EEPolicy()
	env := v.GetE2EeEnvelope()
	if env == nil {
		if p.active() {
			return inbound{Skip: true, Err: fmt.Errorf("%w: message %q arrived without an envelope",
				ErrE2EEPlaintextRefused, v.ClientMsgID)}
		}
		return inbound{}
	}
	isSingle := v.SessionType == constant.SingleChatType && v.GroupID == ""
	isGroup := v.SessionType != constant.SingleChatType && v.GroupID != ""
	if !isSingle && !isGroup {
		return inbound{Skip: true, Err: fmt.Errorf("%w: the message is neither a single chat nor a group message", ErrE2EERejected)}
	}
	// Every refusal below happens before an engine is asked to decrypt.
	if env.SenderUserID != v.SendID {
		return inbound{Skip: true, Err: fmt.Errorf("%w: the envelope sender is not the sending account", ErrE2EERejected)}
	}
	if conversationID == "" || env.ConversationID != conversationID {
		return inbound{Skip: true, Err: fmt.Errorf("%w: the envelope names another conversation", ErrE2EERejected)}
	}

	if isGroup {
		if env.Protocol != pbe2ee.ProtocolKind_PROTOCOL_KIND_MLS {
			return inbound{Skip: true, Err: fmt.Errorf("%w: a group message must carry an mls envelope", ErrE2EERejected)}
		}
		if p.MLSEngine == nil {
			return inbound{Skip: true, Recoverable: true, Err: ErrE2EENotReady}
		}
		// A control message changes the group of this device. It is never
		// delivered, stored or announced as a chat message.
		if mls := env.GetMls(); mls != nil && e2eemls.ControlKind(mls.GetKind()) {
			return applyControl(ctx, p.MLSEngine, conversationID, v, env)
		}
		opened, err := p.MLSEngine.Decrypt(ctx, env)
		if err != nil {
			return inbound{Skip: true, Err: fmt.Errorf("conversation_msg: message %q was not opened: %w", v.ClientMsgID, err)}
		}
		if len(opened.Plaintext) == 0 {
			return inbound{Skip: true, Err: fmt.Errorf("%w: the opened message carries no body", ErrE2EERejected)}
		}
		content, attachments, err := openBody(opened.Plaintext)
		if err != nil {
			return inbound{Skip: true, Err: fmt.Errorf("%w: message %q carries a body this build cannot read: %w",
				ErrE2EERejected, v.ClientMsgID, err)}
		}
		// The server-visible references must describe exactly the attachments
		// of the authenticated body, in the same order.
		if err := verifyDescriptors(v.GetAttachments(), attachments); err != nil {
			return inbound{Skip: true, Err: fmt.Errorf("%w: message %q: %w", ErrE2EERejected, v.ClientMsgID, err)}
		}
		// The secrets are kept before the message is delivered: a message
		// whose attachment this device can never open again is refused.
		if err := c.persistAttachmentSecrets(ctx, conversationID, v.ClientMsgID, attachments, AttachmentBinding{SenderUserID: env.SenderUserID, SenderDeviceID: env.SenderDeviceID}); err != nil {
			return inbound{Skip: true, Err: fmt.Errorf("%w: message %q carries attachment secrets this device could not keep: %w",
				ErrE2EERejected, v.ClientMsgID, err)}
		}
		v.Content = content
		v.E2EeEnvelope = nil
		return inbound{Decrypted: true, Attachments: attachments}
	}

	if env.Protocol != pbe2ee.ProtocolKind_PROTOCOL_KIND_SIGNAL {
		return inbound{Skip: true, Err: fmt.Errorf("%w: a single chat must carry a signal envelope", ErrE2EERejected)}
	}
	if p.Engine == nil {
		return inbound{Skip: true, Recoverable: true, Err: ErrE2EENotReady}
	}

	opened, err := p.Engine.Decrypt(ctx, env)
	if err != nil {
		if errors.Is(err, e2eesignal.ErrNotAddressedToThisDevice) {
			// The envelope is addressed to other devices of this account.
			return inbound{Skip: true}
		}
		return inbound{Skip: true, Err: fmt.Errorf("conversation_msg: message %q was not opened: %w", v.ClientMsgID, err)}
	}
	if len(opened.Plaintext) == 0 {
		return inbound{Skip: true, Err: fmt.Errorf("%w: the opened message carries no body", ErrE2EERejected)}
	}

	content, attachments, err := openBody(opened.Plaintext)
	if err != nil {
		return inbound{Skip: true, Err: fmt.Errorf("%w: message %q carries a body this build cannot read: %w",
			ErrE2EERejected, v.ClientMsgID, err)}
	}
	// The server-visible references must describe exactly the attachments of
	// the authenticated body, in the same order.
	if err := verifyDescriptors(v.GetAttachments(), attachments); err != nil {
		return inbound{Skip: true, Err: fmt.Errorf("%w: message %q: %w", ErrE2EERejected, v.ClientMsgID, err)}
	}
	// The secrets are kept before the message is delivered: a message whose
	// attachment this device can never open again is refused.
	if err := c.persistAttachmentSecrets(ctx, conversationID, v.ClientMsgID, attachments, AttachmentBinding{SenderUserID: env.SenderUserID, SenderDeviceID: env.SenderDeviceID}); err != nil {
		return inbound{Skip: true, Err: fmt.Errorf("%w: message %q carries attachment secrets this device could not keep: %w",
			ErrE2EERejected, v.ClientMsgID, err)}
	}
	v.Content = content
	v.E2EeEnvelope = nil
	return inbound{Decrypted: true, Attachments: attachments}
}

// applyControl applies one MLS control message to the group of this device.
//
// A control message that carries a body is refused before the group is
// touched: a control message never carries chat content.
func applyControl(ctx context.Context, engine MLSEngine, conversationID string, v *sdkws.MsgData, env *pbe2ee.EncryptedEnvelope) inbound {
	if len(v.Content) != 0 {
		return inbound{Skip: true, Control: true, Err: fmt.Errorf(
			"%w: the control message %q carries a body", ErrE2EERejected, v.ClientMsgID)}
	}
	if mls := env.GetMls(); mls == nil || len(mls.GetMessage()) == 0 {
		return inbound{Skip: true, Control: true, Err: fmt.Errorf(
			"%w: the control message %q carries no mls message", ErrE2EERejected, v.ClientMsgID)}
	}
	if _, err := engine.ApplyControl(ctx, env); err != nil {
		if errors.Is(err, e2eemls.ErrControlNotForThisDevice) {
			return inbound{Skip: true, Control: true}
		}
		return inbound{Skip: true, Control: true, Err: fmt.Errorf(
			"conversation_msg: the control message %q was not applied: %w", v.ClientMsgID, err)}
	}
	return inbound{Skip: true, Control: true, Applied: true}
}

// logInboundSkip records why an incoming message was not delivered. It
// never carries a body and never carries a ciphertext.
func logInboundSkip(ctx context.Context, conversationID string, v *sdkws.MsgData, in inbound) {
	if in.Err != nil {
		log.ZError(ctx, "an incoming message was refused", in.Err,
			"conversationID", conversationID, "msg", logWireMessage(v))
		return
	}
	if in.Control {
		if in.Applied {
			log.ZDebug(ctx, "an mls control message was applied",
				"conversationID", conversationID, "msg", logWireMessage(v))
			return
		}
		log.ZDebug(ctx, "an mls control message is not addressed to this device",
			"conversationID", conversationID, "msg", logWireMessage(v))
		return
	}
	log.ZDebug(ctx, "an incoming message is addressed to another device",
		"conversationID", conversationID, "msg", logWireMessage(v))
}

// wireLogView is what a log may carry about a wire message: identifiers only,
// never the body and never the ciphertext.
type wireLogView struct {
	ClientMsgID string
	ServerMsgID string
	SendID      string
	RecvID      string
	SessionType int32
	ContentType int32
	Seq         int64
}

// logWireMessage returns the value a log may carry for one wire message.
func logWireMessage(v *sdkws.MsgData) any {
	if v == nil {
		return nil
	}
	return wireLogView{
		ClientMsgID: v.ClientMsgID,
		ServerMsgID: v.ServerMsgID,
		SendID:      v.SendID,
		RecvID:      v.RecvID,
		SessionType: v.SessionType,
		ContentType: v.ContentType,
		Seq:         v.Seq,
	}
}

// logWireMessages returns the value a log may carry for a list of wire
// messages.
func logWireMessages(msgs []*sdkws.MsgData) any {
	views := make([]wireLogView, 0, len(msgs))
	for _, v := range msgs {
		if v == nil {
			continue
		}
		views = append(views, wireLogView{
			ClientMsgID: v.ClientMsgID,
			ServerMsgID: v.ServerMsgID,
			SendID:      v.SendID,
			RecvID:      v.RecvID,
			SessionType: v.SessionType,
			ContentType: v.ContentType,
			Seq:         v.Seq,
		})
	}
	return views
}

// structLogView is what a log may carry about a message structure:
// identifiers only, never the body.
type structLogView struct {
	ClientMsgID string
	ServerMsgID string
	SendID      string
	RecvID      string
	SessionType int32
	ContentType int32
	Seq         int64
}

// logMessageStruct returns the value a log may carry for one message
// structure.
func logMessageStruct(m *sdk_struct.MsgStruct) any {
	if m == nil {
		return nil
	}
	return structLogView{
		ClientMsgID: m.ClientMsgID,
		ServerMsgID: m.ServerMsgID,
		SendID:      m.SendID,
		RecvID:      m.RecvID,
		SessionType: m.SessionType,
		ContentType: m.ContentType,
		Seq:         m.Seq,
	}
}

// chatLogView is what a log may carry about a stored message: identifiers
// only, never the stored body.
type chatLogView struct {
	ClientMsgID string
	ServerMsgID string
	SendID      string
	RecvID      string
	SessionType int32
	ContentType int32
	Seq         int64
	Status      int32
}

// logChatLog returns the value a log may carry for one stored message.
func logChatLog(m *model_struct.LocalChatLog) any {
	if m == nil {
		return nil
	}
	return chatLogView{
		ClientMsgID: m.ClientMsgID,
		ServerMsgID: m.ServerMsgID,
		SendID:      m.SendID,
		RecvID:      m.RecvID,
		SessionType: m.SessionType,
		ContentType: m.ContentType,
		Seq:         m.Seq,
		Status:      m.Status,
	}
}

// logChatLogs returns the value a log may carry for a list of stored
// messages.
func logChatLogs(list []*model_struct.LocalChatLog) any {
	views := make([]chatLogView, 0, len(list))
	for _, m := range list {
		if m == nil {
			continue
		}
		views = append(views, chatLogView{
			ClientMsgID: m.ClientMsgID,
			ServerMsgID: m.ServerMsgID,
			SendID:      m.SendID,
			RecvID:      m.RecvID,
			SessionType: m.SessionType,
			ContentType: m.ContentType,
			Seq:         m.Seq,
			Status:      m.Status,
		})
	}
	return views
}
