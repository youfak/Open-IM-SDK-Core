package conversation_msg

import (
	"context"
	"fmt"

	"github.com/openimsdk/openim-sdk-core/v3/pkg/constant"
	"github.com/openimsdk/openim-sdk-core/v3/pkg/e2eemls"
	pbe2ee "github.com/openimsdk/protocol/e2ee"
	"github.com/openimsdk/protocol/msg"
	"github.com/openimsdk/protocol/sdkws"
)

// Sending a control message of a group.
//
// A control message is not chat: it changes who holds the group secrets. It
// therefore never carries a body, never raises an unread count, never
// produces a push and never updates a conversation. It is not stored locally
// either: a control message that arrives again is applied again by the group
// engine, which refuses what does not apply.
//
// # Rules
//
//   - A control message is built only by an installed group engine. A session
//     without one sends nothing.
//   - Only a Commit and a Welcome travel this way.
//   - The envelope is bound to the wire message by the package that owns the
//     binding, so a control message can never carry a plaintext body.

// mlsControlContentType is the content type a control message travels with: a
// notification type, so that no path treats it as chat. The kind of the
// envelope identifies the message; no protocol constant was added.
const mlsControlContentType = constant.GroupNotificationBegin

// buildMLSControlMessage builds the wire message of one control message of a
// group conversation.
func buildMLSControlMessage(ctx context.Context, engine MLSEngine, senderID, conversationID, groupID, clientMsgID string,
	kind pbe2ee.MLSMessageKind, message []byte) (*sdkws.MsgData, error) {
	if engine == nil {
		return nil, ErrE2EENotReady
	}
	if senderID == "" || conversationID == "" || groupID == "" || clientMsgID == "" || len(message) == 0 {
		return nil, fmt.Errorf("%w: the sender, the conversation, the group, the message id and the control message are required",
			ErrE2EERejected)
	}
	if !e2eemls.ControlKind(kind) {
		return nil, fmt.Errorf("%w: kind %v is not a control message", ErrE2EERejected, kind)
	}
	env, err := engine.ControlEnvelope(ctx, conversationID, kind, message)
	if err != nil {
		return nil, fmt.Errorf("conversation_msg: the control envelope was not built: %w", err)
	}
	ws := &sdkws.MsgData{
		ClientMsgID: clientMsgID,
		SendID:      senderID,
		GroupID:     groupID,
		SessionType: constant.ReadGroupChatType,
		ContentType: mlsControlContentType,
		Options: map[string]bool{
			constant.IsUnreadCount:              false,
			constant.IsOfflinePush:              false,
			constant.IsConversationUpdate:       false,
			constant.IsSenderConversationUpdate: false,
		},
	}
	if err := e2eemls.AttachControlEnvelope(ws, env); err != nil {
		return nil, fmt.Errorf("conversation_msg: the control envelope was not bound: %w", err)
	}
	return ws, nil
}

// SendMLSControlMessage sends one control message of a group conversation to
// the server.
//
// It stores nothing locally and it updates no conversation.
func (c *Conversation) SendMLSControlMessage(ctx context.Context, conversationID, groupID, clientMsgID string,
	kind pbe2ee.MLSMessageKind, message []byte) error {
	p := c.E2EEPolicy()
	if p.MLSEngine == nil {
		return ErrE2EENotReady
	}
	ws, err := buildMLSControlMessage(ctx, p.MLSEngine, c.loginUserID, conversationID, groupID, clientMsgID, kind, message)
	if err != nil {
		return err
	}
	return c.deliverControl(ctx, ws)
}

// deliverControl sends one control message to the server.
//
// The transport of a control message is a controlled injection point: an
// installed sender replaces the long connection, so that what leaves this
// process can be observed without a connection.
func (c *Conversation) deliverControl(ctx context.Context, ws *sdkws.MsgData) error {
	if err := refusePushTextWhenSealed(ws); err != nil {
		return err
	}
	c.controlSenderMu.RLock()
	sender := c.controlSender
	c.controlSenderMu.RUnlock()
	if sender != nil {
		return sender(ctx, ws)
	}
	if c.LongConnMgr == nil {
		return fmt.Errorf("conversation_msg: %w: no connection sends a control message", ErrE2EENotReady)
	}
	var resp msg.SendMsgResp
	return c.LongConnMgr.SendReqWaitResp(ctx, ws, constant.SendMsg, &resp)
}
