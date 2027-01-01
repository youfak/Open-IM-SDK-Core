// Copyright © 2023 OpenIM SDK. All rights reserved.
// Licensed under the GNU Affero General Public License, version 3.

package open_im_sdk

import (
	"context"

	"github.com/openimsdk/openim-sdk-core/v3/pkg/ccontext"
	"github.com/openimsdk/openim-sdk-core/v3/pkg/sdkerrs"
	pbe2ee "github.com/openimsdk/protocol/e2ee"
)

// Sending the control messages of a group.
//
// A change of the members of a group produces a Commit every existing member
// must apply and, when a device joins, a Welcome that device joins from. This
// package sends them; it does not decide who may be added or removed, and it
// applies no plan: the caller performs the change with the group engine and
// sends what that change produced.
//
// # Rules
//
//   - An incomplete request and a missing operation identifier are refused
//     before the engine is consulted.
//   - A session without an installed group engine sends nothing.
//   - A control message is never stored as a chat message, never raises an
//     unread count and never carries a body.

// SendMLSCommit sends one Commit of a group conversation.
func SendMLSCommit(operationID, conversationID, groupID, clientMsgID string, commit []byte) error {
	if IMUserContext == nil {
		return sdkerrs.ErrSDKNotInit.WrapMsg("SendMLSCommit")
	}
	if operationID == "" {
		return sdkerrs.ErrArgs.WrapMsg("SendMLSCommit operationID is empty")
	}
	return IMUserContext.SendMLSCommit(
		ccontext.WithOperationID(context.Background(), operationID), conversationID, groupID, clientMsgID, commit)
}

// SendMLSCommit sends one Commit of a group conversation.
func (u *UserContext) SendMLSCommit(ctx context.Context, conversationID, groupID, clientMsgID string, commit []byte) error {
	return u.sendMLSControl(ctx, "SendMLSCommit", conversationID, groupID, clientMsgID,
		pbe2ee.MLSMessageKind_MLS_MESSAGE_KIND_COMMIT, commit)
}

// SendMLSWelcome sends one Welcome of a group conversation.
func SendMLSWelcome(operationID, conversationID, groupID, clientMsgID string, welcome []byte) error {
	if IMUserContext == nil {
		return sdkerrs.ErrSDKNotInit.WrapMsg("SendMLSWelcome")
	}
	if operationID == "" {
		return sdkerrs.ErrArgs.WrapMsg("SendMLSWelcome operationID is empty")
	}
	return IMUserContext.SendMLSWelcome(
		ccontext.WithOperationID(context.Background(), operationID), conversationID, groupID, clientMsgID, welcome)
}

// SendMLSWelcome sends one Welcome of a group conversation.
func (u *UserContext) SendMLSWelcome(ctx context.Context, conversationID, groupID, clientMsgID string, welcome []byte) error {
	return u.sendMLSControl(ctx, "SendMLSWelcome", conversationID, groupID, clientMsgID,
		pbe2ee.MLSMessageKind_MLS_MESSAGE_KIND_WELCOME, welcome)
}

// sendMLSControl sends one control message of a group conversation.
func (u *UserContext) sendMLSControl(ctx context.Context, name, conversationID, groupID, clientMsgID string,
	kind pbe2ee.MLSMessageKind, message []byte) error {
	if conversationID == "" || groupID == "" || clientMsgID == "" || len(message) == 0 {
		return sdkerrs.ErrArgs.WrapMsg(name + " needs a conversation, a group, a message id and a control message")
	}
	reqCtx, err := u.deviceRequestContext(ctx, name)
	if err != nil {
		return err
	}
	if u.mlsEngineOrNil() == nil {
		return errNoMLSEngine
	}
	if u.conversation == nil {
		return sdkerrs.ErrSDKNotInit.WrapMsg(name)
	}
	return u.conversation.SendMLSControlMessage(reqCtx, conversationID, groupID, clientMsgID, kind, message)
}