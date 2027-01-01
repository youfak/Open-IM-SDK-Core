// Copyright © 2023 OpenIM SDK. All rights reserved.
// Licensed under the GNU Affero General Public License, version 3.

package open_im_sdk

import (
	"context"

	"github.com/openimsdk/openim-sdk-core/v3/pkg/ccontext"
	"github.com/openimsdk/openim-sdk-core/v3/pkg/sdkerrs"
)

// Changing the members of a group.
//
// A change of the members of a group produces a Commit every remaining member
// must apply and, when a device joins, a Welcome that device joins from. This
// package performs the change and delivers what it produced; the send of the
// group stays blocked until the server accepted every control message of the
// change, so no message of the new epoch leaves this device before the other
// members can open it.
//
// This package does not decide who may be added or removed: that decision
// belongs to the caller and to the group of the server.
//
// # Rules
//
//   - An incomplete request and a missing operation identifier are refused
//     before the engine is consulted.
//   - A session without an installed group engine changes nothing.
//   - A refused request never blocks the send of the group.
//   - A change that was performed and not delivered leaves the group blocked,
//     because this device holds a group the other members do not have.

// AddMLSGroupMember adds one device to the group of a conversation and
// delivers the Commit and the Welcome.
func AddMLSGroupMember(operationID, conversationID, groupID, userID, deviceID, commitMsgID, welcomeMsgID string) error {
	if IMUserContext == nil {
		return sdkerrs.ErrSDKNotInit.WrapMsg("AddMLSGroupMember")
	}
	if operationID == "" {
		return sdkerrs.ErrArgs.WrapMsg("AddMLSGroupMember operationID is empty")
	}
	return IMUserContext.AddMLSGroupMember(
		ccontext.WithOperationID(context.Background(), operationID),
		conversationID, groupID, userID, deviceID, commitMsgID, welcomeMsgID)
}

// AddMLSGroupMember adds one device to the group of a conversation and
// delivers the Commit and the Welcome.
func (u *UserContext) AddMLSGroupMember(ctx context.Context, conversationID, groupID, userID, deviceID, commitMsgID, welcomeMsgID string) error {
	if conversationID == "" || groupID == "" || userID == "" || deviceID == "" || commitMsgID == "" || welcomeMsgID == "" {
		return sdkerrs.ErrArgs.WrapMsg("AddMLSGroupMember needs a conversation, a group, a device and both message ids")
	}
	reqCtx, err := u.deviceRequestContext(ctx, "AddMLSGroupMember")
	if err != nil {
		return err
	}
	if u.mlsEngineOrNil() == nil {
		return errNoMLSEngine
	}
	if u.conversation == nil {
		return sdkerrs.ErrSDKNotInit.WrapMsg("AddMLSGroupMember")
	}
	return u.conversation.AddGroupMember(reqCtx, conversationID, groupID, userID, deviceID, commitMsgID, welcomeMsgID)
}

// RemoveMLSGroupMember removes one device from the group of a conversation and
// delivers the Commit.
func RemoveMLSGroupMember(operationID, conversationID, groupID, userID, deviceID, clientMsgID string) error {
	if IMUserContext == nil {
		return sdkerrs.ErrSDKNotInit.WrapMsg("RemoveMLSGroupMember")
	}
	if operationID == "" {
		return sdkerrs.ErrArgs.WrapMsg("RemoveMLSGroupMember operationID is empty")
	}
	return IMUserContext.RemoveMLSGroupMember(
		ccontext.WithOperationID(context.Background(), operationID),
		conversationID, groupID, userID, deviceID, clientMsgID)
}

// RemoveMLSGroupMember removes one device from the group of a conversation and
// delivers the Commit.
func (u *UserContext) RemoveMLSGroupMember(ctx context.Context, conversationID, groupID, userID, deviceID, clientMsgID string) error {
	if conversationID == "" || groupID == "" || userID == "" || deviceID == "" || clientMsgID == "" {
		return sdkerrs.ErrArgs.WrapMsg("RemoveMLSGroupMember needs a conversation, a group, a device and a message id")
	}
	reqCtx, err := u.deviceRequestContext(ctx, "RemoveMLSGroupMember")
	if err != nil {
		return err
	}
	if u.mlsEngineOrNil() == nil {
		return errNoMLSEngine
	}
	if u.conversation == nil {
		return sdkerrs.ErrSDKNotInit.WrapMsg("RemoveMLSGroupMember")
	}
	return u.conversation.RemoveGroupMember(reqCtx, conversationID, groupID, userID, deviceID, clientMsgID)
}
