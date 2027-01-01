// Copyright © 2023 OpenIM SDK. All rights reserved.
// Licensed under the GNU Affero General Public License, version 3.

package open_im_sdk

import (
	"context"
	"fmt"

	"github.com/openimsdk/openim-sdk-core/v3/pkg/ccontext"
	"github.com/openimsdk/openim-sdk-core/v3/pkg/sdkerrs"
)

// Creating the group of a conversation.
//
// A group of a conversation comes into existence on the device that starts it,
// with that device as its only member. Every other device joins from a Welcome
// that an addition delivers, so nothing has to be delivered to create a group:
// the creation changes no member and produces no control message.
//
// # Rules
//
//   - An incomplete request and a missing operation identifier are refused
//     before the engine is consulted.
//   - A session without an installed group engine creates nothing.

// CreateMLSGroup creates the group of a conversation with this device as its
// only member.
func CreateMLSGroup(operationID, conversationID string) error {
	if IMUserContext == nil {
		return sdkerrs.ErrSDKNotInit.WrapMsg("CreateMLSGroup")
	}
	if operationID == "" {
		return sdkerrs.ErrArgs.WrapMsg("CreateMLSGroup operationID is empty")
	}
	return IMUserContext.CreateMLSGroup(
		ccontext.WithOperationID(context.Background(), operationID), conversationID)
}

// CreateMLSGroup creates the group of a conversation with this device as its
// only member.
//
// A conversation whose group already exists is refused by the crypto core:
// this call never replaces a group this device already holds.
func (u *UserContext) CreateMLSGroup(ctx context.Context, conversationID string) error {
	if conversationID == "" {
		return sdkerrs.ErrArgs.WrapMsg("CreateMLSGroup needs a conversation")
	}
	reqCtx, err := u.deviceRequestContext(ctx, "CreateMLSGroup")
	if err != nil {
		return err
	}
	engine := u.mlsEngineOrNil()
	if engine == nil {
		return errNoMLSEngine
	}
	if err := engine.CreateGroup(reqCtx, conversationID); err != nil {
		return fmt.Errorf("open_im_sdk: mls group creation: %w", err)
	}
	return nil
}
