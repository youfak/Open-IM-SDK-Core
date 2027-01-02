// Copyright © 2023 OpenIM SDK. All rights reserved.
// Licensed under the GNU Affero General Public License, version 3.

package open_im_sdk

import (
	"context"
	cryptorand "crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"

	conv "github.com/openimsdk/openim-sdk-core/v3/internal/conversation_msg"
	"github.com/openimsdk/openim-sdk-core/v3/pkg/ccontext"
	"github.com/openimsdk/openim-sdk-core/v3/pkg/sdkerrs"
)

// Applying a plan of reconciliation.
//
// A plan names the devices that must leave the group of a conversation and
// the devices that must join it. Applying it performs one change at a time
// through the surface that records and delivers a change, so a group never
// holds two changes at once.
//
// # Rules
//
//   - A device that still holds the secrets of a group leaves it before
//     another device joins it.
//   - A group that holds a change this device still has to deliver is skipped
//     entirely: a second change would replace a record this device must still
//     deliver.
//   - A record of the undelivered changes that cannot be read is never read
//     as "nothing is undelivered".
//   - Every control message of a round carries an identifier of its own. A
//     round that cannot produce one stops instead of reusing an identifier.
//   - A change the engine refused changed nothing, so it is reported and the
//     round goes on: a plan may name a device whose account is still a member
//     of the group, and that must not stop the other changes.
//   - A change that was performed and could not be delivered stops the round:
//     the group stays blocked and nothing may replace that change.
//   - Nothing here exposes key material, a body or a ciphertext.

// mlsGroupChangeSurface is what applying a plan needs of the conversation
// layer. *conv.Conversation satisfies it.
type mlsGroupChangeSurface interface {
	AddGroupMember(ctx context.Context, conversationID, groupID, userID, deviceID, commitMsgID, welcomeMsgID string) error
	RemoveGroupMember(ctx context.Context, conversationID, groupID, userID, deviceID, clientMsgID string) error
	PendingGroupChanges(ctx context.Context) ([]conv.GroupChangeRecord, error)
}

var _ mlsGroupChangeSurface = (*conv.Conversation)(nil)

// MLSReconcileChange is what one round of reconciliation did to one device.
type MLSReconcileChange struct {
	// Member is the device the round attempted to add or to remove.
	Member MLSGroupMember
	// Err is why the change was refused, or nil when the server accepted
	// every control message of it.
	Err error
}

// MLSReconcileResult is what one round of reconciliation did to the group of
// one conversation.
type MLSReconcileResult struct {
	// ConversationID is the conversation the round belongs to.
	ConversationID string
	// Skipped reports that the round performed nothing because the group
	// holds a change this device still has to deliver.
	Skipped bool
	// Removed and Added list the changes the round attempted, in the order
	// it attempted them.
	Removed []MLSReconcileChange
	Added   []MLSReconcileChange
}

// mlsReconcileApplier performs the changes of a plan.
type mlsReconcileApplier struct {
	surface mlsGroupChangeSurface
	newID   func() (string, error)
}

// pending reports whether the group of a conversation holds a change this
// device still has to deliver.
func (a mlsReconcileApplier) pending(ctx context.Context, conversationID string) (bool, error) {
	records, err := a.surface.PendingGroupChanges(ctx)
	if err != nil {
		return false, fmt.Errorf("open_im_sdk: the undelivered changes of a group were not read: %w", err)
	}
	for _, record := range records {
		if record.ConversationID == conversationID {
			return true, nil
		}
	}
	return false, nil
}

// apply performs the changes of a plan, one at a time.
func (a mlsReconcileApplier) apply(ctx context.Context, conversationID, groupID string,
	plan MLSReconcilePlan) (MLSReconcileResult, error) {
	result := MLSReconcileResult{ConversationID: conversationID}
	if a.surface == nil || a.newID == nil {
		return result, errors.New("open_im_sdk: no surface applies a plan of reconciliation")
	}
	if conversationID == "" || groupID == "" {
		return result, sdkerrs.ErrArgs.WrapMsg("the conversation and the group are required")
	}
	if err := checkMLSReconcilePlan(plan); err != nil {
		return result, err
	}
	pending, err := a.pending(ctx, conversationID)
	if err != nil {
		return result, err
	}
	if pending {
		result.Skipped = true
		return result, nil
	}

	for _, member := range plan.Remove {
		clientMsgID, err := a.newID()
		if err != nil {
			return result, err
		}
		changeErr := a.surface.RemoveGroupMember(ctx, conversationID, groupID,
			member.UserID, member.DeviceID, clientMsgID)
		result.Removed = append(result.Removed, MLSReconcileChange{Member: member, Err: changeErr})
		if stop := mlsReconcileStop(changeErr); stop != nil {
			return result, stop
		}
	}
	for _, member := range plan.Add {
		commitMsgID, err := a.newID()
		if err != nil {
			return result, err
		}
		welcomeMsgID, err := a.newID()
		if err != nil {
			return result, err
		}
		changeErr := a.surface.AddGroupMember(ctx, conversationID, groupID,
			member.UserID, member.DeviceID, commitMsgID, welcomeMsgID)
		result.Added = append(result.Added, MLSReconcileChange{Member: member, Err: changeErr})
		if stop := mlsReconcileStop(changeErr); stop != nil {
			return result, stop
		}
	}
	return result, nil
}

// mlsReconcileStop returns the error that ends a round, or nil when the round
// may go on.
//
// The conversation layer reports a change it performed and could not deliver,
// and a change that is still pending, with an error of its own. Every other
// error means the group did not change, so the round reports it and goes on.
func mlsReconcileStop(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, conv.ErrGroupChangeNotDelivered):
		return fmt.Errorf("open_im_sdk: a change of the members of a group was not delivered: %w", err)
	case errors.Is(err, conv.ErrGroupChangePending):
		return fmt.Errorf("open_im_sdk: the group holds a change that was not delivered yet: %w", err)
	default:
		return nil
	}
}

// checkMLSReconcilePlan refuses a plan that names a device without an account
// or without a device, before the group is touched.
func checkMLSReconcilePlan(plan MLSReconcilePlan) error {
	for _, member := range plan.Remove {
		if member.UserID == "" || member.DeviceID == "" {
			return sdkerrs.ErrArgs.WrapMsg("a plan of reconciliation names a removal without an account or a device")
		}
	}
	for _, member := range plan.Add {
		if member.UserID == "" || member.DeviceID == "" {
			return sdkerrs.ErrArgs.WrapMsg("a plan of reconciliation names an addition without an account or a device")
		}
	}
	return nil
}

// mlsReconcileGroupID returns the group a conversation names, and refuses a
// conversation that names none.
func mlsReconcileGroupID(conversationID string) (string, error) {
	if conversationID == "" {
		return "", sdkerrs.ErrArgs.WrapMsg("the conversation is required")
	}
	return groupIDOfConversation(conversationID)
}

// newMLSControlMessageID returns an identifier no other control message of
// this device carries.
func newMLSControlMessageID() (string, error) {
	buf := make([]byte, 16)
	if _, err := cryptorand.Read(buf); err != nil {
		// Without a random identifier two control messages could collide, so
		// the round stops rather than sending one with a weak identifier.
		return "", fmt.Errorf("open_im_sdk: no identifier of a control message could be produced: %w", err)
	}
	return "e2ee-mls-control-" + hex.EncodeToString(buf), nil
}

// ApplyMLSReconcilePlan performs the changes a plan names in the group of a
// conversation.
func ApplyMLSReconcilePlan(operationID, conversationID string, plan MLSReconcilePlan) (MLSReconcileResult, error) {
	var result MLSReconcileResult
	if IMUserContext == nil {
		return result, sdkerrs.ErrSDKNotInit.WrapMsg("ApplyMLSReconcilePlan")
	}
	if operationID == "" {
		return result, sdkerrs.ErrArgs.WrapMsg("ApplyMLSReconcilePlan operationID is empty")
	}
	return IMUserContext.ApplyMLSReconcilePlan(
		ccontext.WithOperationID(context.Background(), operationID), conversationID, plan)
}

// ApplyMLSReconcilePlan performs the changes a plan names in the group of a
// conversation.
//
// The plan is what a caller decided; this surface does not decide who may be
// added or removed. A change the engine refused is reported in the result and
// does not fail the round; a change that was not delivered does.
func (u *UserContext) ApplyMLSReconcilePlan(ctx context.Context, conversationID string,
	plan MLSReconcilePlan) (MLSReconcileResult, error) {
	result := MLSReconcileResult{ConversationID: conversationID}
	groupID, err := mlsReconcileGroupID(conversationID)
	if err != nil {
		return result, err
	}
	if err := checkMLSReconcilePlan(plan); err != nil {
		return result, err
	}
	reqCtx, err := u.deviceRequestContext(ctx, "ApplyMLSReconcilePlan")
	if err != nil {
		return result, err
	}
	if u.mlsEngineOrNil() == nil {
		return result, errNoMLSEngine
	}
	if u.conversation == nil {
		return result, sdkerrs.ErrSDKNotInit.WrapMsg("ApplyMLSReconcilePlan")
	}
	applier := mlsReconcileApplier{surface: u.conversation, newID: newMLSControlMessageID}
	return applier.apply(reqCtx, conversationID, groupID, plan)
}

// ReconcileMLSGroupToServer brings the group of a conversation in line with
// the membership the server lists and delivers every change it needed.
func ReconcileMLSGroupToServer(operationID, conversationID string) (MLSReconcileResult, error) {
	var result MLSReconcileResult
	if IMUserContext == nil {
		return result, sdkerrs.ErrSDKNotInit.WrapMsg("ReconcileMLSGroupToServer")
	}
	if operationID == "" {
		return result, sdkerrs.ErrArgs.WrapMsg("ReconcileMLSGroupToServer operationID is empty")
	}
	return IMUserContext.ReconcileMLSGroupToServer(
		ccontext.WithOperationID(context.Background(), operationID), conversationID)
}

// ReconcileMLSGroupToServer brings the group of a conversation in line with
// the membership the server lists and delivers every change it needed.
//
// A group that holds a change this device still has to deliver is skipped
// before the directory is read at all, and a membership the server cannot
// report refuses the whole round: a plan built from a membership this device
// cannot read could remove a device that is still authorized.
func (u *UserContext) ReconcileMLSGroupToServer(ctx context.Context, conversationID string) (MLSReconcileResult, error) {
	result := MLSReconcileResult{ConversationID: conversationID}
	groupID, err := mlsReconcileGroupID(conversationID)
	if err != nil {
		return result, err
	}
	reqCtx, err := u.deviceRequestContext(ctx, "ReconcileMLSGroupToServer")
	if err != nil {
		return result, err
	}
	engine := u.mlsEngineOrNil()
	if engine == nil {
		return result, errNoMLSEngine
	}
	if u.conversation == nil {
		return result, sdkerrs.ErrSDKNotInit.WrapMsg("ReconcileMLSGroupToServer")
	}
	applier := mlsReconcileApplier{surface: u.conversation, newID: newMLSControlMessageID}
	pending, err := applier.pending(reqCtx, conversationID)
	if err != nil {
		return result, err
	}
	if pending {
		result.Skipped = true
		return result, nil
	}
	enginePlan, err := engine.ReconcileToServer(reqCtx, conversationID)
	if err != nil {
		return result, fmt.Errorf("open_im_sdk: mls reconcile: %w", err)
	}
	return applier.apply(reqCtx, conversationID, groupID, MLSReconcilePlan{
		Add:    mlsGroupMembers(enginePlan.Add),
		Remove: mlsGroupMembers(enginePlan.Remove),
	})
}
