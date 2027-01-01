// Copyright © 2023 OpenIM SDK. All rights reserved.
// Licensed under the GNU Affero General Public License, version 3.

package open_im_sdk

import (
	"context"
	"fmt"

	"github.com/openimsdk/openim-sdk-core/v3/pkg/ccontext"
	"github.com/openimsdk/openim-sdk-core/v3/pkg/e2eemls"
	"github.com/openimsdk/openim-sdk-core/v3/pkg/sdkerrs"
)

// The group membership surface of this package.
//
// It answers two questions about the group of a conversation, and it changes
// nothing:
//
//   - which devices are currently members of the group, and
//   - what must change in the group so that it holds exactly the eligible
//     devices of the accounts a caller names.
//
// A plan is not applied here. This surface reports and plans, and changes
// nothing: the caller performs the additions and the removals, and the change
// surface delivers the Commit and the Welcome they produced.
//
// # Rules
//
//   - A session without an installed group engine answers nothing: a session
//     in recovery holds no group device, so it may neither report a membership
//     it cannot read nor plan a change it cannot perform.
//   - A plan over no account, and a plan that names an empty account, are
//     refused. A plan over no account would list every member of the group for
//     removal, which is never what a caller that built an empty list meant.
//   - A directory that cannot be read refuses the whole plan: a plan built
//     from a directory that could not be read could remove a device that is
//     still authorized.
//   - Nothing here exposes key material, a body or a ciphertext.

// MLSGroupMember is one device that is currently a member of the group of a
// conversation.
type MLSGroupMember struct {
	UserID   string
	DeviceID string
}

// MLSReconcilePlan is what must change in the group of a conversation so that
// it holds exactly the eligible devices of the given accounts.
//
// An empty list means no change of that kind.
type MLSReconcilePlan struct {
	// Add lists the devices that must be added, sorted by account and device.
	Add []MLSGroupMember
	// Remove lists the devices that must be removed, sorted by account and
	// device. A device that is in the group and whose account is not given,
	// and a device whose directory entry lapsed or no longer exists, are both
	// listed here: such a device still holds the group secrets it was given.
	Remove []MLSGroupMember
}

// GetMLSGroupMembers returns the devices that are currently members of the
// group of a conversation.
func GetMLSGroupMembers(operationID, conversationID string) ([]MLSGroupMember, error) {
	if IMUserContext == nil {
		return nil, sdkerrs.ErrSDKNotInit.WrapMsg("GetMLSGroupMembers")
	}
	if operationID == "" {
		return nil, sdkerrs.ErrArgs.WrapMsg("GetMLSGroupMembers operationID is empty")
	}
	return IMUserContext.GetMLSGroupMembers(
		ccontext.WithOperationID(context.Background(), operationID), conversationID)
}

// GetMLSGroupMembers returns the devices that are currently members of the
// group of a conversation.
//
// It reads the membership of the group this device holds and asks the server
// nothing, so it works on a session that is offline.
func (u *UserContext) GetMLSGroupMembers(ctx context.Context, conversationID string) ([]MLSGroupMember, error) {
	if conversationID == "" {
		return nil, sdkerrs.ErrArgs.WrapMsg("GetMLSGroupMembers conversationID is empty")
	}
	engine := u.mlsEngineOrNil()
	if engine == nil {
		return nil, errNoMLSEngine
	}
	members, err := engine.Members(ctx, conversationID)
	if err != nil {
		return nil, fmt.Errorf("open_im_sdk: mls group members: %w", err)
	}
	return mlsGroupMembers(members), nil
}

// ReconcileMLSGroup returns what must change in the group of a conversation so
// that it holds exactly the eligible devices of the given accounts.
func ReconcileMLSGroup(operationID, conversationID string, accounts []string) (MLSReconcilePlan, error) {
	var plan MLSReconcilePlan
	if IMUserContext == nil {
		return plan, sdkerrs.ErrSDKNotInit.WrapMsg("ReconcileMLSGroup")
	}
	if operationID == "" {
		return plan, sdkerrs.ErrArgs.WrapMsg("ReconcileMLSGroup operationID is empty")
	}
	return IMUserContext.ReconcileMLSGroup(
		ccontext.WithOperationID(context.Background(), operationID), conversationID, accounts)
}

// ReconcileMLSGroup returns what must change in the group of a conversation so
// that it holds exactly the eligible devices of the given accounts.
//
// It changes nothing: the caller performs the additions and the removals and
// delivers the Commit and the Welcome.
func (u *UserContext) ReconcileMLSGroup(ctx context.Context, conversationID string, accounts []string) (MLSReconcilePlan, error) {
	var plan MLSReconcilePlan
	if conversationID == "" {
		return plan, sdkerrs.ErrArgs.WrapMsg("ReconcileMLSGroup conversationID is empty")
	}
	if len(accounts) == 0 {
		return plan, sdkerrs.ErrArgs.WrapMsg("ReconcileMLSGroup accounts is empty")
	}
	for _, account := range accounts {
		if account == "" {
			return plan, sdkerrs.ErrArgs.WrapMsg("ReconcileMLSGroup names an empty account")
		}
	}
	engine := u.mlsEngineOrNil()
	if engine == nil {
		return plan, errNoMLSEngine
	}
	// The plan reads the directory of every account, so it runs with the
	// configuration and the token of this session.
	reqCtx, err := u.deviceRequestContext(ctx, "ReconcileMLSGroup")
	if err != nil {
		return plan, err
	}
	enginePlan, err := engine.Reconcile(reqCtx, conversationID, accounts)
	if err != nil {
		return plan, fmt.Errorf("open_im_sdk: mls reconcile: %w", err)
	}
	return MLSReconcilePlan{
		Add:    mlsGroupMembers(enginePlan.Add),
		Remove: mlsGroupMembers(enginePlan.Remove),
	}, nil
}

// mlsGroupMembers converts the members of the engine into the members of this
// package. An empty list stays nil, which a caller reads as no change.
func mlsGroupMembers(members []e2eemls.Member) []MLSGroupMember {
	if len(members) == 0 {
		return nil
	}
	out := make([]MLSGroupMember, 0, len(members))
	for _, member := range members {
		out = append(out, MLSGroupMember{UserID: member.UserID, DeviceID: member.DeviceID})
	}
	return out
}
