// Copyright © 2023 OpenIM SDK. All rights reserved.
// Licensed under the GNU Affero General Public License, version 3.

//go:build e2ee_cgo

package open_im_sdk

import (
	"context"
	"errors"
	"testing"

	"github.com/openimsdk/openim-sdk-core/v3/pkg/e2eemls"
	"github.com/openimsdk/openim-sdk-core/v3/pkg/identity"
)

func (s *stubKeyPackageServer) routesSnapshot() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.routes...)
}

// A device the engine may not remove is reported as refused, and the round
// goes on: the group did not change, so nothing of this device is blocked and
// nothing was delivered.
func TestApplyMLSReconcilePlanRecordsARefusalOfTheEngine(t *testing.T) {
	u, _ := groupContext(t, &stubKeyPackageServer{})
	u.conversation.SetLoginUserID("user-1")
	if err := u.mlsEngineOrNil().CreateGroup(e2eeContext(), membersConversation); err != nil {
		t.Fatalf("CreateGroup: %v", err)
	}

	result, err := u.ApplyMLSReconcilePlan(e2eeContext(), membersConversation, MLSReconcilePlan{
		Remove: []MLSGroupMember{{UserID: "user-2", DeviceID: "device-2"}},
	})
	if err != nil {
		t.Fatalf("a refused change must not fail the round: %v", err)
	}
	if result.Skipped {
		t.Fatal("a group without an undelivered change must not be skipped")
	}
	if len(result.Removed) != 1 || result.Removed[0].Member.UserID != "user-2" {
		t.Fatalf("result.Removed = %+v, want the attempted removal of user-2", result.Removed)
	}
	if result.Removed[0].Err == nil {
		t.Fatal("a device that may not be removed must be reported as refused")
	}
	if u.conversation.GroupSendBlocked(membersConversation) {
		t.Fatal("a group that did not change must not stay blocked")
	}
	members, err := u.GetMLSGroupMembers(e2eeContext(), membersConversation)
	if err != nil {
		t.Fatalf("GetMLSGroupMembers: %v", err)
	}
	if len(members) != 1 {
		t.Fatalf("members = %v, want this device only", members)
	}
}

// A membership the server cannot report refuses the whole round: a plan built
// from a membership this device cannot read could remove a device that is
// still authorized.
func TestReconcileMLSGroupToServerRefusesWhenTheMembershipCannotBeRead(t *testing.T) {
	u, _ := groupContext(t, &stubKeyPackageServer{})
	u.conversation.SetLoginUserID("user-1")
	if err := u.mlsEngineOrNil().CreateGroup(e2eeContext(), membersConversation); err != nil {
		t.Fatalf("CreateGroup: %v", err)
	}

	result, err := u.ReconcileMLSGroupToServer(e2eeContext(), membersConversation)
	if !errors.Is(err, e2eemls.ErrDeviceNotReady) {
		t.Fatalf("err = %v, want e2eemls.ErrDeviceNotReady", err)
	}
	if result.Skipped {
		t.Fatal("a round that could not read the membership is not a skipped round")
	}
	if len(result.Removed) != 0 || len(result.Added) != 0 {
		t.Fatalf("result = %+v, want no change", result)
	}
	if u.conversation.GroupSendBlocked(membersConversation) {
		t.Fatal("a round that performed nothing must not block the group")
	}
}

// A group that holds a change this device still has to deliver is skipped
// before the directory is read at all: a plan this device must not perform is
// not worth the reads it would cost.
func TestReconcileMLSGroupToServerSkipsAGroupWhoseChangeIsUndelivered(t *testing.T) {
	server := &stubKeyPackageServer{}
	u, session := groupContext(t, server)
	u.conversation.SetLoginUserID("user-1")
	if err := u.mlsEngineOrNil().CreateGroup(e2eeContext(), membersConversation); err != nil {
		t.Fatalf("CreateGroup: %v", err)
	}
	store := session.MLSPendingChangeStore()
	if store == nil {
		t.Fatal("the session must keep the undelivered changes of a group")
	}
	if err := store.Save(context.Background(), "user-1", session.DeviceID(), identity.MLSPendingChange{
		ConversationID: membersConversation,
		GroupID:        "members",
		Messages: []identity.MLSPendingControlMessage{{
			ClientMsgID: "commit-1",
			Kind:        identity.MLSPendingKindCommit,
			Message:     []byte("commit-bytes"),
		}},
	}); err != nil {
		t.Fatalf("recording the undelivered change: %v", err)
	}
	// The background upkeep of this device is stopped first, so that the
	// requests counted below are the ones the round made.
	u.stopMLSKeyPackageUpkeep()
	before := len(server.routesSnapshot())

	result, err := u.ReconcileMLSGroupToServer(e2eeContext(), membersConversation)
	if err != nil {
		t.Fatalf("a skipped round is not a failure: %v", err)
	}
	if !result.Skipped {
		t.Fatal("a group with an undelivered change must be reported as skipped")
	}
	if len(result.Removed) != 0 || len(result.Added) != 0 {
		t.Fatalf("result = %+v, want no change", result)
	}
	if after := len(server.routesSnapshot()); after != before {
		t.Fatalf("the round made %d requests, want none", after-before)
	}
}
