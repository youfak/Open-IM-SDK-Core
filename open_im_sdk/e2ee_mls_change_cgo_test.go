// Copyright © 2023 OpenIM SDK. All rights reserved.
// Licensed under the GNU Affero General Public License, version 3.

//go:build e2ee_cgo

package open_im_sdk

import (
	"errors"
	"testing"

	conv "github.com/openimsdk/openim-sdk-core/v3/internal/conversation_msg"
)

// A change the real engine refuses leaves the group as it was, so it blocks
// nothing: this device holds no change it would have to deliver.
func TestRemoveMLSGroupMemberReleasesTheBlockWhenTheEngineRefusedTheChange(t *testing.T) {
	u, _ := groupContext(t, &stubKeyPackageServer{})
	u.conversation.SetLoginUserID("user-1")
	if err := u.mlsEngineOrNil().CreateGroup(e2eeContext(), membersConversation); err != nil {
		t.Fatalf("CreateGroup: %v", err)
	}

	err := u.RemoveMLSGroupMember(e2eeContext(), membersConversation, "group-1", "user-2", "device-2", "control-1")
	if err == nil {
		t.Fatal("removing a device that is not a member must be refused")
	}
	if errors.Is(err, conv.ErrGroupChangeNotDelivered) {
		t.Fatalf("a change that did not happen must not be reported as undelivered: %v", err)
	}
	if errors.Is(err, conv.ErrE2EENotReady) {
		t.Fatalf("the change must reach the engine instead of stopping at a gate: %v", err)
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
