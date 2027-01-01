// Copyright © 2023 OpenIM SDK. All rights reserved.
// Licensed under the GNU Affero General Public License, version 3.

package open_im_sdk

import (
	"errors"
	"testing"
)

// The gates of the group membership surface hold on every build, with or
// without an installed engine.

func TestGetMLSGroupMembersRefusesAnEmptyConversation(t *testing.T) {
	u := newE2EEContext()

	if _, err := u.GetMLSGroupMembers(e2eeContext(), ""); err == nil {
		t.Fatal("a call without a conversation must be refused")
	}
}

func TestGetMLSGroupMembersRequiresAnInstalledEngine(t *testing.T) {
	u := newE2EEContext()

	members, err := u.GetMLSGroupMembers(e2eeContext(), "g1")
	if !errors.Is(err, errNoMLSEngine) {
		t.Fatalf("err = %v, want errNoMLSEngine", err)
	}
	if len(members) != 0 {
		t.Fatalf("members = %v, want none", members)
	}
}

func TestReconcileMLSGroupRefusesAnEmptyConversation(t *testing.T) {
	u := newE2EEContext()

	if _, err := u.ReconcileMLSGroup(e2eeContext(), "", []string{"user-1"}); err == nil {
		t.Fatal("a call without a conversation must be refused")
	}
}

// A plan over no account would list every member of the group for removal, so
// it is refused instead of being computed from a list a caller may have built
// by mistake.
func TestReconcileMLSGroupRefusesAnEmptyAccountList(t *testing.T) {
	u := newE2EEContext()

	if _, err := u.ReconcileMLSGroup(e2eeContext(), "g1", nil); err == nil {
		t.Fatal("a plan over no account must be refused")
	}
	if _, err := u.ReconcileMLSGroup(e2eeContext(), "g1", []string{}); err == nil {
		t.Fatal("a plan over no account must be refused")
	}
}

func TestReconcileMLSGroupRefusesAnEmptyAccount(t *testing.T) {
	u := newE2EEContext()

	if _, err := u.ReconcileMLSGroup(e2eeContext(), "g1", []string{"user-1", ""}); err == nil {
		t.Fatal("a plan that names an empty account must be refused")
	}
}

func TestReconcileMLSGroupRequiresAnInstalledEngine(t *testing.T) {
	u := newE2EEContext()

	plan, err := u.ReconcileMLSGroup(e2eeContext(), "g1", []string{"user-1"})
	if !errors.Is(err, errNoMLSEngine) {
		t.Fatalf("err = %v, want errNoMLSEngine", err)
	}
	if len(plan.Add) != 0 || len(plan.Remove) != 0 {
		t.Fatalf("plan = %+v, want no change", plan)
	}
}

func TestMLSGroupQueriesRefuseWhenTheSDKIsNotInitialised(t *testing.T) {
	previous := IMUserContext
	IMUserContext = nil
	defer func() { IMUserContext = previous }()

	if _, err := GetMLSGroupMembers("op-1", "g1"); err == nil {
		t.Fatal("a call before InitSDK must be refused")
	}
	if _, err := ReconcileMLSGroup("op-1", "g1", []string{"user-1"}); err == nil {
		t.Fatal("a call before InitSDK must be refused")
	}
}

func TestMLSGroupQueriesRefuseWithoutAnOperationID(t *testing.T) {
	previous := IMUserContext
	IMUserContext = newE2EEContext()
	defer func() { IMUserContext = previous }()

	if _, err := GetMLSGroupMembers("", "g1"); err == nil {
		t.Fatal("a call without an operation identifier must be refused")
	}
	if _, err := ReconcileMLSGroup("", "g1", []string{"user-1"}); err == nil {
		t.Fatal("a call without an operation identifier must be refused")
	}
}
