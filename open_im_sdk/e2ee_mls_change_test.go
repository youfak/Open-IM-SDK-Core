// Copyright © 2023 OpenIM SDK. All rights reserved.
// Licensed under the GNU Affero General Public License, version 3.

package open_im_sdk

import (
	"context"
	"errors"
	"testing"
)

// The gates of the group membership change surface hold on every build.
//
// The order is fixed: an incomplete request and a missing operation
// identifier are refused before the engine is consulted, and a refused
// request never blocks the send of the group.

const changeConversation = "g_group-1"

func TestRemoveMLSGroupMemberRefusesAnIncompleteRequest(t *testing.T) {
	u := newE2EEContext()

	cases := map[string]func() error{
		"no conversation": func() error {
			return u.RemoveMLSGroupMember(e2eeContext(), "", "group-1", "user-2", "device-2", "control-1")
		},
		"no group": func() error {
			return u.RemoveMLSGroupMember(e2eeContext(), changeConversation, "", "user-2", "device-2", "control-1")
		},
		"no user": func() error {
			return u.RemoveMLSGroupMember(e2eeContext(), changeConversation, "group-1", "", "device-2", "control-1")
		},
		"no device": func() error {
			return u.RemoveMLSGroupMember(e2eeContext(), changeConversation, "group-1", "user-2", "", "control-1")
		},
		"no commit id": func() error {
			return u.RemoveMLSGroupMember(e2eeContext(), changeConversation, "group-1", "user-2", "device-2", "")
		},
	}
	for name, run := range cases {
		err := run()
		if err == nil {
			t.Fatalf("%s: an incomplete request must be refused", name)
		}
		if errors.Is(err, errNoMLSEngine) {
			t.Fatalf("%s: the request gate must run before the engine gate: %v", name, err)
		}
	}
	if u.conversation.GroupSendBlocked(changeConversation) {
		t.Fatal("a refused request must not block the group")
	}
}

func TestAddMLSGroupMemberRefusesAnIncompleteRequest(t *testing.T) {
	u := newE2EEContext()

	cases := map[string]func() error{
		"no conversation": func() error {
			return u.AddMLSGroupMember(e2eeContext(), "", "group-1", "user-2", "device-2", "commit-1", "welcome-1")
		},
		"no group": func() error {
			return u.AddMLSGroupMember(e2eeContext(), changeConversation, "", "user-2", "device-2", "commit-1", "welcome-1")
		},
		"no user": func() error {
			return u.AddMLSGroupMember(e2eeContext(), changeConversation, "group-1", "", "device-2", "commit-1", "welcome-1")
		},
		"no device": func() error {
			return u.AddMLSGroupMember(e2eeContext(), changeConversation, "group-1", "user-2", "", "commit-1", "welcome-1")
		},
		"no commit id": func() error {
			return u.AddMLSGroupMember(e2eeContext(), changeConversation, "group-1", "user-2", "device-2", "", "welcome-1")
		},
		"no welcome id": func() error {
			return u.AddMLSGroupMember(e2eeContext(), changeConversation, "group-1", "user-2", "device-2", "commit-1", "")
		},
	}
	for name, run := range cases {
		err := run()
		if err == nil {
			t.Fatalf("%s: an incomplete request must be refused", name)
		}
		if errors.Is(err, errNoMLSEngine) {
			t.Fatalf("%s: the request gate must run before the engine gate: %v", name, err)
		}
	}
	if u.conversation.GroupSendBlocked(changeConversation) {
		t.Fatal("a refused request must not block the group")
	}
}

func TestRemoveMLSGroupMemberRequiresAnInstalledEngine(t *testing.T) {
	u := newE2EEContext()

	err := u.RemoveMLSGroupMember(e2eeContext(), changeConversation, "group-1", "user-2", "device-2", "control-1")
	if !errors.Is(err, errNoMLSEngine) {
		t.Fatalf("err = %v, want errNoMLSEngine", err)
	}
	if u.conversation.GroupSendBlocked(changeConversation) {
		t.Fatal("a refused request must not block the group")
	}
}

func TestAddMLSGroupMemberRequiresAnInstalledEngine(t *testing.T) {
	u := newE2EEContext()

	err := u.AddMLSGroupMember(e2eeContext(), changeConversation, "group-1", "user-2", "device-2", "commit-1", "welcome-1")
	if !errors.Is(err, errNoMLSEngine) {
		t.Fatalf("err = %v, want errNoMLSEngine", err)
	}
	if u.conversation.GroupSendBlocked(changeConversation) {
		t.Fatal("a refused request must not block the group")
	}
}

func TestMLSGroupChangeRefusesWithoutAnOperationID(t *testing.T) {
	u := newE2EEContext()

	err := u.RemoveMLSGroupMember(context.Background(), changeConversation, "group-1", "user-2", "device-2", "control-1")
	if err == nil {
		t.Fatal("a call without an operation identifier must be refused")
	}
	if errors.Is(err, errNoMLSEngine) {
		t.Fatalf("the operation identifier gate must run before the engine gate: %v", err)
	}
	if u.conversation.GroupSendBlocked(changeConversation) {
		t.Fatal("a refused request must not block the group")
	}
}

func TestMLSGroupChangeRefusesWhenTheSDKIsNotInitialised(t *testing.T) {
	previous := IMUserContext
	IMUserContext = nil
	defer func() { IMUserContext = previous }()

	if err := AddMLSGroupMember("op-1", changeConversation, "group-1", "user-2", "device-2", "commit-1", "welcome-1"); err == nil {
		t.Fatal("a call before InitSDK must be refused")
	}
	if err := RemoveMLSGroupMember("op-1", changeConversation, "group-1", "user-2", "device-2", "control-1"); err == nil {
		t.Fatal("a call before InitSDK must be refused")
	}
}

func TestMLSGroupChangeRefusesAnEmptyOperationIDAtThePackageLevel(t *testing.T) {
	previous := IMUserContext
	IMUserContext = newE2EEContext()
	defer func() { IMUserContext = previous }()

	if err := AddMLSGroupMember("", changeConversation, "group-1", "user-2", "device-2", "commit-1", "welcome-1"); err == nil {
		t.Fatal("a call without an operation identifier must be refused")
	}
	if err := RemoveMLSGroupMember("", changeConversation, "group-1", "user-2", "device-2", "control-1"); err == nil {
		t.Fatal("a call without an operation identifier must be refused")
	}
}
