// Copyright © 2023 OpenIM SDK. All rights reserved.
// Licensed under the GNU Affero General Public License, version 3.

package open_im_sdk

import (
	"context"
	"testing"
)

func TestGroupIDOfConversationNamesTheGroupOfAGroupConversation(t *testing.T) {
	cases := map[string]string{
		"g_group-1":  "group-1",
		"sg_group-1": "group-1",
	}
	for conversation, want := range cases {
		got, err := groupIDOfConversation(conversation)
		if err != nil {
			t.Fatalf("groupIDOfConversation(%q): %v", conversation, err)
		}
		if got != want {
			t.Fatalf("groupIDOfConversation(%q) = %q, want %q", conversation, got, want)
		}
	}
}

// A conversation that is not a group conversation names no group, so it is
// refused instead of being mapped onto one.
func TestGroupIDOfConversationRefusesAConversationThatIsNoGroup(t *testing.T) {
	for _, conversation := range []string{"", "si_alice_bob", "sn_alice_bob", "g_", "sg_"} {
		if got, err := groupIDOfConversation(conversation); err == nil {
			t.Fatalf("groupIDOfConversation(%q) = %q, want an error", conversation, got)
		}
	}
}

// A membership that cannot be read is an error and never an empty group.
func TestMLSGroupAuthorityRefusesWithoutAnAccount(t *testing.T) {
	var authority mlsGroupAuthority
	if got, err := authority.AccountsInGroup(context.Background(), "g_group-1", []string{"alice"}); err == nil {
		t.Fatalf("AccountsInGroup = %v, want an error", got)
	}
}
