//go:build e2ee_cgo

package e2eemls

import (
	"context"
	"testing"
)

// A device reports every conversation whose group it holds, sorted, so that a
// pass over the groups of this device can start without being told which
// groups there are.

func TestEngineGroupsNameEveryConversationItHolds(t *testing.T) {
	dir := newFakeDirectory()
	alice := newTestEngine(t, dir, "alice", "device-a")
	ctx := context.Background()

	groups, err := alice.engine.Groups(ctx)
	if err != nil {
		t.Fatalf("Groups: %v", err)
	}
	if len(groups) != 0 {
		t.Fatalf("a device that holds no group reports %v", groups)
	}

	if err := alice.engine.CreateGroup(ctx, "g_group-b"); err != nil {
		t.Fatalf("CreateGroup b: %v", err)
	}
	if err := alice.engine.CreateGroup(ctx, "g_group-a"); err != nil {
		t.Fatalf("CreateGroup a: %v", err)
	}

	groups, err = alice.engine.Groups(ctx)
	if err != nil {
		t.Fatalf("Groups: %v", err)
	}
	want := []string{"g_group-a", "g_group-b"}
	if len(groups) != len(want) {
		t.Fatalf("got %v, want %v", groups, want)
	}
	for i := range want {
		if groups[i] != want[i] {
			t.Fatalf("group %d = %q, want %q (%v)", i, groups[i], want[i], groups)
		}
	}
}

// A device that joined a group from a Welcome holds it too.
func TestEngineGroupsFollowAJoinedGroup(t *testing.T) {
	alice, _, _ := authorityGroup(t)
	ctx := context.Background()

	for name, engine := range map[string]*Engine{"alice": alice.engine} {
		groups, err := engine.Groups(ctx)
		if err != nil {
			t.Fatalf("%s Groups: %v", name, err)
		}
		if len(groups) != 1 || groups[0] != testConversation {
			t.Fatalf("%s groups = %v, want [%q]", name, groups, testConversation)
		}
	}
}

// A group this package did not derive cannot be named, so it is refused
// instead of being left out of the list.
func TestEngineGroupsRefuseAGroupItDidNotDerive(t *testing.T) {
	ctx := context.Background()
	dir := newFakeDirectory()
	alice := newTestEngine(t, dir, "alice", "device-a")

	if err := alice.device.GroupCreate(ctx, []byte("a foreign group id")); err != nil {
		t.Fatalf("GroupCreate: %v", err)
	}
	if _, err := alice.engine.Groups(ctx); err == nil {
		t.Fatal("a group this package did not derive must be refused")
	}
}
