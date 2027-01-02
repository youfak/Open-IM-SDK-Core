//go:build e2ee_cgo

package e2eemls

import (
	"context"
	"errors"
	"testing"

	"github.com/openimsdk/openim-sdk-core/v3/pkg/crypto"
)

// The server owns who takes part in a group. A device may leave the group
// when its account is no longer a member of the group, and a device may join
// the group only while its account is a member of the group. A membership
// this device cannot read refuses the change instead of allowing it.

// An engine that cannot read the membership of a group would accept a change
// the server never made, so it is refused when it is built.
func TestNewEngineRefusesAnEngineWithoutAGroupAuthority(t *testing.T) {
	dir := newFakeDirectory()
	identity, err := DeviceIdentity("alice", "device-a")
	if err != nil {
		t.Fatalf("DeviceIdentity: %v", err)
	}
	device, err := crypto.OpenMLSDevice(context.Background(), identity, newMemStateStore())
	if err != nil {
		t.Fatalf("OpenMLSDevice: %v", err)
	}
	t.Cleanup(func() { _ = device.Close() })

	if _, err := NewEngine(device, dir, Config{
		Local:       crypto.LocalContext{UserID: "alice", DeviceID: "device-a"},
		CipherSuite: CipherSuite,
	}); err == nil {
		t.Fatal("an engine without a group authority must be refused")
	}
}

// An account that left the group on the server must leave the group of this
// device, with no revocation evidence at all.
func TestApplyControlAppliesACommitThatRemovesAnAccountTheServerNoLongerLists(t *testing.T) {
	alice, _, carol := authorityGroup(t)
	ctx := context.Background()
	alice.dir.groups.leave("bob")
	commit := removalCommit(t, alice, "bob", "device-b")
	env := commitEnvelope(t, alice, commit)

	if _, err := carol.engine.ApplyControl(ctx, env); err != nil {
		t.Fatalf("ApplyControl: %v", err)
	}
	members, err := carol.engine.Members(ctx, testConversation)
	if err != nil {
		t.Fatalf("Members: %v", err)
	}
	assertMembers(t, members,
		Member{UserID: "alice", DeviceID: "device-a"},
		Member{UserID: "carol", DeviceID: "device-c"},
	)
}

// A device its account publishes may still not join a group its account is
// not a member of.
func TestApplyControlRefusesACommitThatAddsAnAccountTheServerDoesNotList(t *testing.T) {
	alice, _, carol := authorityGroup(t)
	ctx := context.Background()
	dave := newTestEngine(t, alice.dir, "dave", "device-d")
	dave.publishKeyPackages(t, 1)
	commit, _, err := alice.engine.AddMember(ctx, testConversation, dave.userID, dave.deviceID)
	if err != nil {
		t.Fatalf("AddMember: %v", err)
	}
	// The device is published with a usable entry, but its account is not a
	// member of the group.
	alice.dir.groups.leave("dave")
	env := commitEnvelope(t, alice, commit)

	before, err := carol.engine.Members(ctx, testConversation)
	if err != nil {
		t.Fatalf("Members: %v", err)
	}
	epochBefore, err := carol.engine.Epoch(testConversation)
	if err != nil {
		t.Fatalf("Epoch: %v", err)
	}

	if _, err := carol.engine.ApplyControl(ctx, env); !errors.Is(err, ErrAdditionNotEligible) {
		t.Fatalf("err = %v, want ErrAdditionNotEligible", err)
	}
	assertUnchanged(t, carol.engine, before, epochBefore)
}

// A membership this device cannot read is never read as "no account is a
// member": the change is refused and the group stays as it was.
func TestApplyControlRefusesACommitWhenTheGroupMembershipCannotBeRead(t *testing.T) {
	t.Run("removal", func(t *testing.T) {
		alice, _, carol := authorityGroup(t)
		ctx := context.Background()
		alice.dir.groups.setError(errors.New("the membership is unavailable"))
		commit := removalCommit(t, alice, "bob", "device-b")
		env := commitEnvelope(t, alice, commit)

		before, err := carol.engine.Members(ctx, testConversation)
		if err != nil {
			t.Fatalf("Members: %v", err)
		}
		epochBefore, err := carol.engine.Epoch(testConversation)
		if err != nil {
			t.Fatalf("Epoch: %v", err)
		}

		if _, err := carol.engine.ApplyControl(ctx, env); !errors.Is(err, ErrDeviceNotReady) {
			t.Fatalf("err = %v, want ErrDeviceNotReady", err)
		}
		assertUnchanged(t, carol.engine, before, epochBefore)
	})

	t.Run("addition", func(t *testing.T) {
		alice, _, carol := authorityGroup(t)
		ctx := context.Background()
		dave := newTestEngine(t, alice.dir, "dave", "device-d")
		dave.publishKeyPackages(t, 1)
		commit, _, err := alice.engine.AddMember(ctx, testConversation, dave.userID, dave.deviceID)
		if err != nil {
			t.Fatalf("AddMember: %v", err)
		}
		alice.dir.groups.setError(errors.New("the membership is unavailable"))
		env := commitEnvelope(t, alice, commit)

		before, err := carol.engine.Members(ctx, testConversation)
		if err != nil {
			t.Fatalf("Members: %v", err)
		}
		epochBefore, err := carol.engine.Epoch(testConversation)
		if err != nil {
			t.Fatalf("Epoch: %v", err)
		}

		if _, err := carol.engine.ApplyControl(ctx, env); !errors.Is(err, ErrDeviceNotReady) {
			t.Fatalf("err = %v, want ErrDeviceNotReady", err)
		}
		assertUnchanged(t, carol.engine, before, epochBefore)
	})
}

// Verified evidence stands on its own: an account that is still a member of
// the group may have its revoked device removed, and a membership that cannot
// be read does not take that away.
func TestApplyControlAppliesARevokedDeviceWhenTheMembershipCannotBeRead(t *testing.T) {
	alice, _, carol := authorityGroup(t)
	ctx := context.Background()
	revokeDevice(t, alice.dir, "bob", "device-b")
	alice.dir.groups.setError(errors.New("the membership is unavailable"))
	commit := removalCommit(t, alice, "bob", "device-b")
	env := commitEnvelope(t, alice, commit)

	if _, err := carol.engine.ApplyControl(ctx, env); err != nil {
		t.Fatalf("ApplyControl: %v", err)
	}
	members, err := carol.engine.Members(ctx, testConversation)
	if err != nil {
		t.Fatalf("Members: %v", err)
	}
	assertMembers(t, members,
		Member{UserID: "alice", DeviceID: "device-a"},
		Member{UserID: "carol", DeviceID: "device-c"},
	)
}

// A Welcome joins a device, so it is held to the same rule as an addition.
func TestApplyControlRefusesAWelcomeForAnAccountTheServerDoesNotList(t *testing.T) {
	alice, _, _ := authorityGroup(t)
	ctx := context.Background()
	dave := newTestEngine(t, alice.dir, "dave", "device-d")
	dave.publishKeyPackages(t, 1)
	_, welcome, err := alice.engine.AddMember(ctx, testConversation, dave.userID, dave.deviceID)
	if err != nil {
		t.Fatalf("AddMember: %v", err)
	}
	welcomeEnv, err := alice.engine.ControlEnvelope(ctx, testConversation, kindWelcome, welcome)
	if err != nil {
		t.Fatalf("ControlEnvelope: %v", err)
	}
	alice.dir.groups.leave("dave")

	if _, err := dave.engine.ApplyControl(ctx, welcomeEnv); !errors.Is(err, ErrAdditionNotEligible) {
		t.Fatalf("err = %v, want ErrAdditionNotEligible", err)
	}
	if _, err := dave.engine.Epoch(testConversation); !errors.Is(err, crypto.ErrMLSGroupNotFound) {
		t.Fatalf("epoch error = %v, want crypto.ErrMLSGroupNotFound", err)
	}
}

// The sending side is held to the same rule: this device does not produce a
// change the server does not sanction.
func TestRemoveMemberRemovesAnAccountTheServerNoLongerLists(t *testing.T) {
	alice, _, _ := authorityGroup(t)
	ctx := context.Background()
	alice.dir.groups.leave("bob")

	commit, err := alice.engine.RemoveMember(ctx, testConversation, "bob", "device-b")
	if err != nil {
		t.Fatalf("RemoveMember: %v", err)
	}
	if len(commit) == 0 {
		t.Fatal("RemoveMember must return a commit")
	}
	members, err := alice.engine.Members(ctx, testConversation)
	if err != nil {
		t.Fatalf("Members: %v", err)
	}
	assertMembers(t, members,
		Member{UserID: "alice", DeviceID: "device-a"},
		Member{UserID: "carol", DeviceID: "device-c"},
	)
}

func TestAddMemberRefusesAnAccountTheServerDoesNotList(t *testing.T) {
	alice, _, _ := authorityGroup(t)
	ctx := context.Background()
	dave := newTestEngine(t, alice.dir, "dave", "device-d")
	dave.publishKeyPackages(t, 1)
	alice.dir.groups.leave("dave")

	before, err := alice.engine.Members(ctx, testConversation)
	if err != nil {
		t.Fatalf("Members: %v", err)
	}
	epochBefore, err := alice.engine.Epoch(testConversation)
	if err != nil {
		t.Fatalf("Epoch: %v", err)
	}

	if _, _, err := alice.engine.AddMember(ctx, testConversation, dave.userID, dave.deviceID); !errors.Is(err, ErrAdditionNotEligible) {
		t.Fatalf("err = %v, want ErrAdditionNotEligible", err)
	}
	assertUnchanged(t, alice.engine, before, epochBefore)
}
