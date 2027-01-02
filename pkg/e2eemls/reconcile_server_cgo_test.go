//go:build e2ee_cgo

package e2eemls

import (
	"context"
	"errors"
	"testing"
)

// The plan of an automatic pass comes from the membership the server lists,
// not from a list a caller built by hand.

func TestEngineReconcileToServerPlansFromTheMembershipTheServerLists(t *testing.T) {
	dir := newFakeDirectory()
	alice := newTestEngine(t, dir, "alice", "device-a")
	bob := newTestEngine(t, dir, "bob", "device-b")
	ctx := context.Background()

	if err := alice.engine.CreateGroup(ctx, testConversation); err != nil {
		t.Fatalf("CreateGroup: %v", err)
	}
	bob.publishKeyPackages(t, 1)
	addMember(t, alice, bob)

	dir.groups.setMembers("alice", "bob")
	plan, err := alice.engine.ReconcileToServer(ctx, testConversation)
	if err != nil {
		t.Fatalf("ReconcileToServer: %v", err)
	}
	assertNoMembers(t, plan.Add)
	assertNoMembers(t, plan.Remove)

	// The server no longer lists the account of the device.
	dir.groups.setMembers("alice")
	plan, err = alice.engine.ReconcileToServer(ctx, testConversation)
	if err != nil {
		t.Fatalf("ReconcileToServer: %v", err)
	}
	assertNoMembers(t, plan.Add)
	assertMembers(t, plan.Remove, Member{UserID: "bob", DeviceID: "device-b"})
}

func TestEngineReconcileToServerRefusesAMembershipItCannotRead(t *testing.T) {
	dir := newFakeDirectory()
	alice := newTestEngine(t, dir, "alice", "device-a")
	ctx := context.Background()

	if err := alice.engine.CreateGroup(ctx, testConversation); err != nil {
		t.Fatalf("CreateGroup: %v", err)
	}
	dir.groups.setError(errors.New("the membership is unavailable"))

	if _, err := alice.engine.ReconcileToServer(ctx, testConversation); !errors.Is(err, ErrDeviceNotReady) {
		t.Fatalf("err = %v, want ErrDeviceNotReady", err)
	}
}

// A device that holds a group is a member of it, so a server that lists no
// account at all is a list this device cannot act on. It is never read as
// "remove every member".
func TestEngineReconcileToServerRefusesAnEmptyMembership(t *testing.T) {
	dir := newFakeDirectory()
	alice := newTestEngine(t, dir, "alice", "device-a")
	ctx := context.Background()

	if err := alice.engine.CreateGroup(ctx, testConversation); err != nil {
		t.Fatalf("CreateGroup: %v", err)
	}
	dir.groups.setMembers()

	if _, err := alice.engine.ReconcileToServer(ctx, testConversation); !errors.Is(err, ErrDeviceNotReady) {
		t.Fatalf("err = %v, want ErrDeviceNotReady", err)
	}
	members, err := alice.engine.Members(ctx, testConversation)
	if err != nil {
		t.Fatalf("Members: %v", err)
	}
	assertMembers(t, members, Member{UserID: "alice", DeviceID: "device-a"})
}
