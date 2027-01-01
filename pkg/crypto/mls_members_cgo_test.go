//go:build e2ee_cgo && !js

package crypto

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
)

func mlsMemberIdentities(t *testing.T, device MLSDevice) [][]byte {
	t.Helper()
	identities, err := device.MemberIdentities(mlsGroupID)
	if err != nil {
		t.Fatalf("member identities: %v", err)
	}
	return identities
}

func mlsAssertIdentities(t *testing.T, got [][]byte, want ...string) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("got %d identities, want %d (%q)", len(got), len(want), got)
	}
	for i := range want {
		if !bytes.Equal(got[i], []byte(want[i])) {
			t.Fatalf("identity %d = %q, want %q", i, got[i], want[i])
		}
	}
}

// Both members of one group read the same sorted identity list.
func TestMLSMemberIdentitiesNameEveryMember(t *testing.T) {
	alice, bob := mlsPair(t)
	mlsAssertIdentities(t, mlsMemberIdentities(t, alice), "alice", "bob")
	mlsAssertIdentities(t, mlsMemberIdentities(t, bob), "alice", "bob")
}

func TestMLSMemberIdentitiesOfAnUnknownGroupAreRefused(t *testing.T) {
	alice := mlsNewDevice(t, "alice")
	if _, err := alice.MemberIdentities(mlsGroupID); !errors.Is(err, ErrMLSGroupNotFound) {
		t.Fatalf("error = %v, want ErrMLSGroupNotFound", err)
	}
}

func TestMLSMemberIdentitiesRejectAnEmptyGroupID(t *testing.T) {
	alice := mlsNewDevice(t, "alice")
	if _, err := alice.MemberIdentities(nil); !errors.Is(err, ErrMLSProtocol) {
		t.Fatalf("error = %v, want ErrMLSProtocol", err)
	}
}

func TestMLSMemberIdentitiesOfAClosedDeviceAreRefused(t *testing.T) {
	alice := mlsNewDevice(t, "alice")
	if err := alice.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	if _, err := alice.MemberIdentities(mlsGroupID); !errors.Is(err, ErrMLSDeviceHandle) {
		t.Fatalf("error = %v, want ErrMLSDeviceHandle", err)
	}
}

// Reading the member list consumes nothing.
func TestMLSMemberIdentitiesAreAPureRead(t *testing.T) {
	alice, _ := mlsPair(t)
	mlsAssertIdentities(t, mlsMemberIdentities(t, alice), "alice", "bob")
	mlsAssertIdentities(t, mlsMemberIdentities(t, alice), "alice", "bob")

	epoch, err := alice.Epoch(mlsGroupID)
	if err != nil {
		t.Fatalf("epoch: %v", err)
	}
	if epoch != 1 {
		t.Fatalf("epoch = %d, want 1", epoch)
	}
	count, err := alice.MemberCount(mlsGroupID)
	if err != nil {
		t.Fatalf("member count: %v", err)
	}
	if count != 2 {
		t.Fatalf("member count = %d, want 2", count)
	}
}

func TestMLSMemberIdentitiesFollowARemovedMember(t *testing.T) {
	alice, _ := mlsPair(t)
	if _, err := alice.RemoveMember(mlsGroupID, []byte("bob")); err != nil {
		t.Fatalf("remove bob: %v", err)
	}
	mlsAssertIdentities(t, mlsMemberIdentities(t, alice), "alice")
}

// A list that does not fit the first buffer the binding offers is read with
// the capacity the crypto core reports.
func TestMLSMemberIdentitiesReadAListLargerThanTheFirstBuffer(t *testing.T) {
	longA := strings.Repeat("a", 400)
	longB := strings.Repeat("b", 400)
	alice := mlsNewDevice(t, longA)
	bob := mlsNewDevice(t, longB)

	if err := alice.GroupCreate(mlsGroupID); err != nil {
		t.Fatalf("group create: %v", err)
	}
	_, welcome, err := alice.AddMember(mlsGroupID, mlsKeyPackage(t, bob))
	if err != nil {
		t.Fatalf("add member: %v", err)
	}
	if _, err := bob.GroupJoin(welcome); err != nil {
		t.Fatalf("group join: %v", err)
	}

	identities := mlsMemberIdentities(t, alice)
	mlsAssertIdentities(t, identities, longA, longB)
}

// Reading the member list through the persisted device writes nothing.
func TestMLSMemberIdentitiesThroughTheStateDeviceDoNotPersist(t *testing.T) {
	ctx := context.Background()
	store := newFakeMLSStateStore()

	alice, err := OpenMLSDevice(ctx, []byte("alice"), store)
	if err != nil {
		t.Fatalf("open alice: %v", err)
	}
	t.Cleanup(func() { _ = alice.Close() })
	bob, err := OpenMLSDevice(ctx, []byte("bob"), store)
	if err != nil {
		t.Fatalf("open bob: %v", err)
	}
	t.Cleanup(func() { _ = bob.Close() })

	bobKeyPackage, err := bob.KeyPackageGenerate(ctx)
	if err != nil {
		t.Fatalf("key package: %v", err)
	}
	if err := alice.GroupCreate(ctx, mlsGroupID); err != nil {
		t.Fatalf("group create: %v", err)
	}
	_, welcome, err := alice.AddMember(ctx, mlsGroupID, bobKeyPackage)
	if err != nil {
		t.Fatalf("add member: %v", err)
	}
	if _, err := bob.GroupJoin(ctx, welcome); err != nil {
		t.Fatalf("group join: %v", err)
	}

	before := store.saveCount()
	identities, err := alice.MemberIdentities(mlsGroupID)
	if err != nil {
		t.Fatalf("member identities: %v", err)
	}
	if len(identities) != 2 {
		t.Fatalf("got %d identities, want 2", len(identities))
	}
	if after := store.saveCount(); after != before {
		t.Fatalf("reading the member list persisted %d times", after-before)
	}
}
