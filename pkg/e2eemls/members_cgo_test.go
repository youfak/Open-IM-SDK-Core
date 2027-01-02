//go:build e2ee_cgo

package e2eemls

import (
	"context"
	"errors"
	"testing"

	"github.com/openimsdk/openim-sdk-core/v3/pkg/crypto"
)

func assertMembers(t *testing.T, got []Member, want ...Member) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("got %d members, want %d (%+v)", len(got), len(want), got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("member %d = %+v, want %+v", i, got[i], want[i])
		}
	}
}

// Every member of a group reads the same business members.
func TestEngineMembersNamesEveryDeviceOfTheGroup(t *testing.T) {
	dir := newFakeDirectory()
	alice := newTestEngine(t, dir, "alice", "device-a")
	bob := newTestEngine(t, dir, "bob", "device-b")
	ctx := context.Background()

	if err := alice.engine.CreateGroup(ctx, testConversation); err != nil {
		t.Fatalf("CreateGroup: %v", err)
	}
	bob.publishKeyPackages(t, 1)
	addMember(t, alice, bob)

	want := []Member{
		{UserID: "alice", DeviceID: "device-a"},
		{UserID: "bob", DeviceID: "device-b"},
	}
	for name, engine := range map[string]*Engine{"alice": alice.engine, "bob": bob.engine} {
		members, err := engine.Members(ctx, testConversation)
		if err != nil {
			t.Fatalf("%s Members: %v", name, err)
		}
		assertMembers(t, members, want...)
	}
}

// The list is sorted by account and then by device, whatever order the crypto
// core reports.
func TestEngineMembersAreSortedByAccountAndDevice(t *testing.T) {
	dir := newFakeDirectory()
	zoe := newTestEngine(t, dir, "zoe", "device-z")
	amyFirst := newTestEngine(t, dir, "amy", "device-b")
	amySecond := newTestEngine(t, dir, "amy", "device-a")
	ctx := context.Background()

	if err := zoe.engine.CreateGroup(ctx, testConversation); err != nil {
		t.Fatalf("CreateGroup: %v", err)
	}
	amyFirst.publishKeyPackages(t, 1)
	amySecond.publishKeyPackages(t, 1)
	addMember(t, zoe, amyFirst)
	addMember(t, zoe, amySecond)

	members, err := zoe.engine.Members(ctx, testConversation)
	if err != nil {
		t.Fatalf("Members: %v", err)
	}
	assertMembers(t, members,
		Member{UserID: "amy", DeviceID: "device-a"},
		Member{UserID: "amy", DeviceID: "device-b"},
		Member{UserID: "zoe", DeviceID: "device-z"},
	)
}

func TestEngineMembersFollowARemovedDevice(t *testing.T) {
	dir := newFakeDirectory()
	alice := newTestEngine(t, dir, "alice", "device-a")
	bob := newTestEngine(t, dir, "bob", "device-b")
	ctx := context.Background()

	if err := alice.engine.CreateGroup(ctx, testConversation); err != nil {
		t.Fatalf("CreateGroup: %v", err)
	}
	bob.publishKeyPackages(t, 1)
	addMember(t, alice, bob)

	// The account of the device revoked it: a member may not remove a device
	// of another account.
	revokeDevice(t, dir, "bob", "device-b")
	if _, err := alice.engine.RemoveMember(ctx, testConversation, "bob", "device-b"); err != nil {
		t.Fatalf("RemoveMember: %v", err)
	}
	members, err := alice.engine.Members(ctx, testConversation)
	if err != nil {
		t.Fatalf("Members: %v", err)
	}
	assertMembers(t, members, Member{UserID: "alice", DeviceID: "device-a"})
}

func TestEngineMembersOfAnUnknownConversationAreRefused(t *testing.T) {
	dir := newFakeDirectory()
	alice := newTestEngine(t, dir, "alice", "device-a")

	if _, err := alice.engine.Members(context.Background(), "g_unknown"); !errors.Is(err, crypto.ErrMLSGroupNotFound) {
		t.Fatalf("error = %v, want crypto.ErrMLSGroupNotFound", err)
	}
}

// A member whose credential this package did not derive cannot be reported:
// a caller could neither add nor remove a member it cannot name.
func TestEngineMembersRefusesAnIdentityItDidNotDerive(t *testing.T) {
	ctx := context.Background()
	dir := newFakeDirectory()

	device, err := crypto.OpenMLSDevice(ctx, []byte("raw-identity"), newMemStateStore())
	if err != nil {
		t.Fatalf("OpenMLSDevice: %v", err)
	}
	t.Cleanup(func() { _ = device.Close() })
	engine, err := NewEngine(device, dir, Config{
		Local:          crypto.LocalContext{UserID: "alice", DeviceID: "device-a"},
		CipherSuite:    CipherSuite,
		GroupAuthority: dir.groups,
	})
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	t.Cleanup(func() { _ = engine.Close() })
	if err := engine.CreateGroup(ctx, testConversation); err != nil {
		t.Fatalf("CreateGroup: %v", err)
	}

	if _, err := engine.Members(ctx, testConversation); !errors.Is(err, ErrInvalidIdentifier) {
		t.Fatalf("error = %v, want ErrInvalidIdentifier", err)
	}
}
