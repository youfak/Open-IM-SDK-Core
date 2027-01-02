//go:build e2ee_cgo

package e2eemls

import (
	"context"
	"errors"
	"testing"

	"github.com/openimsdk/openim-sdk-core/v3/pkg/crypto"
	"github.com/openimsdk/openim-sdk-core/v3/pkg/deviceapi"
	pbdevice "github.com/openimsdk/protocol/device"
)

// failingDirectory is a directory that cannot be read at all.
type failingDirectory struct{}

func (failingDirectory) VerifiedDirectoryEntries(context.Context, string, int64, int32) (*pbdevice.GetDirectoryEntriesResp, error) {
	return nil, errors.New("test: the directory cannot be read")
}

func (failingDirectory) FetchVerifiedKeyPackage(context.Context, deviceapi.KeyPackageFetch, []byte) (*pbdevice.FetchKeyPackageResp, error) {
	return nil, errors.New("test: the directory cannot be read")
}

func (failingDirectory) UploadKeyPackages(context.Context, []deviceapi.KeyPackageUpload) (*pbdevice.UploadKeyPackagesResp, error) {
	return nil, errors.New("test: the directory cannot be read")
}

func (failingDirectory) ListRevocations(context.Context, string, int64, int32) (*pbdevice.ListDeviceRevocationsResp, error) {
	return nil, errors.New("test: the directory cannot be read")
}

func (failingDirectory) VerifyRevocationNotice(*pbdevice.DeviceRevocationNotice, []byte) error {
	return errors.New("test: the directory cannot be read")
}

// lapseEntry makes one directory entry expire before the clock of the
// directory.
func lapseEntry(dir *fakeDirectory, userID, deviceID string) {
	dir.mu.Lock()
	defer dir.mu.Unlock()
	if entry, ok := dir.entries[userID][deviceID]; ok {
		entry.ExpiresAt = dir.nowMs - 1
	}
}

func assertNoMembers(t *testing.T, got []Member) {
	t.Helper()
	if len(got) != 0 {
		t.Fatalf("got %+v, want nothing", got)
	}
}

func TestEngineReconcileListsEveryEligibleDeviceThatIsMissing(t *testing.T) {
	dir := newFakeDirectory()
	alice := newTestEngine(t, dir, "alice", "device-a")
	// Bob's device only has to be published for this test.
	newTestEngine(t, dir, "bob", "device-b")
	ctx := context.Background()

	if err := alice.engine.CreateGroup(ctx, testConversation); err != nil {
		t.Fatalf("CreateGroup: %v", err)
	}

	plan, err := alice.engine.Reconcile(ctx, testConversation, []string{"alice", "bob"})
	if err != nil {
		t.Fatalf("Reconcile: %v", err)
	}
	assertMembers(t, plan.Add, Member{UserID: "bob", DeviceID: "device-b"})
	assertNoMembers(t, plan.Remove)
}

func TestEngineReconcileReportsNothingWhenTheGroupMatches(t *testing.T) {
	dir := newFakeDirectory()
	alice := newTestEngine(t, dir, "alice", "device-a")
	bob := newTestEngine(t, dir, "bob", "device-b")
	ctx := context.Background()

	if err := alice.engine.CreateGroup(ctx, testConversation); err != nil {
		t.Fatalf("CreateGroup: %v", err)
	}
	bob.publishKeyPackages(t, 1)
	addMember(t, alice, bob)

	plan, err := alice.engine.Reconcile(ctx, testConversation, []string{"alice", "bob"})
	if err != nil {
		t.Fatalf("Reconcile: %v", err)
	}
	assertNoMembers(t, plan.Add)
	assertNoMembers(t, plan.Remove)
}

func TestEngineReconcileRemovesAMemberWhoseAccountIsNotListed(t *testing.T) {
	dir := newFakeDirectory()
	alice := newTestEngine(t, dir, "alice", "device-a")
	bob := newTestEngine(t, dir, "bob", "device-b")
	ctx := context.Background()

	if err := alice.engine.CreateGroup(ctx, testConversation); err != nil {
		t.Fatalf("CreateGroup: %v", err)
	}
	bob.publishKeyPackages(t, 1)
	addMember(t, alice, bob)

	plan, err := alice.engine.Reconcile(ctx, testConversation, []string{"alice"})
	if err != nil {
		t.Fatalf("Reconcile: %v", err)
	}
	assertNoMembers(t, plan.Add)
	assertMembers(t, plan.Remove, Member{UserID: "bob", DeviceID: "device-b"})
}

// A device whose directory entry lapsed still holds the group secrets it was
// given, so it must leave the group before the next message is sealed.
func TestEngineReconcileRemovesADeviceWhoseEntryLapsed(t *testing.T) {
	dir := newFakeDirectory()
	alice := newTestEngine(t, dir, "alice", "device-a")
	bob := newTestEngine(t, dir, "bob", "device-b")
	ctx := context.Background()

	if err := alice.engine.CreateGroup(ctx, testConversation); err != nil {
		t.Fatalf("CreateGroup: %v", err)
	}
	bob.publishKeyPackages(t, 1)
	addMember(t, alice, bob)
	lapseEntry(dir, "bob", "device-b")

	plan, err := alice.engine.Reconcile(ctx, testConversation, []string{"alice", "bob"})
	if err != nil {
		t.Fatalf("Reconcile: %v", err)
	}
	assertNoMembers(t, plan.Add)
	assertMembers(t, plan.Remove, Member{UserID: "bob", DeviceID: "device-b"})
}

func TestEngineReconcileRemovesADeviceThatIsNoLongerPublished(t *testing.T) {
	dir := newFakeDirectory()
	alice := newTestEngine(t, dir, "alice", "device-a")
	bob := newTestEngine(t, dir, "bob", "device-b")
	ctx := context.Background()

	if err := alice.engine.CreateGroup(ctx, testConversation); err != nil {
		t.Fatalf("CreateGroup: %v", err)
	}
	bob.publishKeyPackages(t, 1)
	addMember(t, alice, bob)
	dir.unpublish("bob", "device-b")

	plan, err := alice.engine.Reconcile(ctx, testConversation, []string{"alice", "bob"})
	if err != nil {
		t.Fatalf("Reconcile: %v", err)
	}
	assertNoMembers(t, plan.Add)
	assertMembers(t, plan.Remove, Member{UserID: "bob", DeviceID: "device-b"})
}

// A plan built from a directory that could not be read could remove a device
// that is still authorized, so the whole call is refused.
func TestEngineReconcileRefusesADirectoryItCannotRead(t *testing.T) {
	ctx := context.Background()
	identity, err := DeviceIdentity("alice", "device-a")
	if err != nil {
		t.Fatalf("DeviceIdentity: %v", err)
	}
	device, err := crypto.OpenMLSDevice(ctx, identity, newMemStateStore())
	if err != nil {
		t.Fatalf("OpenMLSDevice: %v", err)
	}
	t.Cleanup(func() { _ = device.Close() })
	engine, err := NewEngine(device, failingDirectory{}, Config{
		Local:          crypto.LocalContext{UserID: "alice", DeviceID: "device-a"},
		CipherSuite:    CipherSuite,
		GroupAuthority: newFakeGroupAuthority(),
	})
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	t.Cleanup(func() { _ = engine.Close() })
	if err := engine.CreateGroup(ctx, testConversation); err != nil {
		t.Fatalf("CreateGroup: %v", err)
	}

	if _, err := engine.Reconcile(ctx, testConversation, []string{"alice"}); !errors.Is(err, ErrDeviceNotReady) {
		t.Fatalf("error = %v, want ErrDeviceNotReady", err)
	}
}

func TestEngineReconcileRefusesAnEmptyAccount(t *testing.T) {
	dir := newFakeDirectory()
	alice := newTestEngine(t, dir, "alice", "device-a")
	ctx := context.Background()

	if err := alice.engine.CreateGroup(ctx, testConversation); err != nil {
		t.Fatalf("CreateGroup: %v", err)
	}
	if _, err := alice.engine.Reconcile(ctx, testConversation, []string{""}); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("error = %v, want ErrInvalidRequest", err)
	}
}

func TestEngineReconcileRefusesAnUnknownConversation(t *testing.T) {
	dir := newFakeDirectory()
	alice := newTestEngine(t, dir, "alice", "device-a")

	if _, err := alice.engine.Reconcile(context.Background(), "g_unknown", []string{"alice"}); !errors.Is(err, crypto.ErrMLSGroupNotFound) {
		t.Fatalf("error = %v, want crypto.ErrMLSGroupNotFound", err)
	}
}

// Applying the plan makes the group hold exactly the eligible devices.
func TestEngineReconcilePlanMakesTheGroupMatch(t *testing.T) {
	dir := newFakeDirectory()
	alice := newTestEngine(t, dir, "alice", "device-a")
	aliceSecond := newTestEngine(t, dir, "alice", "device-a2")
	bob := newTestEngine(t, dir, "bob", "device-b")
	ctx := context.Background()

	if err := alice.engine.CreateGroup(ctx, testConversation); err != nil {
		t.Fatalf("CreateGroup: %v", err)
	}
	bob.publishKeyPackages(t, 1)
	aliceSecond.publishKeyPackages(t, 1)

	plan, err := alice.engine.Reconcile(ctx, testConversation, []string{"alice", "bob"})
	if err != nil {
		t.Fatalf("Reconcile: %v", err)
	}
	assertMembers(t, plan.Add,
		Member{UserID: "alice", DeviceID: "device-a2"},
		Member{UserID: "bob", DeviceID: "device-b"},
	)
	assertNoMembers(t, plan.Remove)

	targets := map[Member]*testEngine{
		{UserID: "alice", DeviceID: "device-a2"}: aliceSecond,
		{UserID: "bob", DeviceID: "device-b"}:    bob,
	}
	for _, member := range plan.Add {
		addMember(t, alice, targets[member])
	}

	members, err := alice.engine.Members(ctx, testConversation)
	if err != nil {
		t.Fatalf("Members: %v", err)
	}
	assertMembers(t, members,
		Member{UserID: "alice", DeviceID: "device-a"},
		Member{UserID: "alice", DeviceID: "device-a2"},
		Member{UserID: "bob", DeviceID: "device-b"},
	)

	after, err := alice.engine.Reconcile(ctx, testConversation, []string{"alice", "bob"})
	if err != nil {
		t.Fatalf("second Reconcile: %v", err)
	}
	assertNoMembers(t, after.Add)
	assertNoMembers(t, after.Remove)
}
