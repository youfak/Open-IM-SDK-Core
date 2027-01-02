//go:build e2ee_cgo

package e2eemls

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"testing"

	pbe2ee "github.com/openimsdk/protocol/e2ee"
)

// A control message may only remove a device its own account revoked, and it
// may only add a device its own account publishes. Every refusal below
// happens before the group of this device is touched.

// authorityGroup returns a group that holds alice, bob and carol.
func authorityGroup(t *testing.T) (*testEngine, *testEngine, *testEngine) {
	t.Helper()
	dir := newFakeDirectory()
	alice := newTestEngine(t, dir, "alice", "device-a")
	bob := newTestEngine(t, dir, "bob", "device-b")
	carol := newTestEngine(t, dir, "carol", "device-c")
	ctx := context.Background()

	if err := alice.engine.CreateGroup(ctx, testConversation); err != nil {
		t.Fatalf("CreateGroup: %v", err)
	}
	deliverAdd(t, alice, bob)
	deliverAdd(t, alice, carol, bob)
	return alice, bob, carol
}

// deliverAdd adds joiner to the group of adder, applies the Commit on every
// other member and joins the new member from the Welcome.
func deliverAdd(t *testing.T, adder, joiner *testEngine, members ...*testEngine) {
	t.Helper()
	ctx := context.Background()
	joiner.publishKeyPackages(t, 1)
	commit, welcome, err := adder.engine.AddMember(ctx, testConversation, joiner.userID, joiner.deviceID)
	if err != nil {
		t.Fatalf("AddMember: %v", err)
	}
	commitEnv := commitEnvelope(t, adder, commit)
	welcomeEnv, err := adder.engine.ControlEnvelope(ctx, testConversation, kindWelcome, welcome)
	if err != nil {
		t.Fatalf("ControlEnvelope: %v", err)
	}
	for _, member := range members {
		if _, err := member.engine.ApplyControl(ctx, commitEnv); err != nil {
			t.Fatalf("ApplyControl commit: %v", err)
		}
	}
	if _, err := joiner.engine.ApplyControl(ctx, welcomeEnv); err != nil {
		t.Fatalf("ApplyControl welcome: %v", err)
	}
}

// commitEnvelope wraps a Commit in the envelope its sender delivers.
func commitEnvelope(t *testing.T, from *testEngine, commit []byte) *pbe2ee.EncryptedEnvelope {
	t.Helper()
	env, err := from.engine.ControlEnvelope(context.Background(), testConversation, kindCommit, commit)
	if err != nil {
		t.Fatalf("ControlEnvelope: %v", err)
	}
	return env
}

// removalCommit builds the Commit that removes one device on the raw device
// of the sender, so that a test can produce a change the engine itself would
// refuse to make.
func removalCommit(t *testing.T, from *testEngine, targetUserID, targetDeviceID string) []byte {
	t.Helper()
	groupID, err := GroupID(testConversation)
	if err != nil {
		t.Fatalf("GroupID: %v", err)
	}
	identity, err := DeviceIdentity(targetUserID, targetDeviceID)
	if err != nil {
		t.Fatalf("DeviceIdentity: %v", err)
	}
	commit, err := from.device.RemoveMember(context.Background(), groupID, identity)
	if err != nil {
		t.Fatalf("RemoveMember: %v", err)
	}
	return commit
}

// revokeDevice records signed evidence that an account revoked one of its
// devices, and returns the device that signed it.
func revokeDevice(t *testing.T, dir *fakeDirectory, userID, deviceID string) *testSigner {
	t.Helper()
	revoker := dir.publishSigningDevice(t, userID, "")
	dir.appendNotice(userID, signedRevocation(t, userID, deviceID, revoker))
	return revoker
}

// assertUnchanged proves that a refused control message left the group of one
// device exactly as it was.
func assertUnchanged(t *testing.T, engine *Engine, before []Member, epochBefore uint64) {
	t.Helper()
	after, err := engine.Members(context.Background(), testConversation)
	if err != nil {
		t.Fatalf("Members: %v", err)
	}
	assertMembers(t, after, before...)
	epochAfter, err := engine.Epoch(testConversation)
	if err != nil {
		t.Fatalf("Epoch: %v", err)
	}
	if epochAfter != epochBefore {
		t.Fatalf("epoch = %d, want %d", epochAfter, epochBefore)
	}
}

func TestApplyControlRefusesACommitThatRemovesADeviceWithoutEvidence(t *testing.T) {
	alice, _, carol := authorityGroup(t)
	ctx := context.Background()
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

	if _, err := carol.engine.ApplyControl(ctx, env); !errors.Is(err, ErrRemovalNotAuthorized) {
		t.Fatalf("err = %v, want ErrRemovalNotAuthorized", err)
	}
	assertUnchanged(t, carol.engine, before, epochBefore)
}

func TestApplyControlAppliesACommitThatRemovesARevokedDevice(t *testing.T) {
	alice, _, carol := authorityGroup(t)
	ctx := context.Background()
	revokeDevice(t, alice.dir, "bob", "device-b")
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

func TestApplyControlRefusesEvidenceThatDoesNotCoverTheRemovedDevice(t *testing.T) {
	cases := map[string]func(t *testing.T, dir *fakeDirectory, revoker *testSigner){
		"evidence of another device": func(t *testing.T, dir *fakeDirectory, revoker *testSigner) {
			dir.appendNotice("bob", signedRevocation(t, "bob", "device-x", revoker))
		},
		"evidence of another account": func(t *testing.T, dir *fakeDirectory, revoker *testSigner) {
			dir.appendNotice("bob", signedRevocation(t, "alice", "device-b", revoker))
		},
		"evidence signed by another key": func(t *testing.T, dir *fakeDirectory, revoker *testSigner) {
			_, other, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				t.Fatalf("GenerateKey: %v", err)
			}
			dir.appendNotice("bob", signedRevocationBy(t, "bob", "device-b", revoker, other))
		},
		"evidence of an unknown key version": func(t *testing.T, dir *fakeDirectory, revoker *testSigner) {
			notice := signedRevocation(t, "bob", "device-b", revoker)
			notice.AuthorizingKeyVersion = int64(revoker.keyVersion) + 1
			dir.appendNotice("bob", notice)
		},
	}
	for name, record := range cases {
		t.Run(name, func(t *testing.T) {
			alice, _, carol := authorityGroup(t)
			ctx := context.Background()
			revoker := alice.dir.publishSigningDevice(t, "bob", "")
			record(t, alice.dir, revoker)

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

			if _, err := carol.engine.ApplyControl(ctx, env); !errors.Is(err, ErrRemovalNotAuthorized) {
				t.Fatalf("err = %v, want ErrRemovalNotAuthorized", err)
			}
			assertUnchanged(t, carol.engine, before, epochBefore)
		})
	}
}

func TestApplyControlRefusesACommitThatAddsADeviceItsAccountDoesNotPublish(t *testing.T) {
	alice, _, carol := authorityGroup(t)
	ctx := context.Background()
	dave := newTestEngine(t, alice.dir, "dave", "device-d")
	dave.publishKeyPackages(t, 1)
	commit, _, err := alice.engine.AddMember(ctx, testConversation, dave.userID, dave.deviceID)
	if err != nil {
		t.Fatalf("AddMember: %v", err)
	}
	alice.dir.unpublish(dave.userID, dave.deviceID)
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

func TestApplyControlRefusesWhenTheEvidenceCannotBeRead(t *testing.T) {
	alice, _, carol := authorityGroup(t)
	ctx := context.Background()
	revokeDevice(t, alice.dir, "bob", "device-b")
	alice.dir.setRevocationError(errors.New("the evidence is unavailable"))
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
}

func TestRemoveMemberRefusesADeviceItsAccountDidNotRevoke(t *testing.T) {
	alice, _, _ := authorityGroup(t)
	ctx := context.Background()
	before, err := alice.engine.Members(ctx, testConversation)
	if err != nil {
		t.Fatalf("Members: %v", err)
	}
	epochBefore, err := alice.engine.Epoch(testConversation)
	if err != nil {
		t.Fatalf("Epoch: %v", err)
	}

	if _, err := alice.engine.RemoveMember(ctx, testConversation, "bob", "device-b"); !errors.Is(err, ErrRemovalNotAuthorized) {
		t.Fatalf("err = %v, want ErrRemovalNotAuthorized", err)
	}
	assertUnchanged(t, alice.engine, before, epochBefore)
}

func TestRemoveMemberRemovesARevokedDevice(t *testing.T) {
	alice, _, _ := authorityGroup(t)
	ctx := context.Background()
	revokeDevice(t, alice.dir, "bob", "device-b")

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
