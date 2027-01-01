//go:build e2ee_cgo

package e2eemls

import (
	"context"
	"errors"
	"testing"

	pbe2ee "github.com/openimsdk/protocol/e2ee"
	"github.com/openimsdk/protocol/sdkws"
)

// Control messages travel on the message path of a group: a Commit every
// existing member must apply, and a Welcome the new member joins from.

const (
	kindCommit  = pbe2ee.MLSMessageKind_MLS_MESSAGE_KIND_COMMIT
	kindWelcome = pbe2ee.MLSMessageKind_MLS_MESSAGE_KIND_WELCOME
	kindApp     = pbe2ee.MLSMessageKind_MLS_MESSAGE_KIND_APPLICATION
)

// controlGroup returns a group that holds alice and bob, and carol, which is
// not a member yet.
func controlGroup(t *testing.T) (*testEngine, *testEngine, *testEngine) {
	t.Helper()
	dir := newFakeDirectory()
	alice := newTestEngine(t, dir, "alice", "device-a")
	bob := newTestEngine(t, dir, "bob", "device-b")
	carol := newTestEngine(t, dir, "carol", "device-c")
	ctx := context.Background()

	if err := alice.engine.CreateGroup(ctx, testConversation); err != nil {
		t.Fatalf("CreateGroup: %v", err)
	}
	bob.publishKeyPackages(t, 1)
	addMember(t, alice, bob)
	carol.publishKeyPackages(t, 1)
	return alice, bob, carol
}

// addCarol adds carol and returns the Commit and the Welcome it produced.
func addCarol(t *testing.T, alice, carol *testEngine) ([]byte, []byte) {
	t.Helper()
	commit, welcome, err := alice.engine.AddMember(context.Background(), testConversation, carol.userID, carol.deviceID)
	if err != nil {
		t.Fatalf("AddMember: %v", err)
	}
	return commit, welcome
}

func TestControlEnvelopeCarriesACommit(t *testing.T) {
	alice, _, carol := controlGroup(t)
	commit, _ := addCarol(t, alice, carol)

	env, err := alice.engine.ControlEnvelope(context.Background(), testConversation, kindCommit, commit)
	if err != nil {
		t.Fatalf("ControlEnvelope: %v", err)
	}
	if env.Mls == nil || env.Mls.Kind != kindCommit {
		t.Fatalf("envelope kind = %v, want a commit", env.GetMls().GetKind())
	}
	if string(env.Mls.Message) != string(commit) {
		t.Fatal("the envelope must carry the commit unchanged")
	}
	if env.SenderUserID != alice.userID || env.SenderDeviceID != alice.deviceID {
		t.Fatalf("envelope sender = %s/%s, want %s/%s", env.SenderUserID, env.SenderDeviceID, alice.userID, alice.deviceID)
	}
	if env.ConversationID != testConversation {
		t.Fatalf("envelope conversation = %q, want %q", env.ConversationID, testConversation)
	}
}

func TestControlEnvelopeRefusesAnApplicationKind(t *testing.T) {
	alice, _, _ := controlGroup(t)

	if _, err := alice.engine.ControlEnvelope(context.Background(), testConversation, kindApp, []byte("x")); !errors.Is(err, ErrEnvelopeRejected) {
		t.Fatalf("err = %v, want ErrEnvelopeRejected", err)
	}
	if _, err := alice.engine.ControlEnvelope(context.Background(), testConversation, kindCommit, nil); !errors.Is(err, ErrEnvelopeRejected) {
		t.Fatalf("err = %v, want ErrEnvelopeRejected", err)
	}
	if _, err := alice.engine.ControlEnvelope(context.Background(), "", kindCommit, []byte("x")); !errors.Is(err, ErrEnvelopeRejected) {
		t.Fatalf("err = %v, want ErrEnvelopeRejected", err)
	}
}

func TestControlEnvelopeRefusesWhenTheSenderIsNotPublished(t *testing.T) {
	alice, _, carol := controlGroup(t)
	commit, _ := addCarol(t, alice, carol)
	alice.dir.unpublish(alice.userID, alice.deviceID)

	if _, err := alice.engine.ControlEnvelope(context.Background(), testConversation, kindCommit, commit); !errors.Is(err, ErrLocalDeviceNotEligible) {
		t.Fatalf("err = %v, want ErrLocalDeviceNotEligible", err)
	}
}

func TestApplyControlAppliesACommitToAnExistingMember(t *testing.T) {
	alice, bob, carol := controlGroup(t)
	commit, _ := addCarol(t, alice, carol)
	ctx := context.Background()

	env, err := alice.engine.ControlEnvelope(ctx, testConversation, kindCommit, commit)
	if err != nil {
		t.Fatalf("ControlEnvelope: %v", err)
	}
	outcome, err := bob.engine.ApplyControl(ctx, env)
	if err != nil {
		t.Fatalf("ApplyControl: %v", err)
	}
	if outcome.Kind != kindCommit {
		t.Fatalf("outcome kind = %v, want a commit", outcome.Kind)
	}
	if outcome.ConversationID != testConversation {
		t.Fatalf("outcome conversation = %q, want %q", outcome.ConversationID, testConversation)
	}

	// The member that applied the commit opens a message of the new epoch.
	app, err := alice.engine.Encrypt(ctx, Message{ConversationID: testConversation, MessageID: "m1", Plaintext: []byte("after the commit")})
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	opened, err := bob.engine.Decrypt(ctx, app)
	if err != nil {
		t.Fatalf("Decrypt: %v", err)
	}
	if string(opened.Plaintext) != "after the commit" {
		t.Fatalf("opened %q", opened.Plaintext)
	}
}

func TestApplyControlJoinsANewMemberFromAWelcome(t *testing.T) {
	alice, _, carol := controlGroup(t)
	_, welcome := addCarol(t, alice, carol)
	ctx := context.Background()

	env, err := alice.engine.ControlEnvelope(ctx, testConversation, kindWelcome, welcome)
	if err != nil {
		t.Fatalf("ControlEnvelope: %v", err)
	}
	outcome, err := carol.engine.ApplyControl(ctx, env)
	if err != nil {
		t.Fatalf("ApplyControl: %v", err)
	}
	if outcome.Kind != kindWelcome {
		t.Fatalf("outcome kind = %v, want a welcome", outcome.Kind)
	}
	if outcome.ConversationID != testConversation {
		t.Fatalf("outcome conversation = %q, want %q", outcome.ConversationID, testConversation)
	}

	app, err := alice.engine.Encrypt(ctx, Message{ConversationID: testConversation, MessageID: "m2", Plaintext: []byte("hello carol")})
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	opened, err := carol.engine.Decrypt(ctx, app)
	if err != nil {
		t.Fatalf("Decrypt: %v", err)
	}
	if string(opened.Plaintext) != "hello carol" {
		t.Fatalf("opened %q", opened.Plaintext)
	}
}

// A Welcome is addressed to the device that joins. A member that already
// holds the group must not join again, and its group must stay as it was.
func TestApplyControlRefusesAWelcomeForAMemberThatHoldsTheGroup(t *testing.T) {
	alice, bob, carol := controlGroup(t)
	_, welcome := addCarol(t, alice, carol)
	ctx := context.Background()

	before, err := bob.engine.Members(ctx, testConversation)
	if err != nil {
		t.Fatalf("Members: %v", err)
	}
	env, err := alice.engine.ControlEnvelope(ctx, testConversation, kindWelcome, welcome)
	if err != nil {
		t.Fatalf("ControlEnvelope: %v", err)
	}
	if _, err := bob.engine.ApplyControl(ctx, env); !errors.Is(err, ErrControlNotForThisDevice) {
		t.Fatalf("err = %v, want ErrControlNotForThisDevice", err)
	}
	after, err := bob.engine.Members(ctx, testConversation)
	if err != nil {
		t.Fatalf("Members: %v", err)
	}
	if len(after) != len(before) {
		t.Fatalf("members = %v, want %v", after, before)
	}
}

func TestApplyControlRefusesAnApplicationEnvelope(t *testing.T) {
	alice, bob, _ := controlGroup(t)
	ctx := context.Background()

	app, err := alice.engine.Encrypt(ctx, Message{ConversationID: testConversation, MessageID: "m3", Plaintext: []byte("body")})
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	if _, err := bob.engine.ApplyControl(ctx, app); !errors.Is(err, ErrEnvelopeRejected) {
		t.Fatalf("err = %v, want ErrEnvelopeRejected", err)
	}
	if _, err := bob.engine.ApplyControl(ctx, nil); !errors.Is(err, ErrEnvelopeRejected) {
		t.Fatalf("err = %v, want ErrEnvelopeRejected", err)
	}
}

func TestApplyControlRefusesAnUnpublishedSender(t *testing.T) {
	alice, bob, carol := controlGroup(t)
	commit, _ := addCarol(t, alice, carol)
	ctx := context.Background()

	env, err := alice.engine.ControlEnvelope(ctx, testConversation, kindCommit, commit)
	if err != nil {
		t.Fatalf("ControlEnvelope: %v", err)
	}
	alice.dir.unpublish(alice.userID, alice.deviceID)

	if _, err := bob.engine.ApplyControl(ctx, env); !errors.Is(err, ErrSenderNotEligible) {
		t.Fatalf("err = %v, want ErrSenderNotEligible", err)
	}
}

func TestApplyControlRefusesACommitOfAnotherConversation(t *testing.T) {
	alice, bob, carol := controlGroup(t)
	commit, _ := addCarol(t, alice, carol)
	ctx := context.Background()

	env, err := alice.engine.ControlEnvelope(ctx, testConversation, kindCommit, commit)
	if err != nil {
		t.Fatalf("ControlEnvelope: %v", err)
	}
	env.ConversationID = "g_other"

	if _, err := bob.engine.ApplyControl(ctx, env); !errors.Is(err, ErrEnvelopeRejected) {
		t.Fatalf("err = %v, want ErrEnvelopeRejected", err)
	}
}

func TestAttachControlEnvelopeClearsTheBodyAndRefusesAnApplication(t *testing.T) {
	alice, _, carol := controlGroup(t)
	commit, _ := addCarol(t, alice, carol)
	ctx := context.Background()

	env, err := alice.engine.ControlEnvelope(ctx, testConversation, kindCommit, commit)
	if err != nil {
		t.Fatalf("ControlEnvelope: %v", err)
	}
	msg := &sdkws.MsgData{
		ClientMsgID: "control-1",
		SendID:      alice.userID,
		GroupID:     "group-1",
		SessionType: 2,
		Content:     []byte("a body must never travel with a control message"),
	}
	if err := AttachControlEnvelope(msg, env); err != nil {
		t.Fatalf("AttachControlEnvelope: %v", err)
	}
	if msg.GetE2EeEnvelope() != env {
		t.Fatal("the envelope was not attached")
	}
	if len(msg.Content) != 0 {
		t.Fatalf("the body survived: %q", msg.Content)
	}

	app, err := alice.engine.Encrypt(ctx, Message{ConversationID: testConversation, MessageID: "m4", Plaintext: []byte("body")})
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	other := &sdkws.MsgData{ClientMsgID: "control-2", SendID: alice.userID, GroupID: "group-1", SessionType: 2}
	if err := AttachControlEnvelope(other, app); !errors.Is(err, ErrEnvelopeRejected) {
		t.Fatalf("err = %v, want ErrEnvelopeRejected", err)
	}
	single := &sdkws.MsgData{ClientMsgID: "control-3", SendID: alice.userID, SessionType: 1}
	if err := AttachControlEnvelope(single, env); !errors.Is(err, ErrEnvelopeRejected) {
		t.Fatalf("err = %v, want ErrEnvelopeRejected", err)
	}
	if err := AttachControlEnvelope(msg, env); !errors.Is(err, ErrEnvelopeRejected) {
		t.Fatalf("err = %v, want ErrEnvelopeRejected", err)
	}
}