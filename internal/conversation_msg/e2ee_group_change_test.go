package conversation_msg

import (
	"context"
	"errors"
	"testing"

	"github.com/openimsdk/openim-sdk-core/v3/pkg/e2eemls"
	"github.com/openimsdk/openim-sdk-core/v3/pkg/e2eesignal"
	pbe2ee "github.com/openimsdk/protocol/e2ee"
	"github.com/openimsdk/protocol/sdkws"
)

// A change of the members of a group must reach the other members before this
// device seals another message of that group: a member that never received the
// Commit refuses every message of the new epoch, and a device that was removed
// must stop receiving group messages.
//
// The send of a group conversation is therefore blocked from the moment its
// group changes until every control message of that change was accepted by
// the server.

var (
	aliceDevice = e2eemls.Member{UserID: "user-a", DeviceID: "device-a"}
	bobDevice   = e2eemls.Member{UserID: "user-b", DeviceID: "device-b"}
)

// fakeGroupEngine is an MLS engine that also changes the members of a group.
type fakeGroupEngine struct {
	fakeMLSEngine

	members      []e2eemls.Member
	membersErr   error
	membersCalls int

	addCommit  []byte
	addWelcome []byte
	addErr     error
	addCalls   int

	removeCommit []byte
	removeErr    error
	removeCalls  int

	// changeOnError makes a refused change take effect anyway, the way an
	// engine that fails after it advanced the group does.
	changeOnError bool
}

func newFakeGroupEngine(members ...e2eemls.Member) *fakeGroupEngine {
	f := &fakeGroupEngine{members: append([]e2eemls.Member(nil), members...)}
	f.fakeMLSEngine.control = func(conversationID string, kind pbe2ee.MLSMessageKind, message []byte) (*pbe2ee.EncryptedEnvelope, error) {
		env := controlGroupEnvelope(kind, "user-a", "device-a", conversationID)
		env.Mls.Message = append([]byte(nil), message...)
		return env, nil
	}
	return f
}

func (f *fakeGroupEngine) Members(_ context.Context, _ string) ([]e2eemls.Member, error) {
	f.membersCalls++
	if f.membersErr != nil {
		return nil, f.membersErr
	}
	return append([]e2eemls.Member(nil), f.members...), nil
}

func (f *fakeGroupEngine) AddMember(_ context.Context, _, userID, deviceID string) ([]byte, []byte, error) {
	f.addCalls++
	if f.addErr != nil {
		if f.changeOnError {
			f.members = append(f.members, e2eemls.Member{UserID: userID, DeviceID: deviceID})
		}
		return nil, nil, f.addErr
	}
	f.members = append(f.members, e2eemls.Member{UserID: userID, DeviceID: deviceID})
	return f.addCommit, f.addWelcome, nil
}

func (f *fakeGroupEngine) RemoveMember(_ context.Context, _, userID, deviceID string) ([]byte, error) {
	f.removeCalls++
	if f.removeErr != nil {
		if f.changeOnError {
			f.members = withoutMember(f.members, userID, deviceID)
		}
		return nil, f.removeErr
	}
	f.members = withoutMember(f.members, userID, deviceID)
	return f.removeCommit, nil
}

func withoutMember(members []e2eemls.Member, userID, deviceID string) []e2eemls.Member {
	out := make([]e2eemls.Member, 0, len(members))
	for _, member := range members {
		if member.UserID == userID && member.DeviceID == deviceID {
			continue
		}
		out = append(out, member)
	}
	return out
}

// sealingGroupEngine is a group engine whose seal produces an envelope.
func sealingGroupEngine() *fakeGroupEngine {
	f := newFakeGroupEngine(aliceDevice, bobDevice)
	f.fakeMLSEngine.seal = func(e2eemls.Message) (*pbe2ee.EncryptedEnvelope, error) {
		return validGroupEnvelope("user-a", "device-a", groupConversation), nil
	}
	return f
}

// recordingControlSender records the control messages that left this process
// and fails the one at errAt, when errAt is not negative.
type recordingControlSender struct {
	sent  []*sdkws.MsgData
	errAt int
	err   error
	// onSend runs before a control message is recorded as sent.
	onSend func(*sdkws.MsgData)
}

func newRecordingControlSender() *recordingControlSender {
	return &recordingControlSender{errAt: -1}
}

func (r *recordingControlSender) send(_ context.Context, ws *sdkws.MsgData) error {
	if r.onSend != nil {
		r.onSend(ws)
	}
	r.sent = append(r.sent, ws)
	if r.errAt >= 0 && len(r.sent)-1 == r.errAt {
		return r.err
	}
	return nil
}

func groupChangeConversation(engine *fakeGroupEngine, sender *recordingControlSender) *Conversation {
	c := newConversationWith(E2EEPolicy{MLSEngine: engine, Required: true})
	c.loginUserID = "user-a"
	if sender != nil {
		c.controlSender = sender.send
	}
	return c
}

const (
	commitKind  = pbe2ee.MLSMessageKind_MLS_MESSAGE_KIND_COMMIT
	welcomeKind = pbe2ee.MLSMessageKind_MLS_MESSAGE_KIND_WELCOME
)

// A group whose membership change was not delivered sends nothing, and the
// refusal happens before any key material is touched.
func TestGroupSealOutboundRefusesWhileAMembershipChangeIsUndelivered(t *testing.T) {
	engine := sealingGroupEngine()
	c := newConversationWith(E2EEPolicy{MLSEngine: engine, Required: true})
	if _, err := c.BlockGroupSend(groupConversation); err != nil {
		t.Fatalf("BlockGroupSend: %v", err)
	}
	ws := groupOutboundMessage()

	err := c.sealOutbound(context.Background(), ws, groupConversation)
	if !errors.Is(err, ErrGroupSendBlocked) {
		t.Fatalf("err = %v, want ErrGroupSendBlocked", err)
	}
	if engine.encryptCalls != 0 {
		t.Fatal("a blocked group must not reach the engine")
	}
	if len(ws.Content) == 0 || ws.GetE2EeEnvelope() != nil {
		t.Fatal("a refused message must be left untouched")
	}
}

// The group sends again once the change was delivered.
func TestGroupSealOutboundResumesWhenTheChangeIsDelivered(t *testing.T) {
	engine := sealingGroupEngine()
	c := newConversationWith(E2EEPolicy{MLSEngine: engine, Required: true})
	block, err := c.BlockGroupSend(groupConversation)
	if err != nil {
		t.Fatalf("BlockGroupSend: %v", err)
	}
	if !c.GroupSendBlocked(groupConversation) {
		t.Fatal("a group whose change is undelivered must report that it is blocked")
	}

	block.Release()
	if c.GroupSendBlocked(groupConversation) {
		t.Fatal("a released block must not keep the group blocked")
	}
	ws := groupOutboundMessage()
	if err := c.sealOutbound(context.Background(), ws, groupConversation); err != nil {
		t.Fatalf("sealOutbound: %v", err)
	}
	if ws.GetE2EeEnvelope() == nil {
		t.Fatal("the envelope was not attached")
	}
}

// A block of a group never stops a single chat.
func TestGroupSendBlockLeavesASingleChatAlone(t *testing.T) {
	engine := &fakeEngine{seal: func(e2eesignal.Message) (*pbe2ee.EncryptedEnvelope, error) {
		return validEnvelope("user-a", "device-a", "si_user-a_user-b"), nil
	}}
	c := newConversationWith(E2EEPolicy{Engine: engine, Required: true})
	if _, err := c.BlockGroupSend(groupConversation); err != nil {
		t.Fatalf("BlockGroupSend: %v", err)
	}

	if err := c.sealOutbound(context.Background(), outboundMessage(), "si_user-a_user-b"); err != nil {
		t.Fatalf("a group block must not stop a single chat: %v", err)
	}
}

func TestBlockGroupSendRefusesAnEmptyConversation(t *testing.T) {
	c := newConversationWith(E2EEPolicy{})

	if _, err := c.BlockGroupSend(""); err == nil {
		t.Fatal("a block without a conversation must be refused")
	}
}

// Two undelivered changes of one group need two deliveries: one block must
// never release another, and releasing a block twice must release nothing.
func TestGroupSendStaysBlockedUntilEveryBlockIsReleased(t *testing.T) {
	c := newConversationWith(E2EEPolicy{Required: true})
	first, err := c.BlockGroupSend(groupConversation)
	if err != nil {
		t.Fatalf("first BlockGroupSend: %v", err)
	}
	second, err := c.BlockGroupSend(groupConversation)
	if err != nil {
		t.Fatalf("second BlockGroupSend: %v", err)
	}
	if !c.GroupSendBlocked(groupConversation) {
		t.Fatal("a group with an undelivered change must be blocked")
	}
	if c.GroupSendBlocked("g_group-2") {
		t.Fatal("a block must cover its own conversation only")
	}

	first.Release()
	first.Release()
	if !c.GroupSendBlocked(groupConversation) {
		t.Fatal("releasing one change must not unblock a group that holds another undelivered change")
	}

	second.Release()
	if c.GroupSendBlocked(groupConversation) {
		t.Fatal("a group whose changes were all delivered must send again")
	}
}

// A removal delivers the Commit and releases the block.
func TestRemoveGroupMemberDeliversTheCommitAndReleasesTheBlock(t *testing.T) {
	engine := newFakeGroupEngine(aliceDevice, bobDevice)
	engine.removeCommit = []byte("commit-bytes")
	sender := newRecordingControlSender()
	c := groupChangeConversation(engine, sender)

	if err := c.RemoveGroupMember(context.Background(), groupConversation, "group-1",
		"user-b", "device-b", "control-1"); err != nil {
		t.Fatalf("RemoveGroupMember: %v", err)
	}
	if engine.removeCalls != 1 {
		t.Fatalf("the engine was asked %d times, want 1", engine.removeCalls)
	}
	if len(sender.sent) != 1 {
		t.Fatalf("sent %d control messages, want 1", len(sender.sent))
	}
	ws := sender.sent[0]
	if ws.ClientMsgID != "control-1" || ws.GroupID != "group-1" {
		t.Fatalf("control message = %s/%s", ws.ClientMsgID, ws.GroupID)
	}
	if len(ws.Content) != 0 {
		t.Fatalf("a control message must carry no body: %q", ws.Content)
	}
	mls := ws.GetE2EeEnvelope().GetMls()
	if mls == nil || mls.GetKind() != commitKind {
		t.Fatalf("the control message does not carry a commit: %v", mls)
	}
	if string(mls.GetMessage()) != "commit-bytes" {
		t.Fatalf("commit = %q, want the commit the engine produced", mls.GetMessage())
	}
	if c.GroupSendBlocked(groupConversation) {
		t.Fatal("the group must send again once the commit was delivered")
	}
}

// A removal whose Commit was not delivered keeps the group blocked: this
// device holds a group the other members do not have.
func TestRemoveGroupMemberKeepsTheGroupBlockedWhenTheCommitIsNotDelivered(t *testing.T) {
	engine := newFakeGroupEngine(aliceDevice, bobDevice)
	engine.removeCommit = []byte("commit-bytes")
	c := groupChangeConversation(engine, nil)

	err := c.RemoveGroupMember(context.Background(), groupConversation, "group-1",
		"user-b", "device-b", "control-1")
	if !errors.Is(err, ErrGroupChangeNotDelivered) {
		t.Fatalf("err = %v, want ErrGroupChangeNotDelivered", err)
	}
	if !c.GroupSendBlocked(groupConversation) {
		t.Fatal("a group whose commit was not delivered must stay blocked")
	}
}

// A change the engine refused, and that left the group as it was, blocks
// nothing and sends nothing.
func TestRemoveGroupMemberReleasesTheBlockWhenNothingChanged(t *testing.T) {
	engine := newFakeGroupEngine(aliceDevice, bobDevice)
	engine.removeErr = errors.New("no such member")
	sender := newRecordingControlSender()
	c := groupChangeConversation(engine, sender)

	err := c.RemoveGroupMember(context.Background(), groupConversation, "group-1",
		"user-b", "device-b", "control-1")
	if err == nil {
		t.Fatal("a refused change must be reported")
	}
	if errors.Is(err, ErrGroupChangeNotDelivered) {
		t.Fatalf("a change that did not happen must not be reported as undelivered: %v", err)
	}
	if c.GroupSendBlocked(groupConversation) {
		t.Fatal("a group that did not change must not stay blocked")
	}
	if len(sender.sent) != 0 {
		t.Fatal("nothing may be sent for a change that did not happen")
	}
}

// An engine that changed the group and then failed leaves this device
// holding a change it cannot deliver, so the group stays blocked.
func TestRemoveGroupMemberKeepsTheGroupBlockedWhenTheMembershipChangedDespiteTheError(t *testing.T) {
	engine := newFakeGroupEngine(aliceDevice, bobDevice)
	engine.removeErr = errors.New("the commit was lost")
	engine.changeOnError = true
	sender := newRecordingControlSender()
	c := groupChangeConversation(engine, sender)

	err := c.RemoveGroupMember(context.Background(), groupConversation, "group-1",
		"user-b", "device-b", "control-1")
	if !errors.Is(err, ErrGroupChangeNotDelivered) {
		t.Fatalf("err = %v, want ErrGroupChangeNotDelivered", err)
	}
	if !c.GroupSendBlocked(groupConversation) {
		t.Fatal("a group whose membership changed without a delivered commit must stay blocked")
	}
	if len(sender.sent) != 0 {
		t.Fatal("a change whose control message is unknown must not be sent")
	}
}

// An addition delivers the Commit before the Welcome: the existing members
// must be able to open the group before the new device joins it.
func TestAddGroupMemberDeliversTheCommitBeforeTheWelcome(t *testing.T) {
	engine := newFakeGroupEngine(aliceDevice)
	engine.addCommit = []byte("commit-bytes")
	engine.addWelcome = []byte("welcome-bytes")
	sender := newRecordingControlSender()
	c := groupChangeConversation(engine, sender)

	if err := c.AddGroupMember(context.Background(), groupConversation, "group-1",
		"user-b", "device-b", "commit-1", "welcome-1"); err != nil {
		t.Fatalf("AddGroupMember: %v", err)
	}
	if engine.addCalls != 1 {
		t.Fatalf("the engine was asked %d times, want 1", engine.addCalls)
	}
	if len(sender.sent) != 2 {
		t.Fatalf("sent %d control messages, want 2", len(sender.sent))
	}
	commit, welcome := sender.sent[0], sender.sent[1]
	if commit.ClientMsgID != "commit-1" || commit.GetE2EeEnvelope().GetMls().GetKind() != commitKind {
		t.Fatalf("the first control message is not the commit: %s", commit.ClientMsgID)
	}
	if welcome.ClientMsgID != "welcome-1" || welcome.GetE2EeEnvelope().GetMls().GetKind() != welcomeKind {
		t.Fatalf("the second control message is not the welcome: %s", welcome.ClientMsgID)
	}
	if string(welcome.GetE2EeEnvelope().GetMls().GetMessage()) != "welcome-bytes" {
		t.Fatal("the welcome must be the one the engine produced")
	}
	if c.GroupSendBlocked(groupConversation) {
		t.Fatal("the group must send again once the commit and the welcome were delivered")
	}
}

// An addition whose Welcome was not delivered keeps the group blocked: the
// new device is a member of a group it never joined.
func TestAddGroupMemberKeepsTheGroupBlockedWhenTheWelcomeIsNotDelivered(t *testing.T) {
	engine := newFakeGroupEngine(aliceDevice)
	engine.addCommit = []byte("commit-bytes")
	engine.addWelcome = []byte("welcome-bytes")
	sender := newRecordingControlSender()
	sender.errAt = 1
	sender.err = errors.New("no connection")
	c := groupChangeConversation(engine, sender)

	err := c.AddGroupMember(context.Background(), groupConversation, "group-1",
		"user-b", "device-b", "commit-1", "welcome-1")
	if !errors.Is(err, ErrGroupChangeNotDelivered) {
		t.Fatalf("err = %v, want ErrGroupChangeNotDelivered", err)
	}
	if len(sender.sent) != 2 {
		t.Fatalf("sent %d control messages, want 2", len(sender.sent))
	}
	if !c.GroupSendBlocked(groupConversation) {
		t.Fatal("a group whose welcome was not delivered must stay blocked")
	}
}

// A change the engine advanced without producing the material that delivers
// it cannot be delivered at all, so nothing is sent and the group stays
// blocked.
func TestAddGroupMemberKeepsTheGroupBlockedWhenTheEngineProducedNoWelcome(t *testing.T) {
	engine := newFakeGroupEngine(aliceDevice)
	engine.addCommit = []byte("commit-bytes")
	engine.addWelcome = nil
	sender := newRecordingControlSender()
	c := groupChangeConversation(engine, sender)

	err := c.AddGroupMember(context.Background(), groupConversation, "group-1",
		"user-b", "device-b", "commit-1", "welcome-1")
	if !errors.Is(err, ErrGroupChangeNotDelivered) {
		t.Fatalf("err = %v, want ErrGroupChangeNotDelivered", err)
	}
	if len(sender.sent) != 0 {
		t.Fatal("a change that cannot be delivered in full must not be sent in part")
	}
	if !c.GroupSendBlocked(groupConversation) {
		t.Fatal("a group whose change cannot be delivered must stay blocked")
	}
}

// An incomplete request is refused before the group is touched and blocks
// nothing.
func TestGroupMemberChangeRefusesAnIncompleteRequest(t *testing.T) {
	engine := newFakeGroupEngine(aliceDevice, bobDevice)
	sender := newRecordingControlSender()
	c := groupChangeConversation(engine, sender)
	ctx := context.Background()

	cases := map[string]func() error{
		"no conversation": func() error {
			return c.RemoveGroupMember(ctx, "", "group-1", "user-b", "device-b", "control-1")
		},
		"no group": func() error {
			return c.RemoveGroupMember(ctx, groupConversation, "", "user-b", "device-b", "control-1")
		},
		"no user": func() error {
			return c.RemoveGroupMember(ctx, groupConversation, "group-1", "", "device-b", "control-1")
		},
		"no device": func() error {
			return c.RemoveGroupMember(ctx, groupConversation, "group-1", "user-b", "", "control-1")
		},
		"no commit id": func() error {
			return c.RemoveGroupMember(ctx, groupConversation, "group-1", "user-b", "device-b", "")
		},
		"no welcome id": func() error {
			return c.AddGroupMember(ctx, groupConversation, "group-1", "user-b", "device-b", "commit-1", "")
		},
	}
	for name, run := range cases {
		if err := run(); !errors.Is(err, ErrE2EERejected) {
			t.Fatalf("%s: err = %v, want ErrE2EERejected", name, err)
		}
	}
	if engine.addCalls != 0 || engine.removeCalls != 0 {
		t.Fatal("an incomplete request must not reach the engine")
	}
	if c.GroupSendBlocked(groupConversation) {
		t.Fatal("a refused request must not block the group")
	}
}

// A session that knows no sender can deliver nothing, so it must refuse
// before it changes the group and before it takes a block.
func TestGroupMemberChangeRefusesWithoutASender(t *testing.T) {
	engine := newFakeGroupEngine(aliceDevice, bobDevice)
	engine.removeCommit = []byte("commit-bytes")
	sender := newRecordingControlSender()
	c := groupChangeConversation(engine, sender)
	c.loginUserID = ""

	err := c.RemoveGroupMember(context.Background(), groupConversation, "group-1", "user-b", "device-b", "control-1")
	if err == nil {
		t.Fatal("a change without a sender must be refused")
	}
	if engine.removeCalls != 0 {
		t.Fatal("a change that cannot be delivered must not change the group")
	}
	if c.GroupSendBlocked(groupConversation) {
		t.Fatal("a refused request must not block the group")
	}
	if len(sender.sent) != 0 {
		t.Fatal("a refused request must send nothing")
	}
}

func TestGroupMemberChangeRequiresAGroupEngine(t *testing.T) {
	c := newConversationWith(E2EEPolicy{Required: true})

	err := c.RemoveGroupMember(context.Background(), groupConversation, "group-1", "user-b", "device-b", "control-1")
	if !errors.Is(err, ErrE2EENotReady) {
		t.Fatalf("err = %v, want ErrE2EENotReady", err)
	}
	if c.GroupSendBlocked(groupConversation) {
		t.Fatal("a refused request must not block the group")
	}
}

func TestGroupMemberChangeRefusesAnEngineThatCannotChangeMembers(t *testing.T) {
	c := newConversationWith(E2EEPolicy{MLSEngine: &fakeMLSEngine{}, Required: true})

	err := c.RemoveGroupMember(context.Background(), groupConversation, "group-1", "user-b", "device-b", "control-1")
	if !errors.Is(err, ErrE2EENotReady) {
		t.Fatalf("err = %v, want ErrE2EENotReady", err)
	}
	if c.GroupSendBlocked(groupConversation) {
		t.Fatal("a refused request must not block the group")
	}
}

// A group whose membership cannot be read is never changed: this device could
// neither tell what it changed nor release the block it took.
func TestGroupMemberChangeRefusesWhenTheMembershipCannotBeRead(t *testing.T) {
	engine := newFakeGroupEngine(aliceDevice)
	engine.membersErr = errors.New("no group")
	sender := newRecordingControlSender()
	c := groupChangeConversation(engine, sender)

	err := c.RemoveGroupMember(context.Background(), groupConversation, "group-1", "user-b", "device-b", "control-1")
	if err == nil {
		t.Fatal("a group that cannot be read must be refused")
	}
	if engine.removeCalls != 0 {
		t.Fatal("a group that cannot be read must not be changed")
	}
	if c.GroupSendBlocked(groupConversation) {
		t.Fatal("a refused request must not block the group")
	}
	if len(sender.sent) != 0 {
		t.Fatal("a refused request must send nothing")
	}
}
