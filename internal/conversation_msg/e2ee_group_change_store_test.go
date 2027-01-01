package conversation_msg

import (
	"context"
	"errors"
	"sync"
	"testing"

	"github.com/openimsdk/openim-sdk-core/v3/pkg/e2eemls"
	pbe2ee "github.com/openimsdk/protocol/e2ee"
	"github.com/openimsdk/protocol/sdkws"
)

// A change of the members of a group that was performed and not delivered must
// survive a restart: a later run has to keep the send of that group blocked
// and it has to be able to deliver the change.

// memoryGroupChangeStore keeps the undelivered changes in memory.
type memoryGroupChangeStore struct {
	mu       sync.Mutex
	records  map[string]GroupChangeRecord
	loadErr  error
	saveErr  error
	clearErr error
	// onSave runs before a record is written.
	onSave func(GroupChangeRecord)
}

func newMemoryGroupChangeStore() *memoryGroupChangeStore {
	return &memoryGroupChangeStore{records: make(map[string]GroupChangeRecord)}
}

func (m *memoryGroupChangeStore) LoadGroupChanges(_ context.Context) ([]GroupChangeRecord, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.loadErr != nil {
		return nil, m.loadErr
	}
	out := make([]GroupChangeRecord, 0, len(m.records))
	for _, record := range m.records {
		out = append(out, record)
	}
	return out, nil
}

func (m *memoryGroupChangeStore) SaveGroupChange(_ context.Context, record GroupChangeRecord) error {
	m.mu.Lock()
	if m.saveErr != nil {
		err := m.saveErr
		m.mu.Unlock()
		return err
	}
	if m.onSave != nil {
		m.onSave(record)
	}
	m.records[record.ConversationID] = record
	m.mu.Unlock()
	return nil
}

func (m *memoryGroupChangeStore) ClearGroupChange(_ context.Context, conversationID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.clearErr != nil {
		return m.clearErr
	}
	if _, ok := m.records[conversationID]; !ok {
		return ErrNoPendingGroupChange
	}
	delete(m.records, conversationID)
	return nil
}

func (m *memoryGroupChangeStore) has(conversationID string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	_, ok := m.records[conversationID]
	return ok
}

func (m *memoryGroupChangeStore) record(conversationID string) (GroupChangeRecord, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	record, ok := m.records[conversationID]
	return record, ok
}

// storedChangeConversation returns a conversation whose group engine and store
// are installed.
func storedChangeConversation(engine *fakeGroupEngine, sender *recordingControlSender, store *memoryGroupChangeStore) *Conversation {
	c := groupChangeConversation(engine, sender)
	c.SetGroupChangeStore(store)
	return c
}

// The record exists while the control messages travel, and it is gone once
// the server accepted all of them.
func TestGroupMemberChangeRecordsTheChangeBeforeItDeliversIt(t *testing.T) {
	engine := newFakeGroupEngine(aliceDevice, bobDevice)
	engine.removeCommit = []byte("commit-bytes")
	store := newMemoryGroupChangeStore()
	sender := newRecordingControlSender()
	recorded := false
	store.onSave = func(GroupChangeRecord) { recorded = true }
	c := storedChangeConversation(engine, sender, store)

	// The record must already exist when the control message leaves.
	sender.onSend = func(*sdkws.MsgData) {
		if !store.has(groupConversation) {
			t.Error("the change must be recorded before it is delivered")
		}
	}

	if err := c.RemoveGroupMember(context.Background(), groupConversation, "group-1",
		"user-b", "device-b", "control-1"); err != nil {
		t.Fatalf("RemoveGroupMember: %v", err)
	}
	if !recorded {
		t.Fatal("the change was never recorded")
	}
	if store.has(groupConversation) {
		t.Fatal("the record must be gone once the change was delivered")
	}
	if c.GroupSendBlocked(groupConversation) {
		t.Fatal("the group must send again once the change was delivered")
	}
}

func TestGroupMemberChangeKeepsTheRecordWhenTheCommitIsNotDelivered(t *testing.T) {
	engine := newFakeGroupEngine(aliceDevice, bobDevice)
	engine.removeCommit = []byte("commit-bytes")
	store := newMemoryGroupChangeStore()
	c := storedChangeConversation(engine, nil, store)

	err := c.RemoveGroupMember(context.Background(), groupConversation, "group-1",
		"user-b", "device-b", "control-1")
	if !errors.Is(err, ErrGroupChangeNotDelivered) {
		t.Fatalf("err = %v, want ErrGroupChangeNotDelivered", err)
	}
	record, ok := store.record(groupConversation)
	if !ok {
		t.Fatal("an undelivered change must stay recorded")
	}
	if len(record.Messages) != 1 || string(record.Messages[0].Message) != "commit-bytes" {
		t.Fatalf("recorded change = %+v", record)
	}
	if !c.GroupSendBlocked(groupConversation) {
		t.Fatal("a group whose change was not delivered must stay blocked")
	}
}

// A change that cannot be recorded is never delivered: a later run could not
// account for a group it already changed.
func TestGroupMemberChangeRefusesToSendWhenTheRecordCannotBeWritten(t *testing.T) {
	engine := newFakeGroupEngine(aliceDevice, bobDevice)
	engine.removeCommit = []byte("commit-bytes")
	store := newMemoryGroupChangeStore()
	store.saveErr = errors.New("the store is unavailable")
	sender := newRecordingControlSender()
	c := storedChangeConversation(engine, sender, store)

	err := c.RemoveGroupMember(context.Background(), groupConversation, "group-1",
		"user-b", "device-b", "control-1")
	if err == nil {
		t.Fatal("a change that cannot be recorded must be reported")
	}
	if len(sender.sent) != 0 {
		t.Fatal("a change that cannot be recorded must not be delivered")
	}
	if !c.GroupSendBlocked(groupConversation) {
		t.Fatal("a group whose change cannot be recorded must stay blocked")
	}
}

// A record that cannot be cleared keeps the group blocked: this device cannot
// prove that a later run will not deliver the change again.
func TestGroupMemberChangeKeepsTheRecordWhenItCannotBeCleared(t *testing.T) {
	engine := newFakeGroupEngine(aliceDevice, bobDevice)
	engine.removeCommit = []byte("commit-bytes")
	store := newMemoryGroupChangeStore()
	store.clearErr = errors.New("the store is unavailable")
	sender := newRecordingControlSender()
	c := storedChangeConversation(engine, sender, store)

	err := c.RemoveGroupMember(context.Background(), groupConversation, "group-1",
		"user-b", "device-b", "control-1")
	if err == nil {
		t.Fatal("a record that cannot be cleared must be reported")
	}
	if len(sender.sent) != 1 {
		t.Fatalf("sent %d control messages, want 1", len(sender.sent))
	}
	if !c.GroupSendBlocked(groupConversation) {
		t.Fatal("a group whose record cannot be cleared must stay blocked")
	}
}

// A later run blocks every group whose change was not delivered.
func TestRestorePendingGroupChangesBlocksEveryRecordedGroup(t *testing.T) {
	store := newMemoryGroupChangeStore()
	if err := store.SaveGroupChange(context.Background(), GroupChangeRecord{
		ConversationID: groupConversation,
		GroupID:        "group-1",
		Messages: []GroupControlMessage{
			{ClientMsgID: "control-1", Kind: pbe2ee.MLSMessageKind_MLS_MESSAGE_KIND_COMMIT, Message: []byte("commit-bytes")},
		},
	}); err != nil {
		t.Fatalf("SaveGroupChange: %v", err)
	}
	engine := sealingGroupEngine()
	// The recorded change is delivered through an installed sender: a session
	// without one has no connection and delivers nothing.
	sender := newRecordingControlSender()
	c := storedChangeConversation(engine, sender, store)

	if err := c.RestorePendingGroupChanges(context.Background()); err != nil {
		t.Fatalf("RestorePendingGroupChanges: %v", err)
	}
	if !c.GroupSendBlocked(groupConversation) {
		t.Fatal("a recorded change must block the group after a restart")
	}
	ws := groupOutboundMessage()
	if err := c.sealOutbound(context.Background(), ws, groupConversation); !errors.Is(err, ErrGroupSendBlocked) {
		t.Fatalf("err = %v, want ErrGroupSendBlocked", err)
	}
	if engine.encryptCalls != 0 {
		t.Fatal("a blocked group must not reach the engine")
	}

	// Restoring twice must not take a second block that nothing releases.
	if err := c.RestorePendingGroupChanges(context.Background()); err != nil {
		t.Fatalf("second RestorePendingGroupChanges: %v", err)
	}
	if err := c.RedeliverPendingGroupChange(context.Background(), groupConversation); err != nil {
		t.Fatalf("RedeliverPendingGroupChange: %v", err)
	}
	if len(sender.sent) != 1 {
		t.Fatalf("the recorded change was not delivered: %d control messages", len(sender.sent))
	}
	if store.has(groupConversation) {
		t.Fatal("the record must be gone once the recorded change was delivered")
	}
	if c.GroupSendBlocked(groupConversation) {
		t.Fatal("the group must send again once the recorded change was delivered")
	}
}

// A record that cannot be read is never read as "nothing is undelivered".
func TestRestorePendingGroupChangesRefusesWhenTheRecordCannotBeRead(t *testing.T) {
	store := newMemoryGroupChangeStore()
	store.loadErr = errors.New("the record is damaged")
	c := storedChangeConversation(sealingGroupEngine(), nil, store)

	if err := c.RestorePendingGroupChanges(context.Background()); err == nil {
		t.Fatal("a record that cannot be read must be reported")
	}
}

func TestRedeliverPendingGroupChangeDeliversTheRecordedMessages(t *testing.T) {
	store := newMemoryGroupChangeStore()
	if err := store.SaveGroupChange(context.Background(), GroupChangeRecord{
		ConversationID: groupConversation,
		GroupID:        "group-1",
		Messages: []GroupControlMessage{
			{ClientMsgID: "commit-1", Kind: pbe2ee.MLSMessageKind_MLS_MESSAGE_KIND_COMMIT, Message: []byte("commit-bytes")},
			{ClientMsgID: "welcome-1", Kind: pbe2ee.MLSMessageKind_MLS_MESSAGE_KIND_WELCOME, Message: []byte("welcome-bytes")},
		},
	}); err != nil {
		t.Fatalf("SaveGroupChange: %v", err)
	}
	engine := newFakeGroupEngine(aliceDevice, bobDevice)
	sender := newRecordingControlSender()
	c := storedChangeConversation(engine, sender, store)
	if err := c.RestorePendingGroupChanges(context.Background()); err != nil {
		t.Fatalf("RestorePendingGroupChanges: %v", err)
	}

	if err := c.RedeliverPendingGroupChange(context.Background(), groupConversation); err != nil {
		t.Fatalf("RedeliverPendingGroupChange: %v", err)
	}
	if len(sender.sent) != 2 {
		t.Fatalf("sent %d control messages, want 2", len(sender.sent))
	}
	if sender.sent[0].ClientMsgID != "commit-1" || sender.sent[1].ClientMsgID != "welcome-1" {
		t.Fatalf("the recorded order was not kept: %s then %s", sender.sent[0].ClientMsgID, sender.sent[1].ClientMsgID)
	}
	if engine.removeCalls != 0 || engine.addCalls != 0 {
		t.Fatal("a recorded change must be delivered without changing the group again")
	}
	if store.has(groupConversation) {
		t.Fatal("the record must be gone once the change was delivered")
	}
	if c.GroupSendBlocked(groupConversation) {
		t.Fatal("the group must send again once the recorded change was delivered")
	}
}

func TestRedeliverPendingGroupChangeKeepsTheRecordWhenDeliveryFails(t *testing.T) {
	store := newMemoryGroupChangeStore()
	if err := store.SaveGroupChange(context.Background(), GroupChangeRecord{
		ConversationID: groupConversation,
		GroupID:        "group-1",
		Messages: []GroupControlMessage{
			{ClientMsgID: "commit-1", Kind: pbe2ee.MLSMessageKind_MLS_MESSAGE_KIND_COMMIT, Message: []byte("commit-bytes")},
		},
	}); err != nil {
		t.Fatalf("SaveGroupChange: %v", err)
	}
	c := storedChangeConversation(newFakeGroupEngine(aliceDevice, bobDevice), nil, store)
	if err := c.RestorePendingGroupChanges(context.Background()); err != nil {
		t.Fatalf("RestorePendingGroupChanges: %v", err)
	}

	err := c.RedeliverPendingGroupChange(context.Background(), groupConversation)
	if !errors.Is(err, ErrGroupChangeNotDelivered) {
		t.Fatalf("err = %v, want ErrGroupChangeNotDelivered", err)
	}
	if !store.has(groupConversation) {
		t.Fatal("a change that was not delivered must stay recorded")
	}
	if !c.GroupSendBlocked(groupConversation) {
		t.Fatal("a group whose change was not delivered must stay blocked")
	}
}

func TestRedeliverPendingGroupChangeRefusesAnUnknownConversation(t *testing.T) {
	store := newMemoryGroupChangeStore()
	c := storedChangeConversation(newFakeGroupEngine(aliceDevice), newRecordingControlSender(), store)

	err := c.RedeliverPendingGroupChange(context.Background(), groupConversation)
	if !errors.Is(err, ErrNoPendingGroupChange) {
		t.Fatalf("err = %v, want ErrNoPendingGroupChange", err)
	}
	if c.GroupSendBlocked(groupConversation) {
		t.Fatal("a conversation without a recorded change must not be blocked")
	}
}

// A group whose change was not delivered yet may not change again: the second
// change would replace a record this device still has to deliver.
func TestGroupMemberChangeRefusesWhileAChangeOfTheGroupIsUndelivered(t *testing.T) {
	engine := newFakeGroupEngine(aliceDevice, bobDevice)
	engine.removeCommit = []byte("commit-bytes")
	engine.addCommit = []byte("commit-bytes")
	engine.addWelcome = []byte("welcome-bytes")
	store := newMemoryGroupChangeStore()
	c := storedChangeConversation(engine, nil, store)

	if err := c.RemoveGroupMember(context.Background(), groupConversation, "group-1",
		"user-b", "device-b", "control-1"); !errors.Is(err, ErrGroupChangeNotDelivered) {
		t.Fatalf("first change: err = %v, want ErrGroupChangeNotDelivered", err)
	}

	err := c.AddGroupMember(context.Background(), groupConversation, "group-1",
		"user-c", "device-c", "commit-2", "welcome-2")
	if !errors.Is(err, ErrGroupChangePending) {
		t.Fatalf("second change: err = %v, want ErrGroupChangePending", err)
	}
	if engine.addCalls != 0 {
		t.Fatal("a group with an undelivered change must not change again")
	}
}

func TestPendingGroupChangesRefusesWithoutAStore(t *testing.T) {
	c := groupChangeConversation(newFakeGroupEngine(aliceDevice), nil)

	if _, err := c.PendingGroupChanges(context.Background()); !errors.Is(err, ErrNoGroupChangeStore) {
		t.Fatalf("err = %v, want ErrNoGroupChangeStore", err)
	}
}

func TestPendingGroupChangesReportsTheRecordedConversations(t *testing.T) {
	store := newMemoryGroupChangeStore()
	if err := store.SaveGroupChange(context.Background(), GroupChangeRecord{
		ConversationID: groupConversation,
		GroupID:        "group-1",
		Messages: []GroupControlMessage{
			{ClientMsgID: "commit-1", Kind: pbe2ee.MLSMessageKind_MLS_MESSAGE_KIND_COMMIT, Message: []byte("commit-bytes")},
		},
	}); err != nil {
		t.Fatalf("SaveGroupChange: %v", err)
	}
	c := storedChangeConversation(newFakeGroupEngine(aliceDevice), nil, store)

	records, err := c.PendingGroupChanges(context.Background())
	if err != nil {
		t.Fatalf("PendingGroupChanges: %v", err)
	}
	if len(records) != 1 || records[0].ConversationID != groupConversation {
		t.Fatalf("records = %+v", records)
	}
}

var _ = e2eemls.Member{}
