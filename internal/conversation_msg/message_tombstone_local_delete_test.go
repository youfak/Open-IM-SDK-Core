package conversation_msg

import (
	"context"
	"errors"
	"testing"
)

// A message deleted on this device must be remembered as deleted: the local
// deletion marks the row instead of removing it, so without a tombstone a
// later pull could offer the same sequence again.

// recordingTombstoneDB serves the one message the local deletion reads and
// remembers the tombstones it was asked to write.
type recordingTombstoneDB struct {
	*stubLocalDeleteDB
	recorded []int64
	failWith error
}

func (d *recordingTombstoneDB) RecordMessageTombstones(_ context.Context, _ string, seqs []int64) error {
	if d.failWith != nil {
		return d.failWith
	}
	d.recorded = append(d.recorded, seqs...)
	return nil
}

func (d *recordingTombstoneDB) RecordConversationTombstonesUpToSeq(_ context.Context, _ string, _ int64) error {
	return nil
}

func newTombstoneLocalDeleteConversation(t *testing.T, seq int64) (*Conversation, *recordingTombstoneDB, *stubAdvancedMsgListener) {
	t.Helper()
	store := newMemoryAttachmentSecretStore()
	c, db, listener := newLocalDeleteConversation(store)
	db.message.Seq = seq
	recorder := &recordingTombstoneDB{stubLocalDeleteDB: db}
	c.SetDataBase(recorder)
	return c, recorder, listener
}

func TestDeleteMessageFromLocalRecordsATombstone(t *testing.T) {
	c, db, listener := newTombstoneLocalDeleteConversation(t, 7)

	if err := c.deleteMessageFromLocal(context.Background(), "si_user-a_user-b", "client-msg-1"); err != nil {
		t.Fatalf("deleteMessageFromLocal: %v", err)
	}
	if len(db.recorded) != 1 || db.recorded[0] != 7 {
		t.Fatalf("tombstones = %v, want [7]", db.recorded)
	}
	if len(listener.deleted) != 1 {
		t.Fatalf("the deletion was announced %d times, want 1", len(listener.deleted))
	}
}

func TestDeleteMessageFromLocalRecordsNoTombstoneForALocalMessage(t *testing.T) {
	c, db, _ := newTombstoneLocalDeleteConversation(t, 0)

	if err := c.deleteMessageFromLocal(context.Background(), "si_user-a_user-b", "client-msg-1"); err != nil {
		t.Fatalf("deleteMessageFromLocal: %v", err)
	}
	if len(db.recorded) != 0 {
		t.Fatalf("tombstones = %v, want none for a message that never got a server sequence", db.recorded)
	}
}

func TestDeleteMessageFromLocalKeepsTheMessageWhenTheTombstoneCannotBeWritten(t *testing.T) {
	c, db, listener := newTombstoneLocalDeleteConversation(t, 7)
	db.failWith = errors.New("the tombstones could not be written")

	if err := c.deleteMessageFromLocal(context.Background(), "si_user-a_user-b", "client-msg-1"); err == nil {
		t.Fatal("a message was deleted while its deletion could not be remembered")
	}
	if db.updates != 0 {
		t.Fatalf("the message was updated %d times, want 0", db.updates)
	}
	if len(listener.deleted) != 0 {
		t.Fatalf("the deletion was announced although it did not happen")
	}
}
