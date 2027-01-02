//go:build !js
// +build !js

package db

import (
	"fmt"
	"testing"

	"github.com/openimsdk/openim-sdk-core/v3/pkg/db/model_struct"
)

func rangeTestMessages(seqs ...int64) []*model_struct.LocalChatLog {
	messages := make([]*model_struct.LocalChatLog, 0, len(seqs))
	for _, seq := range seqs {
		messages = append(messages, tombstoneTestMessage(fmt.Sprintf("msg-%d", seq), seq))
	}
	return messages
}

func TestDeleteConversationMsgsByRangeTombstonesAndDeletesInOneTransaction(t *testing.T) {
	store, ctx := newTombstoneTestDB(t)
	const conversationID = "si_db_tombstone_range"

	if err := store.BatchInsertMessageList(ctx, conversationID, rangeTestMessages(1, 2, 3, 4, 5)); err != nil {
		t.Fatal(err)
	}
	if err := store.DeleteConversationMsgsByRange(ctx, conversationID, 2, 4); err != nil {
		t.Fatalf("DeleteConversationMsgsByRange: %v", err)
	}
	for _, seq := range []int64{2, 3, 4} {
		assertMessageNotRestored(t, store, ctx, conversationID, fmt.Sprintf("msg-%d", seq), seq)
	}
	for _, seq := range []int64{1, 5} {
		assertStoredMessage(t, store, ctx, conversationID, fmt.Sprintf("msg-%d", seq), seq)
	}
	tombstones, err := store.GetMessageTombstones(ctx, conversationID, 1, 5)
	if err != nil {
		t.Fatal(err)
	}
	if len(tombstones) != 1 || tombstones[0].StartSeq != 2 || tombstones[0].EndSeq != 4 {
		t.Fatalf("tombstones = %+v, want one range [2,4]", tombstones)
	}
	// A sequence covered by the range cannot be written back.
	if err := store.InsertMessage(ctx, conversationID, tombstoneTestMessage("msg-3-again", 3)); err != nil {
		t.Fatalf("InsertMessage of a tombstoned sequence: %v", err)
	}
	assertMessageNotRestored(t, store, ctx, conversationID, "msg-3-again", 3)
	// A sequence outside the range stays writable.
	if err := store.InsertMessage(ctx, conversationID, tombstoneTestMessage("msg-6", 6)); err != nil {
		t.Fatalf("InsertMessage outside the range: %v", err)
	}
	assertStoredMessage(t, store, ctx, conversationID, "msg-6", 6)
}

func TestDeleteConversationMsgsByRangeRollsBackWhenTombstoneCannotBeWritten(t *testing.T) {
	store, ctx := newTombstoneTestDB(t)
	const conversationID = "si_db_tombstone_range_rollback"

	if err := store.BatchInsertMessageList(ctx, conversationID, rangeTestMessages(1, 2, 3)); err != nil {
		t.Fatal(err)
	}
	if err := store.conn.WithContext(ctx).Exec("DROP TABLE IF EXISTS local_message_tombstones").Error; err != nil {
		t.Fatal(err)
	}

	if err := store.DeleteConversationMsgsByRange(ctx, conversationID, 1, 2); err == nil {
		t.Fatal("a range deletion succeeded while its tombstone could not be written")
	}
	assertStoredMessage(t, store, ctx, conversationID, "msg-1", 1)
	assertStoredMessage(t, store, ctx, conversationID, "msg-2", 2)
	assertStoredMessage(t, store, ctx, conversationID, "msg-3", 3)
}

func TestDeleteConversationMsgsByRangeRejectsInvalidRange(t *testing.T) {
	store, ctx := newTombstoneTestDB(t)
	const conversationID = "si_db_tombstone_range_invalid"

	if err := store.BatchInsertMessageList(ctx, conversationID, rangeTestMessages(1, 2)); err != nil {
		t.Fatal(err)
	}
	for _, r := range [][2]int64{{0, 2}, {2, 1}, {-1, 3}} {
		if err := store.DeleteConversationMsgsByRange(ctx, conversationID, r[0], r[1]); err == nil {
			t.Fatalf("DeleteConversationMsgsByRange(%d, %d) succeeded, want an error", r[0], r[1])
		}
	}
	assertStoredMessage(t, store, ctx, conversationID, "msg-1", 1)
	assertStoredMessage(t, store, ctx, conversationID, "msg-2", 2)
}

func TestGetConversationMessageClientMsgIDsBySeqRange(t *testing.T) {
	store, ctx := newTombstoneTestDB(t)
	const conversationID = "si_db_tombstone_range_ids"

	if err := store.BatchInsertMessageList(ctx, conversationID, rangeTestMessages(1, 2, 3, 4)); err != nil {
		t.Fatal(err)
	}
	ids, err := store.GetConversationMessageClientMsgIDsBySeqRange(ctx, conversationID, 2, 3)
	if err != nil {
		t.Fatalf("GetConversationMessageClientMsgIDsBySeqRange: %v", err)
	}
	got := map[string]bool{}
	for _, id := range ids {
		got[id] = true
	}
	if len(ids) != 2 || !got["msg-2"] || !got["msg-3"] {
		t.Fatalf("ids = %v, want msg-2 and msg-3", ids)
	}
	empty, err := store.GetConversationMessageClientMsgIDsBySeqRange(ctx, conversationID, 10, 20)
	if err != nil {
		t.Fatalf("empty range read: %v", err)
	}
	if len(empty) != 0 {
		t.Fatalf("ids of an empty range = %v, want none", empty)
	}
}

func TestResetConversationMessagesWithoutTombstoneClearsMessagesAndTombstones(t *testing.T) {
	store, ctx := newTombstoneTestDB(t)
	const conversationID = "si_db_tombstone_snapshot_reset"

	if err := store.BatchInsertMessageList(ctx, conversationID, rangeTestMessages(1, 2, 3)); err != nil {
		t.Fatal(err)
	}
	if err := store.RecordMessageTombstones(ctx, conversationID, []int64{2}); err != nil {
		t.Fatal(err)
	}
	before, err := store.GetMessageTombstones(ctx, conversationID, 1, 3)
	if err != nil || len(before) == 0 {
		t.Fatalf("precondition: tombstones = %v, err = %v", before, err)
	}

	if err := store.ResetConversationMessagesWithoutTombstone(ctx, conversationID); err != nil {
		t.Fatalf("ResetConversationMessagesWithoutTombstone: %v", err)
	}
	ids, err := store.GetConversationAllMessageClientMsgIDs(ctx, conversationID)
	if err != nil {
		t.Fatal(err)
	}
	if len(ids) != 0 {
		t.Fatalf("messages survived the snapshot reset: %v", ids)
	}
	after, err := store.GetMessageTombstones(ctx, conversationID, 1, 3)
	if err != nil {
		t.Fatal(err)
	}
	if len(after) != 0 {
		t.Fatalf("a snapshot reset left tombstones behind: %+v", after)
	}
	for _, seq := range []int64{1, 2, 3} {
		clientMsgID := fmt.Sprintf("snapshot-msg-%d", seq)
		if err := store.InsertMessage(ctx, conversationID, tombstoneTestMessage(clientMsgID, seq)); err != nil {
			t.Fatalf("InsertMessage after snapshot reset (seq %d): %v", seq, err)
		}
		assertStoredMessage(t, store, ctx, conversationID, clientMsgID, seq)
	}
}
