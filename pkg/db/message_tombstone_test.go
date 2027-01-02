//go:build !js
// +build !js

package db

import (
	"context"
	"errors"
	"testing"

	"github.com/openimsdk/openim-sdk-core/v3/pkg/db/model_struct"
	"github.com/openimsdk/tools/errs"
	"gorm.io/gorm"
)

// A message deleted on this device must not come back when a later pull or
// sync offers it again. The local database keeps the deletion as a tombstone
// and refuses to write a message whose server sequence is tombstoned.

func newTombstoneTestDB(t *testing.T) (*DataBase, context.Context) {
	t.Helper()
	ctx := context.Background()
	store, err := NewDataBase(ctx, "db-tombstone-test-user", t.TempDir(), 6)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := store.Close(ctx); err != nil {
			t.Error(err)
		}
	})
	return store, ctx
}

func tombstoneTestMessage(clientMsgID string, seq int64) *model_struct.LocalChatLog {
	return &model_struct.LocalChatLog{
		ClientMsgID: clientMsgID,
		ServerMsgID: "server-" + clientMsgID,
		SendID:      "sender-id",
		RecvID:      "receiver-id",
		SessionType: 1,
		ContentType: 101,
		Content:     "tombstone fixture",
		Seq:         seq,
		SendTime:    1710774468519 + seq,
		CreateTime:  1710774468519 + seq,
	}
}

func assertMessageNotRestored(t *testing.T, store *DataBase, ctx context.Context, conversationID, clientMsgID string, seq int64) {
	t.Helper()
	if byID, err := store.GetMessage(ctx, conversationID, clientMsgID); err == nil {
		t.Fatalf("message %q (seq %d) was written back", clientMsgID, byID.Seq)
	} else if !errs.ErrRecordNotFound.Is(err) && !errors.Is(errs.Unwrap(err), errs.ErrRecordNotFound) && !errors.Is(err, gorm.ErrRecordNotFound) {
		t.Fatalf("GetMessage(%q) returned an unexpected error: %v", clientMsgID, err)
	}
	if seq > 0 {
		if bySeq, err := store.GetMessageBySeq(ctx, conversationID, seq); err == nil {
			t.Fatalf("a message with sequence %d was written back under %q", seq, bySeq.ClientMsgID)
		} else if !errs.ErrRecordNotFound.Is(err) && !errors.Is(errs.Unwrap(err), errs.ErrRecordNotFound) && !errors.Is(err, gorm.ErrRecordNotFound) {
			t.Fatalf("GetMessageBySeq(%d) returned an unexpected error: %v", seq, err)
		}
	}
}

func assertStoredMessage(t *testing.T, store *DataBase, ctx context.Context, conversationID, clientMsgID string, seq int64) {
	t.Helper()
	got, err := store.GetMessage(ctx, conversationID, clientMsgID)
	if err != nil {
		t.Fatalf("GetMessage(%q): %v", clientMsgID, err)
	}
	if got.Seq != seq {
		t.Fatalf("message %q has sequence %d, want %d", clientMsgID, got.Seq, seq)
	}
}

func TestDeleteConversationMsgsTombstonesResolvedSequences(t *testing.T) {
	store, ctx := newTombstoneTestDB(t)
	const conversationID = "si_db_tombstone_by_msg_ids"

	if err := store.BatchInsertMessageList(ctx, conversationID, []*model_struct.LocalChatLog{
		tombstoneTestMessage("msg-1", 1),
		tombstoneTestMessage("msg-2", 2),
		tombstoneTestMessage("msg-3", 3),
	}); err != nil {
		t.Fatal(err)
	}
	if err := store.DeleteConversationMsgs(ctx, conversationID, []string{"msg-2"}); err != nil {
		t.Fatal(err)
	}

	// The same server sequence offered again under a new client message id
	// must be dropped, not counted as a new message.
	if err := store.InsertMessage(ctx, conversationID, tombstoneTestMessage("msg-2-repulled", 2)); err != nil {
		t.Fatalf("InsertMessage = %v, want the tombstoned message to be dropped silently", err)
	}
	assertMessageNotRestored(t, store, ctx, conversationID, "msg-2-repulled", 2)

	// Messages that were not deleted are still accepted.
	if err := store.InsertMessage(ctx, conversationID, tombstoneTestMessage("msg-4", 4)); err != nil {
		t.Fatal(err)
	}
	assertStoredMessage(t, store, ctx, conversationID, "msg-4", 4)
	assertStoredMessage(t, store, ctx, conversationID, "msg-1", 1)
	assertStoredMessage(t, store, ctx, conversationID, "msg-3", 3)
}

func TestDeleteConversationMsgsBySeqsTombstonesSequences(t *testing.T) {
	store, ctx := newTombstoneTestDB(t)
	const conversationID = "si_db_tombstone_by_seqs"

	if err := store.BatchInsertMessageList(ctx, conversationID, []*model_struct.LocalChatLog{
		tombstoneTestMessage("msg-1", 1),
		tombstoneTestMessage("msg-2", 2),
	}); err != nil {
		t.Fatal(err)
	}
	// Sequence 99 is not held locally yet: a later arrival with that sequence
	// must not resurrect a message this device deleted.
	if err := store.DeleteConversationMsgsBySeqs(ctx, conversationID, []int64{2, 99}); err != nil {
		t.Fatal(err)
	}

	if err := store.BatchInsertMessageList(ctx, conversationID, []*model_struct.LocalChatLog{
		tombstoneTestMessage("msg-2-repulled", 2),
		tombstoneTestMessage("msg-99-repulled", 99),
		tombstoneTestMessage("msg-5", 5),
		tombstoneTestMessage("local-0", 0),
	}); err != nil {
		t.Fatal(err)
	}
	assertMessageNotRestored(t, store, ctx, conversationID, "msg-2-repulled", 2)
	assertMessageNotRestored(t, store, ctx, conversationID, "msg-99-repulled", 99)
	assertStoredMessage(t, store, ctx, conversationID, "msg-5", 5)
	assertStoredMessage(t, store, ctx, conversationID, "local-0", 0)
	assertStoredMessage(t, store, ctx, conversationID, "msg-1", 1)
}

func TestDeleteConversationAllMessagesTombstonesOnlyUpToTheClearedSequences(t *testing.T) {
	store, ctx := newTombstoneTestDB(t)
	const conversationID = "si_db_tombstone_clear_all"

	if err := store.BatchInsertMessageList(ctx, conversationID, []*model_struct.LocalChatLog{
		tombstoneTestMessage("msg-1", 1),
		tombstoneTestMessage("msg-2", 2),
		tombstoneTestMessage("msg-3", 3),
	}); err != nil {
		t.Fatal(err)
	}
	if err := store.DeleteConversationAllMessages(ctx, conversationID); err != nil {
		t.Fatal(err)
	}

	// The cleared messages must not come back ...
	if err := store.BatchInsertMessageList(ctx, conversationID, []*model_struct.LocalChatLog{
		tombstoneTestMessage("msg-2-repulled", 2),
		tombstoneTestMessage("msg-4", 4),
		tombstoneTestMessage("local-after-clear", 0),
	}); err != nil {
		t.Fatal(err)
	}
	assertMessageNotRestored(t, store, ctx, conversationID, "msg-2-repulled", 2)
	if err := store.InsertMessage(ctx, conversationID, tombstoneTestMessage("msg-3-repulled", 3)); err != nil {
		t.Fatalf("InsertMessage = %v, want the cleared message to be dropped silently", err)
	}
	assertMessageNotRestored(t, store, ctx, conversationID, "msg-3-repulled", 3)

	// ... while messages that arrive after the clear are not hidden.
	assertStoredMessage(t, store, ctx, conversationID, "msg-4", 4)
	assertStoredMessage(t, store, ctx, conversationID, "local-after-clear", 0)
	if err := store.InsertMessage(ctx, conversationID, tombstoneTestMessage("msg-5", 5)); err != nil {
		t.Fatal(err)
	}
	assertStoredMessage(t, store, ctx, conversationID, "msg-5", 5)
}

func TestMessageTombstonesSurviveReopeningTheDatabase(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	const userID = "db-tombstone-reopen-user"
	const bySeqConversation = "si_db_tombstone_reopen_by_seq"
	const clearConversation = "si_db_tombstone_reopen_clear"

	store, err := NewDataBase(ctx, userID, dir, 6)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.BatchInsertMessageList(ctx, bySeqConversation, []*model_struct.LocalChatLog{
		tombstoneTestMessage("msg-1", 1),
		tombstoneTestMessage("msg-2", 2),
	}); err != nil {
		t.Fatal(err)
	}
	if err := store.BatchInsertMessageList(ctx, clearConversation, []*model_struct.LocalChatLog{
		tombstoneTestMessage("msg-1", 1),
		tombstoneTestMessage("msg-2", 2),
		tombstoneTestMessage("msg-3", 3),
	}); err != nil {
		t.Fatal(err)
	}
	if err := store.DeleteConversationMsgsBySeqs(ctx, bySeqConversation, []int64{2}); err != nil {
		t.Fatal(err)
	}
	if err := store.DeleteConversationAllMessages(ctx, clearConversation); err != nil {
		t.Fatal(err)
	}
	if err := store.Close(ctx); err != nil {
		t.Fatal(err)
	}

	reopened, err := NewDataBase(ctx, userID, dir, 6)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := reopened.Close(ctx); err != nil {
			t.Error(err)
		}
	})

	if err := reopened.InsertMessage(ctx, bySeqConversation, tombstoneTestMessage("msg-2-after-reopen", 2)); err != nil {
		t.Fatalf("InsertMessage = %v, want the tombstoned message to be dropped silently", err)
	}
	assertMessageNotRestored(t, reopened, ctx, bySeqConversation, "msg-2-after-reopen", 2)
	if err := reopened.InsertMessage(ctx, clearConversation, tombstoneTestMessage("msg-3-after-reopen", 3)); err != nil {
		t.Fatalf("InsertMessage = %v, want the cleared message to be dropped silently", err)
	}
	assertMessageNotRestored(t, reopened, ctx, clearConversation, "msg-3-after-reopen", 3)

	assertStoredMessageAfterReopen := func(conversationID, clientMsgID string, seq int64) {
		t.Helper()
		if err := reopened.InsertMessage(ctx, conversationID, tombstoneTestMessage(clientMsgID, seq)); err != nil {
			t.Fatal(err)
		}
		assertStoredMessage(t, reopened, ctx, conversationID, clientMsgID, seq)
	}
	assertStoredMessageAfterReopen(bySeqConversation, "msg-3-after-reopen", 3)
	assertStoredMessageAfterReopen(clearConversation, "msg-4-after-reopen", 4)
}

func TestInsertFailsClosedWhenTheTombstoneCheckFails(t *testing.T) {
	store, ctx := newTombstoneTestDB(t)
	const conversationID = "si_db_tombstone_fail_closed"

	if err := store.BatchInsertMessageList(ctx, conversationID, []*model_struct.LocalChatLog{
		tombstoneTestMessage("msg-1", 1),
	}); err != nil {
		t.Fatal(err)
	}
	// Remove the tombstones so the tombstone decision cannot be answered. A
	// message whose deletion state cannot be checked must not be written.
	if err := store.conn.WithContext(ctx).Exec("DROP TABLE IF EXISTS local_message_tombstones").Error; err != nil {
		t.Fatal(err)
	}

	if err := store.InsertMessage(ctx, conversationID, tombstoneTestMessage("msg-7", 7)); err == nil {
		t.Fatal("InsertMessage wrote a message while the tombstone check could not be answered")
	}
	assertMessageNotRestored(t, store, ctx, conversationID, "msg-7", 7)

	if err := store.BatchInsertMessageList(ctx, conversationID, []*model_struct.LocalChatLog{
		tombstoneTestMessage("msg-8", 8),
	}); err == nil {
		t.Fatal("BatchInsertMessageList wrote a message while the tombstone check could not be answered")
	}
	assertMessageNotRestored(t, store, ctx, conversationID, "msg-8", 8)
}

func TestLocalSeqZeroMessagesAreExcludedFromTombstones(t *testing.T) {
	store, ctx := newTombstoneTestDB(t)
	const conversationID = "si_db_tombstone_local_seq_zero"

	if err := store.BatchInsertMessageList(ctx, conversationID, []*model_struct.LocalChatLog{
		tombstoneTestMessage("local-seq-0", 0),
		tombstoneTestMessage("msg-2", 2),
	}); err != nil {
		t.Fatal(err)
	}
	if err := store.DeleteConversationMsgs(ctx, conversationID, []string{"local-seq-0", "msg-2"}); err != nil {
		t.Fatal(err)
	}
	if err := store.DeleteConversationMsgsBySeqs(ctx, conversationID, []int64{0}); err != nil {
		t.Fatal(err)
	}

	// A local message without a server sequence is never tombstoned ...
	if err := store.InsertMessage(ctx, conversationID, tombstoneTestMessage("local-seq-0-again", 0)); err != nil {
		t.Fatal(err)
	}
	assertStoredMessage(t, store, ctx, conversationID, "local-seq-0-again", 0)

	// ... while a deleted server sequence is still refused.
	if err := store.InsertMessage(ctx, conversationID, tombstoneTestMessage("msg-2-repulled", 2)); err != nil {
		t.Fatalf("InsertMessage = %v, want the tombstoned message to be dropped silently", err)
	}
	assertMessageNotRestored(t, store, ctx, conversationID, "msg-2-repulled", 2)
}
