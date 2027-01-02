package conversation_msg

import (
	"context"
	"testing"

	"github.com/openimsdk/openim-sdk-core/v3/pkg/cache"
	localdb "github.com/openimsdk/openim-sdk-core/v3/pkg/db"
	"github.com/openimsdk/openim-sdk-core/v3/pkg/db/model_struct"
	sdk "github.com/openimsdk/openim-sdk-core/v3/pkg/sdk_params_callback"
)

// A sequence deleted on this device is a tombstone, not a hole: continuity
// checks must not ask the server for it again on every page.

func newGapCheckConversation(t *testing.T, loginUserID string) (*Conversation, *localdb.DataBase, context.Context) {
	t.Helper()
	ctx := context.Background()
	store, err := localdb.NewDataBase(ctx, "conv-tombstone-gap-user", t.TempDir(), 6)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := store.Close(ctx); err != nil {
			t.Error(err)
		}
	})
	c := &Conversation{loginUserID: loginUserID}
	c.SetDataBase(store)
	c.maxSeqRecorder = NewMaxSeqRecorder()
	c.messagePullReverseEndSeqMap = cache.NewConversationSeqContextCache()
	c.messagePullForwardEndSeqMap = cache.NewConversationSeqContextCache()
	return c, store, ctx
}

func gapTestMessage(clientMsgID string, seq int64) *model_struct.LocalChatLog {
	return &model_struct.LocalChatLog{
		ClientMsgID: clientMsgID,
		ServerMsgID: "server-" + clientMsgID,
		SendID:      "user-b",
		RecvID:      "user-a",
		SessionType: 1,
		ContentType: 101,
		Content:     "gap fixture",
		Seq:         seq,
		SendTime:    1710774468519 + seq,
		CreateTime:  1710774468519 + seq,
	}
}

func withFetchPanicGuard(t *testing.T, run func()) {
	t.Helper()
	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("the tombstoned sequence was treated as a hole and a fetch was attempted: %v", r)
		}
	}()
	run()
}

func TestValidateAndFillInternalGapsDoesNotRefetchTombstonedSeq(t *testing.T) {
	c, store, ctx := newGapCheckConversation(t, "user-a")
	const conversationID = "si_gap_internal_tombstone"

	if err := store.BatchInsertMessageList(ctx, conversationID, []*model_struct.LocalChatLog{
		gapTestMessage("gap-1", 1),
		gapTestMessage("gap-2", 2),
		gapTestMessage("gap-3", 3),
	}); err != nil {
		t.Fatal(err)
	}
	if err := store.DeleteConversationMsgsBySeqs(ctx, conversationID, []int64{2}); err != nil {
		t.Fatal(err)
	}

	list := []*model_struct.LocalChatLog{
		gapTestMessage("gap-1", 1),
		gapTestMessage("gap-3", 3),
	}
	callback := &sdk.GetAdvancedHistoryMessageListCallback{}
	withFetchPanicGuard(t, func() {
		// A non-zero start time keeps the fill path out of the disconnected
		// shortcut, so an attempted fetch reaches the transport and panics on
		// the absent connection.
		maxSeq := c.validateAndFillInternalGaps(ctx, conversationID, false, 10, 1, &list, callback)
		if maxSeq != 3 {
			t.Fatalf("maxSeq = %d, want 3", maxSeq)
		}
	})
	if len(list) != 2 {
		t.Fatalf("the history block changed to %d messages", len(list))
	}
	if callback.ErrCode != 0 {
		t.Fatalf("the tombstoned gap filled with error code %d", callback.ErrCode)
	}
}

func TestValidateAndFillInterBlockGapsDoesNotRefetchTombstonedSeq(t *testing.T) {
	c, store, ctx := newGapCheckConversation(t, "user-a")
	const conversationID = "si_gap_inter_tombstone"

	if err := store.BatchInsertMessageList(ctx, conversationID, []*model_struct.LocalChatLog{
		gapTestMessage("gap-3", 3),
	}); err != nil {
		t.Fatal(err)
	}
	if err := store.DeleteConversationMsgsBySeqs(ctx, conversationID, []int64{2}); err != nil {
		t.Fatal(err)
	}
	c.messagePullReverseEndSeqMap.Store(conversationID, cache.ViewHistory, 1)

	list := []*model_struct.LocalChatLog{gapTestMessage("gap-3", 3)}
	callback := &sdk.GetAdvancedHistoryMessageListCallback{}
	withFetchPanicGuard(t, func() {
		c.validateAndFillInterBlockGaps(ctx, 3, conversationID, true, cache.ViewHistory, 10, 1, &list, callback)
	})
	if len(list) != 1 {
		t.Fatalf("the history block changed to %d messages", len(list))
	}
	if callback.ErrCode != 0 {
		t.Fatalf("the tombstoned gap filled with error code %d", callback.ErrCode)
	}
}

func TestCheckEndBlockDoesNotRequestTombstonedSeqs(t *testing.T) {
	c, store, ctx := newGapCheckConversation(t, "user-a")
	const conversationID = "si_gap_end_reverse"

	if err := store.BatchInsertMessageList(ctx, conversationID, []*model_struct.LocalChatLog{
		gapTestMessage("gap-1", 1),
		gapTestMessage("gap-2", 2),
	}); err != nil {
		t.Fatal(err)
	}
	if err := store.DeleteConversationMsgsBySeqs(ctx, conversationID, []int64{3, 4, 5}); err != nil {
		t.Fatal(err)
	}
	c.maxSeqRecorder.Set(conversationID, 5)

	list := []*model_struct.LocalChatLog{
		gapTestMessage("gap-1", 1),
		gapTestMessage("gap-2", 2),
	}
	callback := &sdk.GetAdvancedHistoryMessageListCallback{}
	shouldFetch, seqList := c.checkEndBlock(ctx, conversationID, true, cache.ViewHistory, 10, &list, callback)
	if shouldFetch || len(seqList) != 0 {
		t.Fatalf("tombstoned sequences of the end block were requested again: shouldFetch=%v seqList=%v", shouldFetch, seqList)
	}
}

func TestCheckEndBlockForwardDoesNotRequestTombstonedSeqs(t *testing.T) {
	c, store, ctx := newGapCheckConversation(t, "user-a")
	const conversationID = "si_gap_end_forward"

	if err := store.BatchInsertMessageList(ctx, conversationID, []*model_struct.LocalChatLog{
		gapTestMessage("gap-3", 3),
		gapTestMessage("gap-5", 5),
	}); err != nil {
		t.Fatal(err)
	}
	if err := store.DeleteConversationMsgsBySeqs(ctx, conversationID, []int64{1, 2}); err != nil {
		t.Fatal(err)
	}

	list := []*model_struct.LocalChatLog{
		gapTestMessage("gap-3", 3),
		gapTestMessage("gap-5", 5),
	}
	callback := &sdk.GetAdvancedHistoryMessageListCallback{}
	shouldFetch, seqList := c.checkEndBlock(ctx, conversationID, false, cache.ViewHistory, 10, &list, callback)
	if shouldFetch || len(seqList) != 0 {
		t.Fatalf("tombstoned sequences of the forward end block were requested again: shouldFetch=%v seqList=%v", shouldFetch, seqList)
	}
}

func TestGapCheckFailsClosedWhenTombstonesCannotBeRead(t *testing.T) {
	c, store, ctx := newGapCheckConversation(t, "user-a")
	const conversationID = "si_gap_tombstone_error"

	list := []*model_struct.LocalChatLog{
		gapTestMessage("gap-1", 1),
		gapTestMessage("gap-2", 2),
	}
	if err := store.BatchInsertMessageList(ctx, conversationID, list); err != nil {
		t.Fatal(err)
	}
	c.maxSeqRecorder.Set(conversationID, 5)
	if err := store.Close(ctx); err != nil {
		t.Fatal(err)
	}

	callback := &sdk.GetAdvancedHistoryMessageListCallback{}
	shouldFetch, seqList := c.checkEndBlock(ctx, conversationID, true, cache.ViewHistory, 10, &list, callback)
	if shouldFetch || len(seqList) != 0 {
		t.Fatalf("a tombstone check that could not be answered let the gap be requested again: shouldFetch=%v seqList=%v", shouldFetch, seqList)
	}
}
