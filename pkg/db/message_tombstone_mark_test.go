//go:build !js
// +build !js

package db

import (
	"testing"

	"github.com/openimsdk/openim-sdk-core/v3/pkg/db/model_struct"
)

// Marking every message of a conversation as deleted must be remembered the
// same way a physical deletion is: a later pull would otherwise write the
// conversation back.
func TestMarkDeleteConversationAllMessagesTombstonesUpToTheMarkedSequences(t *testing.T) {
	store, ctx := newTombstoneTestDB(t)
	const conversationID = "si_db_tombstone_mark_delete"

	if err := store.BatchInsertMessageList(ctx, conversationID, []*model_struct.LocalChatLog{
		tombstoneTestMessage("mark-1", 1),
		tombstoneTestMessage("mark-2", 2),
		tombstoneTestMessage("mark-3", 3),
	}); err != nil {
		t.Fatal(err)
	}
	if err := store.MarkDeleteConversationAllMessages(ctx, conversationID); err != nil {
		t.Fatal(err)
	}

	tombstones, err := store.GetMessageTombstones(ctx, conversationID, 1, 3)
	if err != nil {
		t.Fatal(err)
	}
	if len(tombstones) == 0 {
		t.Fatal("a marked conversation keeps no tombstone, so a later pull can write its messages back")
	}
	covered := func(seq int64) bool {
		for _, tombstone := range tombstones {
			if tombstone.StartSeq <= seq && seq <= tombstone.EndSeq {
				return true
			}
		}
		return false
	}
	for _, seq := range []int64{1, 2, 3} {
		if !covered(seq) {
			t.Fatalf("sequence %d is not covered by a tombstone", seq)
		}
	}
	if covered(4) {
		t.Fatal("a message that arrives after the conversation was marked must stay visible")
	}
}
