//go:build !js
// +build !js

package db

import (
	"context"
	"testing"

	"github.com/openimsdk/openim-sdk-core/v3/pkg/db/model_struct"
)

// A conversation that is cleared must not leave the secrets of the
// attachments of its messages behind, so the local database has to name every
// message of a conversation before they are removed.

func TestGetConversationAllMessageClientMsgIDs(t *testing.T) {
	ctx := context.Background()
	db, err := NewDataBase(ctx, "db-test-user", t.TempDir(), 6)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := db.Close(ctx); err != nil {
			t.Error(err)
		}
	}()

	const conversationID = "si_db_model_test_ids"
	const otherConversationID = "si_db_model_test_ids_other"
	const sendTime = int64(1710774468519)

	messages := []*model_struct.LocalChatLog{
		{
			ClientMsgID: "client-msg-id-1",
			ServerMsgID: "server-msg-id-1",
			SendID:      "sender-id",
			RecvID:      "receiver-id",
			SessionType: 1,
			ContentType: 101,
			Content:     "hello",
			Seq:         1,
			SendTime:    sendTime,
			CreateTime:  sendTime,
		},
		{
			ClientMsgID: "client-msg-id-2",
			ServerMsgID: "server-msg-id-2",
			SendID:      "sender-id",
			RecvID:      "receiver-id",
			SessionType: 1,
			ContentType: 101,
			Content:     "hello again",
			Seq:         2,
			SendTime:    sendTime + 1,
			CreateTime:  sendTime + 1,
		},
	}
	if err := db.BatchInsertMessageList(ctx, conversationID, messages); err != nil {
		t.Fatal(err)
	}
	other := &model_struct.LocalChatLog{
		ClientMsgID: "client-msg-id-other",
		ServerMsgID: "server-msg-id-other",
		SendID:      "sender-id",
		RecvID:      "receiver-id",
		SessionType: 1,
		ContentType: 101,
		Content:     "another conversation",
		Seq:         1,
		SendTime:    sendTime,
		CreateTime:  sendTime,
	}
	if err := db.BatchInsertMessageList(ctx, otherConversationID, []*model_struct.LocalChatLog{other}); err != nil {
		t.Fatal(err)
	}

	ids, err := db.GetConversationAllMessageClientMsgIDs(ctx, conversationID)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]bool{"client-msg-id-1": true, "client-msg-id-2": true}
	if len(ids) != len(want) {
		t.Fatalf("the conversation names %d messages, want %d: %v", len(ids), len(want), ids)
	}
	for _, id := range ids {
		if !want[id] {
			t.Fatalf("the conversation names a message of another conversation: %q", id)
		}
	}

	none, err := db.GetConversationAllMessageClientMsgIDs(ctx, "si_db_model_test_ids_empty")
	if err != nil {
		t.Fatal(err)
	}
	if len(none) != 0 {
		t.Fatalf("a conversation without messages names %v", none)
	}
}
