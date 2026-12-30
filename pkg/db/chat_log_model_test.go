package db

import (
	"context"
	"testing"

	"github.com/openimsdk/openim-sdk-core/v3/pkg/db/model_struct"
)

// TestGetLatestValidateServerMessage reads a message back from a
// conversation-scoped local table.
//
// The upstream version pointed the local database at "../../" (the repository
// root), so it created a database file inside the working tree and then queried
// a conversation table that had never been created, failing with
// "no such table: chat_logs_sg_93606743". The database now lives in a
// temporary directory and the table is created on demand.
func TestGetLatestValidateServerMessage(t *testing.T) {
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

	const conversationID = "si_db_model_test_1"
	const sendTime = int64(1710774468519)

	msg := &model_struct.LocalChatLog{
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
	}
	// BatchInsertMessageList creates the conversation-scoped table on demand.
	if err := db.BatchInsertMessageList(ctx, conversationID, []*model_struct.LocalChatLog{msg}); err != nil {
		t.Fatal(err)
	}

	latest, err := db.GetLatestValidServerMessage(ctx, conversationID, sendTime+1, true)
	if err != nil {
		t.Fatal(err)
	}
	if latest == nil {
		t.Fatal("expected the stored message to be returned")
	}
	if latest.ClientMsgID != msg.ClientMsgID {
		t.Errorf("clientMsgID = %q, want %q", latest.ClientMsgID, msg.ClientMsgID)
	}
	if latest.Content != msg.Content {
		t.Errorf("content = %q, want %q", latest.Content, msg.Content)
	}

	// A watermark that is not newer than the stored message must not match.
	none, err := db.GetLatestValidServerMessage(ctx, conversationID, sendTime, true)
	if err != nil {
		t.Fatal(err)
	}
	if none != nil {
		t.Errorf("expected no message at or before the watermark, got %+v", none)
	}
}
