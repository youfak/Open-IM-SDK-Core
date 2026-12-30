package db

import (
	"context"
	"testing"

	"github.com/openimsdk/openim-sdk-core/v3/pkg/db/model_struct"
)

// Test_BatchInsertNotificationSeq stores notification watermarks and reads
// them back.
//
// The upstream version pointed the local database at "./", so the rows written
// by the first run stayed in the working tree and every later run failed with
// "UNIQUE constraint failed: local_notification_seqs.conversation_id". The
// database now lives in a temporary directory, which makes the test repeatable.
func Test_BatchInsertNotificationSeq(t *testing.T) {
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

	notificationSeqs := []*model_struct.NotificationSeqs{
		{ConversationID: "n_db_model_test_1", Seq: 2},
		{ConversationID: "n_db_model_test_2", Seq: 3},
	}
	if err := db.BatchInsertNotificationSeq(ctx, notificationSeqs); err != nil {
		t.Fatal(err)
	}

	seqs, err := db.GetNotificationAllSeqs(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(seqs) != len(notificationSeqs) {
		t.Fatalf("stored notification seqs = %d, want %d", len(seqs), len(notificationSeqs))
	}
	got := make(map[string]int64, len(seqs))
	for _, seq := range seqs {
		got[seq.ConversationID] = seq.Seq
	}
	for _, want := range notificationSeqs {
		if got[want.ConversationID] != want.Seq {
			t.Errorf("notification seq for %s = %d, want %d", want.ConversationID, got[want.ConversationID], want.Seq)
		}
	}
}
