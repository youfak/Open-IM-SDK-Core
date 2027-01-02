package conversation_msg

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"sort"
	"strings"
	"testing"

	localdb "github.com/openimsdk/openim-sdk-core/v3/pkg/db"
	"github.com/openimsdk/openim-sdk-core/v3/pkg/db/db_interface"
	"github.com/openimsdk/openim-sdk-core/v3/pkg/db/model_struct"
	pblifecycle "github.com/openimsdk/protocol/lifecycle"
)

// fakeTombstoneDB models the local store for the application layer. It keeps
// the rows and the tombstones and records the order of the operations.
type fakeTombstoneDB struct {
	db_interface.DataBase
	messages       map[string]*model_struct.LocalChatLog
	tombstones     []*model_struct.LocalMessageTombstone
	order          *[]string
	deleteBySeqs   [][]int64
	deleteByRange  [][2]int64
	resetCount     int
	versionDeletes []string
	failBySeqs     error
	failByRange    error
	failReset      error
	failCursorDel  error
}

func newFakeTombstoneDB(order *[]string) *fakeTombstoneDB {
	return &fakeTombstoneDB{messages: map[string]*model_struct.LocalChatLog{}, order: order}
}

func (d *fakeTombstoneDB) seed(_ string, seqs ...int64) {
	for _, seq := range seqs {
		clientMsgID := fmt.Sprintf("client-%d", seq)
		d.messages[clientMsgID] = applyTestMessage(clientMsgID, seq)
	}
}

func (d *fakeTombstoneDB) storedSeqs() []int64 {
	seqs := make([]int64, 0, len(d.messages))
	for _, m := range d.messages {
		seqs = append(seqs, m.Seq)
	}
	sort.Slice(seqs, func(i, j int) bool { return seqs[i] < seqs[j] })
	return seqs
}

func (d *fakeTombstoneDB) GetMessagesBySeqs(_ context.Context, _ string, seqs []int64) ([]*model_struct.LocalChatLog, error) {
	want := map[int64]bool{}
	for _, seq := range seqs {
		want[seq] = true
	}
	var out []*model_struct.LocalChatLog
	for _, m := range d.messages {
		if want[m.Seq] {
			cp := *m
			out = append(out, &cp)
		}
	}
	return out, nil
}

func (d *fakeTombstoneDB) GetConversationAllMessageClientMsgIDs(_ context.Context, _ string) ([]string, error) {
	ids := make([]string, 0, len(d.messages))
	for id := range d.messages {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids, nil
}

func (d *fakeTombstoneDB) GetConversationMessageClientMsgIDsBySeqRange(_ context.Context, _ string, fromSeq, throughSeq int64) ([]string, error) {
	var ids []string
	for id, m := range d.messages {
		if m.Seq >= fromSeq && m.Seq <= throughSeq {
			ids = append(ids, id)
		}
	}
	sort.Strings(ids)
	return ids, nil
}

func (d *fakeTombstoneDB) DeleteConversationMsgsBySeqs(_ context.Context, _ string, seqs []int64) error {
	if d.failBySeqs != nil {
		return d.failBySeqs
	}
	d.deleteBySeqs = append(d.deleteBySeqs, append([]int64(nil), seqs...))
	want := map[int64]bool{}
	for _, seq := range seqs {
		want[seq] = true
	}
	for id, m := range d.messages {
		if want[m.Seq] {
			delete(d.messages, id)
		}
	}
	for _, seq := range seqs {
		if seq > 0 {
			d.tombstones = append(d.tombstones, &model_struct.LocalMessageTombstone{StartSeq: seq, EndSeq: seq})
		}
	}
	*d.order = append(*d.order, "delete-seqs")
	return nil
}

func (d *fakeTombstoneDB) DeleteConversationMsgsByRange(_ context.Context, _ string, fromSeq, throughSeq int64) error {
	if d.failByRange != nil {
		return d.failByRange
	}
	d.deleteByRange = append(d.deleteByRange, [2]int64{fromSeq, throughSeq})
	for id, m := range d.messages {
		if m.Seq >= fromSeq && m.Seq <= throughSeq {
			delete(d.messages, id)
		}
	}
	d.tombstones = append(d.tombstones, &model_struct.LocalMessageTombstone{StartSeq: fromSeq, EndSeq: throughSeq})
	*d.order = append(*d.order, "delete-range")
	return nil
}

func (d *fakeTombstoneDB) ResetConversationMessagesWithoutTombstone(_ context.Context, _ string) error {
	if d.failReset != nil {
		return d.failReset
	}
	d.resetCount++
	d.messages = map[string]*model_struct.LocalChatLog{}
	d.tombstones = nil
	*d.order = append(*d.order, "reset")
	return nil
}

func (d *fakeTombstoneDB) DeleteVersionSync(_ context.Context, tableName, entityID string) error {
	if d.failCursorDel != nil {
		return d.failCursorDel
	}
	d.versionDeletes = append(d.versionDeletes, tableName+"|"+entityID)
	*d.order = append(*d.order, "delete-cursor")
	return nil
}

// orderedAttachmentSecretStore records when the secrets of a message are
// removed so that the order against the deletion of the rows can be checked.
type orderedAttachmentSecretStore struct {
	*memoryAttachmentSecretStore
	order *[]string
}

func (s *orderedAttachmentSecretStore) DeleteMessageAttachmentSecrets(ctx context.Context, conversationID, clientMsgID string) error {
	err := s.memoryAttachmentSecretStore.DeleteMessageAttachmentSecrets(ctx, conversationID, clientMsgID)
	if err == nil {
		*s.order = append(*s.order, "secret:"+clientMsgID)
	}
	return err
}

func applyTestMessage(clientMsgID string, seq int64) *model_struct.LocalChatLog {
	return &model_struct.LocalChatLog{
		ClientMsgID: clientMsgID,
		ServerMsgID: "server-" + clientMsgID,
		SendID:      "user-b",
		RecvID:      "user-a",
		SessionType: 1,
		ContentType: 101,
		Content:     "apply fixture",
		Seq:         seq,
		SendTime:    1710774468519 + seq,
		CreateTime:  1710774468519 + seq,
	}
}

func tombstoneCovers(tombstones []*model_struct.LocalMessageTombstone, seq int64) bool {
	for _, tombstone := range tombstones {
		if tombstone.StartSeq <= seq && seq <= tombstone.EndSeq {
			return true
		}
	}
	return false
}

func TestApplyServerTombstonesRemovesSecretsBeforeDeletingMessages(t *testing.T) {
	order := []string{}
	db := newFakeTombstoneDB(&order)
	const conversationID = "si_user-a_user-b"
	db.seed(conversationID, 1, 2, 3, 4, 5, 6, 7)
	store := &orderedAttachmentSecretStore{memoryAttachmentSecretStore: newMemoryAttachmentSecretStore(), order: &order}
	c := &Conversation{}
	c.SetDataBase(db)
	c.SetAttachmentSecretStore(store)

	err := c.ApplyServerTombstones(context.Background(), conversationID,
		[]*pblifecycle.MessageTombstone{
			{ConversationID: conversationID, Seq: 2},
			{ConversationID: conversationID, Seq: 4},
		},
		[]*pblifecycle.TombstoneRange{
			{ConversationID: conversationID, FromSeq: 6, ThroughSeq: 7},
		})
	if err != nil {
		t.Fatalf("ApplyServerTombstones: %v", err)
	}
	if got, want := db.storedSeqs(), []int64{1, 3, 5}; !reflect.DeepEqual(got, want) {
		t.Fatalf("remaining sequences = %v, want %v", got, want)
	}
	if len(db.deleteBySeqs) != 1 || !reflect.DeepEqual(db.deleteBySeqs[0], []int64{2, 4}) {
		t.Fatalf("point deletions = %v, want [[2 4]]", db.deleteBySeqs)
	}
	if len(db.deleteByRange) != 1 || db.deleteByRange[0] != [2]int64{6, 7} {
		t.Fatalf("range deletions = %v, want [[6 7]]", db.deleteByRange)
	}
	removed := map[string]bool{}
	for _, r := range store.allRemoved() {
		removed[r.clientMsgID] = true
	}
	for _, id := range []string{"client-2", "client-4", "client-6", "client-7"} {
		if !removed[id] {
			t.Fatalf("the secrets of %q were not removed; removed = %v", id, removed)
		}
	}
	if len(removed) != 4 {
		t.Fatalf("secrets of %d messages were removed, want 4", len(removed))
	}
	lastSecret, firstDelete := -1, -1
	for i, step := range order {
		if strings.HasPrefix(step, "secret:") {
			lastSecret = i
		}
		if strings.HasPrefix(step, "delete-") && firstDelete == -1 {
			firstDelete = i
		}
	}
	if firstDelete == -1 || lastSecret > firstDelete {
		t.Fatalf("every secret must be removed before any deletion; order = %v", order)
	}
	if !tombstoneCovers(db.tombstones, 2) || !tombstoneCovers(db.tombstones, 4) ||
		!tombstoneCovers(db.tombstones, 6) || !tombstoneCovers(db.tombstones, 7) {
		t.Fatalf("local tombstones do not cover the applied sequences: %+v", db.tombstones)
	}
}

func TestApplyServerTombstonesOnRealDatabaseRecordsLocalTombstones(t *testing.T) {
	ctx := context.Background()
	store, err := localdb.NewDataBase(ctx, "conv-tombstone-apply-user", t.TempDir(), 6)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := store.Close(ctx); err != nil {
			t.Error(err)
		}
	})
	const conversationID = "si_user-a_user-b"
	messages := make([]*model_struct.LocalChatLog, 0, 5)
	for seq := int64(1); seq <= 5; seq++ {
		messages = append(messages, applyTestMessage(fmt.Sprintf("client-%d", seq), seq))
	}
	if err := store.BatchInsertMessageList(ctx, conversationID, messages); err != nil {
		t.Fatal(err)
	}
	c := &Conversation{}
	c.SetDataBase(store)
	c.SetAttachmentSecretStore(newMemoryAttachmentSecretStore())

	err = c.ApplyServerTombstones(ctx, conversationID,
		[]*pblifecycle.MessageTombstone{{ConversationID: conversationID, Seq: 2}},
		[]*pblifecycle.TombstoneRange{{ConversationID: conversationID, FromSeq: 3, ThroughSeq: 4}})
	if err != nil {
		t.Fatalf("ApplyServerTombstones: %v", err)
	}
	ids, err := store.GetConversationAllMessageClientMsgIDs(ctx, conversationID)
	if err != nil {
		t.Fatal(err)
	}
	sort.Strings(ids)
	if !reflect.DeepEqual(ids, []string{"client-1", "client-5"}) {
		t.Fatalf("remaining messages = %v, want [client-1 client-5]", ids)
	}
	tombstones, err := store.GetMessageTombstones(ctx, conversationID, 1, 5)
	if err != nil {
		t.Fatal(err)
	}
	for _, seq := range []int64{2, 3, 4} {
		if !tombstoneCovers(tombstones, seq) {
			t.Fatalf("sequence %d is not covered by a local tombstone: %+v", seq, tombstones)
		}
	}
	// Re-fetching a deleted sequence cannot write it back.
	if err := store.InsertMessage(ctx, conversationID, applyTestMessage("refetched-3", 3)); err != nil {
		t.Fatalf("InsertMessage: %v", err)
	}
	if _, err := store.GetMessage(ctx, conversationID, "refetched-3"); err == nil {
		t.Fatal("a deleted sequence was written back after the tombstone was applied")
	}
}

func TestApplyServerTombstonesKeepsMessagesWhenSecretRemovalFails(t *testing.T) {
	order := []string{}
	db := newFakeTombstoneDB(&order)
	const conversationID = "si_user-a_user-b"
	db.seed(conversationID, 1, 2, 3)
	store := &orderedAttachmentSecretStore{memoryAttachmentSecretStore: newMemoryAttachmentSecretStore(), order: &order}
	store.failRemove = errors.New("the protected storage is unavailable")
	c := &Conversation{}
	c.SetDataBase(db)
	c.SetAttachmentSecretStore(store)

	err := c.ApplyServerTombstones(context.Background(), conversationID,
		[]*pblifecycle.MessageTombstone{{ConversationID: conversationID, Seq: 2}},
		[]*pblifecycle.TombstoneRange{{ConversationID: conversationID, FromSeq: 3, ThroughSeq: 3}})
	if err == nil {
		t.Fatal("the tombstone was applied while the attachment secrets could not be removed")
	}
	if len(db.deleteBySeqs) != 0 || len(db.deleteByRange) != 0 {
		t.Fatalf("messages were deleted after a failed secret removal: seqs=%v ranges=%v", db.deleteBySeqs, db.deleteByRange)
	}
	if got, want := db.storedSeqs(), []int64{1, 2, 3}; !reflect.DeepEqual(got, want) {
		t.Fatalf("messages = %v, want %v", got, want)
	}
	if len(db.tombstones) != 0 {
		t.Fatalf("a tombstone was recorded after a failed secret removal: %+v", db.tombstones)
	}
}

func TestApplyServerTombstonesValidatesRecordsBeforeMutating(t *testing.T) {
	const conversationID = "si_user-a_user-b"
	cases := []struct {
		name       string
		tombstones []*pblifecycle.MessageTombstone
		ranges     []*pblifecycle.TombstoneRange
	}{
		{"foreign conversation", []*pblifecycle.MessageTombstone{{ConversationID: "si_other", Seq: 2}}, nil},
		{"non positive seq", []*pblifecycle.MessageTombstone{{ConversationID: conversationID, Seq: 0}}, nil},
		{"zero range start", nil, []*pblifecycle.TombstoneRange{{ConversationID: conversationID, FromSeq: 0, ThroughSeq: 2}}},
		{"inverted range", nil, []*pblifecycle.TombstoneRange{{ConversationID: conversationID, FromSeq: 4, ThroughSeq: 2}}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			order := []string{}
			db := newFakeTombstoneDB(&order)
			db.seed(conversationID, 1, 2, 3)
			store := &orderedAttachmentSecretStore{memoryAttachmentSecretStore: newMemoryAttachmentSecretStore(), order: &order}
			c := &Conversation{}
			c.SetDataBase(db)
			c.SetAttachmentSecretStore(store)

			if err := c.ApplyServerTombstones(context.Background(), conversationID, tc.tombstones, tc.ranges); err == nil {
				t.Fatal("a malformed tombstone page was accepted")
			}
			if got, want := db.storedSeqs(), []int64{1, 2, 3}; !reflect.DeepEqual(got, want) {
				t.Fatalf("messages = %v, want %v", got, want)
			}
			if len(db.deleteBySeqs) != 0 || len(db.deleteByRange) != 0 || len(store.allRemoved()) != 0 {
				t.Fatal("a malformed tombstone page mutated the local state")
			}
		})
	}
}

func TestApplyServerTombstonesRequiresTheApplierInterface(t *testing.T) {
	c := &Conversation{}
	c.SetDataBase(&stubLocalDeleteDB{message: &model_struct.LocalChatLog{}})
	store := newMemoryAttachmentSecretStore()
	c.SetAttachmentSecretStore(store)

	err := c.ApplyServerTombstones(context.Background(), "si_user-a_user-b",
		[]*pblifecycle.MessageTombstone{{ConversationID: "si_user-a_user-b", Seq: 2}}, nil)
	if !errors.Is(err, ErrTombstoneApplyUnsupported) {
		t.Fatalf("err = %v, want ErrTombstoneApplyUnsupported", err)
	}
	if len(store.allRemoved()) != 0 {
		t.Fatal("secrets were removed although the tombstones could not be applied")
	}
}

func TestResetConversationForFullSnapshotClearsMessagesWithoutTombstoneAndClearsCursor(t *testing.T) {
	order := []string{}
	db := newFakeTombstoneDB(&order)
	const conversationID = "si_user-a_user-b"
	db.seed(conversationID, 1, 2, 3)
	db.tombstones = []*model_struct.LocalMessageTombstone{{ConversationID: conversationID, StartSeq: 1, EndSeq: 3}}
	store := &orderedAttachmentSecretStore{memoryAttachmentSecretStore: newMemoryAttachmentSecretStore(), order: &order}
	c := &Conversation{}
	c.SetDataBase(db)
	c.SetAttachmentSecretStore(store)

	if err := c.ResetConversationForFullSnapshot(context.Background(), conversationID); err != nil {
		t.Fatalf("ResetConversationForFullSnapshot: %v", err)
	}
	if db.resetCount != 1 {
		t.Fatalf("the store was reset %d times, want 1", db.resetCount)
	}
	if len(db.messages) != 0 || len(db.tombstones) != 0 {
		t.Fatalf("the snapshot reset left messages=%v tombstones=%+v", db.messages, db.tombstones)
	}
	if len(db.versionDeletes) != 1 || db.versionDeletes[0] != db_interface.LifecycleTombstoneVersionTable+"|"+conversationID {
		t.Fatalf("version deletes = %v, want one cursor reset", db.versionDeletes)
	}
	if len(store.allRemoved()) != 3 {
		t.Fatalf("secrets of %d messages were removed, want 3", len(store.allRemoved()))
	}
	lastSecret, resetAt := -1, -1
	for i, step := range order {
		if strings.HasPrefix(step, "secret:") {
			lastSecret = i
		}
		if step == "reset" {
			resetAt = i
		}
	}
	if resetAt == -1 || lastSecret > resetAt {
		t.Fatalf("the secrets must be removed before the messages are reset; order = %v", order)
	}
}

func TestResetConversationForFullSnapshotWithRealDatabaseClearsTombstonesAndCursor(t *testing.T) {
	ctx := context.Background()
	store, err := localdb.NewDataBase(ctx, "conv-tombstone-reset-user", t.TempDir(), 6)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := store.Close(ctx); err != nil {
			t.Error(err)
		}
	})
	const conversationID = "si_user-a_user-b"
	if err := store.BatchInsertMessageList(ctx, conversationID, []*model_struct.LocalChatLog{
		applyTestMessage("client-1", 1), applyTestMessage("client-2", 2),
	}); err != nil {
		t.Fatal(err)
	}
	if err := store.RecordMessageTombstones(ctx, conversationID, []int64{2}); err != nil {
		t.Fatal(err)
	}
	if err := store.SetVersionSync(ctx, &model_struct.LocalVersionSync{
		Table: db_interface.LifecycleTombstoneVersionTable, EntityID: conversationID, Version: 5,
	}); err != nil {
		t.Fatal(err)
	}
	c := &Conversation{}
	c.SetDataBase(store)
	c.SetAttachmentSecretStore(newMemoryAttachmentSecretStore())

	if err := c.ResetConversationForFullSnapshot(ctx, conversationID); err != nil {
		t.Fatalf("ResetConversationForFullSnapshot: %v", err)
	}
	ids, err := store.GetConversationAllMessageClientMsgIDs(ctx, conversationID)
	if err != nil {
		t.Fatal(err)
	}
	if len(ids) != 0 {
		t.Fatalf("messages survived the snapshot reset: %v", ids)
	}
	tombstones, err := store.GetMessageTombstones(ctx, conversationID, 1, 5)
	if err != nil {
		t.Fatal(err)
	}
	if len(tombstones) != 0 {
		t.Fatalf("tombstones survived the snapshot reset: %+v", tombstones)
	}
	if err := store.InsertMessage(ctx, conversationID, applyTestMessage("refetched-2", 2)); err != nil {
		t.Fatalf("InsertMessage after snapshot reset: %v", err)
	}
	if _, err := store.GetVersionSync(ctx, db_interface.LifecycleTombstoneVersionTable, conversationID); err == nil {
		t.Fatal("the tombstone cursor survived the snapshot reset")
	}
}

func TestResetConversationForFullSnapshotKeepsMessagesWhenSecretRemovalFails(t *testing.T) {
	order := []string{}
	db := newFakeTombstoneDB(&order)
	const conversationID = "si_user-a_user-b"
	db.seed(conversationID, 1, 2)
	store := &orderedAttachmentSecretStore{memoryAttachmentSecretStore: newMemoryAttachmentSecretStore(), order: &order}
	store.failRemove = errors.New("the protected storage is unavailable")
	c := &Conversation{}
	c.SetDataBase(db)
	c.SetAttachmentSecretStore(store)

	if err := c.ResetConversationForFullSnapshot(context.Background(), conversationID); err == nil {
		t.Fatal("the conversation was reset while its attachment secrets could not be removed")
	}
	if db.resetCount != 0 || len(db.messages) != 2 || len(db.versionDeletes) != 0 {
		t.Fatalf("reset happened: reset=%d messages=%d cursorDeletes=%d", db.resetCount, len(db.messages), len(db.versionDeletes))
	}
}

func TestResetConversationForFullSnapshotStopsWhenResetFails(t *testing.T) {
	order := []string{}
	db := newFakeTombstoneDB(&order)
	const conversationID = "si_user-a_user-b"
	db.seed(conversationID, 1)
	db.failReset = errors.New("the store is unavailable")
	c := &Conversation{}
	c.SetDataBase(db)
	c.SetAttachmentSecretStore(newMemoryAttachmentSecretStore())

	if err := c.ResetConversationForFullSnapshot(context.Background(), conversationID); err == nil {
		t.Fatal("a failed snapshot reset was reported as done")
	}
	if len(db.versionDeletes) != 0 {
		t.Fatalf("the cursor was cleared although the reset failed: %v", db.versionDeletes)
	}
}

func TestResetConversationForFullSnapshotRequiresTheApplierInterface(t *testing.T) {
	c := &Conversation{}
	c.SetDataBase(&stubLocalDeleteDB{message: &model_struct.LocalChatLog{}})
	store := newMemoryAttachmentSecretStore()
	c.SetAttachmentSecretStore(store)

	if err := c.ResetConversationForFullSnapshot(context.Background(), "si_user-a_user-b"); !errors.Is(err, ErrTombstoneApplyUnsupported) {
		t.Fatalf("err = %v, want ErrTombstoneApplyUnsupported", err)
	}
	if len(store.allRemoved()) != 0 {
		t.Fatal("secrets were removed although the store cannot reset the conversation")
	}
}
