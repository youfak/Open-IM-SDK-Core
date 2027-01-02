package interaction

import (
	"context"
	"testing"

	"github.com/openimsdk/openim-sdk-core/v3/pkg/db/model_struct"
	"github.com/openimsdk/tools/errs"
)

// The sync cursor must not walk over a message this device could not open
// yet: the message would never be pulled again, so it would be lost for good
// even though the engine that opens it may still be installed.

// stubRefusalStore is the narrow part of the database the refusal floor needs.
type stubRefusalStore struct {
	rows map[string]*model_struct.LocalVersionSync
}

func newStubRefusalStore() *stubRefusalStore {
	return &stubRefusalStore{rows: make(map[string]*model_struct.LocalVersionSync)}
}

func (s *stubRefusalStore) GetVersionSync(_ context.Context, table, entity string) (*model_struct.LocalVersionSync, error) {
	if v, ok := s.rows[table+"|"+entity]; ok {
		return v, nil
	}
	return &model_struct.LocalVersionSync{}, errs.ErrRecordNotFound.Wrap()
}

func (s *stubRefusalStore) SetVersionSync(_ context.Context, v *model_struct.LocalVersionSync) error {
	s.rows[v.Table+"|"+v.EntityID] = v
	return nil
}

func (s *stubRefusalStore) DeleteVersionSync(_ context.Context, table, entity string) error {
	delete(s.rows, table+"|"+entity)
	return nil
}

// TestARecoverableRefusalKeepsTheCursorBelowTheRefusedSeq pins the loss: a
// round that covered the refused sequence must not leave the cursor past it.
func TestARecoverableRefusalKeepsTheCursorBelowTheRefusedSeq(t *testing.T) {
	server := newRangeServer()
	server.add("c1", 1, 2, 3, 4, 5)
	m, _ := newTestSyncer(server)
	ctx := context.Background()
	m.syncedMaxSeqs["c1"] = 5

	if err := m.ReportRecoverableRefusal(ctx, "c1", 3); err != nil {
		t.Fatalf("ReportRecoverableRefusal: %v", err)
	}

	if m.syncedMaxSeqs["c1"] != 2 {
		t.Fatalf("the cursor is %d, want 2: it walked over a message this device could not open", m.syncedMaxSeqs["c1"])
	}

	// A later round must ask for the refused sequence again.
	m.syncAndTriggerMsgs(ctx, map[string][2]int64{"c1": {3, 5}}, 10)
	if m.syncedMaxSeqs["c1"] != 2 {
		t.Fatalf("a round moved the cursor to %d, want 2 while the refusal stands", m.syncedMaxSeqs["c1"])
	}
}

// TestARecoverableRefusalSurvivesAReload pins that the refusal is remembered
// across a restart: the cursor is rebuilt from the stored messages, which lie
// past the refused sequence.
func TestARecoverableRefusalSurvivesAReload(t *testing.T) {
	server := newRangeServer()
	server.add("c1", 1, 2, 3, 4, 5)
	store := newStubRefusalStore()
	ctx := context.Background()

	first, _ := newTestSyncer(server)
	first.SetRefusalStore(store)
	if err := first.ReportRecoverableRefusal(ctx, "c1", 3); err != nil {
		t.Fatalf("ReportRecoverableRefusal: %v", err)
	}

	second, _ := newTestSyncer(server)
	second.SetRefusalStore(store)
	if err := second.LoadRefusalFloors(ctx); err != nil {
		t.Fatalf("LoadRefusalFloors: %v", err)
	}
	second.syncedMaxSeqs["c1"] = 5
	second.syncAndTriggerMsgs(ctx, map[string][2]int64{"c1": {1, 5}}, 10)

	if second.syncedMaxSeqs["c1"] != 2 {
		t.Fatalf("after a reload the cursor is %d, want 2", second.syncedMaxSeqs["c1"])
	}
}

// TestAnOpenedMessageLiftsTheRefusal pins that a refusal does not pin the
// conversation for ever: once the message is opened the cursor moves again.
func TestAnOpenedMessageLiftsTheRefusal(t *testing.T) {
	server := newRangeServer()
	server.add("c1", 1, 2, 3, 4, 5)
	m, _ := newTestSyncer(server)
	ctx := context.Background()
	m.syncedMaxSeqs["c1"] = 2

	if err := m.ReportRecoverableRefusal(ctx, "c1", 3); err != nil {
		t.Fatalf("ReportRecoverableRefusal: %v", err)
	}
	if err := m.ReportOpenedMessage(ctx, "c1", 3); err != nil {
		t.Fatalf("ReportOpenedMessage: %v", err)
	}

	m.syncAndTriggerMsgs(ctx, map[string][2]int64{"c1": {3, 5}}, 10)

	if m.syncedMaxSeqs["c1"] != 5 {
		t.Fatalf("the cursor is %d, want 5 once the message was opened", m.syncedMaxSeqs["c1"])
	}
}

// TestASecondRefusalKeepsTheCursorAtTheLowestOne pins that lifting one refusal
// does not lift another that is still open.
func TestASecondRefusalKeepsTheCursorAtTheLowestOne(t *testing.T) {
	server := newRangeServer()
	server.add("c1", 1, 2, 3, 4, 5)
	m, _ := newTestSyncer(server)
	ctx := context.Background()
	m.syncedMaxSeqs["c1"] = 5

	if err := m.ReportRecoverableRefusal(ctx, "c1", 5); err != nil {
		t.Fatalf("ReportRecoverableRefusal: %v", err)
	}
	if err := m.ReportRecoverableRefusal(ctx, "c1", 3); err != nil {
		t.Fatalf("ReportRecoverableRefusal: %v", err)
	}
	if err := m.ReportOpenedMessage(ctx, "c1", 3); err != nil {
		t.Fatalf("ReportOpenedMessage: %v", err)
	}

	if m.syncedMaxSeqs["c1"] != 2 {
		t.Fatalf("the cursor is %d, want 2: lifting a refusal must not move the cursor forward", m.syncedMaxSeqs["c1"])
	}

	m.syncAndTriggerMsgs(ctx, map[string][2]int64{"c1": {3, 5}}, 10)

	if m.syncedMaxSeqs["c1"] != 4 {
		t.Fatalf("the cursor is %d, want 4: a refusal at 5 still stands", m.syncedMaxSeqs["c1"])
	}
}
