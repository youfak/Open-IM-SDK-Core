// Copyright © 2023 OpenIM SDK. All rights reserved.
// Licensed under the GNU Affero General Public License, version 3.

package open_im_sdk

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"

	conv "github.com/openimsdk/openim-sdk-core/v3/internal/conversation_msg"
	"github.com/openimsdk/openim-sdk-core/v3/pkg/identity"
	pbe2ee "github.com/openimsdk/protocol/e2ee"
)

// The record of an undelivered change of the members of a group.
//
// The record lives in the protected storage of this account and this device,
// and the conversation layer reads it through an adapter that never turns a
// record it cannot read into "nothing is undelivered".

const pendingConversation = "g_group-1"

// pendingChangeStorage keeps secure storage values in memory. It stands for a
// platform store in these tests; production never uses it.
type pendingChangeStorage struct {
	mu     sync.Mutex
	values map[string][]byte
	// failPrefix makes every read of a key that starts with it fail.
	failPrefix string
}

var _ identity.SecureStorage = (*pendingChangeStorage)(nil)

func newPendingChangeStorage() *pendingChangeStorage {
	return &pendingChangeStorage{values: make(map[string][]byte)}
}

func (s *pendingChangeStorage) Name() string { return "pending-change-memory" }

func (s *pendingChangeStorage) Get(_ context.Context, key string) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.failPrefix != "" && strings.HasPrefix(key, s.failPrefix) {
		return nil, identity.ErrStorageFailure
	}
	value, ok := s.values[key]
	if !ok {
		return nil, identity.ErrNotFound
	}
	return append([]byte(nil), value...), nil
}

func (s *pendingChangeStorage) Put(_ context.Context, key string, value []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.values[key] = append([]byte(nil), value...)
	return nil
}

func (s *pendingChangeStorage) Delete(_ context.Context, key string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.values[key]; !ok {
		return identity.ErrNotFound
	}
	delete(s.values, key)
	return nil
}

func (s *pendingChangeStorage) Exists(_ context.Context, key string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.values[key]
	return ok, nil
}

func newPendingIdentityStore(t *testing.T, storage identity.SecureStorage) *identity.MLSPendingChangeStore {
	t.Helper()
	store, err := identity.NewMLSPendingChangeStore(storage)
	if err != nil {
		t.Fatalf("NewMLSPendingChangeStore: %v", err)
	}
	return store
}

func pendingRecord() conv.GroupChangeRecord {
	return conv.GroupChangeRecord{
		ConversationID: pendingConversation,
		GroupID:        "group-1",
		Messages: []conv.GroupControlMessage{
			{ClientMsgID: "commit-1", Kind: pbe2ee.MLSMessageKind_MLS_MESSAGE_KIND_COMMIT, Message: []byte("commit-bytes")},
			{ClientMsgID: "welcome-1", Kind: pbe2ee.MLSMessageKind_MLS_MESSAGE_KIND_WELCOME, Message: []byte("welcome-bytes")},
		},
	}
}

// A recorded change keeps every control message and the order it was produced
// in, and it is read back as the conversation layer expects it.
func TestPendingGroupChangeStoreRecordsAndReadsEveryControlMessage(t *testing.T) {
	ctx := context.Background()
	storage := newPendingChangeStorage()
	store := newPendingIdentityStore(t, storage)
	adapter := newPendingGroupChangeStore(store, "user-1", "device-1")

	if err := adapter.SaveGroupChange(ctx, pendingRecord()); err != nil {
		t.Fatalf("SaveGroupChange: %v", err)
	}

	stored, err := store.Load(ctx, "user-1", "device-1")
	if err != nil {
		t.Fatalf("the change must be recorded in the protected storage: %v", err)
	}
	if len(stored) != 1 || stored[0].ConversationID != pendingConversation || stored[0].GroupID != "group-1" {
		t.Fatalf("stored = %+v", stored)
	}
	if len(stored[0].Messages) != 2 {
		t.Fatalf("stored messages = %+v", stored[0].Messages)
	}
	if stored[0].Messages[0].Kind != identity.MLSPendingKindCommit ||
		stored[0].Messages[1].Kind != identity.MLSPendingKindWelcome {
		t.Fatalf("stored kinds = %q, %q", stored[0].Messages[0].Kind, stored[0].Messages[1].Kind)
	}

	records, err := adapter.LoadGroupChanges(ctx)
	if err != nil {
		t.Fatalf("LoadGroupChanges: %v", err)
	}
	if len(records) != 1 {
		t.Fatalf("records = %+v", records)
	}
	if records[0].ConversationID != pendingConversation || records[0].GroupID != "group-1" {
		t.Fatalf("record = %+v", records[0])
	}
	if len(records[0].Messages) != 2 {
		t.Fatalf("messages = %+v", records[0].Messages)
	}
	first, second := records[0].Messages[0], records[0].Messages[1]
	if first.ClientMsgID != "commit-1" || first.Kind != pbe2ee.MLSMessageKind_MLS_MESSAGE_KIND_COMMIT ||
		string(first.Message) != "commit-bytes" {
		t.Fatalf("first message = %+v", first)
	}
	if second.ClientMsgID != "welcome-1" || second.Kind != pbe2ee.MLSMessageKind_MLS_MESSAGE_KIND_WELCOME ||
		string(second.Message) != "welcome-bytes" {
		t.Fatalf("second message = %+v", second)
	}
}

// A device that recorded nothing holds no undelivered change, and only that
// state is an empty list.
func TestPendingGroupChangeStoreReportsNoRecordAsAnEmptyList(t *testing.T) {
	adapter := newPendingGroupChangeStore(newPendingIdentityStore(t, newPendingChangeStorage()), "user-1", "device-1")

	records, err := adapter.LoadGroupChanges(context.Background())
	if err != nil {
		t.Fatalf("a device without a record holds no undelivered change: %v", err)
	}
	if len(records) != 0 {
		t.Fatalf("records = %+v, want none", records)
	}
}

// A record that cannot be read is never an empty list.
func TestPendingGroupChangeStoreRefusesWhenTheRecordCannotBeRead(t *testing.T) {
	storage := newPendingChangeStorage()
	store := newPendingIdentityStore(t, storage)
	adapter := newPendingGroupChangeStore(store, "user-1", "device-1")
	if err := adapter.SaveGroupChange(context.Background(), pendingRecord()); err != nil {
		t.Fatalf("SaveGroupChange: %v", err)
	}
	storage.failPrefix = "e2ee.mls.pending.v1."

	records, err := adapter.LoadGroupChanges(context.Background())
	if err == nil {
		t.Fatal("a record that cannot be read must be reported")
	}
	if len(records) != 0 {
		t.Fatalf("records = %+v, want none", records)
	}
}

// A control message this build does not know is never recorded: a record that
// cannot be delivered is worse than no record at all.
func TestPendingGroupChangeStoreRefusesAnUnknownControlKind(t *testing.T) {
	ctx := context.Background()
	store := newPendingIdentityStore(t, newPendingChangeStorage())
	adapter := newPendingGroupChangeStore(store, "user-1", "device-1")
	record := pendingRecord()
	record.Messages[1].Kind = pbe2ee.MLSMessageKind_MLS_MESSAGE_KIND_APPLICATION

	if err := adapter.SaveGroupChange(ctx, record); err == nil {
		t.Fatal("a control message of an unknown kind must be refused")
	}
	if _, err := store.Load(ctx, "user-1", "device-1"); !errors.Is(err, identity.ErrNotFound) {
		t.Fatalf("err = %v, want identity.ErrNotFound: nothing may be recorded", err)
	}
}

// Clearing a conversation that was never recorded is reported as such.
func TestPendingGroupChangeStoreMapsAMissingRecordOnClear(t *testing.T) {
	adapter := newPendingGroupChangeStore(newPendingIdentityStore(t, newPendingChangeStorage()), "user-1", "device-1")

	err := adapter.ClearGroupChange(context.Background(), pendingConversation)
	if !errors.Is(err, conv.ErrNoPendingGroupChange) {
		t.Fatalf("err = %v, want conv.ErrNoPendingGroupChange", err)
	}
}

// The gates of the surface that delivers and lists the recorded changes hold
// on every build: an incomplete request and a missing operation identifier are
// refused before the engine is consulted.
func TestRedeliverPendingMLSGroupChangeRefusesAnIncompleteRequest(t *testing.T) {
	u := newE2EEContext()

	err := u.RedeliverPendingMLSGroupChange(e2eeContext(), "")
	if err == nil {
		t.Fatal("a request without a conversation must be refused")
	}
	if errors.Is(err, errNoMLSEngine) {
		t.Fatalf("the request gate must run before the engine gate: %v", err)
	}
}

func TestRedeliverPendingMLSGroupChangeRequiresAnInstalledEngine(t *testing.T) {
	u := newE2EEContext()

	if err := u.RedeliverPendingMLSGroupChange(e2eeContext(), pendingConversation); !errors.Is(err, errNoMLSEngine) {
		t.Fatalf("err = %v, want errNoMLSEngine", err)
	}
}

func TestRedeliverPendingMLSGroupChangeRefusesWithoutAnOperationID(t *testing.T) {
	u := newE2EEContext()

	err := u.RedeliverPendingMLSGroupChange(context.Background(), pendingConversation)
	if err == nil {
		t.Fatal("a call without an operation identifier must be refused")
	}
	if errors.Is(err, errNoMLSEngine) {
		t.Fatalf("the operation identifier gate must run before the engine gate: %v", err)
	}
}

func TestPendingMLSGroupChangesRefusesWithoutAnOperationID(t *testing.T) {
	u := newE2EEContext()

	if _, err := u.PendingMLSGroupChanges(context.Background()); err == nil {
		t.Fatal("a call without an operation identifier must be refused")
	}
}

func TestPendingGroupChangeSurfaceRefusesWhenTheSDKIsNotInitialised(t *testing.T) {
	previous := IMUserContext
	IMUserContext = nil
	defer func() { IMUserContext = previous }()

	if err := RedeliverPendingMLSGroupChange("op-1", pendingConversation); err == nil {
		t.Fatal("a call before InitSDK must be refused")
	}
	if _, err := PendingMLSGroupChanges("op-1"); err == nil {
		t.Fatal("a call before InitSDK must be refused")
	}
}

func TestPendingGroupChangeSurfaceRefusesAnEmptyOperationIDAtThePackageLevel(t *testing.T) {
	previous := IMUserContext
	IMUserContext = newE2EEContext()
	defer func() { IMUserContext = previous }()

	if err := RedeliverPendingMLSGroupChange("", pendingConversation); err == nil {
		t.Fatal("a call without an operation identifier must be refused")
	}
	if _, err := PendingMLSGroupChanges(""); err == nil {
		t.Fatal("a call without an operation identifier must be refused")
	}
}