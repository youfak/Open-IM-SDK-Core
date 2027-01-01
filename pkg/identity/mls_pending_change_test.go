package identity_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/openimsdk/openim-sdk-core/v3/pkg/identity"
)

// A change of the members of a group that this device performed and could not
// deliver must survive a restart: a later run has to know that it holds a
// group the other members do not have, and it has to be able to deliver the
// change.

func newPendingChangeStore(t *testing.T) (*identity.MLSPendingChangeStore, *memStore) {
	t.Helper()
	storage := newMemStore()
	store, err := identity.NewMLSPendingChangeStore(storage)
	if err != nil {
		t.Fatalf("NewMLSPendingChangeStore: %v", err)
	}
	return store, storage
}

func pendingChange(conversationID string, messages ...identity.MLSPendingControlMessage) identity.MLSPendingChange {
	return identity.MLSPendingChange{
		ConversationID: conversationID,
		GroupID:        "group-1",
		Messages:       messages,
	}
}

func commitMessage(clientMsgID string, body []byte) identity.MLSPendingControlMessage {
	return identity.MLSPendingControlMessage{
		ClientMsgID: clientMsgID,
		Kind:        identity.MLSPendingKindCommit,
		Message:     body,
	}
}

func overwritePendingRecord(storage *memStore, raw []byte) {
	for _, key := range storage.keys() {
		if strings.HasPrefix(key, "e2ee.mls.pending.v1.") {
			storage.setRaw(key, raw)
		}
	}
}

func TestMLSPendingChangeStoreRoundTripsAChange(t *testing.T) {
	store, _ := newPendingChangeStore(t)
	ctx := context.Background()
	want := pendingChange("g_group-1",
		commitMessage("commit-1", []byte("commit-bytes")),
		identity.MLSPendingControlMessage{
			ClientMsgID: "welcome-1",
			Kind:        identity.MLSPendingKindWelcome,
			Message:     []byte("welcome-bytes"),
		},
	)

	if err := store.Save(ctx, "user-1", "device-1", want); err != nil {
		t.Fatalf("Save: %v", err)
	}
	got, err := store.Load(ctx, "user-1", "device-1")
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if len(got) != 1 {
		t.Fatalf("changes = %d, want 1", len(got))
	}
	if got[0].ConversationID != "g_group-1" || got[0].GroupID != "group-1" {
		t.Fatalf("change = %+v", got[0])
	}
	if len(got[0].Messages) != 2 {
		t.Fatalf("messages = %d, want 2", len(got[0].Messages))
	}
	if got[0].Messages[0].ClientMsgID != "commit-1" || got[0].Messages[0].Kind != identity.MLSPendingKindCommit {
		t.Fatalf("first message = %+v", got[0].Messages[0])
	}
	if string(got[0].Messages[0].Message) != "commit-bytes" {
		t.Fatalf("commit body = %q", got[0].Messages[0].Message)
	}
	if got[0].Messages[1].Kind != identity.MLSPendingKindWelcome ||
		string(got[0].Messages[1].Message) != "welcome-bytes" {
		t.Fatalf("second message = %+v", got[0].Messages[1])
	}
}

func TestMLSPendingChangeStoreKeepsTheChangesOfSeveralConversations(t *testing.T) {
	store, _ := newPendingChangeStore(t)
	ctx := context.Background()

	if err := store.Save(ctx, "user-1", "device-1", pendingChange("g_group-1", commitMessage("c1", []byte("a")))); err != nil {
		t.Fatalf("first Save: %v", err)
	}
	if err := store.Save(ctx, "user-1", "device-1", pendingChange("g_group-2", commitMessage("c2", []byte("b")))); err != nil {
		t.Fatalf("second Save: %v", err)
	}
	// A second record of one conversation replaces the first one.
	if err := store.Save(ctx, "user-1", "device-1", pendingChange("g_group-1", commitMessage("c3", []byte("c")))); err != nil {
		t.Fatalf("third Save: %v", err)
	}

	got, err := store.Load(ctx, "user-1", "device-1")
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("changes = %d, want 2", len(got))
	}
	byConversation := map[string]identity.MLSPendingChange{}
	for _, change := range got {
		if _, seen := byConversation[change.ConversationID]; seen {
			t.Fatalf("conversation %q is recorded twice", change.ConversationID)
		}
		byConversation[change.ConversationID] = change
	}
	if string(byConversation["g_group-1"].Messages[0].Message) != "c" {
		t.Fatalf("the record of a conversation was not replaced: %+v", byConversation["g_group-1"])
	}
}

func TestMLSPendingChangeStoreReportsAMissingRecord(t *testing.T) {
	store, _ := newPendingChangeStore(t)

	if _, err := store.Load(context.Background(), "user-1", "device-1"); !errors.Is(err, identity.ErrNotFound) {
		t.Fatalf("Load error = %v, want identity.ErrNotFound", err)
	}
}

func TestMLSPendingChangeStoreClearRemovesOneConversation(t *testing.T) {
	store, _ := newPendingChangeStore(t)
	ctx := context.Background()
	if err := store.Save(ctx, "user-1", "device-1", pendingChange("g_group-1", commitMessage("c1", []byte("a")))); err != nil {
		t.Fatalf("first Save: %v", err)
	}
	if err := store.Save(ctx, "user-1", "device-1", pendingChange("g_group-2", commitMessage("c2", []byte("b")))); err != nil {
		t.Fatalf("second Save: %v", err)
	}

	if err := store.Clear(ctx, "user-1", "device-1", "g_group-1"); err != nil {
		t.Fatalf("Clear: %v", err)
	}
	got, err := store.Load(ctx, "user-1", "device-1")
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if len(got) != 1 || got[0].ConversationID != "g_group-2" {
		t.Fatalf("changes = %+v, want the second conversation only", got)
	}

	if err := store.Clear(ctx, "user-1", "device-1", "g_group-1"); !errors.Is(err, identity.ErrNotFound) {
		t.Fatalf("clearing a conversation that is not recorded: error = %v, want identity.ErrNotFound", err)
	}
	if err := store.Clear(ctx, "user-1", "device-1", "g_group-2"); err != nil {
		t.Fatalf("second Clear: %v", err)
	}
	if _, err := store.Load(ctx, "user-1", "device-1"); !errors.Is(err, identity.ErrNotFound) {
		t.Fatalf("Load after the last Clear: error = %v, want identity.ErrNotFound", err)
	}
}

func TestMLSPendingChangeStoreRefusesAnIncompleteChange(t *testing.T) {
	store, _ := newPendingChangeStore(t)
	ctx := context.Background()
	good := pendingChange("g_group-1", commitMessage("c1", []byte("a")))

	cases := map[string]func() error{
		"empty account": func() error {
			return store.Save(ctx, "", "device-1", good)
		},
		"empty device": func() error {
			return store.Save(ctx, "user-1", "", good)
		},
		"empty conversation": func() error {
			return store.Save(ctx, "user-1", "device-1", pendingChange("", commitMessage("c1", []byte("a"))))
		},
		"empty group": func() error {
			change := good
			change.GroupID = ""
			return store.Save(ctx, "user-1", "device-1", change)
		},
		"no message": func() error {
			return store.Save(ctx, "user-1", "device-1", pendingChange("g_group-1"))
		},
		"empty message id": func() error {
			return store.Save(ctx, "user-1", "device-1", pendingChange("g_group-1", commitMessage("", []byte("a"))))
		},
		"empty body": func() error {
			return store.Save(ctx, "user-1", "device-1", pendingChange("g_group-1", commitMessage("c1", nil)))
		},
		"unknown kind": func() error {
			return store.Save(ctx, "user-1", "device-1", pendingChange("g_group-1",
				identity.MLSPendingControlMessage{ClientMsgID: "c1", Kind: "application", Message: []byte("a")}))
		},
	}
	for name, run := range cases {
		if err := run(); !errors.Is(err, identity.ErrInvalidRecord) {
			t.Fatalf("%s: error = %v, want identity.ErrInvalidRecord", name, err)
		}
	}
	if _, err := store.Load(ctx, "user-1", "device-1"); !errors.Is(err, identity.ErrNotFound) {
		t.Fatalf("a refused record must not be stored: %v", err)
	}
}

// A record that exists but cannot be trusted is never reported as missing:
// treating it as missing would let a later run conclude that it holds no
// undelivered change and send into a group the other members do not have.
func TestMLSPendingChangeStoreRefusesADamagedRecord(t *testing.T) {
	cases := map[string][]byte{
		"empty value":            {},
		"not json":               []byte("not-json"),
		"unknown format version": []byte("{\"formatVersion\":99,\"changes\":[]}"),
		"missing format version": []byte("{\"changes\":[]}"),
		"unknown field":          []byte("{\"formatVersion\":1,\"changes\":[],\"delivered\":true}"),
		"trailing bytes":         []byte("{\"formatVersion\":1,\"changes\":[]} and more"),
		"truncated":              []byte("{\"formatVersion\":1,\"chan"),
		"duplicate conversation": []byte("{\"formatVersion\":1,\"changes\":[" +
			"{\"conversationID\":\"g1\",\"groupID\":\"group-1\",\"messages\":[{\"clientMsgID\":\"c1\",\"kind\":\"commit\",\"message\":\"YQ==\"}]}," +
			"{\"conversationID\":\"g1\",\"groupID\":\"group-1\",\"messages\":[{\"clientMsgID\":\"c2\",\"kind\":\"commit\",\"message\":\"Yg==\"}]}]}"),
		"unknown kind": []byte("{\"formatVersion\":1,\"changes\":[" +
			"{\"conversationID\":\"g1\",\"groupID\":\"group-1\",\"messages\":[{\"clientMsgID\":\"c1\",\"kind\":\"application\",\"message\":\"YQ==\"}]}]}"),
		"empty body": []byte("{\"formatVersion\":1,\"changes\":[" +
			"{\"conversationID\":\"g1\",\"groupID\":\"group-1\",\"messages\":[{\"clientMsgID\":\"c1\",\"kind\":\"commit\",\"message\":\"\"}]}]}"),
		"no message": []byte("{\"formatVersion\":1,\"changes\":[" +
			"{\"conversationID\":\"g1\",\"groupID\":\"group-1\",\"messages\":[]}]}"),
		"empty conversation": []byte("{\"formatVersion\":1,\"changes\":[" +
			"{\"conversationID\":\"\",\"groupID\":\"group-1\",\"messages\":[{\"clientMsgID\":\"c1\",\"kind\":\"commit\",\"message\":\"YQ==\"}]}]}"),
	}
	for name, raw := range cases {
		t.Run(name, func(t *testing.T) {
			store, storage := newPendingChangeStore(t)
			ctx := context.Background()
			if err := store.Save(ctx, "user-1", "device-1", pendingChange("g_group-1", commitMessage("c1", []byte("a")))); err != nil {
				t.Fatalf("Save: %v", err)
			}
			overwritePendingRecord(storage, raw)

			got, err := store.Load(ctx, "user-1", "device-1")
			if err == nil {
				t.Fatalf("a damaged record must be refused, got %+v", got)
			}
			if errors.Is(err, identity.ErrNotFound) {
				t.Fatalf("a damaged record must not look like a missing record: %v", err)
			}
			if !errors.Is(err, identity.ErrStorageCorrupted) {
				t.Fatalf("error = %v, want identity.ErrStorageCorrupted", err)
			}
		})
	}
}

func TestMLSPendingChangeStoreReportsAStorageFailure(t *testing.T) {
	store, storage := newPendingChangeStore(t)
	storage.failPut = true

	err := store.Save(context.Background(), "user-1", "device-1", pendingChange("g_group-1", commitMessage("c1", []byte("a"))))
	if err == nil {
		t.Fatal("a failed write must be reported")
	}
	if errors.Is(err, identity.ErrNotFound) {
		t.Fatalf("a failed write must not look like a missing record: %v", err)
	}
}

func TestMLSPendingChangeStoreIsNamespacedPerAccountAndDevice(t *testing.T) {
	store, storage := newPendingChangeStore(t)
	ctx := context.Background()
	if err := store.Save(ctx, "user-1", "device-1", pendingChange("g_group-1", commitMessage("c1", []byte("a")))); err != nil {
		t.Fatalf("Save: %v", err)
	}

	if _, err := store.Load(ctx, "user-2", "device-1"); !errors.Is(err, identity.ErrNotFound) {
		t.Fatalf("another account must not read this record: %v", err)
	}
	if _, err := store.Load(ctx, "user-1", "device-2"); !errors.Is(err, identity.ErrNotFound) {
		t.Fatalf("another device must not read this record: %v", err)
	}
	for _, key := range storage.keys() {
		if strings.Contains(key, "user-1") || strings.Contains(key, "device-1") {
			t.Fatalf("the storage key %q carries an identifier", key)
		}
	}
}

func TestMLSPendingChangeStoreRefusesAnOversizedValue(t *testing.T) {
	store, storage := newPendingChangeStore(t)
	ctx := context.Background()
	if err := store.Save(ctx, "user-1", "device-1", pendingChange("g_group-1", commitMessage("c1", []byte("a")))); err != nil {
		t.Fatalf("Save: %v", err)
	}
	overwritePendingRecord(storage, []byte("{\"formatVersion\":1,\"changes\":["+strings.Repeat("a", 300*1024)+"]}"))

	if _, err := store.Load(ctx, "user-1", "device-1"); !errors.Is(err, identity.ErrStorageCorrupted) {
		t.Fatalf("error = %v, want identity.ErrStorageCorrupted", err)
	}
}

func TestNewMLSPendingChangeStoreRefusesANilStorage(t *testing.T) {
	store, err := identity.NewMLSPendingChangeStore(nil)
	if store != nil {
		t.Fatal("a nil storage must not produce a store")
	}
	if !errors.Is(err, identity.ErrSecureStorageUnavailable) {
		t.Fatalf("error = %v, want identity.ErrSecureStorageUnavailable", err)
	}
}
