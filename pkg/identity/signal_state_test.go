package identity_test

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/openimsdk/openim-sdk-core/v3/pkg/crypto"
	"github.com/openimsdk/openim-sdk-core/v3/pkg/identity"
)

func newSignalStateStore(t *testing.T) (crypto.SignalStateStore, *memStore) {
	t.Helper()
	storage := newMemStore()
	store, err := identity.NewSignalStateStore(storage)
	if err != nil {
		t.Fatalf("NewSignalStateStore: %v", err)
	}
	return store, storage
}

func TestSignalStateStoreRoundTrip(t *testing.T) {
	store, _ := newSignalStateStore(t)
	ctx := context.Background()
	state := []byte{0x01, 0x02, 0x03, 0x04}

	if err := store.SaveSignalState(ctx, "user-1", 1, state); err != nil {
		t.Fatalf("SaveSignalState: %v", err)
	}
	got, err := store.LoadSignalState(ctx, "user-1", 1)
	if err != nil {
		t.Fatalf("LoadSignalState: %v", err)
	}
	if !bytes.Equal(got, state) {
		t.Fatalf("LoadSignalState = %v, want %v", got, state)
	}

	// A second write replaces the first one.
	replacement := []byte{0x09, 0x08}
	if err := store.SaveSignalState(ctx, "user-1", 1, replacement); err != nil {
		t.Fatalf("SaveSignalState replace: %v", err)
	}
	got, err = store.LoadSignalState(ctx, "user-1", 1)
	if err != nil {
		t.Fatalf("LoadSignalState after replace: %v", err)
	}
	if !bytes.Equal(got, replacement) {
		t.Fatalf("LoadSignalState = %v, want %v", got, replacement)
	}
}

func TestSignalStateStoreReportsNotFound(t *testing.T) {
	store, _ := newSignalStateStore(t)
	_, err := store.LoadSignalState(context.Background(), "user-1", 1)
	if !errors.Is(err, crypto.ErrSignalStateNotFound) {
		t.Fatalf("LoadSignalState error = %v, want ErrSignalStateNotFound", err)
	}
	if err := store.DeleteSignalState(context.Background(), "user-1", 1); !errors.Is(err, crypto.ErrSignalStateNotFound) {
		t.Fatalf("DeleteSignalState error = %v, want ErrSignalStateNotFound", err)
	}
}

// Two devices of one account, and two accounts on one installation, must never
// read each other's state.
func TestSignalStateStoreIsNamespacedPerAccountAndDevice(t *testing.T) {
	store, _ := newSignalStateStore(t)
	ctx := context.Background()

	if err := store.SaveSignalState(ctx, "user-1", 1, []byte{0xA1}); err != nil {
		t.Fatalf("SaveSignalState: %v", err)
	}
	if err := store.SaveSignalState(ctx, "user-1", 2, []byte{0xA2}); err != nil {
		t.Fatalf("SaveSignalState device 2: %v", err)
	}
	if err := store.SaveSignalState(ctx, "user-2", 1, []byte{0xB1}); err != nil {
		t.Fatalf("SaveSignalState other account: %v", err)
	}

	for _, tc := range []struct {
		account  string
		deviceID uint32
		want     byte
	}{
		{"user-1", 1, 0xA1},
		{"user-1", 2, 0xA2},
		{"user-2", 1, 0xB1},
	} {
		got, err := store.LoadSignalState(ctx, tc.account, tc.deviceID)
		if err != nil {
			t.Fatalf("LoadSignalState(%q, %d): %v", tc.account, tc.deviceID, err)
		}
		if len(got) != 1 || got[0] != tc.want {
			t.Fatalf("LoadSignalState(%q, %d) = %v, want [%#x]", tc.account, tc.deviceID, got, tc.want)
		}
	}
}

// The storage key is derived, so it never carries the account id itself.
func TestSignalStateStoreKeyNeverCarriesTheAccount(t *testing.T) {
	store, storage := newSignalStateStore(t)
	if err := store.SaveSignalState(context.Background(), "user-1", 1, []byte{0x01}); err != nil {
		t.Fatalf("SaveSignalState: %v", err)
	}
	for _, key := range storage.keys() {
		if strings.Contains(key, "user-1") {
			t.Fatalf("the storage key %q carries the account id", key)
		}
	}
}

func TestSignalStateStoreDelete(t *testing.T) {
	store, _ := newSignalStateStore(t)
	ctx := context.Background()
	if err := store.SaveSignalState(ctx, "user-1", 1, []byte{0x01}); err != nil {
		t.Fatalf("SaveSignalState: %v", err)
	}
	if err := store.DeleteSignalState(ctx, "user-1", 1); err != nil {
		t.Fatalf("DeleteSignalState: %v", err)
	}
	if _, err := store.LoadSignalState(ctx, "user-1", 1); !errors.Is(err, crypto.ErrSignalStateNotFound) {
		t.Fatalf("LoadSignalState after delete: error = %v, want ErrSignalStateNotFound", err)
	}
}

func TestSignalStateStoreRefusesANilStorage(t *testing.T) {
	store, err := identity.NewSignalStateStore(nil)
	if store != nil {
		t.Fatal("a nil storage must not produce a store")
	}
	if !errors.Is(err, identity.ErrSecureStorageUnavailable) {
		t.Fatalf("error = %v, want ErrSecureStorageUnavailable", err)
	}
}

func TestSignalStateStoreRefusesAnEmptyAccount(t *testing.T) {
	store, _ := newSignalStateStore(t)
	ctx := context.Background()
	if err := store.SaveSignalState(ctx, "", 1, []byte{0x01}); err == nil {
		t.Fatal("an empty account must be refused")
	}
	if _, err := store.LoadSignalState(ctx, "", 1); err == nil {
		t.Fatal("an empty account must be refused on load as well")
	}
	if err := store.DeleteSignalState(ctx, "", 1); err == nil {
		t.Fatal("an empty account must be refused on delete as well")
	}
}

func TestSignalStateStoreReportsAStorageFailure(t *testing.T) {
	store, storage := newSignalStateStore(t)
	storage.failPut = true
	err := store.SaveSignalState(context.Background(), "user-1", 1, []byte{0x01})
	if err == nil {
		t.Fatal("a failed write must be reported")
	}
	if errors.Is(err, crypto.ErrSignalStateNotFound) {
		t.Fatalf("a failed write must not look like a missing value: %v", err)
	}
}

// An empty stored value is not a state blob; reporting it as "not found" would
// make a caller create a fresh identity and silently change the one a peer
// already bound.
func TestSignalStateStoreRefusesAnEmptyStoredValue(t *testing.T) {
	store, storage := newSignalStateStore(t)
	ctx := context.Background()
	if err := store.SaveSignalState(ctx, "user-1", 1, []byte{0x01}); err != nil {
		t.Fatalf("SaveSignalState: %v", err)
	}
	for _, key := range storage.keys() {
		storage.setRaw(key, []byte{})
	}
	_, err := store.LoadSignalState(ctx, "user-1", 1)
	if err == nil {
		t.Fatal("an empty stored value must be refused")
	}
	if errors.Is(err, crypto.ErrSignalStateNotFound) {
		t.Fatalf("an empty stored value must not look like a missing value: %v", err)
	}
}
