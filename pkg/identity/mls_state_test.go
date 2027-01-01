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

func newMLSStateStore(t *testing.T) (crypto.MLSStateStore, *memStore) {
	t.Helper()
	storage := newMemStore()
	store, err := identity.NewMLSStateStore(storage)
	if err != nil {
		t.Fatalf("NewMLSStateStore: %v", err)
	}
	return store, storage
}

func TestMLSStateStoreRoundTrip(t *testing.T) {
	store, _ := newMLSStateStore(t)
	ctx := context.Background()
	identity := []byte("device-identity-1")
	state := []byte{0x01, 0x02, 0x03, 0x04}

	if err := store.SaveMLSState(ctx, identity, state); err != nil {
		t.Fatalf("SaveMLSState: %v", err)
	}
	got, err := store.LoadMLSState(ctx, identity)
	if err != nil {
		t.Fatalf("LoadMLSState: %v", err)
	}
	if !bytes.Equal(got, state) {
		t.Fatalf("LoadMLSState = %v, want %v", got, state)
	}

	// A second write replaces the first one.
	replacement := []byte{0x09, 0x08}
	if err := store.SaveMLSState(ctx, identity, replacement); err != nil {
		t.Fatalf("SaveMLSState replace: %v", err)
	}
	got, err = store.LoadMLSState(ctx, identity)
	if err != nil {
		t.Fatalf("LoadMLSState after replace: %v", err)
	}
	if !bytes.Equal(got, replacement) {
		t.Fatalf("LoadMLSState = %v, want %v", got, replacement)
	}
}

// aliasingStore is a SecureStorage that keeps the caller's slice instead of
// copying it. A platform adapter that encrypts on write behaves the same way
// towards the value it was handed, so the state store must not rely on the
// storage to copy.
type aliasingStore struct {
	values map[string][]byte
}

func newAliasingStore() *aliasingStore {
	return &aliasingStore{values: make(map[string][]byte)}
}

func (s *aliasingStore) Name() string { return "test-aliasing" }

func (s *aliasingStore) Get(_ context.Context, key string) ([]byte, error) {
	v, ok := s.values[key]
	if !ok {
		return nil, identity.ErrNotFound
	}
	return v, nil
}

func (s *aliasingStore) Put(_ context.Context, key string, value []byte) error {
	s.values[key] = value
	return nil
}

func (s *aliasingStore) Delete(_ context.Context, key string) error {
	if _, ok := s.values[key]; !ok {
		return identity.ErrNotFound
	}
	delete(s.values, key)
	return nil
}

func (s *aliasingStore) Exists(_ context.Context, key string) (bool, error) {
	_, ok := s.values[key]
	return ok, nil
}

// The wrapper zeroes the slice it handed over as soon as SaveMLSState returns,
// so a store that kept that slice would corrupt the state it just wrote.
func TestMLSStateStoreDoesNotKeepTheCallerSlice(t *testing.T) {
	store, err := identity.NewMLSStateStore(newAliasingStore())
	if err != nil {
		t.Fatalf("NewMLSStateStore: %v", err)
	}
	ctx := context.Background()
	identity := []byte("device-identity-1")
	state := []byte{0x01, 0x02, 0x03}

	if err := store.SaveMLSState(ctx, identity, state); err != nil {
		t.Fatalf("SaveMLSState: %v", err)
	}
	for i := range state {
		state[i] = 0
	}
	got, err := store.LoadMLSState(ctx, identity)
	if err != nil {
		t.Fatalf("LoadMLSState: %v", err)
	}
	if !bytes.Equal(got, []byte{0x01, 0x02, 0x03}) {
		t.Fatalf("LoadMLSState = %v, want the value that was written", got)
	}
}

func TestMLSStateStoreReportsNotFound(t *testing.T) {
	store, _ := newMLSStateStore(t)
	_, err := store.LoadMLSState(context.Background(), []byte("device-identity-1"))
	if !errors.Is(err, crypto.ErrMLSStateNotFound) {
		t.Fatalf("LoadMLSState error = %v, want ErrMLSStateNotFound", err)
	}
	if err := store.DeleteMLSState(context.Background(), []byte("device-identity-1")); !errors.Is(err, crypto.ErrMLSStateNotFound) {
		t.Fatalf("DeleteMLSState error = %v, want ErrMLSStateNotFound", err)
	}
}

// Two devices must never read each other's state.
func TestMLSStateStoreIsNamespacedPerIdentity(t *testing.T) {
	store, _ := newMLSStateStore(t)
	ctx := context.Background()

	if err := store.SaveMLSState(ctx, []byte("identity-a"), []byte{0xA1}); err != nil {
		t.Fatalf("SaveMLSState a: %v", err)
	}
	if err := store.SaveMLSState(ctx, []byte("identity-b"), []byte{0xB1}); err != nil {
		t.Fatalf("SaveMLSState b: %v", err)
	}

	for _, tc := range []struct {
		identity string
		want     byte
	}{
		{"identity-a", 0xA1},
		{"identity-b", 0xB1},
	} {
		got, err := store.LoadMLSState(ctx, []byte(tc.identity))
		if err != nil {
			t.Fatalf("LoadMLSState(%q): %v", tc.identity, err)
		}
		if len(got) != 1 || got[0] != tc.want {
			t.Fatalf("LoadMLSState(%q) = %v, want [%#x]", tc.identity, got, tc.want)
		}
	}
}

// The storage key is derived, so it never carries the device identity itself.
func TestMLSStateStoreKeyNeverCarriesTheIdentity(t *testing.T) {
	store, storage := newMLSStateStore(t)
	if err := store.SaveMLSState(context.Background(), []byte("device-identity-1"), []byte{0x01}); err != nil {
		t.Fatalf("SaveMLSState: %v", err)
	}
	keys := storage.keys()
	if len(keys) == 0 {
		t.Fatal("nothing was written to the storage")
	}
	for _, key := range keys {
		if strings.Contains(key, "device-identity-1") {
			t.Fatalf("the storage key %q carries the device identity", key)
		}
	}
}

func TestMLSStateStoreDelete(t *testing.T) {
	store, _ := newMLSStateStore(t)
	ctx := context.Background()
	identity := []byte("device-identity-1")

	if err := store.SaveMLSState(ctx, identity, []byte{0x01}); err != nil {
		t.Fatalf("SaveMLSState: %v", err)
	}
	if err := store.DeleteMLSState(ctx, identity); err != nil {
		t.Fatalf("DeleteMLSState: %v", err)
	}
	if _, err := store.LoadMLSState(ctx, identity); !errors.Is(err, crypto.ErrMLSStateNotFound) {
		t.Fatalf("LoadMLSState after delete: error = %v, want ErrMLSStateNotFound", err)
	}
}

func TestMLSStateStoreRefusesANilStorage(t *testing.T) {
	store, err := identity.NewMLSStateStore(nil)
	if store != nil {
		t.Fatal("a nil storage must not produce a store")
	}
	if !errors.Is(err, identity.ErrSecureStorageUnavailable) {
		t.Fatalf("error = %v, want ErrSecureStorageUnavailable", err)
	}
}

func TestMLSStateStoreRefusesAnEmptyIdentity(t *testing.T) {
	store, _ := newMLSStateStore(t)
	ctx := context.Background()
	if err := store.SaveMLSState(ctx, nil, []byte{0x01}); err == nil {
		t.Fatal("an empty identity must be refused")
	}
	if _, err := store.LoadMLSState(ctx, nil); err == nil {
		t.Fatal("an empty identity must be refused on load as well")
	}
	if err := store.DeleteMLSState(ctx, nil); err == nil {
		t.Fatal("an empty identity must be refused on delete as well")
	}
}

// An empty state is not a snapshot: writing one would leave a device that
// cannot be restored.
func TestMLSStateStoreRefusesAnEmptyState(t *testing.T) {
	store, _ := newMLSStateStore(t)
	if err := store.SaveMLSState(context.Background(), []byte("device-identity-1"), nil); err == nil {
		t.Fatal("an empty state must be refused")
	}
}

func TestMLSStateStoreReportsAStorageFailure(t *testing.T) {
	store, storage := newMLSStateStore(t)
	storage.failPut = true
	err := store.SaveMLSState(context.Background(), []byte("device-identity-1"), []byte{0x01})
	if err == nil {
		t.Fatal("a failed write must be reported")
	}
	if errors.Is(err, crypto.ErrMLSStateNotFound) {
		t.Fatalf("a failed write must not look like a missing value: %v", err)
	}
}

// An empty stored value is not a state blob; reporting it as "not found" would
// make a caller create a fresh device and silently change the identity a peer
// already bound.
func TestMLSStateStoreRefusesAnEmptyStoredValue(t *testing.T) {
	store, storage := newMLSStateStore(t)
	ctx := context.Background()
	identity := []byte("device-identity-1")

	if err := store.SaveMLSState(ctx, identity, []byte{0x01}); err != nil {
		t.Fatalf("SaveMLSState: %v", err)
	}
	for _, key := range storage.keys() {
		storage.setRaw(key, []byte{})
	}
	_, err := store.LoadMLSState(ctx, identity)
	if err == nil {
		t.Fatal("an empty stored value must be refused")
	}
	if errors.Is(err, crypto.ErrMLSStateNotFound) {
		t.Fatalf("an empty stored value must not look like a missing value: %v", err)
	}
}
