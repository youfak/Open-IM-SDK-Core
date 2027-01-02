// Copyright © 2023 OpenIM SDK. All rights reserved.
//
// Licensed under the GNU Affero General Public License, version 3.

package open_im_sdk

import (
	"context"
	"errors"
	"sync"
	"testing"

	"github.com/openimsdk/openim-sdk-core/v3/pkg/identity"
)

// fakePlatformStore is a PlatformSecureStore that keeps values in memory and
// can be made to fail every operation.
type fakePlatformStore struct {
	mu     sync.Mutex
	values map[string][]byte
	fail   error
	// emptyGet makes Get return an empty value for a key that exists, which is
	// what a damaged platform store looks like from here.
	emptyGet bool
}

func newFakePlatformStore() *fakePlatformStore {
	return &fakePlatformStore{values: make(map[string][]byte)}
}

func (f *fakePlatformStore) Name() string { return "fake-platform-store" }

func (f *fakePlatformStore) Get(key string) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.fail != nil {
		return nil, f.fail
	}
	value, ok := f.values[key]
	if !ok {
		return nil, errors.New("fake: the key does not exist")
	}
	if f.emptyGet {
		return nil, nil
	}
	return append([]byte(nil), value...), nil
}

func (f *fakePlatformStore) Put(key string, value []byte) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.fail != nil {
		return f.fail
	}
	f.values[key] = append([]byte(nil), value...)
	return nil
}

func (f *fakePlatformStore) Delete(key string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.fail != nil {
		return f.fail
	}
	if _, ok := f.values[key]; !ok {
		return errors.New("fake: the key does not exist")
	}
	delete(f.values, key)
	return nil
}

func (f *fakePlatformStore) Exists(key string) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.fail != nil {
		return false, f.fail
	}
	_, ok := f.values[key]
	return ok, nil
}

// installPlatformStore sets the platform store for one test and restores what
// was there before, so that tests of this package do not leak into each other.
func installPlatformStore(t *testing.T, store PlatformSecureStore) {
	t.Helper()
	platformStoreMu.Lock()
	previous := platformStore
	platformStore = store
	platformStoreMu.Unlock()
	t.Cleanup(func() {
		platformStoreMu.Lock()
		platformStore = previous
		platformStoreMu.Unlock()
	})
}

func TestPlatformSecureStorageIsAbsentUntilOneIsSet(t *testing.T) {
	installPlatformStore(t, nil)
	if got := platformSecureStorage(); got != nil {
		t.Fatalf("no platform store was set, want nil, got %T", got)
	}
}

func TestSetPlatformSecureStoreRefusesNil(t *testing.T) {
	installPlatformStore(t, newFakePlatformStore())
	if err := SetPlatformSecureStore(nil); err == nil {
		t.Fatal("SetPlatformSecureStore(nil) must be refused")
	}
	if got := platformSecureStorage(); got == nil {
		t.Fatal("a refused call must leave the store that was already set in place")
	}
}

func TestPlatformSecureStorageSatisfiesTheIdentityContract(t *testing.T) {
	var _ identity.SecureStorage = (*platformStorageAdapter)(nil)
}

func TestPlatformSecureStorageNamesThePlatformStore(t *testing.T) {
	installPlatformStore(t, newFakePlatformStore())
	got := platformSecureStorage()
	if got == nil {
		t.Fatal("a platform store was set, want an adapter, got nil")
	}
	if got.Name() != "fake-platform-store" {
		t.Fatalf("Name() = %q, want the name of the platform store", got.Name())
	}
}

func TestPlatformSecureStorageReturnsAStoredValue(t *testing.T) {
	store := newFakePlatformStore()
	installPlatformStore(t, store)
	adapter := platformSecureStorage()
	if err := adapter.Put(context.Background(), "k", []byte("v")); err != nil {
		t.Fatalf("Put: %v", err)
	}
	got, err := adapter.Get(context.Background(), "k")
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if string(got) != "v" {
		t.Fatalf("Get() = %q, want %q", got, "v")
	}
	exists, err := adapter.Exists(context.Background(), "k")
	if err != nil || !exists {
		t.Fatalf("Exists() = %v, %v, want true, nil", exists, err)
	}
}

func TestPlatformSecureStorageReportsAMissingKeyAsNotFound(t *testing.T) {
	installPlatformStore(t, newFakePlatformStore())
	adapter := platformSecureStorage()
	if _, err := adapter.Get(context.Background(), "absent"); !errors.Is(err, identity.ErrNotFound) {
		t.Fatalf("Get of a missing key = %v, want %v", err, identity.ErrNotFound)
	}
	if err := adapter.Delete(context.Background(), "absent"); !errors.Is(err, identity.ErrNotFound) {
		t.Fatalf("Delete of a missing key = %v, want %v", err, identity.ErrNotFound)
	}
}

func TestPlatformSecureStorageRefusesAnEmptyValue(t *testing.T) {
	store := newFakePlatformStore()
	store.emptyGet = true
	installPlatformStore(t, store)
	adapter := platformSecureStorage()
	if err := adapter.Put(context.Background(), "k", []byte("v")); err != nil {
		t.Fatalf("Put: %v", err)
	}
	if _, err := adapter.Get(context.Background(), "k"); !errors.Is(err, identity.ErrStorageCorrupted) {
		t.Fatalf("Get of an empty value = %v, want %v", err, identity.ErrStorageCorrupted)
	}
}

func TestPlatformSecureStorageRefusesAnEmptyKey(t *testing.T) {
	installPlatformStore(t, newFakePlatformStore())
	adapter := platformSecureStorage()
	if err := adapter.Put(context.Background(), "", []byte("v")); !errors.Is(err, identity.ErrInvalidStorageKey) {
		t.Fatalf("Put with an empty key = %v, want %v", err, identity.ErrInvalidStorageKey)
	}
	if _, err := adapter.Get(context.Background(), ""); !errors.Is(err, identity.ErrInvalidStorageKey) {
		t.Fatalf("Get with an empty key = %v, want %v", err, identity.ErrInvalidStorageKey)
	}
}

func TestPlatformSecureStoragePropagatesAFailure(t *testing.T) {
	store := newFakePlatformStore()
	boom := errors.New("the platform store is unavailable")
	store.fail = boom
	installPlatformStore(t, store)
	adapter := platformSecureStorage()
	if _, err := adapter.Get(context.Background(), "k"); err == nil {
		t.Fatal("a failing platform store must not be reported as success")
	} else if errors.Is(err, identity.ErrNotFound) {
		t.Fatalf("a failing platform store must not be reported as a missing key: %v", err)
	}
	if err := adapter.Put(context.Background(), "k", []byte("v")); err == nil {
		t.Fatal("a failing platform store must not accept a write")
	}
}

func TestPlatformSecureStorageDeletesAStoredValue(t *testing.T) {
	store := newFakePlatformStore()
	installPlatformStore(t, store)
	adapter := platformSecureStorage()
	if err := adapter.Put(context.Background(), "k", []byte("v")); err != nil {
		t.Fatalf("Put: %v", err)
	}
	if err := adapter.Delete(context.Background(), "k"); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if _, err := adapter.Get(context.Background(), "k"); !errors.Is(err, identity.ErrNotFound) {
		t.Fatalf("Get after Delete = %v, want %v", err, identity.ErrNotFound)
	}
}
