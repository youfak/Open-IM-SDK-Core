package identity_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/openimsdk/openim-sdk-core/v3/pkg/crypto"
	"github.com/openimsdk/openim-sdk-core/v3/pkg/identity"
)

// preKeyCounterStore is what the Signal provider needs to know which
// pre-key identifiers a device already issued.
type preKeyCounterStore interface {
	LoadPreKeyCounter(ctx context.Context, account string, deviceID uint32) (uint32, error)
	SavePreKeyCounter(ctx context.Context, account string, deviceID uint32, last uint32) error
}

func newPreKeyCounterStore(t *testing.T) (preKeyCounterStore, *memStore) {
	t.Helper()
	storage := newMemStore()
	store, err := identity.NewSignalStateStore(storage)
	if err != nil {
		t.Fatalf("NewSignalStateStore: %v", err)
	}
	counter, ok := store.(preKeyCounterStore)
	if !ok {
		t.Fatal("a signal state store must keep the pre-key identifiers of a device")
	}
	return counter, storage
}

func TestSignalPreKeyCounterRoundTrip(t *testing.T) {
	counter, _ := newPreKeyCounterStore(t)
	ctx := context.Background()

	if _, err := counter.LoadPreKeyCounter(ctx, "user-1", 1); !errors.Is(err, crypto.ErrSignalStateNotFound) {
		t.Fatalf("a device that issued nothing must report ErrSignalStateNotFound, got %v", err)
	}
	if err := counter.SavePreKeyCounter(ctx, "user-1", 1, 41); err != nil {
		t.Fatalf("SavePreKeyCounter: %v", err)
	}
	last, err := counter.LoadPreKeyCounter(ctx, "user-1", 1)
	if err != nil {
		t.Fatalf("LoadPreKeyCounter: %v", err)
	}
	if last != 41 {
		t.Fatalf("last identifier = %d, want 41", last)
	}
	if err := counter.SavePreKeyCounter(ctx, "user-1", 1, 42); err != nil {
		t.Fatalf("SavePreKeyCounter: %v", err)
	}
	if last, err = counter.LoadPreKeyCounter(ctx, "user-1", 1); err != nil || last != 42 {
		t.Fatalf("LoadPreKeyCounter = (%d, %v), want (42, nil)", last, err)
	}
}

func TestSignalPreKeyCounterIsPerDeviceAndCarriesNoAccount(t *testing.T) {
	counter, storage := newPreKeyCounterStore(t)
	ctx := context.Background()

	if err := counter.SavePreKeyCounter(ctx, "user-1", 1, 7); err != nil {
		t.Fatalf("SavePreKeyCounter: %v", err)
	}
	if _, err := counter.LoadPreKeyCounter(ctx, "user-2", 1); !errors.Is(err, crypto.ErrSignalStateNotFound) {
		t.Fatalf("another account must not read this counter, got %v", err)
	}
	if _, err := counter.LoadPreKeyCounter(ctx, "user-1", 2); !errors.Is(err, crypto.ErrSignalStateNotFound) {
		t.Fatalf("another device must not read this counter, got %v", err)
	}
	for key := range storage.values {
		if strings.Contains(key, "user-1") {
			t.Fatalf("the storage key %q carries the account id", key)
		}
	}
}

func TestSignalPreKeyCounterRefusesAnEmptyValue(t *testing.T) {
	counter, storage := newPreKeyCounterStore(t)
	ctx := context.Background()

	if err := counter.SavePreKeyCounter(ctx, "user-1", 1, 1); err != nil {
		t.Fatalf("SavePreKeyCounter: %v", err)
	}
	for key := range storage.values {
		storage.values[key] = nil
	}
	if _, err := counter.LoadPreKeyCounter(ctx, "user-1", 1); err == nil {
		t.Fatal("a damaged counter must never be read as if no identifier was ever issued")
	}
}
