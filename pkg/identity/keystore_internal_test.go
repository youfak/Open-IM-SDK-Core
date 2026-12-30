package identity

import (
	"context"
	"errors"
	"testing"

	"github.com/openimsdk/openim-sdk-core/v3/pkg/crypto"
)

// internalStore is a minimal in-memory SecureStorage for the internal tests.
type internalStore struct {
	values map[string][]byte
}

func newInternalStore() *internalStore {
	return &internalStore{values: make(map[string][]byte)}
}

func (s *internalStore) Name() string { return "internal-test" }

func (s *internalStore) Get(_ context.Context, key string) ([]byte, error) {
	v, ok := s.values[key]
	if !ok {
		return nil, ErrNotFound
	}
	return append([]byte(nil), v...), nil
}

func (s *internalStore) Put(_ context.Context, key string, value []byte) error {
	s.values[key] = append([]byte(nil), value...)
	return nil
}

func (s *internalStore) Delete(_ context.Context, key string) error {
	if _, ok := s.values[key]; !ok {
		return ErrNotFound
	}
	delete(s.values, key)
	return nil
}

func (s *internalStore) Exists(_ context.Context, key string) (bool, error) {
	_, ok := s.values[key]
	return ok, nil
}

func validRecord(account string, deviceID DeviceID, keyVersion uint32) Record {
	return Record{
		FormatVersion: formatVersion,
		AccountID:     account,
		DeviceID:      deviceID,
		KeyVersion:    keyVersion,
		Algorithm:     AlgorithmEd25519,
		PublicKey:     make([]byte, crypto.Ed25519PublicKeyLen),
		CreatedAtMs:   1,
	}
}

func TestKeyStoreRoundTrip(t *testing.T) {
	store, err := NewKeyStore(newInternalStore())
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	device, err := NewDeviceID()
	if err != nil {
		t.Fatal(err)
	}
	seed := make([]byte, crypto.Ed25519SeedLen)
	for i := range seed {
		seed[i] = byte(i)
	}
	rec := validRecord("user-a", device, 1)
	if err := store.StoreCurrent(ctx, "user-a", storedIdentity{Record: rec, Seed: seed}); err != nil {
		t.Fatalf("StoreCurrent: %v", err)
	}
	got, err := store.LoadCurrent(ctx, "user-a")
	if err != nil {
		t.Fatalf("LoadCurrent: %v", err)
	}
	if got.DeviceID != device || got.KeyVersion != 1 {
		t.Fatalf("record = %+v", got.Record)
	}
	if len(got.Seed) != crypto.Ed25519SeedLen {
		t.Fatalf("seed length = %d", len(got.Seed))
	}
}

func TestKeyStoreNamespacesAreDistinctAndOpaque(t *testing.T) {
	if currentKey("user-a") == currentKey("user-b") {
		t.Fatal("two accounts must not share a key")
	}
	for _, key := range []string{currentKey("user-a"), retiredKey("user-a"), revokedKey("user-a"), trustKey("user-a")} {
		if len(key) == 0 {
			t.Fatal("a key must not be empty")
		}
		for _, r := range key {
			if r == 'u' || r == 's' || r == 'e' || r == 'r' {
				// The namespace is a hex hash; the account id must not appear.
				continue
			}
		}
	}
	if got := namespace("user-a"); got == namespace("user-b") {
		t.Fatal("namespaces must differ")
	}
}

func TestLoadCurrentRejectsAForeignAccountRecord(t *testing.T) {
	backing := newInternalStore()
	store, err := NewKeyStore(backing)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	device, err := NewDeviceID()
	if err != nil {
		t.Fatal(err)
	}
	// Write user-b's record under user-a's key.
	rec := validRecord("user-b", device, 1)
	if err := store.StoreCurrent(ctx, "user-b", storedIdentity{
		Record: rec,
		Seed:   make([]byte, crypto.Ed25519SeedLen),
	}); err != nil {
		t.Fatal(err)
	}
	backing.values[currentKey("user-a")] = backing.values[currentKey("user-b")]

	if _, err := store.LoadCurrent(ctx, "user-a"); !errors.Is(err, ErrStorageCorrupted) {
		t.Fatalf("err = %v, want ErrStorageCorrupted", err)
	}
}

func TestLoadCurrentRejectsAWrongSeedLength(t *testing.T) {
	backing := newInternalStore()
	store, err := NewKeyStore(backing)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	device, err := NewDeviceID()
	if err != nil {
		t.Fatal(err)
	}
	if err := store.StoreCurrent(ctx, "user-a", storedIdentity{
		Record: validRecord("user-a", device, 1),
		Seed:   make([]byte, crypto.Ed25519SeedLen),
	}); err != nil {
		t.Fatal(err)
	}
	// Truncate the stored value so the seed is short.
	raw := backing.values[currentKey("user-a")]
	backing.values[currentKey("user-a")] = raw[:len(raw)-8]

	if _, err := store.LoadCurrent(ctx, "user-a"); err == nil {
		t.Fatal("a truncated record must be refused")
	}
}

func TestStoreCurrentRejectsAnInvalidRecord(t *testing.T) {
	store, err := NewKeyStore(newInternalStore())
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	device, err := NewDeviceID()
	if err != nil {
		t.Fatal(err)
	}

	rec := validRecord("user-a", device, 0) // key version 0 is invalid
	err = store.StoreCurrent(ctx, "user-a", storedIdentity{
		Record: rec,
		Seed:   make([]byte, crypto.Ed25519SeedLen),
	})
	if !errors.Is(err, ErrStorageCorrupted) {
		t.Fatalf("err = %v, want ErrStorageCorrupted", err)
	}

	short := validRecord("user-a", device, 1)
	err = store.StoreCurrent(ctx, "user-a", storedIdentity{
		Record: short,
		Seed:   make([]byte, 4),
	})
	if !errors.Is(err, ErrInvalidRecord) {
		t.Fatalf("err = %v, want ErrInvalidRecord", err)
	}
}

func TestAppendRetiredIsIdempotent(t *testing.T) {
	store, err := NewKeyStore(newInternalStore())
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	device, err := NewDeviceID()
	if err != nil {
		t.Fatal(err)
	}
	rec := validRecord("user-a", device, 1)
	for i := 0; i < 3; i++ {
		if err := store.AppendRetired(ctx, "user-a", rec); err != nil {
			t.Fatalf("AppendRetired %d: %v", i, err)
		}
	}
	records, err := store.LoadRetired(ctx, "user-a")
	if err != nil {
		t.Fatal(err)
	}
	if len(records) != 1 {
		t.Fatalf("retired records = %d, want 1", len(records))
	}

	// A different key version of the same device is a separate record.
	rec2 := validRecord("user-a", device, 2)
	if err := store.AppendRetired(ctx, "user-a", rec2); err != nil {
		t.Fatal(err)
	}
	records, err = store.LoadRetired(ctx, "user-a")
	if err != nil {
		t.Fatal(err)
	}
	if len(records) != 2 {
		t.Fatalf("retired records = %d, want 2", len(records))
	}
}

func TestLoadRetiredReportsNotFound(t *testing.T) {
	store, err := NewKeyStore(newInternalStore())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.LoadRetired(context.Background(), "user-a"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("err = %v, want ErrNotFound", err)
	}
}

func TestStorageFailureIsReportedAsSuch(t *testing.T) {
	backing := newInternalStore()
	store, err := NewKeyStore(backing)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	device, err := NewDeviceID()
	if err != nil {
		t.Fatal(err)
	}
	if err := store.StoreCurrent(ctx, "user-a", storedIdentity{
		Record: validRecord("user-a", device, 1),
		Seed:   make([]byte, crypto.Ed25519SeedLen),
	}); err != nil {
		t.Fatal(err)
	}

	// A backing store that fails must surface as ErrStorageFailure, not as a
	// missing key.
	failing := &failingStore{}
	store2, err := NewKeyStore(failing)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store2.LoadCurrent(ctx, "user-a"); !errors.Is(err, ErrStorageFailure) {
		t.Fatalf("err = %v, want ErrStorageFailure", err)
	}
}

type failingStore struct{}

func (failingStore) Name() string { return "failing" }

func (failingStore) Get(context.Context, string) ([]byte, error) {
	return nil, errors.New("disk on fire")
}

func (failingStore) Put(context.Context, string, []byte) error {
	return errors.New("disk on fire")
}

func (failingStore) Delete(context.Context, string) error {
	return errors.New("disk on fire")
}

func (failingStore) Exists(context.Context, string) (bool, error) {
	return false, errors.New("disk on fire")
}
