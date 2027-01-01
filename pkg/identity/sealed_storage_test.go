package identity_test

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"github.com/openimsdk/openim-sdk-core/v3/pkg/identity"
)

// newSealed returns a sealed storage over an in-memory inner store.
//
// The inner store protects nothing, which is exactly what makes it useful
// here: every property the sealed layer adds must hold on top of a store that
// offers none of them.
func newSealed(t *testing.T) (identity.SecureStorage, *memStore) {
	t.Helper()
	inner := newMemStore()
	sealed, err := identity.NewSealedStorage(context.Background(), inner, identity.NewStdAEAD())
	if err != nil {
		t.Fatalf("NewSealedStorage: %v", err)
	}
	if sealed == nil {
		t.Fatal("NewSealedStorage returned no storage")
	}
	return sealed, inner
}

// snapshot copies every raw entry of the inner store.
func snapshot(m *memStore) map[string][]byte {
	out := make(map[string][]byte)
	for _, key := range m.keys() {
		out[key] = m.raw(key)
	}
	return out
}

// generationKey returns the inner key that holds the recorded generation of
// valueKey: the entry the sealed layer wrote that is neither the value itself
// nor an entry that already existed in before, which must be a snapshot taken
// before the first Put of valueKey.
func generationKey(t *testing.T, m *memStore, before map[string][]byte, valueKey string) string {
	t.Helper()
	for _, key := range m.keys() {
		if key == valueKey {
			continue
		}
		if _, ok := before[key]; ok {
			continue
		}
		return key
	}
	t.Fatalf("no generation entry was written next to %q", valueKey)
	return ""
}

func TestSealedStorageRoundTrip(t *testing.T) {
	sealed, _ := newSealed(t)
	ctx := context.Background()
	value := []byte("the state of a device")

	if err := sealed.Put(ctx, "k", value); err != nil {
		t.Fatalf("Put: %v", err)
	}
	got, err := sealed.Get(ctx, "k")
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if !bytes.Equal(got, value) {
		t.Fatalf("Get = %q, want %q", got, value)
	}
}

// The value must not be readable in the inner store: the sealed layer adds
// confidentiality on top of whatever the inner store does.
func TestSealedStorageDoesNotStoreTheValueInClear(t *testing.T) {
	sealed, inner := newSealed(t)
	ctx := context.Background()
	value := []byte("identity-private-seed-and-session-secrets")

	if err := sealed.Put(ctx, "k", value); err != nil {
		t.Fatalf("Put: %v", err)
	}
	for _, key := range inner.keys() {
		if bytes.Contains(inner.raw(key), value) {
			t.Fatalf("the inner entry %q carries the value in clear", key)
		}
	}
}

func TestSealedStorageReportsNotFound(t *testing.T) {
	sealed, _ := newSealed(t)
	_, err := sealed.Get(context.Background(), "k")
	if !errors.Is(err, identity.ErrNotFound) {
		t.Fatalf("Get error = %v, want ErrNotFound", err)
	}
}

// A modified entry is refused, and never reported as a missing value: a
// caller that reads "not found" would create a fresh identity.
func TestSealedStorageRefusesATamperedValue(t *testing.T) {
	sealed, inner := newSealed(t)
	ctx := context.Background()
	if err := sealed.Put(ctx, "k", []byte("value")); err != nil {
		t.Fatalf("Put: %v", err)
	}
	raw := inner.raw("k")
	raw[len(raw)-1] ^= 0xFF
	inner.setRaw("k", raw)

	got, err := sealed.Get(ctx, "k")
	if err == nil {
		t.Fatalf("a tampered value must be refused, got %q", got)
	}
	if errors.Is(err, identity.ErrNotFound) {
		t.Fatalf("a tampered value must not look like a missing value: %v", err)
	}
	if !errors.Is(err, identity.ErrStorageCorrupted) {
		t.Fatalf("error = %v, want ErrStorageCorrupted", err)
	}
}

// An entry of one key must not be accepted under another key, even though the
// inner store would happily return it and even when the other key has a
// generation entry of its own.
func TestSealedStorageRefusesAValueMovedToAnotherKey(t *testing.T) {
	sealed, inner := newSealed(t)
	ctx := context.Background()
	if err := sealed.Put(ctx, "a", []byte("the value of a")); err != nil {
		t.Fatalf("Put a: %v", err)
	}
	if err := sealed.Put(ctx, "b", []byte("the value of b")); err != nil {
		t.Fatalf("Put b: %v", err)
	}
	inner.setRaw("b", inner.raw("a"))

	got, err := sealed.Get(ctx, "b")
	if err == nil {
		t.Fatalf("a value moved to another key must be refused, got %q", got)
	}
	if !errors.Is(err, identity.ErrStorageCorrupted) {
		t.Fatalf("error = %v, want ErrStorageCorrupted", err)
	}
	// The key it was taken from still reads its own value.
	if got, err := sealed.Get(ctx, "a"); err != nil || string(got) != "the value of a" {
		t.Fatalf("Get(a) = (%q, %v), want (%q, nil)", got, err, "the value of a")
	}
}

// Replacing a value with an older one while the recorded generation stays
// must be detected.
func TestSealedStorageDetectsARolledBackValue(t *testing.T) {
	sealed, inner := newSealed(t)
	ctx := context.Background()
	if err := sealed.Put(ctx, "k", []byte("first")); err != nil {
		t.Fatalf("Put first: %v", err)
	}
	old := inner.raw("k")
	if err := sealed.Put(ctx, "k", []byte("second")); err != nil {
		t.Fatalf("Put second: %v", err)
	}
	inner.setRaw("k", old)

	got, err := sealed.Get(ctx, "k")
	if err == nil {
		t.Fatalf("a rolled back value must be refused, got %q", got)
	}
	if !errors.Is(err, identity.ErrStorageRollback) {
		t.Fatalf("error = %v, want ErrStorageRollback", err)
	}
}

// Removing the recorded generation would otherwise turn a rollback into an
// accepted value.
func TestSealedStorageRefusesAValueWithoutARecordedGeneration(t *testing.T) {
	sealed, inner := newSealed(t)
	ctx := context.Background()
	before := snapshot(inner)
	if err := sealed.Put(ctx, "k", []byte("value")); err != nil {
		t.Fatalf("Put: %v", err)
	}
	if err := sealed.Put(ctx, "k", []byte("value again")); err != nil {
		t.Fatalf("Put again: %v", err)
	}
	inner.deleteRaw(generationKey(t, inner, before, "k"))

	got, err := sealed.Get(ctx, "k")
	if err == nil {
		t.Fatalf("a value without a recorded generation must be refused, got %q", got)
	}
	if errors.Is(err, identity.ErrNotFound) {
		t.Fatalf("the value exists, so the error must not be ErrNotFound: %v", err)
	}
	if !errors.Is(err, identity.ErrStorageCorrupted) {
		t.Fatalf("error = %v, want ErrStorageCorrupted", err)
	}
}

// A value that disappeared while its generation is still recorded is not a
// missing value: reporting it as one would let a caller start over.
func TestSealedStorageRefusesARemovedValueWithARecordedGeneration(t *testing.T) {
	sealed, inner := newSealed(t)
	ctx := context.Background()
	if err := sealed.Put(ctx, "k", []byte("value")); err != nil {
		t.Fatalf("Put: %v", err)
	}
	inner.deleteRaw("k")

	got, err := sealed.Get(ctx, "k")
	if err == nil {
		t.Fatalf("a removed value must be refused, got %q", got)
	}
	if errors.Is(err, identity.ErrNotFound) {
		t.Fatalf("a generation is still recorded, so the error must not be ErrNotFound: %v", err)
	}
	if !errors.Is(err, identity.ErrStorageCorrupted) {
		t.Fatalf("error = %v, want ErrStorageCorrupted", err)
	}
}

// A value this layer never sealed carries no authentication, so it is never
// interpreted.
func TestSealedStorageRefusesAnUnsealedValue(t *testing.T) {
	sealed, inner := newSealed(t)
	ctx := context.Background()
	inner.setRaw("k", []byte("a value written by an older build"))

	got, err := sealed.Get(ctx, "k")
	if err == nil {
		t.Fatalf("an unsealed value must be refused, got %q", got)
	}
	if errors.Is(err, identity.ErrNotFound) {
		t.Fatalf("an unsealed value must not look like a missing value: %v", err)
	}
	if !errors.Is(err, identity.ErrStorageCorrupted) {
		t.Fatalf("error = %v, want ErrStorageCorrupted", err)
	}
}

func TestSealedStorageRefusesAnUnreadableGeneration(t *testing.T) {
	sealed, inner := newSealed(t)
	ctx := context.Background()
	before := snapshot(inner)
	if err := sealed.Put(ctx, "k", []byte("value")); err != nil {
		t.Fatalf("Put: %v", err)
	}
	if err := sealed.Put(ctx, "k", []byte("value again")); err != nil {
		t.Fatalf("Put again: %v", err)
	}
	inner.setRaw(generationKey(t, inner, before, "k"), []byte("not a sealed generation"))

	if _, err := sealed.Get(ctx, "k"); !errors.Is(err, identity.ErrStorageCorrupted) {
		t.Fatalf("error = %v, want ErrStorageCorrupted", err)
	}
}

// A crash between the value write and the generation write leaves the newest
// value with the previous generation. That state is legitimate and must be
// readable.
func TestSealedStorageAcceptsAValueWrittenBeforeItsGeneration(t *testing.T) {
	sealed, inner := newSealed(t)
	ctx := context.Background()
	if err := sealed.Put(ctx, "k", []byte("first")); err != nil {
		t.Fatalf("Put first: %v", err)
	}
	oldGeneration := map[string][]byte{}
	for key, raw := range snapshot(inner) {
		if key != "k" {
			oldGeneration[key] = raw
		}
	}
	if err := sealed.Put(ctx, "k", []byte("second")); err != nil {
		t.Fatalf("Put second: %v", err)
	}
	for key, raw := range oldGeneration {
		inner.setRaw(key, raw)
	}

	got, err := sealed.Get(ctx, "k")
	if err != nil {
		t.Fatalf("Get after a crash between the two writes: %v", err)
	}
	if string(got) != "second" {
		t.Fatalf("Get = %q, want %q", got, "second")
	}
}

// A state that cannot be trusted must not be overwritten silently.
func TestSealedStorageRefusesToOverwriteARolledBackValue(t *testing.T) {
	sealed, inner := newSealed(t)
	ctx := context.Background()
	if err := sealed.Put(ctx, "k", []byte("first")); err != nil {
		t.Fatalf("Put first: %v", err)
	}
	old := inner.raw("k")
	if err := sealed.Put(ctx, "k", []byte("second")); err != nil {
		t.Fatalf("Put second: %v", err)
	}
	inner.setRaw("k", old)

	if err := sealed.Put(ctx, "k", []byte("third")); !errors.Is(err, identity.ErrStorageRollback) {
		t.Fatalf("Put over a rolled back value: error = %v, want ErrStorageRollback", err)
	}
}

func TestSealedStorageRefusesToOverwriteACorruptedValue(t *testing.T) {
	sealed, inner := newSealed(t)
	ctx := context.Background()
	if err := sealed.Put(ctx, "k", []byte("value")); err != nil {
		t.Fatalf("Put: %v", err)
	}
	raw := inner.raw("k")
	raw[len(raw)-1] ^= 0xFF
	inner.setRaw("k", raw)

	if err := sealed.Put(ctx, "k", []byte("other")); !errors.Is(err, identity.ErrStorageCorrupted) {
		t.Fatalf("Put over a corrupted value: error = %v, want ErrStorageCorrupted", err)
	}
}

func TestSealedStorageDeleteRemovesEveryEntry(t *testing.T) {
	sealed, inner := newSealed(t)
	ctx := context.Background()
	if err := sealed.Put(ctx, "k", []byte("value")); err != nil {
		t.Fatalf("Put: %v", err)
	}
	if err := sealed.Delete(ctx, "k"); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if _, err := sealed.Get(ctx, "k"); !errors.Is(err, identity.ErrNotFound) {
		t.Fatalf("Get after delete: error = %v, want ErrNotFound", err)
	}
	for _, key := range inner.keys() {
		if key == "k" || bytes.Contains(inner.raw(key), []byte("value")) {
			t.Fatalf("the entry %q survived the delete", key)
		}
	}
	// A fresh value after an explicit delete must be accepted.
	if err := sealed.Put(ctx, "k", []byte("again")); err != nil {
		t.Fatalf("Put after delete: %v", err)
	}
	got, err := sealed.Get(ctx, "k")
	if err != nil || string(got) != "again" {
		t.Fatalf("Get after delete and put = (%q, %v), want (%q, nil)", got, err, "again")
	}
}

func TestSealedStorageDeleteReportsNotFound(t *testing.T) {
	sealed, _ := newSealed(t)
	if err := sealed.Delete(context.Background(), "k"); !errors.Is(err, identity.ErrNotFound) {
		t.Fatalf("Delete error = %v, want ErrNotFound", err)
	}
}

// A new sealed storage over the same inner store reads what the previous one
// wrote: an application restart must not lose the state.
func TestSealedStorageSurvivesANewInstance(t *testing.T) {
	sealed, inner := newSealed(t)
	ctx := context.Background()
	if err := sealed.Put(ctx, "k", []byte("value")); err != nil {
		t.Fatalf("Put: %v", err)
	}
	restarted, err := identity.NewSealedStorage(ctx, inner, identity.NewStdAEAD())
	if err != nil {
		t.Fatalf("NewSealedStorage after restart: %v", err)
	}
	got, err := restarted.Get(ctx, "k")
	if err != nil {
		t.Fatalf("Get after restart: %v", err)
	}
	if string(got) != "value" {
		t.Fatalf("Get after restart = %q, want %q", got, "value")
	}
}

func TestSealedStorageRefusesANilStorage(t *testing.T) {
	sealed, err := identity.NewSealedStorage(context.Background(), nil, identity.NewStdAEAD())
	if sealed != nil {
		t.Fatal("a nil storage must not produce a sealed storage")
	}
	if !errors.Is(err, identity.ErrSecureStorageUnavailable) {
		t.Fatalf("error = %v, want ErrSecureStorageUnavailable", err)
	}
}

func TestSealedStorageRefusesANilAEAD(t *testing.T) {
	sealed, err := identity.NewSealedStorage(context.Background(), newMemStore(), nil)
	if sealed != nil {
		t.Fatal("a nil AEAD must not produce a sealed storage")
	}
	if !errors.Is(err, identity.ErrSecureStorageUnavailable) {
		t.Fatalf("error = %v, want ErrSecureStorageUnavailable", err)
	}
}

func TestSealedStorageRefusesAnEmptyValue(t *testing.T) {
	sealed, _ := newSealed(t)
	ctx := context.Background()
	if err := sealed.Put(ctx, "k", nil); !errors.Is(err, identity.ErrInvalidStorageValue) {
		t.Fatalf("Put(nil): error = %v, want ErrInvalidStorageValue", err)
	}
	if err := sealed.Put(ctx, "k", []byte{}); !errors.Is(err, identity.ErrInvalidStorageValue) {
		t.Fatalf("Put(empty): error = %v, want ErrInvalidStorageValue", err)
	}
}

func TestSealedStorageRefusesAnEmptyKey(t *testing.T) {
	sealed, _ := newSealed(t)
	ctx := context.Background()
	if err := sealed.Put(ctx, "", []byte("value")); !errors.Is(err, identity.ErrInvalidStorageKey) {
		t.Fatalf("Put: error = %v, want ErrInvalidStorageKey", err)
	}
	if _, err := sealed.Get(ctx, ""); !errors.Is(err, identity.ErrInvalidStorageKey) {
		t.Fatalf("Get: error = %v, want ErrInvalidStorageKey", err)
	}
}

func TestSealedStorageExists(t *testing.T) {
	sealed, inner := newSealed(t)
	ctx := context.Background()
	before := snapshot(inner)
	ok, err := sealed.Exists(ctx, "k")
	if err != nil || ok {
		t.Fatalf("Exists before any write = (%v, %v), want (false, nil)", ok, err)
	}
	if err := sealed.Put(ctx, "k", []byte("value")); err != nil {
		t.Fatalf("Put: %v", err)
	}
	ok, err = sealed.Exists(ctx, "k")
	if err != nil || !ok {
		t.Fatalf("Exists = (%v, %v), want (true, nil)", ok, err)
	}
	// A value that exists without its generation is not a value this layer
	// can confirm, and must not be reported as absent either.
	if err := sealed.Put(ctx, "k", []byte("value again")); err != nil {
		t.Fatalf("Put again: %v", err)
	}
	inner.deleteRaw(generationKey(t, inner, before, "k"))
	if ok, err := sealed.Exists(ctx, "k"); err == nil || ok {
		t.Fatalf("Exists over an unconfirmed value = (%v, %v), want (false, error)", ok, err)
	}
}

func TestSealedStorageReportsAnInnerFailure(t *testing.T) {
	sealed, inner := newSealed(t)
	ctx := context.Background()
	inner.failPut = true
	err := sealed.Put(ctx, "k", []byte("value"))
	if err == nil {
		t.Fatal("a failed inner write must be reported")
	}
	if errors.Is(err, identity.ErrNotFound) {
		t.Fatalf("a failed write must not look like a missing value: %v", err)
	}
	if !errors.Is(err, identity.ErrStorageFailure) {
		t.Fatalf("error = %v, want ErrStorageFailure", err)
	}
}

// Two keys must never read each other's value, and each keeps its own
// generation.
func TestSealedStorageKeepsKeysApart(t *testing.T) {
	sealed, _ := newSealed(t)
	ctx := context.Background()
	if err := sealed.Put(ctx, "a", []byte("value of a")); err != nil {
		t.Fatalf("Put a: %v", err)
	}
	if err := sealed.Put(ctx, "b", []byte("value of b")); err != nil {
		t.Fatalf("Put b: %v", err)
	}
	for key, want := range map[string]string{"a": "value of a", "b": "value of b"} {
		got, err := sealed.Get(ctx, key)
		if err != nil {
			t.Fatalf("Get(%q): %v", key, err)
		}
		if string(got) != want {
			t.Fatalf("Get(%q) = %q, want %q", key, got, want)
		}
	}
}

// selectiveFailStorage refuses every Put whose key is not valueKey, once
// failOther is set. It stands for a crash between the two writes a sealed Put
// performs.
type selectiveFailStorage struct {
	*memStore
	valueKey  string
	failOther bool
}

func (s *selectiveFailStorage) Put(ctx context.Context, key string, value []byte) error {
	if s.failOther && key != s.valueKey {
		return identity.ErrStorageFailure
	}
	return s.memStore.Put(ctx, key, value)
}

// The value is written before the generation is recorded, so a write that
// fails after the value was stored leaves the newest state readable. The
// opposite order would leave an older value next to a newer generation, which
// this layer refuses, and a restart would then restore a ratchet that already
// advanced.
func TestSealedStorageWritesTheValueBeforeItsGeneration(t *testing.T) {
	ctx := context.Background()
	inner := &selectiveFailStorage{memStore: newMemStore(), valueKey: "k"}
	sealed, err := identity.NewSealedStorage(ctx, inner, identity.NewStdAEAD())
	if err != nil {
		t.Fatalf("NewSealedStorage: %v", err)
	}
	if err := sealed.Put(ctx, "k", []byte("first")); err != nil {
		t.Fatalf("Put first: %v", err)
	}

	inner.failOther = true
	if err := sealed.Put(ctx, "k", []byte("second")); err == nil {
		t.Fatal("a write whose generation cannot be recorded must be reported")
	}

	got, err := sealed.Get(ctx, "k")
	if err != nil {
		t.Fatalf("Get after a failed generation write: %v", err)
	}
	if string(got) != "second" {
		t.Fatalf("Get = %q, want %q", got, "second")
	}
}

// A wrapping key of another length is not a key this layer wrote. Building a
// sealed storage over it must fail instead of sealing with something that
// cannot open what is already stored.
func TestSealedStorageRefusesAWrappingKeyOfAnotherLength(t *testing.T) {
	ctx := context.Background()
	inner := newMemStore()
	if _, err := identity.NewSealedStorage(ctx, inner, identity.NewStdAEAD()); err != nil {
		t.Fatalf("NewSealedStorage: %v", err)
	}
	before := snapshot(inner)
	if len(before) != 1 {
		t.Fatalf("a fresh sealed storage wrote %d entries, want the wrapping key alone", len(before))
	}
	for key := range before {
		inner.setRaw(key, []byte{0x01, 0x02, 0x03})
	}

	sealed, err := identity.NewSealedStorage(ctx, inner, identity.NewStdAEAD())
	if sealed != nil {
		t.Fatal("a wrapping key of another length must not produce a sealed storage")
	}
	if !errors.Is(err, identity.ErrStorageCorrupted) {
		t.Fatalf("error = %v, want ErrStorageCorrupted", err)
	}
}
