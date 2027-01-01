package identity_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/openimsdk/openim-sdk-core/v3/pkg/identity"
)

func newE2EEPolicyStore(t *testing.T) (*identity.E2EEPolicyStore, *memStore) {
	t.Helper()
	storage := newMemStore()
	store, err := identity.NewE2EEPolicyStore(storage)
	if err != nil {
		t.Fatalf("NewE2EEPolicyStore: %v", err)
	}
	return store, storage
}

// overwriteStored replaces every stored value with raw, so that a test can
// put a damaged record where the store expects a good one.
func overwriteStored(storage *memStore, raw []byte) {
	for _, key := range storage.keys() {
		storage.setRaw(key, raw)
	}
}

func TestE2EEPolicyStoreRoundTripsAnEnabledRecord(t *testing.T) {
	store, _ := newE2EEPolicyStore(t)
	ctx := context.Background()
	at := time.Now().UnixMilli()

	if err := store.Enable(ctx, "user-1", "device-1", "signal/pqxdh-triple-ratchet/v1", at); err != nil {
		t.Fatalf("Enable: %v", err)
	}
	got, err := store.Load(ctx, "user-1", "device-1")
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if got.FormatVersion != 1 {
		t.Fatalf("FormatVersion = %d, want 1", got.FormatVersion)
	}
	if got.CipherSuite != "signal/pqxdh-triple-ratchet/v1" {
		t.Fatalf("CipherSuite = %q", got.CipherSuite)
	}
	if got.EnabledAtMs != at {
		t.Fatalf("EnabledAtMs = %d, want %d", got.EnabledAtMs, at)
	}

	// A second enablement replaces the first record.
	if err := store.Enable(ctx, "user-1", "device-1", "signal/pqxdh-triple-ratchet/v2", at+1); err != nil {
		t.Fatalf("second Enable: %v", err)
	}
	got, err = store.Load(ctx, "user-1", "device-1")
	if err != nil {
		t.Fatalf("Load after replace: %v", err)
	}
	if got.CipherSuite != "signal/pqxdh-triple-ratchet/v2" {
		t.Fatalf("CipherSuite after replace = %q", got.CipherSuite)
	}
	if storage := got.EnabledAtMs; storage != at+1 {
		t.Fatalf("EnabledAtMs after replace = %d, want %d", storage, at+1)
	}
}

// A missing record is the one state a caller may act on by enabling
// encryption. It is reported as ErrNotFound and never as an empty record.
func TestE2EEPolicyStoreReportsAMissingRecord(t *testing.T) {
	store, _ := newE2EEPolicyStore(t)
	_, err := store.Load(context.Background(), "user-1", "device-1")
	if !errors.Is(err, identity.ErrNotFound) {
		t.Fatalf("Load error = %v, want identity.ErrNotFound", err)
	}
}

// Two accounts on one installation and two devices of one account must never
// read each other's policy.
func TestE2EEPolicyStoreIsNamespacedPerAccountAndDevice(t *testing.T) {
	store, _ := newE2EEPolicyStore(t)
	ctx := context.Background()

	if err := store.Enable(ctx, "user-1", "device-1", "suite-a", 1); err != nil {
		t.Fatalf("Enable user-1/device-1: %v", err)
	}
	if err := store.Enable(ctx, "user-1", "device-2", "suite-b", 2); err != nil {
		t.Fatalf("Enable user-1/device-2: %v", err)
	}
	if err := store.Enable(ctx, "user-2", "device-1", "suite-c", 3); err != nil {
		t.Fatalf("Enable user-2/device-1: %v", err)
	}

	for _, tc := range []struct {
		account  string
		deviceID string
		want     string
	}{
		{"user-1", "device-1", "suite-a"},
		{"user-1", "device-2", "suite-b"},
		{"user-2", "device-1", "suite-c"},
	} {
		got, err := store.Load(ctx, tc.account, tc.deviceID)
		if err != nil {
			t.Fatalf("Load(%q, %q): %v", tc.account, tc.deviceID, err)
		}
		if got.CipherSuite != tc.want {
			t.Fatalf("Load(%q, %q) suite = %q, want %q", tc.account, tc.deviceID, got.CipherSuite, tc.want)
		}
	}

	if _, err := store.Load(ctx, "user-2", "device-2"); !errors.Is(err, identity.ErrNotFound) {
		t.Fatalf("an unknown account and device must be missing, got %v", err)
	}
}

// The storage key is derived, so it never carries the account or the device
// identifier itself.
func TestE2EEPolicyStoreKeyNeverCarriesTheAccountOrTheDevice(t *testing.T) {
	store, storage := newE2EEPolicyStore(t)
	if err := store.Enable(context.Background(), "user-1", "device-1", "suite-a", 1); err != nil {
		t.Fatalf("Enable: %v", err)
	}
	keys := storage.keys()
	if len(keys) != 1 {
		t.Fatalf("got %d keys, want 1", len(keys))
	}
	for _, key := range keys {
		if strings.Contains(key, "user-1") {
			t.Fatalf("the storage key %q carries the account id", key)
		}
		if strings.Contains(key, "device-1") {
			t.Fatalf("the storage key %q carries the device id", key)
		}
	}
}

func TestE2EEPolicyStoreRefusesANilStorage(t *testing.T) {
	store, err := identity.NewE2EEPolicyStore(nil)
	if store != nil {
		t.Fatal("a nil storage must not produce a store")
	}
	if !errors.Is(err, identity.ErrSecureStorageUnavailable) {
		t.Fatalf("error = %v, want ErrSecureStorageUnavailable", err)
	}
}

func TestE2EEPolicyStoreRefusesAnEmptyAccountOrDevice(t *testing.T) {
	store, _ := newE2EEPolicyStore(t)
	ctx := context.Background()

	if err := store.Enable(ctx, "", "device-1", "suite-a", 1); !errors.Is(err, identity.ErrInvalidRecord) {
		t.Fatalf("Enable with an empty account: error = %v, want ErrInvalidRecord", err)
	}
	if err := store.Enable(ctx, "user-1", "", "suite-a", 1); !errors.Is(err, identity.ErrInvalidRecord) {
		t.Fatalf("Enable with an empty device: error = %v, want ErrInvalidRecord", err)
	}
	if _, err := store.Load(ctx, "", "device-1"); !errors.Is(err, identity.ErrInvalidRecord) {
		t.Fatalf("Load with an empty account: error = %v, want ErrInvalidRecord", err)
	}
	if _, err := store.Load(ctx, "user-1", ""); !errors.Is(err, identity.ErrInvalidRecord) {
		t.Fatalf("Load with an empty device: error = %v, want ErrInvalidRecord", err)
	}
	if err := store.Delete(ctx, "", "device-1"); !errors.Is(err, identity.ErrInvalidRecord) {
		t.Fatalf("Delete with an empty account: error = %v, want ErrInvalidRecord", err)
	}
}

// There is no way to write a record that would let a caller send in the
// clear again: the suite and the moment are both required.
func TestE2EEPolicyStoreRefusesAnIncompleteRecord(t *testing.T) {
	store, _ := newE2EEPolicyStore(t)
	ctx := context.Background()

	if err := store.Enable(ctx, "user-1", "device-1", "", 1); !errors.Is(err, identity.ErrInvalidRecord) {
		t.Fatalf("Enable without a cipher suite: error = %v, want ErrInvalidRecord", err)
	}
	if err := store.Enable(ctx, "user-1", "device-1", "suite-a", 0); !errors.Is(err, identity.ErrInvalidRecord) {
		t.Fatalf("Enable without a moment: error = %v, want ErrInvalidRecord", err)
	}
	if err := store.Enable(ctx, "user-1", "device-1", "suite-a", -1); !errors.Is(err, identity.ErrInvalidRecord) {
		t.Fatalf("Enable with a negative moment: error = %v, want ErrInvalidRecord", err)
	}
}

func TestE2EEPolicyStoreReportsAStorageFailure(t *testing.T) {
	store, storage := newE2EEPolicyStore(t)
	storage.failPut = true

	err := store.Enable(context.Background(), "user-1", "device-1", "suite-a", 1)
	if err == nil {
		t.Fatal("a failed write must be reported")
	}
	if errors.Is(err, identity.ErrNotFound) {
		t.Fatalf("a failed write must not look like a missing record: %v", err)
	}
}

// A record that exists but cannot be trusted is never reported as missing:
// treating it as missing would let a caller conclude that encryption was
// never enabled for this account and device.
func TestE2EEPolicyStoreRefusesADamagedRecord(t *testing.T) {
	for _, tc := range []struct {
		name string
		raw  []byte
	}{
		{"empty value", []byte{}},
		{"not json", []byte("not-json")},
		{"unknown format version", []byte("{\"formatVersion\":99,\"cipherSuite\":\"suite-a\",\"enabledAtMs\":1}")},
		{"missing format version", []byte("{\"cipherSuite\":\"suite-a\",\"enabledAtMs\":1}")},
		{"empty cipher suite", []byte("{\"formatVersion\":1,\"cipherSuite\":\"\",\"enabledAtMs\":1}")},
		{"missing cipher suite", []byte("{\"formatVersion\":1,\"enabledAtMs\":1}")},
		{"missing moment", []byte("{\"formatVersion\":1,\"cipherSuite\":\"suite-a\"}")},
		{"zero moment", []byte("{\"formatVersion\":1,\"cipherSuite\":\"suite-a\",\"enabledAtMs\":0}")},
		{"unknown field", []byte("{\"formatVersion\":1,\"cipherSuite\":\"suite-a\",\"enabledAtMs\":1,\"enabled\":false}")},
		{"trailing bytes", []byte("{\"formatVersion\":1,\"cipherSuite\":\"suite-a\",\"enabledAtMs\":1} and more")},
		{"truncated", []byte("{\"formatVersion\":1,\"cipher")},
		{"wrong field type", []byte("{\"formatVersion\":\"1\",\"cipherSuite\":\"suite-a\",\"enabledAtMs\":1}")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store, storage := newE2EEPolicyStore(t)
			ctx := context.Background()
			if err := store.Enable(ctx, "user-1", "device-1", "suite-a", 1); err != nil {
				t.Fatalf("Enable: %v", err)
			}
			overwriteStored(storage, tc.raw)

			got, err := store.Load(ctx, "user-1", "device-1")
			if err == nil {
				t.Fatalf("a damaged record must be refused, got %+v", got)
			}
			if errors.Is(err, identity.ErrNotFound) {
				t.Fatalf("a damaged record must not look like a missing record: %v", err)
			}
			if !errors.Is(err, identity.ErrStorageCorrupted) {
				t.Fatalf("error = %v, want ErrStorageCorrupted", err)
			}
		})
	}
}

func TestE2EEPolicyStoreDelete(t *testing.T) {
	store, _ := newE2EEPolicyStore(t)
	ctx := context.Background()

	if err := store.Delete(ctx, "user-1", "device-1"); !errors.Is(err, identity.ErrNotFound) {
		t.Fatalf("deleting a missing record: error = %v, want ErrNotFound", err)
	}
	if err := store.Enable(ctx, "user-1", "device-1", "suite-a", 1); err != nil {
		t.Fatalf("Enable: %v", err)
	}
	if err := store.Delete(ctx, "user-1", "device-1"); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if _, err := store.Load(ctx, "user-1", "device-1"); !errors.Is(err, identity.ErrNotFound) {
		t.Fatalf("Load after delete: error = %v, want ErrNotFound", err)
	}
}

// The record is small, and it must stay small. A value larger than a record
// this build writes is refused before it is parsed, even when it would parse
// into a well formed record.
func TestE2EEPolicyStoreRefusesAnOversizedStoredValue(t *testing.T) {
	store, storage := newE2EEPolicyStore(t)
	ctx := context.Background()
	if err := store.Enable(ctx, "user-1", "device-1", "suite-a", 1); err != nil {
		t.Fatalf("Enable: %v", err)
	}
	overwriteStored(storage, []byte("{\"formatVersion\":1,\"cipherSuite\":\""+
		strings.Repeat("a", 2048)+"\",\"enabledAtMs\":1}"))

	if _, err := store.Load(ctx, "user-1", "device-1"); !errors.Is(err, identity.ErrStorageCorrupted) {
		t.Fatalf("error = %v, want ErrStorageCorrupted", err)
	}
}

// A record this build could not read back is never written: it would leave the
// device unable to confirm its own policy on the next run.
func TestE2EEPolicyStoreRefusesToWriteAnUnreadableRecord(t *testing.T) {
	store, _ := newE2EEPolicyStore(t)
	err := store.Enable(context.Background(), "user-1", "device-1", strings.Repeat("a", 2048), 1)
	if !errors.Is(err, identity.ErrInvalidRecord) {
		t.Fatalf("error = %v, want ErrInvalidRecord", err)
	}
}
