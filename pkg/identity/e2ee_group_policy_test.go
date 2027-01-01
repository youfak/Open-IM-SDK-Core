package identity_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/openimsdk/openim-sdk-core/v3/pkg/identity"
)

// overwriteGroupRecord replaces every stored group policy record with raw, so
// that a test can put a damaged record where the store expects a good one.
func overwriteGroupRecord(storage *memStore, raw []byte) {
	for _, key := range storage.keys() {
		if strings.HasPrefix(key, "e2ee.policy.group.v1.") {
			storage.setRaw(key, raw)
		}
	}
}

// The group policy is its own record: it lives in the same protected storage
// as the single chat policy, and neither record replaces the other.
func TestE2EEPolicyStoreRecordsTheGroupPolicyBesideThePolicy(t *testing.T) {
	store, _ := newE2EEPolicyStore(t)
	ctx := context.Background()

	if err := store.Enable(ctx, "user-1", "device-1", "suite-a", 1); err != nil {
		t.Fatalf("Enable: %v", err)
	}
	if err := store.EnableGroup(ctx, "user-1", "device-1", "suite-group", 2); err != nil {
		t.Fatalf("EnableGroup: %v", err)
	}

	policy, err := store.Load(ctx, "user-1", "device-1")
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if policy.CipherSuite != "suite-a" || policy.EnabledAtMs != 1 {
		t.Fatalf("the single chat policy changed: %+v", policy)
	}

	group, err := store.LoadGroup(ctx, "user-1", "device-1")
	if err != nil {
		t.Fatalf("LoadGroup: %v", err)
	}
	if group.CipherSuite != "suite-group" {
		t.Fatalf("group cipher suite = %q, want %q", group.CipherSuite, "suite-group")
	}
	if group.EnabledAtMs != 2 {
		t.Fatalf("group moment = %d, want 2", group.EnabledAtMs)
	}
	if group.FormatVersion != 1 {
		t.Fatalf("group format version = %d, want 1", group.FormatVersion)
	}

	// Recording the single chat policy again leaves the group record alone.
	if err := store.Enable(ctx, "user-1", "device-1", "suite-b", 3); err != nil {
		t.Fatalf("second Enable: %v", err)
	}
	group, err = store.LoadGroup(ctx, "user-1", "device-1")
	if err != nil {
		t.Fatalf("LoadGroup after a second Enable: %v", err)
	}
	if group.CipherSuite != "suite-group" {
		t.Fatalf("group cipher suite after a second Enable = %q", group.CipherSuite)
	}
}

// A group record is not a single chat policy: an account that only enabled
// group encryption still has no policy a caller may act on.
func TestE2EEPolicyStoreGroupRecordDoesNotCreateAPolicyRecord(t *testing.T) {
	store, _ := newE2EEPolicyStore(t)
	ctx := context.Background()

	if err := store.EnableGroup(ctx, "user-1", "device-1", "suite-group", 1); err != nil {
		t.Fatalf("EnableGroup: %v", err)
	}
	if _, err := store.Load(ctx, "user-1", "device-1"); !errors.Is(err, identity.ErrNotFound) {
		t.Fatalf("Load error = %v, want identity.ErrNotFound", err)
	}
	if _, err := store.LoadGroup(ctx, "user-1", "device-1"); err != nil {
		t.Fatalf("LoadGroup: %v", err)
	}
}

// A missing group record is the only state that means group encryption was
// never enabled for this account and device.
func TestE2EEPolicyStoreReportsAMissingGroupRecord(t *testing.T) {
	store, _ := newE2EEPolicyStore(t)
	ctx := context.Background()

	if _, err := store.LoadGroup(ctx, "user-1", "device-1"); !errors.Is(err, identity.ErrNotFound) {
		t.Fatalf("LoadGroup error = %v, want identity.ErrNotFound", err)
	}
	if err := store.Enable(ctx, "user-1", "device-1", "suite-a", 1); err != nil {
		t.Fatalf("Enable: %v", err)
	}
	if _, err := store.LoadGroup(ctx, "user-1", "device-1"); !errors.Is(err, identity.ErrNotFound) {
		t.Fatalf("LoadGroup after Enable error = %v, want identity.ErrNotFound", err)
	}
}

// Two accounts on one installation and two devices of one account must never
// read each other's group policy.
func TestE2EEPolicyStoreGroupRecordIsNamespacedPerAccountAndDevice(t *testing.T) {
	store, _ := newE2EEPolicyStore(t)
	ctx := context.Background()

	if err := store.EnableGroup(ctx, "user-1", "device-1", "suite-a", 1); err != nil {
		t.Fatalf("EnableGroup user-1/device-1: %v", err)
	}
	if err := store.EnableGroup(ctx, "user-1", "device-2", "suite-b", 2); err != nil {
		t.Fatalf("EnableGroup user-1/device-2: %v", err)
	}
	if err := store.EnableGroup(ctx, "user-2", "device-1", "suite-c", 3); err != nil {
		t.Fatalf("EnableGroup user-2/device-1: %v", err)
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
		got, err := store.LoadGroup(ctx, tc.account, tc.deviceID)
		if err != nil {
			t.Fatalf("LoadGroup(%q, %q): %v", tc.account, tc.deviceID, err)
		}
		if got.CipherSuite != tc.want {
			t.Fatalf("LoadGroup(%q, %q) suite = %q, want %q", tc.account, tc.deviceID, got.CipherSuite, tc.want)
		}
	}

	if _, err := store.LoadGroup(ctx, "user-2", "device-2"); !errors.Is(err, identity.ErrNotFound) {
		t.Fatalf("an unknown account and device must be missing, got %v", err)
	}
}

func TestE2EEPolicyStoreGroupRecordKeyNeverCarriesTheAccountOrTheDevice(t *testing.T) {
	store, storage := newE2EEPolicyStore(t)
	if err := store.EnableGroup(context.Background(), "user-1", "device-1", "suite-group", 1); err != nil {
		t.Fatalf("EnableGroup: %v", err)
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

func TestE2EEPolicyStoreRefusesAnIncompleteGroupRecord(t *testing.T) {
	store, _ := newE2EEPolicyStore(t)
	ctx := context.Background()

	if err := store.EnableGroup(ctx, "", "device-1", "suite-group", 1); !errors.Is(err, identity.ErrInvalidRecord) {
		t.Fatalf("EnableGroup with an empty account: error = %v, want ErrInvalidRecord", err)
	}
	if err := store.EnableGroup(ctx, "user-1", "", "suite-group", 1); !errors.Is(err, identity.ErrInvalidRecord) {
		t.Fatalf("EnableGroup with an empty device: error = %v, want ErrInvalidRecord", err)
	}
	if err := store.EnableGroup(ctx, "user-1", "device-1", "", 1); !errors.Is(err, identity.ErrInvalidRecord) {
		t.Fatalf("EnableGroup without a cipher suite: error = %v, want ErrInvalidRecord", err)
	}
	if err := store.EnableGroup(ctx, "user-1", "device-1", "suite-group", 0); !errors.Is(err, identity.ErrInvalidRecord) {
		t.Fatalf("EnableGroup without a moment: error = %v, want ErrInvalidRecord", err)
	}
	if _, err := store.LoadGroup(ctx, "", "device-1"); !errors.Is(err, identity.ErrInvalidRecord) {
		t.Fatalf("LoadGroup with an empty account: error = %v, want ErrInvalidRecord", err)
	}
	if _, err := store.LoadGroup(ctx, "user-1", ""); !errors.Is(err, identity.ErrInvalidRecord) {
		t.Fatalf("LoadGroup with an empty device: error = %v, want ErrInvalidRecord", err)
	}
}

// A group record that exists but cannot be trusted is never reported as
// missing: treating it as missing would let a caller conclude that group
// encryption was never enabled for this account and device.
func TestE2EEPolicyStoreRefusesADamagedGroupRecord(t *testing.T) {
	for _, tc := range []struct {
		name string
		raw  []byte
	}{
		{"empty value", []byte{}},
		{"not json", []byte("not-json")},
		{"unknown format version", []byte("{\"formatVersion\":99,\"cipherSuite\":\"suite-group\",\"enabledAtMs\":1}")},
		{"missing format version", []byte("{\"cipherSuite\":\"suite-group\",\"enabledAtMs\":1}")},
		{"empty cipher suite", []byte("{\"formatVersion\":1,\"cipherSuite\":\"\",\"enabledAtMs\":1}")},
		{"missing cipher suite", []byte("{\"formatVersion\":1,\"enabledAtMs\":1}")},
		{"missing moment", []byte("{\"formatVersion\":1,\"cipherSuite\":\"suite-group\"}")},
		{"zero moment", []byte("{\"formatVersion\":1,\"cipherSuite\":\"suite-group\",\"enabledAtMs\":0}")},
		{"unknown field", []byte("{\"formatVersion\":1,\"cipherSuite\":\"suite-group\",\"enabledAtMs\":1,\"enabled\":false}")},
		{"trailing bytes", []byte("{\"formatVersion\":1,\"cipherSuite\":\"suite-group\",\"enabledAtMs\":1} and more")},
		{"truncated", []byte("{\"formatVersion\":1,\"cipher")},
		{"wrong field type", []byte("{\"formatVersion\":\"1\",\"cipherSuite\":\"suite-group\",\"enabledAtMs\":1}")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store, storage := newE2EEPolicyStore(t)
			ctx := context.Background()
			if err := store.EnableGroup(ctx, "user-1", "device-1", "suite-group", 1); err != nil {
				t.Fatalf("EnableGroup: %v", err)
			}
			overwriteGroupRecord(storage, tc.raw)

			got, err := store.LoadGroup(ctx, "user-1", "device-1")
			if err == nil {
				t.Fatalf("a damaged group record must be refused, got %+v", got)
			}
			if errors.Is(err, identity.ErrNotFound) {
				t.Fatalf("a damaged group record must not look like a missing record: %v", err)
			}
			if !errors.Is(err, identity.ErrStorageCorrupted) {
				t.Fatalf("error = %v, want ErrStorageCorrupted", err)
			}
			// The single chat policy is a record of its own and must survive.
			if _, err := store.Load(ctx, "user-1", "device-1"); !errors.Is(err, identity.ErrNotFound) {
				t.Fatalf("the single chat policy must be untouched, got %v", err)
			}
		})
	}
}

func TestE2EEPolicyStoreReportsAGroupStorageFailure(t *testing.T) {
	store, storage := newE2EEPolicyStore(t)
	storage.failPut = true

	err := store.EnableGroup(context.Background(), "user-1", "device-1", "suite-group", 1)
	if err == nil {
		t.Fatal("a failed write must be reported")
	}
	if errors.Is(err, identity.ErrNotFound) {
		t.Fatalf("a failed write must not look like a missing record: %v", err)
	}
}

// A group record this build could not read back is never written: it would
// leave the device unable to confirm its own group policy on the next run.
func TestE2EEPolicyStoreRefusesToWriteAnUnreadableGroupRecord(t *testing.T) {
	store, _ := newE2EEPolicyStore(t)
	err := store.EnableGroup(context.Background(), "user-1", "device-1", strings.Repeat("a", 2048), 1)
	if !errors.Is(err, identity.ErrInvalidRecord) {
		t.Fatalf("error = %v, want ErrInvalidRecord", err)
	}
}

// The record is small, and it must stay small.
func TestE2EEPolicyStoreRefusesAnOversizedGroupValue(t *testing.T) {
	store, storage := newE2EEPolicyStore(t)
	ctx := context.Background()
	if err := store.EnableGroup(ctx, "user-1", "device-1", "suite-group", 1); err != nil {
		t.Fatalf("EnableGroup: %v", err)
	}
	overwriteGroupRecord(storage, []byte("{\"formatVersion\":1,\"cipherSuite\":\""+
		strings.Repeat("a", 2048)+"\",\"enabledAtMs\":1}"))

	if _, err := store.LoadGroup(ctx, "user-1", "device-1"); !errors.Is(err, identity.ErrStorageCorrupted) {
		t.Fatalf("error = %v, want ErrStorageCorrupted", err)
	}
}
