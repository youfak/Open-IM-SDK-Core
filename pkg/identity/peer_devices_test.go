package identity_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/openimsdk/openim-sdk-core/v3/pkg/identity"
)

// newPeerStore returns a peer device store of one account on one device over
// an in-memory secure store.
func newPeerStore(t *testing.T, storage *memStore, account, deviceID string) *identity.PeerDeviceStore {
	t.Helper()
	store, err := identity.NewPeerDeviceStore(storage, account, deviceID)
	if err != nil {
		t.Fatalf("NewPeerDeviceStore: %v", err)
	}
	return store
}

// TestAPeerDeviceRecordSurvivesARestart pins that what this device saw of an
// account is still there for a later run, which is the whole point of keeping
// it in protected storage: a device that forgot it would silently build a
// fresh baseline over a change it already knew about.
func TestAPeerDeviceRecordSurvivesARestart(t *testing.T) {
	storage := newMemStore()
	first := newPeerStore(t, storage, "alice", "alice-1")

	want := map[string]string{"bob-1": "aa", "bob-2": "bb"}
	if err := first.SavePeerDevices(context.Background(), "bob", want); err != nil {
		t.Fatalf("SavePeerDevices: %v", err)
	}

	// A later run builds a new store over the same protected storage.
	second := newPeerStore(t, storage, "alice", "alice-1")
	got, known, err := second.LoadPeerDevices(context.Background(), "bob")
	if err != nil {
		t.Fatalf("LoadPeerDevices: %v", err)
	}
	if !known {
		t.Fatal("a recorded account must still be known after a restart")
	}
	if len(got) != len(want) {
		t.Fatalf("devices = %+v, want %+v", got, want)
	}
	for deviceID, identityKey := range want {
		if got[deviceID] != identityKey {
			t.Fatalf("device %q = %q, want %q", deviceID, got[deviceID], identityKey)
		}
	}
}

// TestAnAccountThatWasNeverObservedHasNoRecord pins the only outcome that
// means "this device never looked at the account".
func TestAnAccountThatWasNeverObservedHasNoRecord(t *testing.T) {
	store := newPeerStore(t, newMemStore(), "alice", "alice-1")

	devices, known, err := store.LoadPeerDevices(context.Background(), "bob")
	if err != nil {
		t.Fatalf("LoadPeerDevices: %v", err)
	}
	if known {
		t.Fatal("an account that was never observed has no record")
	}
	if devices != nil {
		t.Fatalf("an account without a record returns no devices, got %+v", devices)
	}
}

// TestAnEmptyDeviceSetIsRecorded pins that an account which publishes no
// device at all is still recorded. Dropping the record instead would make the
// next observation a fresh baseline, so the removal of every device would
// never be reported.
func TestAnEmptyDeviceSetIsRecorded(t *testing.T) {
	store := newPeerStore(t, newMemStore(), "alice", "alice-1")

	if err := store.SavePeerDevices(context.Background(), "bob", map[string]string{}); err != nil {
		t.Fatalf("SavePeerDevices: %v", err)
	}
	devices, known, err := store.LoadPeerDevices(context.Background(), "bob")
	if err != nil {
		t.Fatalf("LoadPeerDevices: %v", err)
	}
	if !known {
		t.Fatal("an account that publishes no device is still recorded")
	}
	if len(devices) != 0 {
		t.Fatalf("devices = %+v, want none", devices)
	}
}

// TestARecordOfAnotherAccountOrDeviceIsNotVisible pins that the records of
// two accounts on one installation, of two devices of one account and of two
// peers of one device never read each other.
func TestARecordOfAnotherAccountOrDeviceIsNotVisible(t *testing.T) {
	storage := newMemStore()
	alice := newPeerStore(t, storage, "alice", "alice-1")
	aliceOtherDevice := newPeerStore(t, storage, "alice", "alice-2")
	carol := newPeerStore(t, storage, "carol", "carol-1")

	if err := alice.SavePeerDevices(context.Background(), "bob", map[string]string{"bob-1": "aa"}); err != nil {
		t.Fatalf("SavePeerDevices: %v", err)
	}

	for name, store := range map[string]*identity.PeerDeviceStore{
		"another device of the account": aliceOtherDevice,
		"another account":               carol,
	} {
		_, known, err := store.LoadPeerDevices(context.Background(), "bob")
		if err != nil {
			t.Fatalf("%s: LoadPeerDevices: %v", name, err)
		}
		if known {
			t.Fatalf("%s must not see the record of another store", name)
		}
	}

	// The peer of one device is not the peer of another: recording dave must
	// leave the record of bob exactly as it was instead of replacing it or
	// merging into it.
	if err := alice.SavePeerDevices(context.Background(), "dave", map[string]string{"dave-1": "cc"}); err != nil {
		t.Fatalf("SavePeerDevices: %v", err)
	}
	devices, known, err := alice.LoadPeerDevices(context.Background(), "bob")
	if err != nil || !known {
		t.Fatalf("the record of bob must be untouched, known=%v err=%v", known, err)
	}
	if len(devices) != 1 || devices["bob-1"] != "aa" {
		t.Fatalf("the record of bob must still be its own, got %+v", devices)
	}
	if storage.keyCount() != 2 {
		t.Fatalf("every peer must have a record of its own, got %d keys", storage.keyCount())
	}
}

// TestTheKeyOfARecordCarriesNoIdentifier pins that the key a record is stored
// under is derived and carries none of the three identifiers it is derived
// from: whoever can read the keys of a protected store learns nothing about
// which accounts are recorded in it.
func TestTheKeyOfARecordCarriesNoIdentifier(t *testing.T) {
	storage := newMemStore()
	store := newPeerStore(t, storage, "alice", "alice-1")

	if err := store.SavePeerDevices(context.Background(), "bob", map[string]string{"bob-1": "aa"}); err != nil {
		t.Fatalf("SavePeerDevices: %v", err)
	}
	if err := store.SavePeerDevices(context.Background(), "dave", map[string]string{"dave-1": "cc"}); err != nil {
		t.Fatalf("SavePeerDevices: %v", err)
	}

	const prefix = "e2ee.peer.devices.v1."
	keys := storage.keys()
	if len(keys) != 2 {
		t.Fatalf("every peer must have a key of its own, got %v", keys)
	}
	for _, key := range keys {
		if !strings.HasPrefix(key, prefix) {
			t.Fatalf("key %q must start with %q", key, prefix)
		}
		digest := strings.TrimPrefix(key, prefix)
		if len(digest) != 64 {
			t.Fatalf("key %q must carry a 64 character digest, got %d characters", key, len(digest))
		}
		for _, r := range digest {
			if !strings.ContainsRune("0123456789abcdef", r) {
				t.Fatalf("key %q must carry lowercase hexadecimal only", key)
			}
		}
		for _, identifier := range []string{"alice", "alice-1", "bob", "dave"} {
			if strings.Contains(key, identifier) {
				t.Fatalf("key %q must carry no identifier, found %q", key, identifier)
			}
		}
	}
	if keys[0] == keys[1] {
		t.Fatal("two peers must never share a key")
	}
}

// TestADamagedRecordIsNeverReportedAsMissing pins that a record which exists
// and cannot be trusted is an error and never "no record": reporting it as
// missing would let a device build a fresh baseline over a change it already
// knew about, which is exactly the change this record exists to remember.
func TestADamagedRecordIsNeverReportedAsMissing(t *testing.T) {
	cases := map[string]string{
		"an empty value":         ``,
		"not json":               `not json`,
		"another format":         `{"formatVersion":2,"devices":{}}`,
		"an unknown field":       `{"formatVersion":1,"devices":{},"extra":1}`,
		"trailing bytes":         `{"formatVersion":1,"devices":{}} trailing`,
		"no device set":          `{"formatVersion":1}`,
		"a null device set":      `{"formatVersion":1,"devices":null}`,
		"a device without a id":  `{"formatVersion":1,"devices":{"":"aa"}}`,
		"a device without a key": `{"formatVersion":1,"devices":{"bob-1":""}}`,
	}
	for name, raw := range cases {
		t.Run(name, func(t *testing.T) {
			storage := newMemStore()
			store := newPeerStore(t, storage, "alice", "alice-1")
			if err := store.SavePeerDevices(context.Background(), "bob", map[string]string{"bob-1": "aa"}); err != nil {
				t.Fatalf("SavePeerDevices: %v", err)
			}
			key := storage.keys()[0]
			storage.setRaw(key, []byte(raw))

			devices, known, err := store.LoadPeerDevices(context.Background(), "bob")
			if err == nil {
				t.Fatalf("a damaged record must be reported as an error, got known=%v devices=%+v", known, devices)
			}
			if known {
				t.Fatal("a damaged record must never be reported as a record")
			}
			if !errors.Is(err, identity.ErrStorageCorrupted) {
				t.Fatalf("error = %v, want ErrStorageCorrupted", err)
			}
		})
	}
}

// TestARecordLargerThanTheBoundIsRefused pins that a record this build would
// later refuse to read is never written, so a device cannot end up holding a
// record it can no longer account for.
func TestARecordLargerThanTheBoundIsRefused(t *testing.T) {
	storage := newMemStore()
	store := newPeerStore(t, storage, "alice", "alice-1")

	devices := make(map[string]string, 40000)
	for i := 0; i < 40000; i++ {
		devices[strings.Repeat("d", 6)+string(rune('a'+i%26))+string(rune('a'+(i/26)%26))+string(rune('a'+(i/676)%26))+string(rune('a'+(i/17576)%26))] = strings.Repeat("k", 32)
	}
	err := store.SavePeerDevices(context.Background(), "bob", devices)
	if err == nil {
		t.Fatal("a record larger than the bound must be refused")
	}
	if !errors.Is(err, identity.ErrInvalidRecord) {
		t.Fatalf("error = %v, want ErrInvalidRecord", err)
	}
	if storage.keyCount() != 0 {
		t.Fatalf("a refused record must not be written, got %d keys", storage.keyCount())
	}
}

// TestAStorageFailureIsReported pins that a protected store that cannot be
// written is an error and never a silent success.
func TestAStorageFailureIsReported(t *testing.T) {
	storage := newMemStore()
	storage.failPut = true
	store := newPeerStore(t, storage, "alice", "alice-1")

	err := store.SavePeerDevices(context.Background(), "bob", map[string]string{"bob-1": "aa"})
	if err == nil {
		t.Fatal("a write that fails must be reported")
	}
	if !errors.Is(err, identity.ErrStorageFailure) {
		t.Fatalf("error = %v, want ErrStorageFailure", err)
	}
}

// TestAnIncompleteRecordIsRefused pins that neither an empty peer account nor
// a device without an identity key is ever stored.
func TestAnIncompleteRecordIsRefused(t *testing.T) {
	store := newPeerStore(t, newMemStore(), "alice", "alice-1")

	if err := store.SavePeerDevices(context.Background(), "", map[string]string{"bob-1": "aa"}); err == nil {
		t.Fatal("an empty peer account must be refused")
	}
	if err := store.SavePeerDevices(context.Background(), "bob", map[string]string{"": "aa"}); err == nil {
		t.Fatal("a device without an identifier must be refused")
	}
	if err := store.SavePeerDevices(context.Background(), "bob", map[string]string{"bob-1": ""}); err == nil {
		t.Fatal("a device without an identity key must be refused")
	}
	if _, _, err := store.LoadPeerDevices(context.Background(), ""); err == nil {
		t.Fatal("an empty peer account must be refused on a read too")
	}
}

// TestAnUnscopedStoreIsRefused pins that a store without a protected store,
// without an account or without a device is refused instead of writing an
// unscoped or unprotected record.
func TestAnUnscopedStoreIsRefused(t *testing.T) {
	if _, err := identity.NewPeerDeviceStore(nil, "alice", "alice-1"); err == nil {
		t.Fatal("a store without protected storage must be refused")
	}
	if _, err := identity.NewPeerDeviceStore(newMemStore(), "", "alice-1"); err == nil {
		t.Fatal("a store without an account must be refused")
	}
	if _, err := identity.NewPeerDeviceStore(newMemStore(), "alice", ""); err == nil {
		t.Fatal("a store without a device must be refused")
	}
}
