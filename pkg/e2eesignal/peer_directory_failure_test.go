package e2eesignal

import (
	"context"
	"errors"
	"testing"

	pbdevice "github.com/openimsdk/protocol/device"
)

// TestAFailingStoreLoadIsReportedAndRecordsNothing pins that a store which
// cannot be read is a failure and not an empty record: a device must never
// conclude from a failed read that it never saw the account, because that
// would turn every device of the peer into a new one.
func TestAFailingStoreLoadIsReportedAndRecordsNothing(t *testing.T) {
	store := newMemoryPeerDeviceStore()
	engine := newPeerEngine(t, bobDirectory(
		entry("bob", "bob-1", []byte("identity-bob-1"), testNowMs+60_000),
	), store)

	store.loadErr = errors.New("the store is unavailable")
	change, err := engine.ObservePeerDirectory(context.Background(), "bob")
	if err == nil {
		t.Fatal("a store that cannot be read must be reported as an error")
	}
	if change != nil {
		t.Fatalf("a failed observation reports nothing, got %+v", change)
	}
	if store.saves != 0 {
		t.Fatalf("a failed load must not record anything, got %d writes", store.saves)
	}
}

// TestAFailingStoreSaveIsReportedAndReturnsNoChange pins that a view which
// could not be recorded reports no change at all: a caller must not act on a
// comparison whose result was never written down, because the next
// observation would report the same change again anyway.
func TestAFailingStoreSaveIsReportedAndReturnsNoChange(t *testing.T) {
	store := newMemoryPeerDeviceStore()
	engine := newPeerEngine(t, bobDirectory(
		entry("bob", "bob-1", []byte("identity-bob-1"), testNowMs+60_000),
	), store)

	store.saveErr = errors.New("the store is unavailable")
	change, err := engine.ObservePeerDirectory(context.Background(), "bob")
	if err == nil {
		t.Fatal("a view that cannot be recorded must be reported as an error")
	}
	if change != nil {
		t.Fatalf("an observation that recorded nothing reports no change, got %+v", change)
	}
}

// TestAnEntryWithoutADeviceIsRefused pins that an entry which names no device
// is refused instead of being recorded under an empty identifier, where it
// would later be compared against itself.
func TestAnEntryWithoutADeviceIsRefused(t *testing.T) {
	store := newMemoryPeerDeviceStore()
	engine := newPeerEngine(t, bobDirectory(
		entry("bob", "", []byte("identity-bob-1"), testNowMs+60_000),
	), store)

	if _, err := engine.ObservePeerDirectory(context.Background(), "bob"); err == nil {
		t.Fatal("an entry without a device must be refused")
	}
	if store.saves != 0 {
		t.Fatalf("a refused read must not record anything, got %d writes", store.saves)
	}
}

// TestAnEntryWithoutAnIdentityKeyIsRefused pins that an entry which publishes
// no identity key is refused rather than recorded under an empty fingerprint.
//
// An empty fingerprint would make the next real identity of that device look
// like a substitution, so a directory that answers with no identity would
// manufacture exactly the warning this package exists to report.
func TestAnEntryWithoutAnIdentityKeyIsRefused(t *testing.T) {
	store := newMemoryPeerDeviceStore()
	engine := newPeerEngine(t, bobDirectory(
		entry("bob", "bob-1", nil, testNowMs+60_000),
	), store)

	if _, err := engine.ObservePeerDirectory(context.Background(), "bob"); err == nil {
		t.Fatal("an entry without an identity key must be refused")
	}
	if store.saves != 0 {
		t.Fatalf("a refused read must not record anything, got %d writes", store.saves)
	}
}

// TestABaselineReportsNoDeviceAsAddedRemovedOrRotated pins that a baseline
// carries no comparison at all. Changed reports false for a baseline by
// construction, so without this the three slices could be filled in and the
// baseline would still look correct.
func TestABaselineReportsNoDeviceAsAddedRemovedOrRotated(t *testing.T) {
	store := newMemoryPeerDeviceStore()
	engine := newPeerEngine(t, bobDirectory(
		entry("bob", "bob-1", []byte("identity-bob-1"), testNowMs+60_000),
		entry("bob", "bob-2", []byte("identity-bob-2"), testNowMs+60_000),
	), store)

	change, err := engine.ObservePeerDirectory(context.Background(), "bob")
	if err != nil {
		t.Fatalf("ObservePeerDirectory: %v", err)
	}
	if !change.Baseline {
		t.Fatal("the first look at an account must be a baseline")
	}
	if len(change.Added) != 0 || len(change.Removed) != 0 || len(change.Rotated) != 0 {
		t.Fatalf("a baseline compares nothing, got %+v", change)
	}
}

// TestARefusedPeerAccountRecordsNothing pins that an observation which never
// started leaves no trace in the store.
func TestARefusedPeerAccountRecordsNothing(t *testing.T) {
	store := newMemoryPeerDeviceStore()
	engine := newPeerEngine(t, bobDirectory(), store)

	if _, err := engine.ObservePeerDirectory(context.Background(), ""); err == nil {
		t.Fatal("an empty peer account must be refused")
	}
	if store.saves != 0 {
		t.Fatalf("a refused observation must not record anything, got %d writes", store.saves)
	}
}

// TestAnEntryOfAnotherKindIsStillRefusedAfterAValidBaseline pins that the
// refusals keep working once a record exists: a later directory that
// contradicts itself must not overwrite the record of the last complete view.
func TestAnEntryOfAnotherKindIsStillRefusedAfterAValidBaseline(t *testing.T) {
	store := newMemoryPeerDeviceStore()
	dir := bobDirectory(entry("bob", "bob-1", []byte("identity-bob-1"), testNowMs+60_000))
	engine := newPeerEngine(t, dir, store)
	if _, err := engine.ObservePeerDirectory(context.Background(), "bob"); err != nil {
		t.Fatalf("baseline: %v", err)
	}
	writes := store.saves

	for name, bad := range map[string]*pbdevice.PublicKeyDirectoryEntry{
		"without a device":    entry("bob", "", []byte("identity-bob-1"), testNowMs+60_000),
		"without an identity": entry("bob", "bob-1", nil, testNowMs+60_000),
		"of another account":  entry("carol", "carol-1", []byte("identity-carol-1"), testNowMs+60_000),
	} {
		t.Run(name, func(t *testing.T) {
			dir.entries["bob"] = []*pbdevice.PublicKeyDirectoryEntry{bad}
			if _, err := engine.ObservePeerDirectory(context.Background(), "bob"); err == nil {
				t.Fatalf("an entry %s must be refused", name)
			}
			if store.saves != writes {
				t.Fatalf("a refused read must not record anything, writes %d then %d", writes, store.saves)
			}
			if got := store.recorded("bob"); len(got) != 1 || got["bob-1"] == "" {
				t.Fatalf("the record of the last complete view must survive, got %+v", got)
			}
		})
	}
}
