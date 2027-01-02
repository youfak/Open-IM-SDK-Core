package e2eesignal

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/openimsdk/openim-sdk-core/v3/pkg/crypto"
	pbdevice "github.com/openimsdk/protocol/device"
)

// memoryPeerDeviceStore keeps what this device last saw an account publish.
type memoryPeerDeviceStore struct {
	mu      sync.Mutex
	devices map[string]map[string]string
	loadErr error
	saveErr error
	saves   int
}

func newMemoryPeerDeviceStore() *memoryPeerDeviceStore {
	return &memoryPeerDeviceStore{devices: map[string]map[string]string{}}
}

func (s *memoryPeerDeviceStore) LoadPeerDevices(_ context.Context, userID string) (map[string]string, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.loadErr != nil {
		return nil, false, s.loadErr
	}
	devices, ok := s.devices[userID]
	if !ok {
		return nil, false, nil
	}
	out := make(map[string]string, len(devices))
	for k, v := range devices {
		out[k] = v
	}
	return out, true, nil
}

func (s *memoryPeerDeviceStore) SavePeerDevices(_ context.Context, userID string, devices map[string]string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.saveErr != nil {
		return s.saveErr
	}
	s.saves++
	out := make(map[string]string, len(devices))
	for k, v := range devices {
		out[k] = v
	}
	s.devices[userID] = out
	return nil
}

func (s *memoryPeerDeviceStore) recorded(userID string) map[string]string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.devices[userID]
}

// newPeerEngine builds an engine that remembers what it saw of a peer.
func newPeerEngine(t *testing.T, dir *fakeDirectory, store PeerDeviceStore) *Engine {
	t.Helper()
	engine, err := NewEngine(newFakeProvider(), dir, Config{
		Local:       crypto.LocalContext{UserID: "alice", DeviceID: "alice-1"},
		CipherSuite: testSuite,
		Now:         func() time.Time { return time.UnixMilli(testNowMs) },
		PeerDevices: store,
	})
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	return engine
}

func bobDirectory(entries ...*pbdevice.PublicKeyDirectoryEntry) *fakeDirectory {
	return &fakeDirectory{entries: map[string][]*pbdevice.PublicKeyDirectoryEntry{"bob": entries}}
}

// TestTheFirstLookAtAPeerIsABaselineAndNotAChange pins that a device which
// never looked at an account before records what it sees and reports nothing:
// every device would otherwise warn about every peer the first time it wrote
// to it.
func TestTheFirstLookAtAPeerIsABaselineAndNotAChange(t *testing.T) {
	store := newMemoryPeerDeviceStore()
	engine := newPeerEngine(t, bobDirectory(
		entry("bob", "bob-1", []byte("identity-bob-1"), testNowMs+60_000),
	), store)

	change, err := engine.ObservePeerDirectory(context.Background(), "bob")
	if err != nil {
		t.Fatalf("ObservePeerDirectory: %v", err)
	}
	if !change.Baseline {
		t.Fatal("the first look at an account must be reported as a baseline")
	}
	if change.Changed() {
		t.Fatalf("a baseline must report no change, got %+v", change)
	}
	if got := store.recorded("bob"); len(got) != 1 || got["bob-1"] == "" {
		t.Fatalf("the baseline must be recorded, got %+v", got)
	}
}

// TestAnUnchangedPeerDirectoryReportsNoChangeAndWritesNothing pins that a
// directory that still publishes the same devices reports nothing and costs no
// write.
func TestAnUnchangedPeerDirectoryReportsNoChangeAndWritesNothing(t *testing.T) {
	store := newMemoryPeerDeviceStore()
	dir := bobDirectory(entry("bob", "bob-1", []byte("identity-bob-1"), testNowMs+60_000))
	engine := newPeerEngine(t, dir, store)

	if _, err := engine.ObservePeerDirectory(context.Background(), "bob"); err != nil {
		t.Fatalf("baseline: %v", err)
	}
	writes := store.saves

	change, err := engine.ObservePeerDirectory(context.Background(), "bob")
	if err != nil {
		t.Fatalf("ObservePeerDirectory: %v", err)
	}
	if change.Baseline || change.Changed() {
		t.Fatalf("an unchanged directory must report nothing, got %+v", change)
	}
	if store.saves != writes {
		t.Fatalf("an unchanged directory must not be written again, writes %d then %d", writes, store.saves)
	}
}

// TestANewDeviceOfThePeerIsReported pins that a device the account started to
// publish is reported, so the application can warn about it.
func TestANewDeviceOfThePeerIsReported(t *testing.T) {
	store := newMemoryPeerDeviceStore()
	dir := bobDirectory(entry("bob", "bob-1", []byte("identity-bob-1"), testNowMs+60_000))
	engine := newPeerEngine(t, dir, store)
	if _, err := engine.ObservePeerDirectory(context.Background(), "bob"); err != nil {
		t.Fatalf("baseline: %v", err)
	}

	dir.entries["bob"] = []*pbdevice.PublicKeyDirectoryEntry{
		entry("bob", "bob-1", []byte("identity-bob-1"), testNowMs+60_000),
		entry("bob", "bob-2", []byte("identity-bob-2"), testNowMs+60_000),
	}
	change, err := engine.ObservePeerDirectory(context.Background(), "bob")
	if err != nil {
		t.Fatalf("ObservePeerDirectory: %v", err)
	}
	if !change.Changed() {
		t.Fatal("a new device must be reported as a change")
	}
	if len(change.Added) != 1 || change.Added[0] != "bob-2" {
		t.Fatalf("added = %v, want [bob-2]", change.Added)
	}
	if len(change.Removed) != 0 || len(change.Rotated) != 0 {
		t.Fatalf("nothing else changed, got %+v", change)
	}
}

// TestADeviceThatIsNoLongerPublishedIsReported pins that a device which left
// the directory is reported as removed.
//
// It is deliberately only a report: a device that disappears from a directory
// is not an authoritative revocation, so nothing here removes a device, drops
// a session or stops a delivery. The caller has to read the revocation
// evidence itself.
func TestADeviceThatIsNoLongerPublishedIsReported(t *testing.T) {
	store := newMemoryPeerDeviceStore()
	dir := bobDirectory(
		entry("bob", "bob-1", []byte("identity-bob-1"), testNowMs+60_000),
		entry("bob", "bob-2", []byte("identity-bob-2"), testNowMs+60_000),
	)
	engine := newPeerEngine(t, dir, store)
	if _, err := engine.ObservePeerDirectory(context.Background(), "bob"); err != nil {
		t.Fatalf("baseline: %v", err)
	}

	dir.entries["bob"] = []*pbdevice.PublicKeyDirectoryEntry{
		entry("bob", "bob-1", []byte("identity-bob-1"), testNowMs+60_000),
	}
	change, err := engine.ObservePeerDirectory(context.Background(), "bob")
	if err != nil {
		t.Fatalf("ObservePeerDirectory: %v", err)
	}
	if len(change.Removed) != 1 || change.Removed[0] != "bob-2" {
		t.Fatalf("removed = %v, want [bob-2]", change.Removed)
	}
	if len(change.Added) != 0 {
		t.Fatalf("nothing was added, got %v", change.Added)
	}
}

// TestADeviceThatChangedItsIdentityKeyIsReported pins that a device which
// kept its identifier but publishes another identity key is reported. A
// directory that substitutes the identity of a device is the case this
// warning exists for, and it is invisible to a comparison of identifiers
// alone.
func TestADeviceThatChangedItsIdentityKeyIsReported(t *testing.T) {
	store := newMemoryPeerDeviceStore()
	dir := bobDirectory(entry("bob", "bob-1", []byte("identity-bob-1"), testNowMs+60_000))
	engine := newPeerEngine(t, dir, store)
	if _, err := engine.ObservePeerDirectory(context.Background(), "bob"); err != nil {
		t.Fatalf("baseline: %v", err)
	}

	dir.entries["bob"] = []*pbdevice.PublicKeyDirectoryEntry{
		entry("bob", "bob-1", []byte("substituted-identity"), testNowMs+60_000),
	}
	change, err := engine.ObservePeerDirectory(context.Background(), "bob")
	if err != nil {
		t.Fatalf("ObservePeerDirectory: %v", err)
	}
	if len(change.Rotated) != 1 || change.Rotated[0] != "bob-1" {
		t.Fatalf("rotated = %v, want [bob-1]", change.Rotated)
	}
	if len(change.Added) != 0 || len(change.Removed) != 0 {
		t.Fatalf("the identifier did not change, got %+v", change)
	}
}

// TestAnUnreadableDirectoryChangesNothing pins that a directory which cannot
// be read is a failure and not a change: a device must never conclude from a
// failed read that every device of a peer is gone.
func TestAnUnreadableDirectoryChangesNothing(t *testing.T) {
	store := newMemoryPeerDeviceStore()
	dir := bobDirectory(entry("bob", "bob-1", []byte("identity-bob-1"), testNowMs+60_000))
	engine := newPeerEngine(t, dir, store)
	if _, err := engine.ObservePeerDirectory(context.Background(), "bob"); err != nil {
		t.Fatalf("baseline: %v", err)
	}
	writes := store.saves

	dir.dirErr = errors.New("directory unavailable")
	if _, err := engine.ObservePeerDirectory(context.Background(), "bob"); err == nil {
		t.Fatal("an unreadable directory must be reported as an error")
	}
	if store.saves != writes {
		t.Fatalf("a failed read must not record anything, writes %d then %d", writes, store.saves)
	}
	if got := store.recorded("bob"); len(got) != 1 {
		t.Fatalf("the record of the last good read must survive, got %+v", got)
	}
}

// TestADirectoryThatPublishesTwoIdentitiesForOneDeviceIsRefused pins that a
// directory which contradicts itself is refused instead of being recorded: one
// of the two identities would otherwise be chosen silently.
func TestADirectoryThatPublishesTwoIdentitiesForOneDeviceIsRefused(t *testing.T) {
	store := newMemoryPeerDeviceStore()
	dir := bobDirectory(entry("bob", "bob-1", []byte("identity-bob-1"), testNowMs+60_000))
	engine := newPeerEngine(t, dir, store)
	if _, err := engine.ObservePeerDirectory(context.Background(), "bob"); err != nil {
		t.Fatalf("baseline: %v", err)
	}
	writes := store.saves

	dir.entries["bob"] = []*pbdevice.PublicKeyDirectoryEntry{
		entry("bob", "bob-1", []byte("identity-bob-1"), testNowMs+60_000),
		entry("bob", "bob-1", []byte("another-identity"), testNowMs+60_000),
	}
	if _, err := engine.ObservePeerDirectory(context.Background(), "bob"); err == nil {
		t.Fatal("a directory that publishes two identities for one device must be refused")
	}
	if store.saves != writes {
		t.Fatalf("a refused read must not record anything, writes %d then %d", writes, store.saves)
	}
}

// TestADirectoryThatAnswersForAnotherAccountIsRefused pins that an entry of
// another account is never recorded as a device of the peer.
func TestADirectoryThatAnswersForAnotherAccountIsRefused(t *testing.T) {
	store := newMemoryPeerDeviceStore()
	dir := bobDirectory(entry("carol", "carol-1", []byte("identity-carol-1"), testNowMs+60_000))
	engine := newPeerEngine(t, dir, store)

	if _, err := engine.ObservePeerDirectory(context.Background(), "bob"); err == nil {
		t.Fatal("an entry of another account must be refused")
	}
	if store.saves != 0 {
		t.Fatalf("a refused read must not record anything, got %d writes", store.saves)
	}
}

// TestWithoutAStoreTheObservationIsRefused pins that an engine which was
// given no place to remember what it saw refuses the observation instead of
// reporting every peer as new on every call.
func TestWithoutAStoreTheObservationIsRefused(t *testing.T) {
	engine := newTestEngine(t, newFakeProvider(), bobDirectory(
		entry("bob", "bob-1", []byte("identity-bob-1"), testNowMs+60_000),
	))

	if _, err := engine.ObservePeerDirectory(context.Background(), "bob"); err == nil {
		t.Fatal("an engine without a peer device store must refuse the observation")
	}
}

// TestAnEmptyPeerAccountIsRefused pins that the account to observe is
// required.
func TestAnEmptyPeerAccountIsRefused(t *testing.T) {
	engine := newPeerEngine(t, bobDirectory(), newMemoryPeerDeviceStore())

	if _, err := engine.ObservePeerDirectory(context.Background(), ""); err == nil {
		t.Fatal("an empty peer account must be refused")
	}
}
