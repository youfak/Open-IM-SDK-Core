package crypto

import (
	"context"
	"errors"
	"sync"
	"testing"
)

// preKeyTestDevice records every pre-key identifier it was asked to generate
// a bundle for. It performs no cryptography.
type preKeyTestDevice struct {
	mu          sync.Mutex
	ids         []uint32
	generateErr error
}

func (d *preKeyTestDevice) IdentityPublicKey() ([]byte, error) { return []byte("identity"), nil }

func (d *preKeyTestDevice) PreKeyBundleGenerate(nowMs int64, preKeyID, signedPreKeyID, kyberPreKeyID uint32) ([]byte, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.generateErr != nil {
		return nil, d.generateErr
	}
	d.ids = append(d.ids, preKeyID)
	return []byte("bundle"), nil
}

func (d *preKeyTestDevice) issued() []uint32 {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]uint32(nil), d.ids...)
}

func (d *preKeyTestDevice) HasSession(string, uint32) (bool, error) { return false, nil }

func (d *preKeyTestDevice) InitiateSession(string, uint32, []byte, int64) error { return nil }

func (d *preKeyTestDevice) Seal(string, uint32, []byte, int64) ([]byte, SignalMessageKind, error) {
	return nil, SignalMessageKindWhisper, nil
}

func (d *preKeyTestDevice) Open(string, uint32, SignalMessageKind, []byte) ([]byte, error) {
	return nil, nil
}

func (d *preKeyTestDevice) Close() error { return nil }

func (d *preKeyTestDevice) ExportState() ([]byte, error) { return []byte("state"), nil }

// preKeyTestStore keeps the protocol state and the pre-key identifier counter
// of one device.
type preKeyTestStore struct {
	mu              sync.Mutex
	state           map[string][]byte
	counter         map[string]uint32
	counterSaveErr  error
	counterLoadErr  error
	counterSaves    int
	counterSavedIDs []uint32
}

func newPreKeyTestStore() *preKeyTestStore {
	return &preKeyTestStore{state: map[string][]byte{}, counter: map[string]uint32{}}
}

func (s *preKeyTestStore) key(account string, deviceID uint32) string {
	return account + "/" + string(rune(deviceID))
}

func (s *preKeyTestStore) LoadSignalState(ctx context.Context, account string, deviceID uint32) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	state, ok := s.state[s.key(account, deviceID)]
	if !ok {
		return nil, ErrSignalStateNotFound
	}
	return append([]byte(nil), state...), nil
}

func (s *preKeyTestStore) SaveSignalState(ctx context.Context, account string, deviceID uint32, state []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.state[s.key(account, deviceID)] = append([]byte(nil), state...)
	return nil
}

func (s *preKeyTestStore) DeleteSignalState(ctx context.Context, account string, deviceID uint32) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.state, s.key(account, deviceID))
	return nil
}

func (s *preKeyTestStore) LoadPreKeyCounter(ctx context.Context, account string, deviceID uint32) (uint32, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.counterLoadErr != nil {
		return 0, s.counterLoadErr
	}
	last, ok := s.counter[s.key(account, deviceID)]
	if !ok {
		return 0, ErrSignalStateNotFound
	}
	return last, nil
}

func (s *preKeyTestStore) SavePreKeyCounter(ctx context.Context, account string, deviceID uint32, last uint32) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.counterSaveErr != nil {
		return s.counterSaveErr
	}
	s.counterSaves++
	s.counterSavedIDs = append(s.counterSavedIDs, last)
	s.counter[s.key(account, deviceID)] = last
	return nil
}

// stateOnlyStore keeps the protocol state and nothing else, so it is a store
// that cannot tell which pre-key identifiers a device already issued.
type stateOnlyStore struct {
	inner *preKeyTestStore
}

func (s *stateOnlyStore) LoadSignalState(ctx context.Context, account string, deviceID uint32) ([]byte, error) {
	return s.inner.LoadSignalState(ctx, account, deviceID)
}

func (s *stateOnlyStore) SaveSignalState(ctx context.Context, account string, deviceID uint32, state []byte) error {
	return s.inner.SaveSignalState(ctx, account, deviceID, state)
}

func (s *stateOnlyStore) DeleteSignalState(ctx context.Context, account string, deviceID uint32) error {
	return s.inner.DeleteSignalState(ctx, account, deviceID)
}

func newPreKeyTestProvider(t *testing.T, device *preKeyTestDevice, store SignalStateStore) ProviderV2 {
	t.Helper()
	p, err := newSignalProviderV2WithStore(testProviderAddress(), device, store)
	if err != nil {
		t.Fatalf("newSignalProviderV2WithStore: %v", err)
	}
	return p
}

// A pre-key identifier a device already issued must never be issued again:
// a second record under that identifier replaces the private half of the
// bundle a peer already fetched.
func TestAPreKeyIdentifierIsNeverIssuedTwiceAcrossRestarts(t *testing.T) {
	store := newPreKeyTestStore()

	firstDevice := &preKeyTestDevice{}
	first := newPreKeyTestProvider(t, firstDevice, store)
	for i := 0; i < 3; i++ {
		if _, _, err := first.PreKeyBundle(1); err != nil {
			t.Fatalf("first run PreKeyBundle: %v", err)
		}
	}
	if err := first.Close(); err != nil {
		t.Fatalf("first Close: %v", err)
	}

	secondDevice := &preKeyTestDevice{}
	second := newPreKeyTestProvider(t, secondDevice, store)
	for i := 0; i < 3; i++ {
		if _, _, err := second.PreKeyBundle(1); err != nil {
			t.Fatalf("second run PreKeyBundle: %v", err)
		}
	}

	issued := map[uint32]bool{}
	for _, id := range firstDevice.issued() {
		issued[id] = true
	}
	for _, id := range secondDevice.issued() {
		if issued[id] {
			t.Fatalf("pre-key identifier %d was issued twice: a peer that fetched the first bundle could no longer be answered", id)
		}
	}
}

// A device whose store cannot tell which identifiers it already issued must
// not publish a bundle at all.
func TestAPreKeyBundleIsRefusedWhenTheStoreKeepsNoIdentifierCounter(t *testing.T) {
	device := &preKeyTestDevice{}
	p := newPreKeyTestProvider(t, device, &stateOnlyStore{inner: newPreKeyTestStore()})

	if _, _, err := p.PreKeyBundle(1); err == nil {
		t.Fatal("a store that keeps no pre-key identifier counter must not let a device publish a bundle")
	}
	if ids := device.issued(); len(ids) != 0 {
		t.Fatalf("a refused bundle must not generate key material, got identifiers %v", ids)
	}
}

// An identifier that could not be reserved is never used, and an identifier
// whose generation failed is never handed out again.
func TestAPreKeyIdentifierIsReservedBeforeItsBundleExists(t *testing.T) {
	store := newPreKeyTestStore()
	store.counterSaveErr = errors.New("the protected storage is full")
	device := &preKeyTestDevice{}
	p := newPreKeyTestProvider(t, device, store)

	if _, _, err := p.PreKeyBundle(1); err == nil {
		t.Fatal("a bundle whose identifier could not be reserved must be refused")
	}
	if ids := device.issued(); len(ids) != 0 {
		t.Fatalf("no key material may exist for an identifier that was not reserved, got %v", ids)
	}

	store.counterSaveErr = nil
	device.generateErr = errors.New("the crypto core refused")
	if _, _, err := p.PreKeyBundle(1); err == nil {
		t.Fatal("a bundle the crypto core refused must fail")
	}
	failed := store.counterSavedIDs[len(store.counterSavedIDs)-1]

	device.generateErr = nil
	if _, _, err := p.PreKeyBundle(1); err != nil {
		t.Fatalf("PreKeyBundle after the failure: %v", err)
	}
	ids := device.issued()
	if len(ids) != 1 {
		t.Fatalf("issued identifiers = %v, want exactly the one of the successful bundle", ids)
	}
	if ids[0] == failed {
		t.Fatalf("identifier %d was handed out again after its generation failed", failed)
	}
}
