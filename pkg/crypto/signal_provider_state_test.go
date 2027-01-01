package crypto

import (
	"context"
	"errors"
	"sync"
	"testing"
)

// fakeStatefulSignalDevice is a SignalDevice whose protocol state can be
// exported. It performs no cryptography; it exists so the persistence rules of
// the provider can be asserted without a native crypto core.
type fakeStatefulSignalDevice struct {
	identity  []byte
	state     []byte
	exportErr error

	bundles    int
	sealed     int
	opened     int
	closed     bool
	initiated  int
	hasSession bool
}

func (d *fakeStatefulSignalDevice) IdentityPublicKey() ([]byte, error) {
	return append([]byte(nil), d.identity...), nil
}

func (d *fakeStatefulSignalDevice) PreKeyBundleGenerate(nowMs int64, preKeyID, signedPreKeyID, kyberPreKeyID uint32) ([]byte, error) {
	d.bundles++
	d.state = append(d.state, byte(d.bundles))
	return []byte{0x01, byte(d.bundles)}, nil
}

func (d *fakeStatefulSignalDevice) HasSession(remoteAccount string, remoteDeviceID uint32) (bool, error) {
	return d.hasSession, nil
}

func (d *fakeStatefulSignalDevice) InitiateSession(remoteAccount string, remoteDeviceID uint32, bundle []byte, nowMs int64) error {
	d.initiated++
	d.state = append(d.state, byte(0xA0))
	return nil
}

func (d *fakeStatefulSignalDevice) Seal(remoteAccount string, remoteDeviceID uint32, plaintext []byte, nowMs int64) ([]byte, SignalMessageKind, error) {
	d.sealed++
	d.state = append(d.state, byte(0xB0))
	return []byte{0x02, byte(d.sealed)}, SignalMessageKindWhisper, nil
}

func (d *fakeStatefulSignalDevice) Open(remoteAccount string, remoteDeviceID uint32, kind SignalMessageKind, ciphertext []byte) ([]byte, error) {
	d.opened++
	d.state = append(d.state, byte(0xC0))
	return []byte("opened"), nil
}

func (d *fakeStatefulSignalDevice) Close() error {
	d.closed = true
	return nil
}

func (d *fakeStatefulSignalDevice) ExportState() ([]byte, error) {
	if d.exportErr != nil {
		return nil, d.exportErr
	}
	return append([]byte(nil), d.state...), nil
}

type fakeSignalStateStore struct {
	mu      sync.Mutex
	saved   map[string][]byte
	saves   int
	saveErr error
	// counter keeps the last pre-key identifier of every device, so this
	// store satisfies the contract a persisting provider needs.
	counter map[string]uint32
}

func newFakeSignalStateStore() *fakeSignalStateStore {
	return &fakeSignalStateStore{saved: map[string][]byte{}, counter: map[string]uint32{}}
}

// LoadPreKeyCounter implements SignalPreKeyCounterStore.
func (s *fakeSignalStateStore) LoadPreKeyCounter(ctx context.Context, account string, deviceID uint32) (uint32, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	last, ok := s.counter[s.key(account, deviceID)]
	if !ok {
		return 0, ErrSignalStateNotFound
	}
	return last, nil
}

// SavePreKeyCounter implements SignalPreKeyCounterStore.
func (s *fakeSignalStateStore) SavePreKeyCounter(ctx context.Context, account string, deviceID uint32, last uint32) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.counter[s.key(account, deviceID)] = last
	return nil
}

func (s *fakeSignalStateStore) key(account string, deviceID uint32) string {
	return account + "/" + string(rune(deviceID))
}

func (s *fakeSignalStateStore) LoadSignalState(ctx context.Context, account string, deviceID uint32) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	state, ok := s.saved[s.key(account, deviceID)]
	if !ok {
		return nil, ErrSignalStateNotFound
	}
	return append([]byte(nil), state...), nil
}

func (s *fakeSignalStateStore) SaveSignalState(ctx context.Context, account string, deviceID uint32, state []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.saveErr != nil {
		return s.saveErr
	}
	s.saves++
	s.saved[s.key(account, deviceID)] = append([]byte(nil), state...)
	return nil
}

func (s *fakeSignalStateStore) DeleteSignalState(ctx context.Context, account string, deviceID uint32) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.saved, s.key(account, deviceID))
	return nil
}

func testProviderAddress() SignalAddress {
	return SignalAddress{UserID: "user-1", DeviceID: "device-1"}
}

func testSealRequest() *SealV2Request {
	return &SealV2Request{
		Kind:           KindSignal,
		ConversationID: "conv-1",
		MessageID:      "msg-1",
		Local:          LocalContext{UserID: "user-1", DeviceID: "device-1"},
		PeerUserID:     "user-2",
		Targets: []TargetDevice{{
			Address:           SignalAddress{UserID: "user-2", DeviceID: "device-2"},
			IdentityPublicKey: []byte{0x09},
		}},
		Plaintext: []byte("hello"),
		NowMs:     1_735_689_600_000,
	}
}

func testOpenRequest() *OpenV2Request {
	return &OpenV2Request{
		Kind:           KindSignal,
		ConversationID: "conv-1",
		Local:          LocalContext{UserID: "user-1", DeviceID: "device-1"},
		Sender:         SignalAddress{UserID: "user-2", DeviceID: "device-2"},
		MessageKind:    SignalMessageKindWhisper,
		Ciphertext:     []byte{0x02, 0x01},
	}
}

// A provider without a store keeps the previous behaviour: nothing is
// persisted and nothing is refused.
func TestSignalProviderWithoutAStoreDoesNotPersist(t *testing.T) {
	device := &fakeStatefulSignalDevice{identity: []byte{0x01}, hasSession: true}
	provider, err := newSignalProviderV2WithStore(testProviderAddress(), device, nil)
	if err != nil {
		t.Fatalf("newSignalProviderV2WithStore: %v", err)
	}
	if _, _, err := provider.PreKeyBundle(1_735_689_600_000); err != nil {
		t.Fatalf("PreKeyBundle: %v", err)
	}
	if _, err := provider.SealV2(context.Background(), testSealRequest()); err != nil {
		t.Fatalf("SealV2: %v", err)
	}
}

// Every operation that advances protocol state writes the new state before it
// returns, so a crash can never leave a ratchet step that the protected
// storage does not know about.
func TestSignalProviderPersistsAfterEveryMutation(t *testing.T) {
	store := newFakeSignalStateStore()
	device := &fakeStatefulSignalDevice{identity: []byte{0x01}, hasSession: true}
	provider, err := newSignalProviderV2WithStore(testProviderAddress(), device, store)
	if err != nil {
		t.Fatalf("newSignalProviderV2WithStore: %v", err)
	}

	if _, _, err := provider.PreKeyBundle(1_735_689_600_000); err != nil {
		t.Fatalf("PreKeyBundle: %v", err)
	}
	if got := store.saves; got != 1 {
		t.Fatalf("saves after PreKeyBundle = %d, want 1", got)
	}

	if _, err := provider.SealV2(context.Background(), testSealRequest()); err != nil {
		t.Fatalf("SealV2: %v", err)
	}
	if got := store.saves; got != 2 {
		t.Fatalf("saves after SealV2 = %d, want 2", got)
	}

	if _, err := provider.OpenV2(context.Background(), testOpenRequest()); err != nil {
		t.Fatalf("OpenV2: %v", err)
	}
	if got := store.saves; got != 3 {
		t.Fatalf("saves after OpenV2 = %d, want 3", got)
	}

	stored, err := store.LoadSignalState(context.Background(), testProviderAddress().Account(), SignalLibDeviceID)
	if err != nil {
		t.Fatalf("LoadSignalState: %v", err)
	}
	want, err := device.ExportState()
	if err != nil {
		t.Fatalf("ExportState: %v", err)
	}
	if string(stored) != string(want) {
		t.Fatalf("stored state = %v, want the state the device holds", stored)
	}
}

// A state that cannot be written stops the device. Continuing would leave a
// ratchet step in memory that a restart does not know about, which risks
// reusing a key or a nonce.
func TestSignalProviderStopsWhenTheStateCannotBePersisted(t *testing.T) {
	store := newFakeSignalStateStore()
	store.saveErr = errors.New("protected storage is unavailable")
	device := &fakeStatefulSignalDevice{identity: []byte{0x01}, hasSession: true}
	provider, err := newSignalProviderV2WithStore(testProviderAddress(), device, store)
	if err != nil {
		t.Fatalf("newSignalProviderV2WithStore: %v", err)
	}

	if _, _, err := provider.PreKeyBundle(1_735_689_600_000); !errors.Is(err, ErrSignalStateNotPersisted) {
		t.Fatalf("PreKeyBundle error = %v, want ErrSignalStateNotPersisted", err)
	}

	// Even when storage recovers, the device stays stopped: its in-memory
	// state is already ahead of what was written.
	store.saveErr = nil
	if _, _, err := provider.PreKeyBundle(1_735_689_600_000); !errors.Is(err, ErrSignalStateNotPersisted) {
		t.Fatalf("second PreKeyBundle error = %v, want ErrSignalStateNotPersisted", err)
	}
	if _, err := provider.SealV2(context.Background(), testSealRequest()); !errors.Is(err, ErrSignalStateNotPersisted) {
		t.Fatalf("SealV2 error = %v, want ErrSignalStateNotPersisted", err)
	}
	if _, err := provider.OpenV2(context.Background(), testOpenRequest()); !errors.Is(err, ErrSignalStateNotPersisted) {
		t.Fatalf("OpenV2 error = %v, want ErrSignalStateNotPersisted", err)
	}
	if device.bundles != 1 {
		t.Fatalf("the stopped device produced %d bundles; it must not advance", device.bundles)
	}
}

// A read-only operation stays available on a stopped device, so a caller can
// still report what it holds.
func TestSignalProviderKeepsReadOnlyOperationsOnAStoppedDevice(t *testing.T) {
	store := newFakeSignalStateStore()
	store.saveErr = errors.New("protected storage is unavailable")
	device := &fakeStatefulSignalDevice{identity: []byte{0x01}, hasSession: true}
	provider, err := newSignalProviderV2WithStore(testProviderAddress(), device, store)
	if err != nil {
		t.Fatalf("newSignalProviderV2WithStore: %v", err)
	}
	if _, _, err := provider.PreKeyBundle(1_735_689_600_000); !errors.Is(err, ErrSignalStateNotPersisted) {
		t.Fatalf("PreKeyBundle error = %v, want ErrSignalStateNotPersisted", err)
	}
	if _, err := provider.IdentityPublicKey(); err != nil {
		t.Fatalf("IdentityPublicKey on a stopped device: %v", err)
	}
}

// A device that cannot export its state cannot be persisted, and a provider
// that cannot persist must say so instead of silently running without it.
func TestSignalProviderRefusesAStoreTheDeviceCannotSatisfy(t *testing.T) {
	store := newFakeSignalStateStore()
	device := &fakeStatefulSignalDevice{identity: []byte{0x01}, hasSession: true, exportErr: errors.New("no export")}
	provider, err := newSignalProviderV2WithStore(testProviderAddress(), device, store)
	if err != nil {
		t.Fatalf("newSignalProviderV2WithStore: %v", err)
	}
	if _, _, err := provider.PreKeyBundle(1_735_689_600_000); !errors.Is(err, ErrSignalStateNotPersisted) {
		t.Fatalf("PreKeyBundle error = %v, want ErrSignalStateNotPersisted", err)
	}
}

// The device is taken from the protected storage when a blob exists, and a
// fresh one is created and written at once otherwise, so the identity a device
// publishes can never be lost by a crash right after it is created.
func TestOpenSignalDeviceRestoresOrCreatesAndPersists(t *testing.T) {
	store := newFakeSignalStateStore()
	local := testProviderAddress()
	account := local.Account()

	created := 0
	create := func() (SignalDevice, error) {
		created++
		return &fakeStatefulSignalDevice{identity: []byte{0x01, byte(created)}}, nil
	}
	restore := func(state []byte) (SignalDevice, error) {
		return &fakeStatefulSignalDevice{identity: []byte{0xFF}, state: append([]byte(nil), state...)}, nil
	}

	first, err := openSignalDevice(context.Background(), account, SignalLibDeviceID, store, create, restore)
	if err != nil {
		t.Fatalf("openSignalDevice: %v", err)
	}
	if created != 1 {
		t.Fatalf("created = %d, want 1", created)
	}
	if store.saves != 1 {
		t.Fatalf("saves = %d, want 1: a fresh device must be written before anything is published", store.saves)
	}
	_ = first

	second, err := openSignalDevice(context.Background(), account, SignalLibDeviceID, store, create, restore)
	if err != nil {
		t.Fatalf("openSignalDevice restore: %v", err)
	}
	if created != 1 {
		t.Fatalf("created = %d, want 1: the second open must restore, not create", created)
	}
	identity, err := second.IdentityPublicKey()
	if err != nil {
		t.Fatalf("IdentityPublicKey: %v", err)
	}
	if len(identity) == 0 || identity[0] != 0xFF {
		t.Fatalf("the restored device was not used: identity = %v", identity)
	}
}

// A fresh device that cannot be written must not be handed out.
func TestOpenSignalDeviceRefusesAFreshDeviceItCannotPersist(t *testing.T) {
	store := newFakeSignalStateStore()
	store.saveErr = errors.New("protected storage is unavailable")
	create := func() (SignalDevice, error) {
		return &fakeStatefulSignalDevice{identity: []byte{0x01}}, nil
	}
	restore := func(state []byte) (SignalDevice, error) {
		return &fakeStatefulSignalDevice{identity: []byte{0xFF}}, nil
	}
	device, err := openSignalDevice(context.Background(), testProviderAddress().Account(), SignalLibDeviceID, store, create, restore)
	if device != nil {
		t.Fatal("a device that could not be persisted must not be handed out")
	}
	if !errors.Is(err, ErrSignalStateNotPersisted) {
		t.Fatalf("error = %v, want ErrSignalStateNotPersisted", err)
	}
}

// A stored blob that cannot be loaded must never be replaced by a fresh
// identity: that would silently change the identity a peer already bound.
func TestOpenSignalDeviceRefusesAnUnloadableBlob(t *testing.T) {
	store := newFakeSignalStateStore()
	if err := store.SaveSignalState(context.Background(), testProviderAddress().Account(), SignalLibDeviceID, []byte{0x01}); err != nil {
		t.Fatalf("SaveSignalState: %v", err)
	}
	create := func() (SignalDevice, error) {
		t.Fatal("a fresh device must not be created when a blob exists but cannot be loaded")
		return nil, nil
	}
	restore := func(state []byte) (SignalDevice, error) {
		return nil, ErrSignalState
	}
	device, err := openSignalDevice(context.Background(), testProviderAddress().Account(), SignalLibDeviceID, store, create, restore)
	if device != nil {
		t.Fatal("an unloadable blob must not produce a device")
	}
	if err == nil {
		t.Fatal("an unloadable blob must produce an error")
	}
}
