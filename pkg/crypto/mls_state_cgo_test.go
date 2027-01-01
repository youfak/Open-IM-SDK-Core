//go:build e2ee_cgo && !js

package crypto

import (
	"bytes"
	"context"
	"errors"
	"sync"
	"testing"
)

type fakeMLSStateStore struct {
	mu       sync.Mutex
	blobs    map[string][]byte
	saves    int
	failSave bool
}

func newFakeMLSStateStore() *fakeMLSStateStore {
	return &fakeMLSStateStore{blobs: make(map[string][]byte)}
}

func (s *fakeMLSStateStore) LoadMLSState(_ context.Context, identity []byte) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	blob, ok := s.blobs[string(identity)]
	if !ok {
		return nil, ErrMLSStateNotFound
	}
	return append([]byte(nil), blob...), nil
}

func (s *fakeMLSStateStore) SaveMLSState(_ context.Context, identity []byte, state []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.saves++
	if s.failSave {
		return errors.New("storage write failed")
	}
	s.blobs[string(identity)] = append([]byte(nil), state...)
	return nil
}

func (s *fakeMLSStateStore) DeleteMLSState(_ context.Context, identity []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.blobs, string(identity))
	return nil
}

func (s *fakeMLSStateStore) saveCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.saves
}

func (s *fakeMLSStateStore) setFailSave(fail bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.failSave = fail
}

func (s *fakeMLSStateStore) stored(identity string) []byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]byte(nil), s.blobs[identity]...)
}

func TestMLSOpenPersistsAFreshDeviceBeforeHandingItOut(t *testing.T) {
	store := newFakeMLSStateStore()
	device, err := OpenMLSDevice(context.Background(), []byte("alice"), store)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() { _ = device.Close() })

	if store.saveCount() == 0 {
		t.Fatal("a fresh device must be persisted before it is handed out")
	}
	if len(store.stored("alice")) == 0 {
		t.Fatal("the store must hold a snapshot for the device")
	}
}

func TestMLSOpenRestoresThePersistedDevice(t *testing.T) {
	store := newFakeMLSStateStore()
	first, err := OpenMLSDevice(context.Background(), []byte("alice"), store)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if err := first.GroupCreate(context.Background(), mlsGroupID); err != nil {
		t.Fatalf("group create: %v", err)
	}
	if err := first.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	second, err := OpenMLSDevice(context.Background(), []byte("alice"), store)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	t.Cleanup(func() { _ = second.Close() })

	if _, err := second.Epoch(mlsGroupID); err != nil {
		t.Fatalf("the restored device must keep its group state: %v", err)
	}
}

func TestMLSOpenRefusesASnapshotItCannotLoad(t *testing.T) {
	store := newFakeMLSStateStore()
	store.blobs["alice"] = []byte("not a state blob")

	device, err := OpenMLSDevice(context.Background(), []byte("alice"), store)
	if err == nil {
		_ = device.Close()
		t.Fatal("a snapshot that cannot be loaded must be refused")
	}
	if !errors.Is(err, ErrMLSState) {
		t.Fatalf("error = %v, want ErrMLSState", err)
	}
	if store.saveCount() != 0 {
		t.Fatal("a refused snapshot must never be replaced by a fresh device")
	}
}

func TestMLSKeyPackageIsPersistedBeforeItIsReturned(t *testing.T) {
	ctx := context.Background()
	store := newFakeMLSStateStore()
	bob, err := OpenMLSDevice(ctx, []byte("bob"), store)
	if err != nil {
		t.Fatalf("open bob: %v", err)
	}
	t.Cleanup(func() { _ = bob.Close() })

	before := store.saveCount()
	keyPackage, err := bob.KeyPackageGenerate(ctx)
	if err != nil {
		t.Fatalf("key package: %v", err)
	}
	if store.saveCount() <= before {
		t.Fatal("the KeyPackage must be persisted before it is returned")
	}

	// The persisted state must still be able to join a Welcome built from the
	// KeyPackage that was handed out: the private init key has to be in the
	// snapshot that was written before the KeyPackage left this process.
	alice := mlsNewDevice(t, "alice")
	if err := alice.GroupCreate(mlsGroupID); err != nil {
		t.Fatalf("group create: %v", err)
	}
	_, welcome, err := alice.AddMember(mlsGroupID, keyPackage)
	if err != nil {
		t.Fatalf("add member: %v", err)
	}

	restored, err := NewMLSDeviceFromState(store.stored("bob"))
	if err != nil {
		t.Fatalf("restore from the persisted snapshot: %v", err)
	}
	t.Cleanup(func() { _ = restored.Close() })
	if _, err := restored.GroupJoin(welcome); err != nil {
		t.Fatalf("the persisted snapshot must join the Welcome: %v", err)
	}
}

func TestMLSDeviceStopsWhenTheStateCannotBePersisted(t *testing.T) {
	ctx := context.Background()
	store := newFakeMLSStateStore()
	device, err := OpenMLSDevice(ctx, []byte("alice"), store)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() { _ = device.Close() })

	if err := device.GroupCreate(ctx, mlsGroupID); err != nil {
		t.Fatalf("group create: %v", err)
	}

	store.setFailSave(true)
	ciphertext, err := device.Seal(ctx, mlsGroupID, []byte("must not escape"))
	if !errors.Is(err, ErrMLSStateNotPersisted) {
		t.Fatalf("seal error = %v, want ErrMLSStateNotPersisted", err)
	}
	if ciphertext != nil {
		t.Fatal("a ciphertext whose state was not persisted must not be returned")
	}

	// The device stays stopped, even after storage recovers.
	store.setFailSave(false)
	if _, err := device.Seal(ctx, mlsGroupID, []byte("still stopped")); !errors.Is(err, ErrMLSStateNotPersisted) {
		t.Fatalf("second seal error = %v, want ErrMLSStateNotPersisted", err)
	}
	if _, err := device.Epoch(mlsGroupID); !errors.Is(err, ErrMLSStateNotPersisted) {
		t.Fatalf("epoch error = %v, want ErrMLSStateNotPersisted", err)
	}
}

func TestMLSReceiveReturnsNoPlaintextWhenTheStateCannotBePersisted(t *testing.T) {
	ctx := context.Background()
	aliceStore := newFakeMLSStateStore()
	alice, err := OpenMLSDevice(ctx, []byte("alice"), aliceStore)
	if err != nil {
		t.Fatalf("open alice: %v", err)
	}
	t.Cleanup(func() { _ = alice.Close() })

	bobStore := newFakeMLSStateStore()
	bob, err := OpenMLSDevice(ctx, []byte("bob"), bobStore)
	if err != nil {
		t.Fatalf("open bob: %v", err)
	}
	t.Cleanup(func() { _ = bob.Close() })

	if err := alice.GroupCreate(ctx, mlsGroupID); err != nil {
		t.Fatalf("group create: %v", err)
	}
	keyPackage, err := bob.KeyPackageGenerate(ctx)
	if err != nil {
		t.Fatalf("key package: %v", err)
	}
	_, welcome, err := alice.AddMember(ctx, mlsGroupID, keyPackage)
	if err != nil {
		t.Fatalf("add member: %v", err)
	}
	if _, err := bob.GroupJoin(ctx, welcome); err != nil {
		t.Fatalf("join: %v", err)
	}

	ciphertext, err := alice.Seal(ctx, mlsGroupID, []byte("must not be handed out"))
	if err != nil {
		t.Fatalf("seal: %v", err)
	}

	bobStore.setFailSave(true)
	received, err := bob.Receive(ctx, mlsGroupID, ciphertext)
	if !errors.Is(err, ErrMLSStateNotPersisted) {
		t.Fatalf("receive error = %v, want ErrMLSStateNotPersisted", err)
	}
	if len(received.Plaintext) != 0 {
		t.Fatal("a message whose processing was not persisted must not yield plaintext")
	}
}

func TestMLSOpenRefusesAnEmptyIdentityAndAMissingStore(t *testing.T) {
	if _, err := OpenMLSDevice(context.Background(), nil, newFakeMLSStateStore()); !errors.Is(err, ErrMLSProtocol) {
		t.Fatalf("empty identity error = %v, want ErrMLSProtocol", err)
	}
	if _, err := OpenMLSDevice(context.Background(), []byte("alice"), nil); !errors.Is(err, ErrMLSStateNotPersisted) {
		t.Fatalf("missing store error = %v, want ErrMLSStateNotPersisted", err)
	}
}

func TestMLSPersistedSnapshotNeverCarriesApplicationPlaintext(t *testing.T) {
	ctx := context.Background()
	store := newFakeMLSStateStore()
	device, err := OpenMLSDevice(ctx, []byte("alice"), store)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() { _ = device.Close() })

	if err := device.GroupCreate(ctx, mlsGroupID); err != nil {
		t.Fatalf("group create: %v", err)
	}
	marker := []byte("PERSISTED-PLAINTEXT-MARKER")
	if _, err := device.Seal(ctx, mlsGroupID, marker); err != nil {
		t.Fatalf("seal: %v", err)
	}
	if bytes.Contains(store.stored("alice"), marker) {
		t.Fatal("a persisted snapshot must never carry application plaintext")
	}
}
