//go:build e2ee_cgo && !js

package crypto

import (
	"context"
	"sync"
	"testing"
)

// memorySignalStore keeps the protocol state and the pre-key identifier
// counter of one device in memory. It stands for the protected storage of a
// platform; production never uses it.
type memorySignalStore struct {
	mu      sync.Mutex
	state   map[string][]byte
	counter map[string]uint32
}

func newMemorySignalStore() *memorySignalStore {
	return &memorySignalStore{state: map[string][]byte{}, counter: map[string]uint32{}}
}

func (s *memorySignalStore) key(account string, deviceID uint32) string {
	return account + "/" + string(rune(deviceID))
}

func (s *memorySignalStore) LoadSignalState(ctx context.Context, account string, deviceID uint32) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	state, ok := s.state[s.key(account, deviceID)]
	if !ok {
		return nil, ErrSignalStateNotFound
	}
	return append([]byte(nil), state...), nil
}

func (s *memorySignalStore) SaveSignalState(ctx context.Context, account string, deviceID uint32, state []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.state[s.key(account, deviceID)] = append([]byte(nil), state...)
	return nil
}

func (s *memorySignalStore) DeleteSignalState(ctx context.Context, account string, deviceID uint32) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.state, s.key(account, deviceID))
	return nil
}

func (s *memorySignalStore) LoadPreKeyCounter(ctx context.Context, account string, deviceID uint32) (uint32, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	last, ok := s.counter[s.key(account, deviceID)]
	if !ok {
		return 0, ErrSignalStateNotFound
	}
	return last, nil
}

func (s *memorySignalStore) SavePreKeyCounter(ctx context.Context, account string, deviceID uint32, last uint32) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.counter[s.key(account, deviceID)] = last
	return nil
}

// A peer that fetched a bundle before this device restarted must still be
// answered after it, even though the restarted device publishes new bundles.
func TestABundlePublishedBeforeARestartStillOpensAfterIt(t *testing.T) {
	ctx := context.Background()
	store := newMemorySignalStore()
	receiverAddr := SignalAddress{UserID: "alice", DeviceID: "alice-device"}
	peerAddr := SignalAddress{UserID: "bob", DeviceID: "bob-device"}

	receiver, err := NewSignalProviderV2WithState(ctx, receiverAddr, store)
	if err != nil {
		t.Fatalf("NewSignalProviderV2WithState: %v", err)
	}
	identity, err := receiver.IdentityPublicKey()
	if err != nil {
		t.Fatalf("IdentityPublicKey: %v", err)
	}
	bundle, keyID, err := receiver.PreKeyBundle(providerTestNowMs)
	if err != nil {
		t.Fatalf("PreKeyBundle: %v", err)
	}

	peer := newTestProviderV2(t, "bob", "bob-device")
	sealed, err := peer.SealV2(ctx, &SealV2Request{
		Kind:           KindSignal,
		ConversationID: "single:alice:bob",
		MessageID:      "msg-1",
		Local:          LocalContext{UserID: peerAddr.UserID, DeviceID: peerAddr.DeviceID},
		PeerUserID:     receiverAddr.UserID,
		Targets: []TargetDevice{{
			Address:           receiverAddr,
			IdentityPublicKey: identity,
			Bundle:            bundle,
			KeyID:             keyID,
		}},
		Plaintext: []byte("sent before the restart"),
		NowMs:     providerTestNowMs,
	})
	if err != nil {
		t.Fatalf("peer SealV2: %v", err)
	}

	// The application restarts.
	if err := receiver.Close(); err != nil {
		t.Fatalf("receiver Close: %v", err)
	}
	restarted, err := NewSignalProviderV2WithState(ctx, receiverAddr, store)
	if err != nil {
		t.Fatalf("NewSignalProviderV2WithState after the restart: %v", err)
	}
	defer func() { _ = restarted.Close() }()

	// A restarted device publishes fresh bundles, as it does on every run.
	if _, _, err := restarted.PreKeyBundle(providerTestNowMs); err != nil {
		t.Fatalf("PreKeyBundle after the restart: %v", err)
	}

	res, err := restarted.OpenV2(ctx, &OpenV2Request{
		Kind:           KindSignal,
		ConversationID: "single:alice:bob",
		Local:          LocalContext{UserID: receiverAddr.UserID, DeviceID: receiverAddr.DeviceID},
		Sender:         peerAddr,
		MessageKind:    sealed.Devices[0].Kind,
		Ciphertext:     sealed.Devices[0].Ciphertext,
	})
	if err != nil {
		t.Fatalf("a message sealed with a bundle published before the restart must still open: %v", err)
	}
	if string(res.Plaintext) != "sent before the restart" {
		t.Fatalf("plaintext = %q", res.Plaintext)
	}
}
