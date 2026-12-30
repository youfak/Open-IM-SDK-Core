package identity_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"sync"
	"testing"

	"github.com/openimsdk/openim-sdk-core/v3/pkg/crypto"
	"github.com/openimsdk/openim-sdk-core/v3/pkg/identity"
)

// memStore is an in-memory SecureStorage for tests only.
//
// It lives in a _test.go file, so no production build can ever link it. It
// satisfies the interface but protects nothing, which is exactly why it must
// never be reachable from production code.
type memStore struct {
	mu     sync.Mutex
	values map[string][]byte
	// failPut makes every Put fail, to exercise the storage failure path.
	failPut bool
}

func newMemStore() *memStore {
	return &memStore{values: make(map[string][]byte)}
}

func (m *memStore) Name() string { return "test-memory" }

func (m *memStore) Get(_ context.Context, key string) ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	v, ok := m.values[key]
	if !ok {
		return nil, identity.ErrNotFound
	}
	return append([]byte(nil), v...), nil
}

func (m *memStore) Put(_ context.Context, key string, value []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.failPut {
		return identity.ErrStorageFailure
	}
	m.values[key] = append([]byte(nil), value...)
	return nil
}

func (m *memStore) Delete(_ context.Context, key string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.values[key]; !ok {
		return identity.ErrNotFound
	}
	delete(m.values, key)
	return nil
}

func (m *memStore) Exists(_ context.Context, key string) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	_, ok := m.values[key]
	return ok, nil
}

// keyWithSuffix returns the first stored key that ends with suffix.
func (m *memStore) keyWithSuffix(suffix string) string {
	m.mu.Lock()
	defer m.mu.Unlock()
	for k := range m.values {
		if len(k) >= len(suffix) && k[len(k)-len(suffix):] == suffix {
			return k
		}
	}
	return ""
}

func (m *memStore) setRaw(key string, value []byte) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.values[key] = append([]byte(nil), value...)
}

func (m *memStore) raw(key string) []byte {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]byte(nil), m.values[key]...)
}

func (m *memStore) deleteRaw(key string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.values, key)
}

func (m *memStore) keyCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.values)
}

// stdSigner is a crypto.Signer backed by the Go standard library Ed25519.
//
// The production backend is the Rust crypto core. Using the standard library
// here keeps the identity logic testable in every build, and both
// implementations agree on the RFC 8032 vectors that pkg/crypto checks.
type stdSigner struct {
	priv   ed25519.PrivateKey
	mu     sync.Mutex
	closed bool
}

func (s *stdSigner) PublicKey() ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil, crypto.ErrInvalidHandle
	}
	return append([]byte(nil), s.priv.Public().(ed25519.PublicKey)...), nil
}

func (s *stdSigner) Sign(message []byte) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil, crypto.ErrInvalidHandle
	}
	return ed25519.Sign(s.priv, message), nil
}

func (s *stdSigner) ExportSeed() ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil, crypto.ErrInvalidHandle
	}
	return append([]byte(nil), s.priv.Seed()...), nil
}

func (s *stdSigner) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closed = true
	return nil
}

type stdFactory struct{}

func (stdFactory) Generate() (crypto.Signer, error) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	return &stdSigner{priv: priv}, nil
}

func (stdFactory) FromSeed(seed []byte) (crypto.Signer, error) {
	if len(seed) != crypto.Ed25519SeedLen {
		return nil, crypto.ErrInvalidSeedLen
	}
	return &stdSigner{priv: ed25519.NewKeyFromSeed(seed)}, nil
}

func (stdFactory) Verify(publicKey, message, signature []byte) error {
	if len(publicKey) != crypto.Ed25519PublicKeyLen {
		return crypto.ErrInvalidPublicKeyLen
	}
	if len(signature) != crypto.Ed25519SignatureLen {
		return crypto.ErrInvalidSignatureLen
	}
	if !ed25519.Verify(ed25519.PublicKey(publicKey), message, signature) {
		return crypto.ErrSignatureInvalid
	}
	return nil
}

// newTestManager returns a manager over an in-memory store with the standard
// library backend.
func newTestManager(t *testing.T, opts ...identity.Option) (*identity.Manager, *memStore) {
	t.Helper()
	store := newMemStore()
	all := append([]identity.Option{identity.WithSignerFactory(stdFactory{})}, opts...)
	m, err := identity.NewManager(store, all...)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	t.Cleanup(func() { _ = m.Close() })
	return m, store
}

// keys returns every stored key.
func (m *memStore) keys() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]string, 0, len(m.values))
	for k := range m.values {
		out = append(out, k)
	}
	return out
}

// encodeBase64 mirrors how encoding/json stores a []byte field.
func encodeBase64(b []byte) string { return base64.StdEncoding.EncodeToString(b) }

// runCryptoCoreIdentityTest exercises the manager against the crypto core of
// this build instead of the test backend. It is called from the tagged backend
// tests.
func runCryptoCoreIdentityTest(t *testing.T) {
	t.Helper()
	store := newMemStore()

	m, err := identity.NewManager(store)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	id, err := m.Initialize(context.Background(), "user-a")
	if err != nil {
		t.Fatalf("Initialize: %v", err)
	}
	message := []byte("device.register")
	signature, err := id.Sign(message)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	if err := m.Verify(id.PublicKey(), message, signature); err != nil {
		t.Fatalf("Verify: %v", err)
	}

	deviceID := id.DeviceID()
	rotated, err := m.Rotate(context.Background(), "user-a")
	if err != nil {
		t.Fatalf("Rotate: %v", err)
	}
	if rotated.DeviceID() != deviceID {
		t.Fatal("a rotation must keep the device id")
	}
	if rotated.KeyVersion() != 2 {
		t.Fatalf("key version = %d, want 2", rotated.KeyVersion())
	}
	if err := m.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	// A restart over the same storage restores the rotated identity.
	m2, err := identity.NewManager(store)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = m2.Close() }()
	restored, err := m2.Initialize(context.Background(), "user-a")
	if err != nil {
		t.Fatalf("Initialize after restart: %v", err)
	}
	if restored.DeviceID() != deviceID {
		t.Fatal("the device id must survive a restart")
	}
	if restored.KeyVersion() != 2 {
		t.Fatalf("restored key version = %d, want 2", restored.KeyVersion())
	}
	if hex.EncodeToString(restored.PublicKey()) != hex.EncodeToString(rotated.PublicKey()) {
		t.Fatal("the restored public key must match the rotated one")
	}
}
