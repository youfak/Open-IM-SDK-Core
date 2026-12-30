package identity_test

import (
	"context"
	"encoding/base64"
	"sync"
	"testing"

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

// newTestManager returns a manager over an in-memory store.
//
// It injects no signing backend: the device signing key is generated, held
// and used by the crypto core of this build, and this repository contains no
// Go implementation of Ed25519, not even as a test double. The tests that
// need a key therefore only build under -tags e2ee_cgo or js/wasm.
func newTestManager(t *testing.T, opts ...identity.Option) (*identity.Manager, *memStore) {
	t.Helper()
	store := newMemStore()
	m, err := identity.NewManager(store, opts...)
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
