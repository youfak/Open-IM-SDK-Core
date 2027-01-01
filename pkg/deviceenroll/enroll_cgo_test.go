// Copyright © 2023 OpenIM SDK. All rights reserved.
// Licensed under the GNU Affero General Public License, version 3.

//go:build e2ee_cgo

package deviceenroll

import (
	"context"
	"sync"
	"testing"

	"github.com/openimsdk/openim-sdk-core/v3/pkg/identity"
)

// memoryStorage is a SecureStorage that keeps values in memory. It stands for
// a platform store in these tests; production never uses it.
type memoryStorage struct {
	mu     sync.Mutex
	values map[string][]byte
}

func newMemoryStorage() *memoryStorage {
	return &memoryStorage{values: make(map[string][]byte)}
}

func (m *memoryStorage) Name() string { return "memory" }

func (m *memoryStorage) Get(_ context.Context, key string) ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	value, ok := m.values[key]
	if !ok {
		return nil, identity.ErrNotFound
	}
	return append([]byte(nil), value...), nil
}

func (m *memoryStorage) Put(_ context.Context, key string, value []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.values[key] = append([]byte(nil), value...)
	return nil
}

func (m *memoryStorage) Delete(_ context.Context, key string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.values[key]; !ok {
		return identity.ErrNotFound
	}
	delete(m.values, key)
	return nil
}

func (m *memoryStorage) Exists(_ context.Context, key string) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	_, ok := m.values[key]
	return ok, nil
}

func TestOpenRestoresTheSameDeviceAcrossRestarts(t *testing.T) {
	storage := newMemoryStorage()
	first, err := Open(context.Background(), Config{
		AccountID: "user-1",
		TenantID:  "tenant-1",
		Storage:   storage,
	})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	deviceID := first.DeviceID()
	publicKey := first.Identity().PublicKey()
	if first.Client().DeviceID() != deviceID {
		t.Fatalf("the client acts for %q while the identity is %q", first.Client().DeviceID(), deviceID)
	}
	if first.Client().TenantID() != "tenant-1" || first.Client().UserID() != "user-1" {
		t.Fatalf("the client is bound to tenant %q and account %q", first.Client().TenantID(), first.Client().UserID())
	}
	if err := first.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	second, err := Open(context.Background(), Config{
		AccountID: "user-1",
		TenantID:  "tenant-1",
		Storage:   storage,
	})
	if err != nil {
		t.Fatalf("Open after a restart: %v", err)
	}
	defer func() { _ = second.Close() }()
	if second.DeviceID() != deviceID {
		t.Fatalf("deviceID = %q, want %q", second.DeviceID(), deviceID)
	}
	if string(second.Identity().PublicKey()) != string(publicKey) {
		t.Fatal("the device signing key must survive a restart")
	}
}

func TestOpenGivesEveryAccountItsOwnDevice(t *testing.T) {
	storage := newMemoryStorage()
	first, err := Open(context.Background(), Config{
		AccountID: "user-1",
		TenantID:  "tenant-1",
		Storage:   storage,
	})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer func() { _ = first.Close() }()
	second, err := Open(context.Background(), Config{
		AccountID: "user-2",
		TenantID:  "tenant-1",
		Storage:   storage,
	})
	if err != nil {
		t.Fatalf("Open of the second account: %v", err)
	}
	defer func() { _ = second.Close() }()
	if first.DeviceID() == second.DeviceID() {
		t.Fatal("two accounts of one installation must not share a device identity")
	}
	if string(first.Identity().PublicKey()) == string(second.Identity().PublicKey()) {
		t.Fatal("two accounts of one installation must not share a signing key")
	}
}

func TestCloseIsIdempotent(t *testing.T) {
	session, err := Open(context.Background(), Config{
		AccountID: "user-1",
		TenantID:  "tenant-1",
		Storage:   newMemoryStorage(),
	})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if err := session.Close(); err != nil {
		t.Fatalf("first Close: %v", err)
	}
	if err := session.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
}
