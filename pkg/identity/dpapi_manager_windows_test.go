//go:build windows && e2ee_cgo && !js

package identity_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/openimsdk/openim-sdk-core/v3/pkg/identity"
)

func TestManagerWithDPAPIStoreSurvivesRestart(t *testing.T) {
	dir := t.TempDir()
	store, err := identity.NewDPAPIStore(dir)
	if err != nil {
		t.Fatalf("NewDPAPIStore: %v", err)
	}
	if store.Name() != "windows-dpapi" {
		t.Fatalf("storage name = %q, want windows-dpapi", store.Name())
	}

	first, err := identity.NewManager(store)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	id, err := first.Initialize(context.Background(), "user-a")
	if err != nil {
		t.Fatalf("Initialize: %v", err)
	}
	deviceID := id.DeviceID()
	publicKey := id.PublicKey()
	if err := first.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	// Every persisted file is DPAPI-framed and leaks neither the account id
	// nor a readable JSON record.
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	if len(entries) == 0 {
		t.Fatal("expected DPAPI files in the storage directory")
	}
	for _, entry := range entries {
		if strings.Contains(entry.Name(), "user-a") {
			t.Fatalf("file name %q leaks the account id", entry.Name())
		}
		raw, err := os.ReadFile(filepath.Join(dir, entry.Name()))
		if err != nil {
			t.Fatalf("ReadFile: %v", err)
		}
		if strings.Contains(string(raw), "user-a") {
			t.Fatalf("file %q leaks the account id", entry.Name())
		}
		if strings.Contains(string(raw), "ed25519") || strings.Contains(string(raw), "AccountID") {
			t.Fatalf("file %q contains readable identity record fields", entry.Name())
		}
	}

	// A new manager over the same DPAPI directory restores the identity.
	store2, err := identity.NewDPAPIStore(dir)
	if err != nil {
		t.Fatalf("NewDPAPIStore after restart: %v", err)
	}
	second, err := identity.NewManager(store2)
	if err != nil {
		t.Fatalf("NewManager after restart: %v", err)
	}
	defer func() { _ = second.Close() }()
	restored, err := second.Initialize(context.Background(), "user-a")
	if err != nil {
		t.Fatalf("Initialize after restart: %v", err)
	}
	if restored.DeviceID() != deviceID {
		t.Fatalf("device id changed across a restart: %q -> %q", deviceID, restored.DeviceID())
	}
	message := []byte("device.register")
	signature, err := restored.Sign(message)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	if err := second.Verify(publicKey, message, signature); err != nil {
		t.Fatalf("the restored key must still verify: %v", err)
	}
}

func TestManagerRefusesTamperedDPAPIStorage(t *testing.T) {
	dir := t.TempDir()
	store, err := identity.NewDPAPIStore(dir)
	if err != nil {
		t.Fatalf("NewDPAPIStore: %v", err)
	}
	m, err := identity.NewManager(store)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	if _, err := m.Initialize(context.Background(), "user-a"); err != nil {
		t.Fatalf("Initialize: %v", err)
	}
	if err := m.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	if len(entries) == 0 {
		t.Fatal("expected a stored DPAPI file")
	}
	target := filepath.Join(dir, entries[0].Name())
	raw, err := os.ReadFile(target)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	if len(raw) == 0 {
		t.Fatal("stored file is empty")
	}
	raw[len(raw)-1] ^= 0x01
	if err := os.WriteFile(target, raw, 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	store2, err := identity.NewDPAPIStore(dir)
	if err != nil {
		t.Fatalf("NewDPAPIStore after tamper: %v", err)
	}
	m2, err := identity.NewManager(store2)
	if err != nil {
		t.Fatalf("NewManager after tamper: %v", err)
	}
	defer func() { _ = m2.Close() }()
	if _, err := m2.Initialize(context.Background(), "user-a"); !errors.Is(err, identity.ErrStorageCorrupted) {
		t.Fatalf("Initialize over tampered storage = %v, want ErrStorageCorrupted", err)
	}
	after, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("ReadDir after tamper: %v", err)
	}
	if len(after) != len(entries) {
		t.Fatalf("a tampered store must not be silently repaired: files %d -> %d", len(entries), len(after))
	}
}
