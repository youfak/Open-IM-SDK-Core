// Copyright © 2023 OpenIM SDK. All rights reserved.
// Licensed under the GNU Affero General Public License, version 3.

//go:build e2ee_cgo

package deviceenroll

import (
	"bytes"
	"context"
	"testing"
)

// The Signal protocol state of a device must live in the same protected
// storage as the device identity, and it must survive a restart of the
// application.
func TestSessionExposesASignalStateStoreOnTheSameProtectedStorage(t *testing.T) {
	storage := newMemoryStorage()
	ctx := context.Background()

	session, err := Open(ctx, Config{
		AccountID: "user-1",
		TenantID:  "tenant-1",
		Storage:   storage,
	})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer func() { _ = session.Close() }()

	store := session.SignalStateStore()
	if store == nil {
		t.Fatal("a session must expose a signal state store")
	}

	state := []byte{0x01, 0x02, 0x03}
	if err := store.SaveSignalState(ctx, "user-1", 1, state); err != nil {
		t.Fatalf("SaveSignalState: %v", err)
	}
	if err := session.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	// The application restarts over the same protected storage.
	restarted, err := Open(ctx, Config{
		AccountID: "user-1",
		TenantID:  "tenant-1",
		Storage:   storage,
	})
	if err != nil {
		t.Fatalf("Open after restart: %v", err)
	}
	defer func() { _ = restarted.Close() }()

	got, err := restarted.SignalStateStore().LoadSignalState(ctx, "user-1", 1)
	if err != nil {
		t.Fatalf("LoadSignalState after restart: %v", err)
	}
	if !bytes.Equal(got, state) {
		t.Fatalf("LoadSignalState = %v, want %v", got, state)
	}
}
