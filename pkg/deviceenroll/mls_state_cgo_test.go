// Copyright © 2023 OpenIM SDK. All rights reserved.
// Licensed under the GNU Affero General Public License, version 3.

//go:build e2ee_cgo

package deviceenroll

import (
	"bytes"
	"context"
	"testing"
)

// The MLS protocol state of a device must live in the same protected storage
// as the device identity, and it must survive a restart of the application.
func TestSessionExposesAnMLSStateStoreOnTheSameProtectedStorage(t *testing.T) {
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

	store := session.MLSStateStore()
	if store == nil {
		t.Fatal("a session must expose an mls state store")
	}

	identity := []byte("device-identity-1")
	state := []byte{0x01, 0x02, 0x03}
	if err := store.SaveMLSState(ctx, identity, state); err != nil {
		t.Fatalf("SaveMLSState: %v", err)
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

	got, err := restarted.MLSStateStore().LoadMLSState(ctx, identity)
	if err != nil {
		t.Fatalf("LoadMLSState after restart: %v", err)
	}
	if !bytes.Equal(got, state) {
		t.Fatalf("LoadMLSState = %v, want %v", got, state)
	}
}
