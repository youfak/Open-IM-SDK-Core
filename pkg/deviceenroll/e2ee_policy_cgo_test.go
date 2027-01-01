// Copyright © 2023 OpenIM SDK. All rights reserved.
// Licensed under the GNU Affero General Public License, version 3.

//go:build e2ee_cgo

package deviceenroll

import (
	"context"
	"testing"
)

// The policy that states end-to-end encryption is enabled must live in the
// same protected storage as the device identity, and it must survive a restart
// of the application.
func TestSessionExposesAnE2EEPolicyStoreOnTheSameProtectedStorage(t *testing.T) {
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
	store := session.E2EEPolicyStore()
	if store == nil {
		t.Fatal("a session must expose an end-to-end encryption policy store")
	}
	if err := store.Enable(ctx, "user-1", session.DeviceID(), "signal/pqxdh-triple-ratchet/v1", 1); err != nil {
		t.Fatalf("Enable: %v", err)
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

	got, err := restarted.E2EEPolicyStore().Load(ctx, "user-1", restarted.DeviceID())
	if err != nil {
		t.Fatalf("Load after restart: %v", err)
	}
	if got.CipherSuite != "signal/pqxdh-triple-ratchet/v1" {
		t.Fatalf("CipherSuite after restart = %q", got.CipherSuite)
	}
}
