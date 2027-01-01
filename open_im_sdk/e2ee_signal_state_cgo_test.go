// Copyright © 2023 OpenIM SDK. All rights reserved.
// Licensed under the GNU Affero General Public License, version 3.

//go:build e2ee_cgo

package open_im_sdk

import (
	"bytes"
	"context"
	"testing"

	"github.com/openimsdk/openim-sdk-core/v3/pkg/ccontext"
	"github.com/openimsdk/openim-sdk-core/v3/pkg/deviceenroll"
)

const signalStateSuite = "signal/pqxdh-triple-ratchet/v1"

// A second run over the same protected storage must keep the Signal identity
// the first run already published. A fresh identity would invalidate the
// directory entry and every key package a peer may already hold.
func TestEnableSignalE2EERestoresTheSignalStateOfAPreviousRun(t *testing.T) {
	storage := newMemoryDeviceStorage()
	server := &stubKeyPackageServer{}
	ctx := context.Background()

	first, err := deviceenroll.Open(ctx, deviceenroll.Config{
		AccountID: "user-1",
		TenantID:  "tenant-1",
		Storage:   storage,
		Post:      server.post,
	})
	if err != nil {
		t.Fatalf("first deviceenroll.Open: %v", err)
	}
	u1 := newE2EEContext()
	u1.ctx = ccontext.WithInfo(context.Background(), u1.info)
	u1.deviceSession = first
	if err := u1.EnableSignalE2EE(e2eeContext(), signalStateSuite); err != nil {
		t.Fatalf("first EnableSignalE2EE: %v", err)
	}
	firstIdentity, err := u1.signalProvider.IdentityPublicKey()
	if err != nil {
		t.Fatalf("first IdentityPublicKey: %v", err)
	}
	// Publishing advances the protocol state: the private pre-key records now
	// exist and a peer may already be using the bundle.
	if err := u1.PublishSignalKeyPackages(e2eeContext(), 2); err != nil {
		t.Fatalf("first PublishSignalKeyPackages: %v", err)
	}

	// The application shuts down.
	u1.closeSignalEngine(context.Background())
	if err := first.Close(); err != nil {
		t.Fatalf("first session Close: %v", err)
	}

	second, err := deviceenroll.Open(ctx, deviceenroll.Config{
		AccountID: "user-1",
		TenantID:  "tenant-1",
		Storage:   storage,
		Post:      server.post,
	})
	if err != nil {
		t.Fatalf("second deviceenroll.Open: %v", err)
	}
	defer func() { _ = second.Close() }()

	u2 := newE2EEContext()
	u2.ctx = ccontext.WithInfo(context.Background(), u2.info)
	u2.deviceSession = second
	if err := u2.EnableSignalE2EE(e2eeContext(), signalStateSuite); err != nil {
		t.Fatalf("second EnableSignalE2EE: %v", err)
	}
	defer u2.closeSignalEngine(context.Background())

	secondIdentity, err := u2.signalProvider.IdentityPublicKey()
	if err != nil {
		t.Fatalf("second IdentityPublicKey: %v", err)
	}
	if !bytes.Equal(firstIdentity, secondIdentity) {
		t.Fatal("the restarted application changed the signal identity it already published")
	}
}
