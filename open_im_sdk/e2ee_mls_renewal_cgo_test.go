// Copyright © 2023 OpenIM SDK. All rights reserved.
// Licensed under the GNU Affero General Public License, version 3.

//go:build e2ee_cgo

package open_im_sdk

import (
	"context"
	"testing"
)

// The renewal of the directory entry of this device must not drop the MLS
// signature public key: a peer binds a KeyPackage to that key, so an entry
// without it makes every group refuse to add this device.
func TestDirectoryRenewalKeepsTheMLSSignatureKey(t *testing.T) {
	server := &stubKeyPackageServer{}
	session := openPolicySession(t, newMemoryDeviceStorage(), server)
	defer func() { _ = session.Close() }()

	u := policyContextFor(session)
	if err := u.EnableSignalE2EE(e2eeContext(), policySuite); err != nil {
		t.Fatalf("EnableSignalE2EE: %v", err)
	}
	defer u.closeSignalEngine(context.Background())
	if err := u.EnableMLSE2EE(e2eeContext()); err != nil {
		t.Fatalf("EnableMLSE2EE: %v", err)
	}
	defer u.closeMLSEngine(context.Background())

	// The renewal publishes through the single chat path.
	if err := u.publishSignalDirectoryEntry(e2eeContext()); err != nil {
		t.Fatalf("publishSignalDirectoryEntry: %v", err)
	}
	entries := server.entriesSnapshot()
	if len(entries) == 0 {
		t.Fatal("no directory entry was published")
	}
	last := entries[len(entries)-1].GetEntry()
	if last == nil || len(last.MlsSignaturePublicKey) == 0 {
		t.Fatal("the renewal must keep the MLS signature public key in the entry")
	}
}

// A device without a group engine publishes exactly what it published before.
func TestDirectoryRenewalWithoutMLSUnchanged(t *testing.T) {
	server := &stubKeyPackageServer{}
	session := openPolicySession(t, newMemoryDeviceStorage(), server)
	defer func() { _ = session.Close() }()

	u := policyContextFor(session)
	if err := u.EnableSignalE2EE(e2eeContext(), policySuite); err != nil {
		t.Fatalf("EnableSignalE2EE: %v", err)
	}
	defer u.closeSignalEngine(context.Background())

	if err := u.publishSignalDirectoryEntry(e2eeContext()); err != nil {
		t.Fatalf("publishSignalDirectoryEntry: %v", err)
	}
	entries := server.entriesSnapshot()
	if len(entries) == 0 {
		t.Fatal("no directory entry was published")
	}
	last := entries[len(entries)-1].GetEntry()
	if last == nil {
		t.Fatal("the publication carries no entry")
	}
	if len(last.MlsSignaturePublicKey) != 0 {
		t.Fatal("a device without a group engine must publish no MLS signature key")
	}
}
