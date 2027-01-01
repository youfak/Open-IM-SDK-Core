// Copyright © 2023 OpenIM SDK. All rights reserved.
// Licensed under the GNU Affero General Public License, version 3.

//go:build e2ee_cgo

package open_im_sdk

import (
	"context"
	"errors"
	"testing"

	"github.com/openimsdk/openim-sdk-core/v3/pkg/e2eemls"
)

func TestEnableMLSE2EEInstallsTheGroupEngine(t *testing.T) {
	server := &stubKeyPackageServer{}
	session := openPolicySession(t, newMemoryDeviceStorage(), server)
	defer func() { _ = session.Close() }()

	u := policyContextFor(session)
	if err := u.EnableMLSE2EE(e2eeContext()); err != nil {
		t.Fatalf("EnableMLSE2EE: %v", err)
	}
	defer u.closeMLSEngine(context.Background())

	policy := u.conversation.E2EEPolicy()
	if policy.MLSEngine == nil {
		t.Fatal("the group engine must be installed in the message path")
	}
	if !policy.Required {
		t.Fatal("the message path must refuse plaintext")
	}
	if u.mlsEngineOrNil() == nil {
		t.Fatal("the session must hold the group engine")
	}
	if status := u.E2EEStatus(); !status.MLSActive {
		t.Fatal("the status must report that the group engine is installed")
	}
}

// Enabling the group protocol must not take the single chat protocol out of
// the message path.
func TestEnableMLSE2EEKeepsTheInstalledSignalEngine(t *testing.T) {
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

	policy := u.conversation.E2EEPolicy()
	if policy.Engine == nil {
		t.Fatal("the single chat engine must stay installed")
	}
	if policy.MLSEngine == nil {
		t.Fatal("the group engine must be installed")
	}
	if !policy.Required {
		t.Fatal("the message path must refuse plaintext")
	}
}

func TestEnableMLSE2EEIsIdempotent(t *testing.T) {
	server := &stubKeyPackageServer{}
	session := openPolicySession(t, newMemoryDeviceStorage(), server)
	defer func() { _ = session.Close() }()

	u := policyContextFor(session)
	if err := u.EnableMLSE2EE(e2eeContext()); err != nil {
		t.Fatalf("first EnableMLSE2EE: %v", err)
	}
	defer u.closeMLSEngine(context.Background())
	first := u.mlsDevice

	if err := u.EnableMLSE2EE(e2eeContext()); err != nil {
		t.Fatalf("second EnableMLSE2EE: %v", err)
	}
	if u.mlsDevice != first {
		t.Fatal("a second enable must reuse the installed device")
	}
}

// A later run over the same protected storage must open the device the first
// run published, not a new one.
func TestEnableMLSE2EERestoresTheDeviceOfAPreviousRun(t *testing.T) {
	storage := newMemoryDeviceStorage()
	server := &stubKeyPackageServer{}
	ctx := context.Background()

	first := openPolicySession(t, storage, server)
	u1 := policyContextFor(first)
	if err := u1.EnableMLSE2EE(e2eeContext()); err != nil {
		t.Fatalf("first EnableMLSE2EE: %v", err)
	}
	firstKey, err := u1.mlsDevice.SignaturePublicKey()
	if err != nil {
		t.Fatalf("first SignaturePublicKey: %v", err)
	}
	u1.closeMLSEngine(ctx)
	if err := first.Close(); err != nil {
		t.Fatalf("first Close: %v", err)
	}

	second := openPolicySession(t, storage, server)
	defer func() { _ = second.Close() }()
	u2 := policyContextFor(second)
	if err := u2.EnableMLSE2EE(e2eeContext()); err != nil {
		t.Fatalf("second EnableMLSE2EE: %v", err)
	}
	defer u2.closeMLSEngine(ctx)
	secondKey, err := u2.mlsDevice.SignaturePublicKey()
	if err != nil {
		t.Fatalf("second SignaturePublicKey: %v", err)
	}
	if string(firstKey) != string(secondKey) {
		t.Fatal("the second run must open the device the first run published")
	}
}

func TestPublishMLSKeyPackagesUploadsMLSMaterial(t *testing.T) {
	server := &stubKeyPackageServer{}
	session := openPolicySession(t, newMemoryDeviceStorage(), server)
	defer func() { _ = session.Close() }()

	u := policyContextFor(session)
	if err := u.EnableMLSE2EE(e2eeContext()); err != nil {
		t.Fatalf("EnableMLSE2EE: %v", err)
	}
	defer u.closeMLSEngine(context.Background())

	if err := u.PublishMLSKeyPackages(e2eeContext(), 2); err != nil {
		t.Fatalf("PublishMLSKeyPackages: %v", err)
	}
	requests := server.snapshot()
	if len(requests) == 0 {
		t.Fatal("no key package was uploaded")
	}
	last := requests[len(requests)-1]
	if len(last.KeyPackages) != 2 {
		t.Fatalf("uploaded %d packages, want 2", len(last.KeyPackages))
	}
	for _, pkg := range last.KeyPackages {
		if pkg.Protocol != e2eemls.ProtocolMLS {
			t.Fatalf("package protocol = %q, want %q", pkg.Protocol, e2eemls.ProtocolMLS)
		}
		if pkg.CipherSuite != e2eemls.CipherSuite {
			t.Fatalf("package cipher suite = %q, want %q", pkg.CipherSuite, e2eemls.CipherSuite)
		}
		if len(pkg.KeyPackage) == 0 {
			t.Fatal("a package must carry material")
		}
	}
}

// The MLS engine binds a KeyPackage to the MLS signature key the directory
// publishes, so the entry of this device must carry it.
func TestPublishMLSDirectoryEntryCarriesTheMLSSignatureKey(t *testing.T) {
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

	if err := u.PublishMLSDirectoryEntry(e2eeContext()); err != nil {
		t.Fatalf("PublishMLSDirectoryEntry: %v", err)
	}
	entries := server.entriesSnapshot()
	if len(entries) == 0 {
		t.Fatal("no directory entry was published")
	}
	last := entries[len(entries)-1].GetEntry()
	if last == nil || len(last.MlsSignaturePublicKey) == 0 {
		t.Fatal("the directory entry must carry the MLS signature public key")
	}
}

func TestRefuseE2EEClosesTheMLSEngine(t *testing.T) {
	server := &stubKeyPackageServer{}
	session := openPolicySession(t, newMemoryDeviceStorage(), server)
	defer func() { _ = session.Close() }()

	u := policyContextFor(session)
	if err := u.EnableMLSE2EE(e2eeContext()); err != nil {
		t.Fatalf("EnableMLSE2EE: %v", err)
	}

	u.refuseE2EE(errors.New("refused for this test"))
	if u.mlsEngineOrNil() != nil {
		t.Fatal("a session in recovery must hold no group engine")
	}
	policy := u.conversation.E2EEPolicy()
	if policy.MLSEngine != nil {
		t.Fatal("the message path must hold no group engine in recovery")
	}
	if !policy.Required {
		t.Fatal("the message path must keep refusing plaintext")
	}
	if status := u.E2EEStatus(); status.MLSActive {
		t.Fatal("the status must not report a group engine in recovery")
	}
}
