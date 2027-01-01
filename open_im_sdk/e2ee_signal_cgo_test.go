// Copyright © 2023 OpenIM SDK. All rights reserved.
// Licensed under the GNU Affero General Public License, version 3.

//go:build e2ee_cgo

package open_im_sdk

import (
	"context"
	"fmt"
	"sync"
	"testing"

	"github.com/openimsdk/openim-sdk-core/v3/pkg/ccontext"
	"github.com/openimsdk/openim-sdk-core/v3/pkg/deviceapi"
	"github.com/openimsdk/openim-sdk-core/v3/pkg/deviceenroll"
	pbdevice "github.com/openimsdk/protocol/device"
	"google.golang.org/protobuf/proto"
)

// stubKeyPackageServer stands for the device trust service. It accepts every
// key package it is given and records the requests.
type stubKeyPackageServer struct {
	mu            sync.Mutex
	routes        []string
	requests      []*pbdevice.UploadKeyPackagesReq
	registrations []*pbdevice.RegisterDeviceReq
	entries       []*pbdevice.PublishDirectoryEntryReq
	// published is what the directory hands back, the way the server does:
	// every entry with the operation of the publication it verified.
	published []*pbdevice.PublicKeyDirectoryEntry
}

func (s *stubKeyPackageServer) registrationsSnapshot() []*pbdevice.RegisterDeviceReq {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]*pbdevice.RegisterDeviceReq(nil), s.registrations...)
}

func (s *stubKeyPackageServer) entriesSnapshot() []*pbdevice.PublishDirectoryEntryReq {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]*pbdevice.PublishDirectoryEntryReq(nil), s.entries...)
}

func (s *stubKeyPackageServer) post(_ context.Context, api string, req, resp any) error {
	s.mu.Lock()
	s.routes = append(s.routes, api)
	s.mu.Unlock()
	switch api {
	case deviceapi.RouteUploadKeyPackages:
		in, ok := req.(*pbdevice.UploadKeyPackagesReq)
		if !ok {
			return fmt.Errorf("test: unexpected request %T", req)
		}
		out, ok := resp.(*pbdevice.UploadKeyPackagesResp)
		if !ok {
			return fmt.Errorf("test: unexpected response %T", resp)
		}
		s.mu.Lock()
		s.requests = append(s.requests, in)
		s.mu.Unlock()
		out.Accepted = int32(len(in.KeyPackages))
		return nil
	case deviceapi.RouteRegisterDevice:
		in, ok := req.(*pbdevice.RegisterDeviceReq)
		if !ok {
			return fmt.Errorf("test: unexpected request %T", req)
		}
		out, ok := resp.(*pbdevice.RegisterDeviceResp)
		if !ok {
			return fmt.Errorf("test: unexpected response %T", resp)
		}
		s.mu.Lock()
		s.registrations = append(s.registrations, in)
		s.mu.Unlock()
		out.Device = &pbdevice.DeviceIdentity{
			DeviceID:          in.DeviceID,
			SigningPublicKey:  in.SigningPublicKey,
			SigningKeyVersion: in.KeyVersion,
			IdentityPublicKey: in.IdentityPublicKey,
			TrustState:        pbdevice.DeviceTrustState_DEVICE_TRUST_STATE_TRUSTED,
		}
		return nil
	case deviceapi.RoutePublishDirectoryEntry:
		in, ok := req.(*pbdevice.PublishDirectoryEntryReq)
		if !ok {
			return fmt.Errorf("test: unexpected request %T", req)
		}
		out, ok := resp.(*pbdevice.PublishDirectoryEntryResp)
		if !ok {
			return fmt.Errorf("test: unexpected response %T", resp)
		}
		entry := in.GetEntry()
		if entry == nil {
			return fmt.Errorf("test: the publication carries no entry")
		}
		// The server stores the operation of the publication and returns it
		// with the entry, so a reader can rebuild the signed header.
		stored := proto.Clone(entry).(*pbdevice.PublicKeyDirectoryEntry)
		stored.OperationID = in.OperationID
		s.mu.Lock()
		s.entries = append(s.entries, in)
		s.published = append(s.published, stored)
		s.mu.Unlock()
		out.DirectoryVersion = int64(len(s.published))
		out.Sequence = int64(len(s.published))
		return nil
	case deviceapi.RouteGetDirectoryEntries:
		out, ok := resp.(*pbdevice.GetDirectoryEntriesResp)
		if !ok {
			return fmt.Errorf("test: unexpected response %T", resp)
		}
		s.mu.Lock()
		entries := append([]*pbdevice.PublicKeyDirectoryEntry(nil), s.published...)
		s.mu.Unlock()
		version := int64(len(entries))
		out.Entries = entries
		out.DirectoryVersion = version
		out.HasMore = false
		out.Checkpoint = &pbdevice.DirectoryCheckpoint{DirectoryVersion: version, Sequence: version}
		return nil
	default:
		return fmt.Errorf("test: unexpected route %s", api)
	}
}

func (s *stubKeyPackageServer) snapshot() []*pbdevice.UploadKeyPackagesReq {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]*pbdevice.UploadKeyPackagesReq(nil), s.requests...)
}

// TestEnableSignalE2EEInstallsARealEngineAndPublishesKeyPackages drives the
// success path of the installation entry with the real crypto core and a real
// device identity: the engine is installed into the message path and fresh
// one-time key packages are signed and uploaded.
func TestEnableSignalE2EEInstallsARealEngineAndPublishesKeyPackages(t *testing.T) {
	const suite = "signal/pqxdh-triple-ratchet/v1"

	server := &stubKeyPackageServer{}
	session, err := deviceenroll.Open(context.Background(), deviceenroll.Config{
		AccountID: "user-1",
		TenantID:  "tenant-1",
		Storage:   newMemoryDeviceStorage(),
		Post:      server.post,
	})
	if err != nil {
		t.Fatalf("deviceenroll.Open: %v", err)
	}
	defer func() { _ = session.Close() }()

	u := newE2EEContext()
	u.ctx = ccontext.WithInfo(context.Background(), u.info)
	u.deviceSession = session

	if err := u.EnableSignalE2EE(e2eeContext(), suite); err != nil {
		t.Fatalf("EnableSignalE2EE: %v", err)
	}
	policy := u.conversation.E2EEPolicy()
	if policy.Engine == nil {
		t.Fatal("the engine must be installed in the message path")
	}
	if !policy.Required {
		t.Fatal("the message path must keep refusing plaintext")
	}
	if u.signalEngineOrNil() == nil {
		t.Fatal("the engine must be reachable for key package publication")
	}

	if err := u.PublishSignalKeyPackages(e2eeContext(), 3); err != nil {
		t.Fatalf("PublishSignalKeyPackages: %v", err)
	}
	requests := server.snapshot()
	if len(requests) != 1 {
		t.Fatalf("got %d upload requests, want 1", len(requests))
	}
	if len(requests[0].KeyPackages) != 3 {
		t.Fatalf("got %d key packages, want 3", len(requests[0].KeyPackages))
	}

	seen := map[string]bool{}
	for _, pkg := range requests[0].KeyPackages {
		if pkg.DeviceID != session.DeviceID() {
			t.Fatalf("key package device = %q, want %q", pkg.DeviceID, session.DeviceID())
		}
		if pkg.Protocol != "signal" || pkg.CipherSuite != suite || !pkg.OneTime {
			t.Fatalf("key package names %q/%q oneTime=%v", pkg.Protocol, pkg.CipherSuite, pkg.OneTime)
		}
		if len(pkg.KeyPackage) == 0 {
			t.Fatal("a key package must carry material")
		}
		if len(pkg.Signature) == 0 {
			t.Fatal("a key package must be signed")
		}
		if seen[pkg.KeyPackageID] {
			t.Fatalf("key package identifier %q is repeated", pkg.KeyPackageID)
		}
		seen[pkg.KeyPackageID] = true
	}

	// A second publication must not reuse an identifier of the first one.
	if err := u.PublishSignalKeyPackages(e2eeContext(), 2); err != nil {
		t.Fatalf("second PublishSignalKeyPackages: %v", err)
	}
	requests = server.snapshot()
	if len(requests) != 2 {
		t.Fatalf("got %d upload requests, want 2", len(requests))
	}
	for _, pkg := range requests[1].KeyPackages {
		if seen[pkg.KeyPackageID] {
			t.Fatalf("key package identifier %q was reused across publications", pkg.KeyPackageID)
		}
		seen[pkg.KeyPackageID] = true
	}
}

// TestRegisterAndPublishUseTheSignalIdentityPublicKey proves the binding a peer
// needs: the identity this device registers and publishes in the directory is
// the identity its Signal key packages carry.
func TestRegisterAndPublishUseTheSignalIdentityPublicKey(t *testing.T) {
	const suite = "signal/pqxdh-triple-ratchet/v1"

	server := &stubKeyPackageServer{}
	session, err := deviceenroll.Open(context.Background(), deviceenroll.Config{
		AccountID: "user-1",
		TenantID:  "tenant-1",
		Storage:   newMemoryDeviceStorage(),
		Post:      server.post,
	})
	if err != nil {
		t.Fatalf("deviceenroll.Open: %v", err)
	}
	defer func() { _ = session.Close() }()

	u := newE2EEContext()
	u.ctx = ccontext.WithInfo(context.Background(), u.info)
	u.deviceSession = session

	if err := u.EnableSignalE2EE(e2eeContext(), suite); err != nil {
		t.Fatalf("EnableSignalE2EE: %v", err)
	}
	identity, err := u.signalProvider.IdentityPublicKey()
	if err != nil {
		t.Fatalf("IdentityPublicKey: %v", err)
	}
	if len(identity) == 0 {
		t.Fatal("the signal identity public key must not be empty")
	}

	if err := u.RegisterSignalDevice(e2eeContext(), pbdevice.DevicePlatform_DEVICE_PLATFORM_WINDOWS, "test device"); err != nil {
		t.Fatalf("RegisterSignalDevice: %v", err)
	}
	registrations := server.registrationsSnapshot()
	if len(registrations) != 1 {
		t.Fatalf("got %d registrations, want 1", len(registrations))
	}
	if string(registrations[0].IdentityPublicKey) != string(identity) {
		t.Fatal("the device must register the signal identity public key")
	}

	if err := u.PublishSignalDirectoryEntry(e2eeContext()); err != nil {
		t.Fatalf("PublishSignalDirectoryEntry: %v", err)
	}
	entries := server.entriesSnapshot()
	if len(entries) != 1 {
		t.Fatalf("got %d directory entries, want 1", len(entries))
	}
	entry := entries[0].GetEntry()
	if entry == nil {
		t.Fatal("the published request carries no entry")
	}
	if string(entry.IdentityPublicKey) != string(identity) {
		t.Fatal("the directory entry must publish the signal identity public key")
	}
	if entry.DeviceID != session.DeviceID() {
		t.Fatalf("entry device = %q, want %q", entry.DeviceID, session.DeviceID())
	}
}
