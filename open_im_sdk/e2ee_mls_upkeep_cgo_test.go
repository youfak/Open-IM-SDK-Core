// Copyright © 2023 OpenIM SDK. All rights reserved.
// Licensed under the GNU Affero General Public License, version 3.

//go:build e2ee_cgo

package open_im_sdk

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/openimsdk/openim-sdk-core/v3/pkg/deviceapi"
	"github.com/openimsdk/openim-sdk-core/v3/pkg/deviceenroll"
	"github.com/openimsdk/openim-sdk-core/v3/pkg/identity"
	pbdevice "github.com/openimsdk/protocol/device"
)

// inventoryServer keeps a real count of the one-time KeyPackages this device
// has available, the way the device trust service does: an upload that would
// exceed the capacity is refused and the answer reports what is left.
type inventoryServer struct {
	*stubKeyPackageServer

	mu        sync.Mutex
	available int
	capacity  int
	uploads   int
	ids       map[string]bool
}

func newInventoryServer(capacity int) *inventoryServer {
	return &inventoryServer{
		stubKeyPackageServer: &stubKeyPackageServer{},
		capacity:             capacity,
		ids:                  make(map[string]bool),
	}
}

func (s *inventoryServer) post(ctx context.Context, api string, req, resp any) error {
	if api != deviceapi.RouteUploadKeyPackages {
		return s.stubKeyPackageServer.post(ctx, api, req, resp)
	}
	in, ok := req.(*pbdevice.UploadKeyPackagesReq)
	if !ok {
		return fmt.Errorf("test: unexpected request %T", req)
	}
	out, ok := resp.(*pbdevice.UploadKeyPackagesResp)
	if !ok {
		return fmt.Errorf("test: unexpected response %T", resp)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.uploads++
	for _, pkg := range in.GetKeyPackages() {
		id := pkg.GetKeyPackageID()
		if s.ids[id] || s.available >= s.capacity {
			out.Rejected++
			out.Rejections = append(out.Rejections, &pbdevice.KeyPackageRejection{
				KeyPackageID: id,
				Reason:       "the inventory of this device is full",
			})
			continue
		}
		s.ids[id] = true
		s.available++
		out.Accepted++
	}
	out.Remaining = int32(s.available)
	return nil
}

func (s *inventoryServer) counts() (uploads, available int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.uploads, s.available
}

// consume stands for a peer that claimed n packages of this device.
func (s *inventoryServer) consume(n int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.available -= n
	if s.available < 0 {
		s.available = 0
	}
}

// consumeAll stands for peers that claimed every package of this device.
func (s *inventoryServer) consumeAll() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.available = 0
}

// unpublish stands for an account that no longer publishes this device.
func (s *inventoryServer) unpublish() {
	s.stubKeyPackageServer.mu.Lock()
	s.stubKeyPackageServer.published = nil
	s.stubKeyPackageServer.mu.Unlock()
}

func openInventorySession(t *testing.T, storage identity.SecureStorage, server *inventoryServer) *deviceenroll.Session {
	t.Helper()
	session, err := deviceenroll.Open(context.Background(), deviceenroll.Config{
		AccountID: "user-1",
		TenantID:  "tenant-1",
		Storage:   storage,
		Post:      server.post,
	})
	if err != nil {
		t.Fatalf("deviceenroll.Open: %v", err)
	}
	return session
}

func waitForInventory(t *testing.T, server *inventoryServer, want int) {
	t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		if _, available := server.counts(); available >= want {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	_, available := server.counts()
	t.Fatalf("the inventory holds %d packages, want at least %d", available, want)
}

// settleInventory waits until no upload happened for a while, so that a run
// that was still in flight cannot be mistaken for a run a test triggered.
func settleInventory(t *testing.T, server *inventoryServer) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	last, quiet := -1, 0
	for time.Now().Before(deadline) {
		uploads, _ := server.counts()
		if uploads == last {
			quiet++
			if quiet >= 10 {
				return
			}
		} else {
			last, quiet = uploads, 0
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("uploads never settled")
}

// enableGroupsForUpkeep installs both engines of a session and publishes the
// directory entry of this device, so that the upkeep may replenish.
func enableGroupsForUpkeep(t *testing.T, u *UserContext) {
	t.Helper()
	if err := u.EnableSignalE2EE(e2eeContext(), policySuite); err != nil {
		t.Fatalf("EnableSignalE2EE: %v", err)
	}
	if err := u.EnableMLSE2EE(e2eeContext()); err != nil {
		t.Fatalf("EnableMLSE2EE: %v", err)
	}
	if err := u.PublishMLSDirectoryEntry(e2eeContext()); err != nil {
		t.Fatalf("PublishMLSDirectoryEntry: %v", err)
	}
}

// Enabling group encryption brings the inventory of this device up to the
// target of this build, so a peer may add it to a group at once.
func TestEnablingGroupEncryptionReplenishesTheKeyPackageInventory(t *testing.T) {
	server := newInventoryServer(200)
	session := openInventorySession(t, newMemoryDeviceStorage(), server)
	defer func() { _ = session.Close() }()

	u := policyContextFor(session)
	enableGroupsForUpkeep(t, u)
	defer u.closeMLSEngine(context.Background())
	defer u.closeSignalEngine(context.Background())

	waitForInventory(t, server, defaultMLSKeyPackageTarget)
}

// A later run restores the group engine and brings the inventory up again,
// without the application asking for it.
func TestRestoringTheGroupEngineReplenishesTheKeyPackageInventory(t *testing.T) {
	storage := newMemoryDeviceStorage()
	server := newInventoryServer(200)
	ctx := context.Background()

	first := openInventorySession(t, storage, server)
	u1 := policyContextFor(first)
	enableGroupsForUpkeep(t, u1)
	waitForInventory(t, server, defaultMLSKeyPackageTarget)
	u1.closeMLSEngine(ctx)
	u1.closeSignalEngine(ctx)
	if err := first.Close(); err != nil {
		t.Fatalf("first session Close: %v", err)
	}

	server.consume(60)

	second := openInventorySession(t, storage, server)
	defer func() { _ = second.Close() }()
	u2 := policyContextFor(second)
	defer u2.closeSignalEngine(ctx)
	defer u2.closeMLSEngine(ctx)

	u2.restoreE2EEPolicy(e2eeContext())
	waitForInventory(t, server, defaultMLSKeyPackageTarget)
}

// A connection that comes back brings the inventory up again: the packages a
// peer consumed while this device was away must not leave it unaddable.
func TestReconnectingReplenishesTheKeyPackageInventory(t *testing.T) {
	server := newInventoryServer(200)
	session := openInventorySession(t, newMemoryDeviceStorage(), server)
	defer func() { _ = session.Close() }()

	u := policyContextFor(session)
	u.mlsUpkeep = mlsUpkeepOverrides{target: 5, minGap: time.Nanosecond}
	enableGroupsForUpkeep(t, u)
	defer u.closeMLSEngine(context.Background())
	defer u.closeSignalEngine(context.Background())

	waitForInventory(t, server, 5)
	settleInventory(t, server)

	server.consumeAll()
	u.onLongConnConnected()
	waitForInventory(t, server, 5)
}

// A device its account no longer publishes is never replenished: a revoked
// device may not publish key material at all.
func TestARevokedDeviceIsNeverReplenished(t *testing.T) {
	server := newInventoryServer(200)
	session := openInventorySession(t, newMemoryDeviceStorage(), server)
	defer func() { _ = session.Close() }()

	u := policyContextFor(session)
	u.mlsUpkeep = mlsUpkeepOverrides{target: 5, minGap: time.Nanosecond}
	enableGroupsForUpkeep(t, u)
	defer u.closeMLSEngine(context.Background())
	defer u.closeSignalEngine(context.Background())

	waitForInventory(t, server, 5)
	settleInventory(t, server)

	server.unpublish()
	server.consumeAll()
	before, _ := server.counts()

	u.onLongConnConnected()
	time.Sleep(300 * time.Millisecond)

	uploads, available := server.counts()
	if uploads != before {
		t.Fatalf("%d uploads happened after the account stopped publishing this device, want none", uploads-before)
	}
	if available != 0 {
		t.Fatalf("the inventory holds %d packages, want 0", available)
	}
}

// Closing the group engine ends the upkeep: nothing is uploaded for a device
// that no longer serves groups.
func TestClosingTheGroupEngineStopsTheUpkeep(t *testing.T) {
	server := newInventoryServer(200)
	session := openInventorySession(t, newMemoryDeviceStorage(), server)
	defer func() { _ = session.Close() }()

	u := policyContextFor(session)
	u.mlsUpkeep = mlsUpkeepOverrides{target: 5, minGap: time.Nanosecond}
	enableGroupsForUpkeep(t, u)
	defer u.closeSignalEngine(context.Background())

	waitForInventory(t, server, 5)
	settleInventory(t, server)

	u.closeMLSEngine(context.Background())
	server.consumeAll()
	before, _ := server.counts()

	u.onLongConnConnected()
	time.Sleep(300 * time.Millisecond)

	uploads, available := server.counts()
	if uploads != before {
		t.Fatalf("%d uploads happened after the group engine was closed, want none", uploads-before)
	}
	if available != 0 {
		t.Fatalf("the inventory holds %d packages, want 0", available)
	}
}
