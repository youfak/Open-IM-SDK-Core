//go:build e2ee_cgo

package e2eemls

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/openimsdk/openim-sdk-core/v3/pkg/crypto"
	"github.com/openimsdk/openim-sdk-core/v3/pkg/deviceapi"
	pbdevice "github.com/openimsdk/protocol/device"
)

// inventoryDirectory is a directory that keeps a real count of the one-time
// KeyPackages a device has available, so a test can tell an upload that
// replenished the inventory from one that was refused.
type inventoryDirectory struct {
	*fakeDirectory

	mu        sync.Mutex
	available int
	capacity  int
	refuse    bool
	attempted []deviceapi.KeyPackageUpload
	stored    []deviceapi.KeyPackageUpload
}

func newInventoryDirectory(available, capacity int) *inventoryDirectory {
	return &inventoryDirectory{fakeDirectory: newFakeDirectory(), available: available, capacity: capacity}
}

func (d *inventoryDirectory) UploadKeyPackages(_ context.Context, packages []deviceapi.KeyPackageUpload) (*pbdevice.UploadKeyPackagesResp, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	resp := &pbdevice.UploadKeyPackagesResp{}
	for _, pkg := range packages {
		d.attempted = append(d.attempted, pkg)
		if d.refuse || d.available >= d.capacity {
			resp.Rejected++
			resp.Rejections = append(resp.Rejections, &pbdevice.KeyPackageRejection{
				KeyPackageID: pkg.KeyPackageID,
				Reason:       "the inventory of this device is full",
			})
			continue
		}
		d.available++
		resp.Accepted++
		d.stored = append(d.stored, pkg)
	}
	resp.Remaining = int32(d.available)
	return resp, nil
}

func (d *inventoryDirectory) counts() (attempted, stored, available int) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return len(d.attempted), len(d.stored), d.available
}

func newInventoryEngine(t *testing.T, dir *inventoryDirectory, userID, deviceID string) *Engine {
	t.Helper()
	ctx := context.Background()
	identity, err := DeviceIdentity(userID, deviceID)
	if err != nil {
		t.Fatalf("DeviceIdentity: %v", err)
	}
	device, err := crypto.OpenMLSDevice(ctx, identity, newMemStateStore())
	if err != nil {
		t.Fatalf("OpenMLSDevice: %v", err)
	}
	engine, err := NewEngine(device, dir, Config{
		Local:          crypto.LocalContext{UserID: userID, DeviceID: deviceID},
		CipherSuite:    CipherSuite,
		GroupAuthority: newFakeGroupAuthority(),
		Now:            func() time.Time { return time.UnixMilli(dir.nowMs) },
	})
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	t.Cleanup(func() { _ = engine.Close() })
	signatureKey, err := device.SignaturePublicKey()
	if err != nil {
		t.Fatalf("SignaturePublicKey: %v", err)
	}
	dir.publish(userID, deviceID, signatureKey)
	return engine
}

func TestEnsureKeyPackagesTopsTheInventoryUp(t *testing.T) {
	dir := newInventoryDirectory(2, 200)
	engine := newInventoryEngine(t, dir, "alice", "device-a")

	remaining, err := engine.EnsureKeyPackages(context.Background(), 5)
	if err != nil {
		t.Fatalf("EnsureKeyPackages: %v", err)
	}
	if remaining != 5 {
		t.Fatalf("the inventory holds %d packages, want 5", remaining)
	}
	attempted, stored, available := dir.counts()
	if available != 5 {
		t.Fatalf("the directory holds %d packages, want 5", available)
	}
	if stored != 3 {
		t.Fatalf("%d packages were stored, want the 3 that were missing", stored)
	}
	if attempted != stored {
		t.Fatalf("%d packages were uploaded and %d stored: a refused package must not be retried", attempted, stored)
	}
	seen := make(map[string]bool, stored)
	for _, pkg := range dir.stored {
		if seen[pkg.KeyPackageID] {
			t.Fatalf("the key package %q was published twice", pkg.KeyPackageID)
		}
		seen[pkg.KeyPackageID] = true
	}
}

func TestEnsureKeyPackagesStopsWhenTheInventoryIsFull(t *testing.T) {
	dir := newInventoryDirectory(200, 200)
	engine := newInventoryEngine(t, dir, "alice", "device-a")

	remaining, err := engine.EnsureKeyPackages(context.Background(), 5)
	if err != nil {
		t.Fatalf("EnsureKeyPackages: %v", err)
	}
	if remaining != 200 {
		t.Fatalf("the inventory holds %d packages, want 200", remaining)
	}
	_, stored, _ := dir.counts()
	if stored != 0 {
		t.Fatalf("%d packages were stored into a full inventory", stored)
	}
}

func TestEnsureKeyPackagesFailsWhenNothingCanBeStored(t *testing.T) {
	dir := newInventoryDirectory(0, 200)
	dir.refuse = true
	engine := newInventoryEngine(t, dir, "alice", "device-a")

	remaining, err := engine.EnsureKeyPackages(context.Background(), 5)
	if err == nil {
		t.Fatalf("EnsureKeyPackages reported %d packages although nothing could be stored", remaining)
	}
	if !errors.Is(err, ErrKeyPackageInventory) {
		t.Fatalf("EnsureKeyPackages error = %v, want ErrKeyPackageInventory", err)
	}
}

func TestEnsureKeyPackagesRefusesADeviceItsAccountNoLongerPublishes(t *testing.T) {
	dir := newInventoryDirectory(0, 200)
	engine := newInventoryEngine(t, dir, "alice", "device-a")
	dir.unpublish("alice", "device-a")

	if _, err := engine.EnsureKeyPackages(context.Background(), 5); !errors.Is(err, ErrLocalDeviceNotEligible) {
		t.Fatalf("EnsureKeyPackages error = %v, want ErrLocalDeviceNotEligible", err)
	}
	attempted, _, _ := dir.counts()
	if attempted != 0 {
		t.Fatalf("%d packages were uploaded for a device that is no longer published", attempted)
	}
}

func TestEnsureKeyPackagesRefusesAnUnreasonableTarget(t *testing.T) {
	dir := newInventoryDirectory(0, 200)
	engine := newInventoryEngine(t, dir, "alice", "device-a")

	for _, target := range []int{0, -1, maxEnsureTarget + 1} {
		if _, err := engine.EnsureKeyPackages(context.Background(), target); !errors.Is(err, ErrInvalidRequest) {
			t.Fatalf("EnsureKeyPackages(%d) error = %v, want ErrInvalidRequest", target, err)
		}
	}
}
