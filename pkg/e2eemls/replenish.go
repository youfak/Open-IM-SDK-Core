package e2eemls

import (
	"context"
	"errors"
	"fmt"

	"github.com/openimsdk/openim-sdk-core/v3/pkg/deviceapi"
)

const (
	// maxEnsureTarget is the largest inventory one call may ask for. The
	// directory caps the inventory of a device as well, so asking for more
	// than this build ever needs would only produce refused uploads.
	maxEnsureTarget = 200
	// maxUploadBatch bounds one upload round.
	maxUploadBatch = 50
	// maxEnsureRounds bounds the rounds one call performs: the probe that
	// reads the inventory and the batches that follow it.
	maxEnsureRounds = 8
)

// ErrKeyPackageInventory means the one-time KeyPackage inventory of this
// device could not be brought to the requested size. It never carries key
// material.
var ErrKeyPackageInventory = errors.New("e2eemls: the key package inventory cannot be replenished")

// EnsureKeyPackages brings the one-time KeyPackage inventory of this device up
// to target and returns the inventory the directory reports afterwards.
//
// A peer consumes one KeyPackage every time it adds this device to a group,
// and the directory refuses an add when the inventory of the target device is
// exhausted. Nothing here ever falls back to another protocol or to
// plaintext: a device that cannot be added simply cannot be added until it
// replenished.
//
// # Rules
//
//   - The inventory is read from the answer of an upload, because the
//     directory offers no way to read it without uploading. The first round
//     therefore uploads a single package; every later round uploads exactly
//     what is missing. An inventory that is already full refuses that probe
//     and stores nothing.
//   - A device its own account no longer publishes replenishes nothing: a
//     revoked device may not publish key material at all.
//   - Every package is freshly generated, so a consumed package is never
//     offered again.
//   - An inventory that cannot be brought to target is an error, never a
//     silent shortfall.
func (e *Engine) EnsureKeyPackages(ctx context.Context, target int) (int, error) {
	if target <= 0 || target > maxEnsureTarget {
		return 0, fmt.Errorf("e2eemls: %w: the target inventory must be between 1 and %d",
			ErrInvalidRequest, maxEnsureTarget)
	}
	if _, err := e.entryFor(ctx, e.local.UserID, e.local.DeviceID); err != nil {
		return 0, fmt.Errorf("e2eemls: device %q of %q: %w (%v)",
			e.local.DeviceID, e.local.UserID, ErrLocalDeviceNotEligible, err)
	}

	e.replenishMu.Lock()
	defer e.replenishMu.Unlock()

	remaining := -1
	for round := 0; round < maxEnsureRounds; round++ {
		batch := 1
		if remaining >= 0 {
			if remaining >= target {
				return remaining, nil
			}
			batch = target - remaining
			if batch > maxUploadBatch {
				batch = maxUploadBatch
			}
		}
		packages, err := e.generateKeyPackages(ctx, batch)
		if err != nil {
			return 0, err
		}
		resp, err := e.dir.UploadKeyPackages(e.withOperationID(ctx), packages)
		if resp != nil {
			remaining = int(resp.Remaining)
		}
		if err != nil && (resp == nil || !errors.Is(err, deviceapi.ErrNoKeyPackageAccepted)) {
			return 0, fmt.Errorf("e2eemls: %w: %v", ErrKeyPackageInventory, err)
		}
		if resp == nil {
			return 0, fmt.Errorf("e2eemls: %w: the directory answered nothing", ErrKeyPackageInventory)
		}
		if remaining >= target {
			return remaining, nil
		}
		if resp.Accepted == 0 {
			return 0, fmt.Errorf("e2eemls: %w: nothing was stored and %d of %d packages are available",
				ErrKeyPackageInventory, remaining, target)
		}
	}
	return 0, fmt.Errorf("e2eemls: %w: %d of %d packages are available after %d rounds",
		ErrKeyPackageInventory, remaining, target, maxEnsureRounds)
}
