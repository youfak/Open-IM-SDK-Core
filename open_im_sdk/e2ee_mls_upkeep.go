// Copyright © 2023 OpenIM SDK. All rights reserved.
// Licensed under the GNU Affero General Public License, version 3.

package open_im_sdk

import (
	"context"
	cryptorand "crypto/rand"
	"encoding/hex"
	"fmt"
	"sync"
	"time"

	"github.com/openimsdk/openim-sdk-core/v3/pkg/ccontext"
	"github.com/openimsdk/tools/log"
)

// Automatic upkeep of the one-time MLS KeyPackage inventory of this device.
//
// A peer consumes one KeyPackage every time it adds this device to a group,
// and the directory refuses an add when the inventory of the target device is
// exhausted. The inventory therefore belongs to the group engine: it is
// brought up when the engine is installed, it is brought up again when the
// long connection comes back, and it is looked at again while the engine
// serves the message path.
//
// # Rules
//
//   - Nothing here fails the call that installs the engine and nothing here
//     blocks it: the upkeep runs on a goroutine of its own.
//   - Nothing here ever falls back to another protocol or to plaintext. A
//     device whose inventory cannot be brought up simply cannot be added to a
//     new group until it can, and the next trigger or the next interval tries
//     again.
//   - A device its own account no longer publishes is never replenished: the
//     inventory is only ever brought up for a device the directory still
//     publishes.

const (
	// defaultMLSKeyPackageTarget is the inventory the upkeep brings this
	// device to. It stays below the default capacity of the directory, so a
	// deployment that keeps the default never refuses the top-up.
	defaultMLSKeyPackageTarget = 100
	// mlsKeyPackageUpkeepInterval is how often the upkeep re-reads the
	// inventory while the group engine is installed. The directory offers no
	// way to read the inventory without uploading, and packages expire, so a
	// device that stays connected for days must look again.
	mlsKeyPackageUpkeepInterval = time.Hour
	// mlsKeyPackageTriggerGap is the shortest time between a run that
	// succeeded and a run that a trigger starts. It keeps a burst of triggers
	// from turning into a burst of uploads the directory would refuse. A run
	// that failed leaves the inventory unknown, so it never holds a trigger
	// back.
	mlsKeyPackageTriggerGap = time.Minute
	// mlsKeyPackageStopTimeout bounds how long closing the group engine waits
	// for a run that is in flight.
	mlsKeyPackageStopTimeout = 5 * time.Second
)

// mlsUpkeepOverrides overrides the parameters of the automatic upkeep of one
// session. A zero field means the default of this build.
type mlsUpkeepOverrides struct {
	target int
	tick   time.Duration
	minGap time.Duration
}

// mlsKeyPackageUpkeep keeps the one-time KeyPackage inventory of one device at
// its target.
//
// It runs one run at a time on a goroutine of its own: a trigger that arrives
// while a run is in flight collapses into a single run that follows it, a
// trigger that follows a successful run too closely is dropped, and a run that
// panics is contained, so a failure can never take the application down.
type mlsKeyPackageUpkeep struct {
	ensure func(ctx context.Context, target int) (int, error)
	target int
	tick   time.Duration
	minGap time.Duration
	report func(ctx context.Context, remaining int, err error)

	mu          sync.Mutex
	stopCh      chan struct{}
	doneCh      chan struct{}
	triggers    chan struct{}
	cancelRun   context.CancelFunc
	lastSuccess time.Time
	succeeded   bool
}

func newMLSKeyPackageUpkeep(ensure func(context.Context, int) (int, error), target int,
	tick, minGap time.Duration, report func(context.Context, int, error)) *mlsKeyPackageUpkeep {
	return &mlsKeyPackageUpkeep{ensure: ensure, target: target, tick: tick, minGap: minGap, report: report}
}

// start begins the upkeep. It is idempotent: an upkeep that already runs is
// left alone. The first run happens at once.
func (k *mlsKeyPackageUpkeep) start(ctx context.Context) {
	k.mu.Lock()
	if k.stopCh != nil {
		k.mu.Unlock()
		return
	}
	stop := make(chan struct{})
	done := make(chan struct{})
	triggers := make(chan struct{}, 1)
	k.stopCh, k.doneCh, k.triggers = stop, done, triggers
	k.mu.Unlock()

	go func() {
		defer close(done)
		var tickC <-chan time.Time
		if k.tick > 0 {
			ticker := time.NewTicker(k.tick)
			defer ticker.Stop()
			tickC = ticker.C
		}
		// The inventory is brought up at once: a device that comes back must
		// be addable without waiting for the next interval.
		k.runOnce(ctx)
		for {
			select {
			case <-stop:
				return
			case <-triggers:
				if k.dueForTrigger() {
					k.runOnce(ctx)
				}
			case <-tickC:
				k.runOnce(ctx)
			}
		}
	}()
}

// trigger asks for a run. It never blocks the caller and it never queues more
// than one run.
func (k *mlsKeyPackageUpkeep) trigger() {
	k.mu.Lock()
	triggers := k.triggers
	k.mu.Unlock()
	if triggers == nil {
		return
	}
	select {
	case triggers <- struct{}{}:
	default:
	}
}

// stop ends the upkeep, cancels the run that is in flight and waits for it.
// It reports whether the upkeep ended within timeout; an upkeep that was not
// running ends at once.
func (k *mlsKeyPackageUpkeep) stop(timeout time.Duration) bool {
	k.mu.Lock()
	stop, done, cancel := k.stopCh, k.doneCh, k.cancelRun
	k.stopCh, k.doneCh, k.triggers, k.cancelRun = nil, nil, nil, nil
	k.mu.Unlock()
	if stop == nil {
		return true
	}
	close(stop)
	if cancel != nil {
		cancel()
	}
	select {
	case <-done:
		return true
	case <-time.After(timeout):
		return false
	}
}

// running reports whether the upkeep runs.
func (k *mlsKeyPackageUpkeep) running() bool {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.stopCh != nil
}

// dueForTrigger reports whether a trigger may start a run.
func (k *mlsKeyPackageUpkeep) dueForTrigger() bool {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.minGap <= 0 || !k.succeeded {
		return true
	}
	return time.Since(k.lastSuccess) >= k.minGap
}

// runOnce performs one run, unless the upkeep was stopped meanwhile.
func (k *mlsKeyPackageUpkeep) runOnce(base context.Context) {
	k.mu.Lock()
	if k.stopCh == nil {
		k.mu.Unlock()
		return
	}
	runCtx, cancel := context.WithCancel(base)
	k.cancelRun = cancel
	k.mu.Unlock()

	remaining, err := k.runSafely(runCtx)

	cancel()
	k.mu.Lock()
	k.cancelRun = nil
	if err == nil {
		k.lastSuccess = time.Now()
		k.succeeded = true
	}
	k.mu.Unlock()

	if k.report != nil {
		k.report(runCtx, remaining, err)
	}
}

// runSafely performs the run and contains a panic inside it: the upkeep runs
// on a goroutine of its own, so a panic that escaped it would take the whole
// application down.
func (k *mlsKeyPackageUpkeep) runSafely(ctx context.Context) (remaining int, err error) {
	defer func() {
		if p := recover(); p != nil {
			remaining, err = 0, fmt.Errorf("open_im_sdk: the key package upkeep panicked: %v", p)
		}
	}()
	return k.ensure(ctx, k.target)
}

// mlsUpkeepConfig returns the parameters of the automatic upkeep of this
// session: the overrides of the session, or the defaults of this build.
func (u *UserContext) mlsUpkeepConfig() (target int, tick, minGap time.Duration) {
	target, tick, minGap = defaultMLSKeyPackageTarget, mlsKeyPackageUpkeepInterval, mlsKeyPackageTriggerGap
	if u.mlsUpkeep.target > 0 {
		target = u.mlsUpkeep.target
	}
	if u.mlsUpkeep.tick > 0 {
		tick = u.mlsUpkeep.tick
	}
	if u.mlsUpkeep.minGap > 0 {
		minGap = u.mlsUpkeep.minGap
	}
	return target, tick, minGap
}

// startMLSKeyPackageUpkeep keeps the one-time KeyPackage inventory of this
// device up for as long as the group engine is installed.
//
// It is idempotent, it never fails the call that installs the engine and it
// never blocks it.
func (u *UserContext) startMLSKeyPackageUpkeep() {
	if u == nil || u.mlsEngineOrNil() == nil {
		return
	}
	target, tick, minGap := u.mlsUpkeepConfig()
	u.mlsUpkeepMu.Lock()
	if u.mlsUpkeepRunner == nil {
		u.mlsUpkeepRunner = newMLSKeyPackageUpkeep(u.ensureMLSKeyPackagesForUpkeep,
			target, tick, minGap, u.reportMLSKeyPackageUpkeep)
	}
	runner := u.mlsUpkeepRunner
	u.mlsUpkeepMu.Unlock()
	runner.start(u.Context())
}

// triggerMLSKeyPackageUpkeep asks the upkeep of this device for a run. It
// returns at once and it does nothing while no upkeep runs.
func (u *UserContext) triggerMLSKeyPackageUpkeep() {
	if u == nil {
		return
	}
	u.mlsUpkeepMu.Lock()
	runner := u.mlsUpkeepRunner
	u.mlsUpkeepMu.Unlock()
	if runner == nil {
		return
	}
	runner.trigger()
}

// stopMLSKeyPackageUpkeep ends the upkeep of this device. It is idempotent.
func (u *UserContext) stopMLSKeyPackageUpkeep() {
	if u == nil {
		return
	}
	u.mlsUpkeepMu.Lock()
	runner := u.mlsUpkeepRunner
	u.mlsUpkeepRunner = nil
	u.mlsUpkeepMu.Unlock()
	if runner == nil {
		return
	}
	if !runner.stop(mlsKeyPackageStopTimeout) {
		log.ZWarn(u.Context(), "the key package upkeep of this device did not end in time", nil)
	}
}

// onLongConnConnected is what the long connection runs every time it was
// established. It returns at once: the upkeep runs on a goroutine of its own.
func (u *UserContext) onLongConnConnected() {
	u.triggerMLSKeyPackageUpkeep()
	u.triggerMLSReconciliation()
	// A revocation may have happened while this device was away, so the
	// account is asked again whether it still publishes this device.
	go u.checkOwnDeviceEligibilitySafely(u.Context())
	// Deletions recorded while this device was away are pulled and applied in
	// the background; an error stops that conversation and is reported as a
	// typed security event, never as "nothing was deleted".
	go u.syncTombstonesSafely(u.Context())
}

// ensureMLSKeyPackagesForUpkeep is what one run of the upkeep asks of this
// session.
func (u *UserContext) ensureMLSKeyPackagesForUpkeep(ctx context.Context, target int) (int, error) {
	return u.EnsureMLSKeyPackages(u.mlsUpkeepContext(ctx), target)
}

// mlsUpkeepContext returns a context that carries an operation identifier of
// its own: the server binds an operation identifier to exactly one request, so
// two runs must never share one.
func (u *UserContext) mlsUpkeepContext(ctx context.Context) context.Context {
	buf := make([]byte, 8)
	if _, err := cryptorand.Read(buf); err != nil {
		// Without a random suffix two runs could share an identifier, so the
		// request is refused rather than issued with a weak one.
		return ccontext.WithOperationID(ctx, "")
	}
	return ccontext.WithOperationID(ctx, "e2ee-mls-keypackage-upkeep-"+hex.EncodeToString(buf))
}

// reportMLSKeyPackageUpkeep logs what one run of the upkeep found. It carries
// no key material, no body and no ciphertext: only the size of the inventory
// and the reason a run failed.
func (u *UserContext) reportMLSKeyPackageUpkeep(ctx context.Context, remaining int, err error) {
	if err != nil {
		log.ZWarn(ctx, "the key package inventory of this device could not be brought up", err)
		return
	}
	log.ZDebug(ctx, "the key package inventory of this device is up", "remaining", remaining)
}
