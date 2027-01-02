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
	"github.com/openimsdk/openim-sdk-core/v3/pkg/sdkerrs"
	"github.com/openimsdk/tools/log"
)

// The automatic reconciliation of the groups of this device.
//
// The membership the server lists decides who takes part in a group, so the
// groups this device holds are brought in line with it without the
// application asking for it: the long connection coming up asks for a round,
// an interval covers a device that stays connected, and an application that
// learned of a revocation asks for a round itself.
//
// # Rules
//
//   - A round needs the server, so installing the group engine starts no
//     round: the connection coming up is the first trigger.
//   - Nothing here fails the call that installs the engine and nothing here
//     blocks it: a round runs on a goroutine of its own.
//   - A conversation that cannot be reconciled does not stop the others.
//   - Nothing here ever falls back to another protocol or to plaintext, and
//     nothing here decides who may be added or removed: the engine decides
//     that, and the plan it produces is applied by the surface that records
//     and delivers a change.
//   - A round that panics is contained, so a failure can never take the
//     application down.

const (
	// mlsReconciliationInterval is how often the groups of a device that
	// stays connected are reconciled with the membership of the server.
	mlsReconciliationInterval = time.Hour
	// mlsReconciliationTriggerGap is the shortest time between a round that
	// succeeded and a round that a trigger starts. A round that failed leaves
	// the membership unknown, so it never holds a trigger back.
	mlsReconciliationTriggerGap = time.Minute
	// mlsReconciliationStopTimeout bounds how long closing the group engine
	// waits for a round that is in flight.
	mlsReconciliationStopTimeout = 5 * time.Second
)

// mlsReconciliationUpkeep reconciles the groups of one device.
//
// It runs one round at a time on a goroutine of its own: a trigger that
// arrives while a round is in flight collapses into a single round that
// follows it, a trigger that follows a successful round too closely is
// dropped, and a round that panics is contained.
type mlsReconciliationUpkeep struct {
	run    func(context.Context) error
	tick   time.Duration
	minGap time.Duration
	report func(context.Context, error)

	mu          sync.Mutex
	stopCh      chan struct{}
	doneCh      chan struct{}
	triggers    chan struct{}
	cancelRun   context.CancelFunc
	lastSuccess time.Time
	succeeded   bool
}

func newMLSReconciliationUpkeep(run func(context.Context) error, tick, minGap time.Duration,
	report func(context.Context, error)) *mlsReconciliationUpkeep {
	return &mlsReconciliationUpkeep{run: run, tick: tick, minGap: minGap, report: report}
}

// start begins the upkeep. It is idempotent: an upkeep that already runs is
// left alone. It starts no round.
func (k *mlsReconciliationUpkeep) start(ctx context.Context) {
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

// trigger asks for a round. It never blocks the caller and it never queues
// more than one round.
func (k *mlsReconciliationUpkeep) trigger() {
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

// stop ends the upkeep, cancels the round that is in flight and waits for it.
// It reports whether the upkeep ended within timeout; an upkeep that was not
// running ends at once.
func (k *mlsReconciliationUpkeep) stop(timeout time.Duration) bool {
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
func (k *mlsReconciliationUpkeep) running() bool {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.stopCh != nil
}

// dueForTrigger reports whether a trigger may start a round.
func (k *mlsReconciliationUpkeep) dueForTrigger() bool {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.minGap <= 0 || !k.succeeded {
		return true
	}
	return time.Since(k.lastSuccess) >= k.minGap
}

// runOnce performs one round, unless the upkeep was stopped meanwhile.
func (k *mlsReconciliationUpkeep) runOnce(base context.Context) {
	k.mu.Lock()
	if k.stopCh == nil {
		k.mu.Unlock()
		return
	}
	runCtx, cancel := context.WithCancel(base)
	k.cancelRun = cancel
	k.mu.Unlock()

	err := k.runSafely(runCtx)

	cancel()
	k.mu.Lock()
	k.cancelRun = nil
	if err == nil {
		k.lastSuccess = time.Now()
		k.succeeded = true
	}
	k.mu.Unlock()

	if k.report != nil {
		k.report(runCtx, err)
	}
}

// runSafely performs the round and contains a panic inside it: the upkeep
// runs on a goroutine of its own, so a panic that escaped it would take the
// whole application down.
func (k *mlsReconciliationUpkeep) runSafely(ctx context.Context) (err error) {
	defer func() {
		if p := recover(); p != nil {
			err = fmt.Errorf("open_im_sdk: the reconciliation of the groups panicked: %v", p)
		}
	}()
	return k.run(ctx)
}

// reconcileConversations reconciles every conversation and reports the first
// reason one of them could not be reconciled.
//
// A conversation that cannot be reconciled never stops the others: a group
// that holds an undelivered change, or one whose membership cannot be read,
// must not leave every other group of this device unattended.
func reconcileConversations(ctx context.Context, conversations []string,
	each func(context.Context, string) error) error {
	var firstErr error
	for _, conversation := range conversations {
		if err := each(ctx, conversation); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

// reconcileMLSGroups performs one round over every group this device holds.
func (u *UserContext) reconcileMLSGroups(ctx context.Context) error {
	engine := u.mlsEngineOrNil()
	if engine == nil {
		return errNoMLSEngine
	}
	if u.conversation == nil {
		return sdkerrs.ErrSDKNotInit.WrapMsg("reconcileMLSGroups")
	}
	conversations, err := engine.Groups(ctx)
	if err != nil {
		return fmt.Errorf("open_im_sdk: the groups of this device were not read: %w", err)
	}
	return reconcileConversations(ctx, conversations, func(ctx context.Context, conversation string) error {
		// Every conversation gets an operation identifier of its own: the
		// server binds one identifier to exactly one request.
		_, err := u.ReconcileMLSGroupToServer(u.mlsReconcileContext(ctx), conversation)
		return err
	})
}

// mlsReconcileContext returns a context that carries an operation identifier
// of its own.
func (u *UserContext) mlsReconcileContext(ctx context.Context) context.Context {
	buf := make([]byte, 8)
	if _, err := cryptorand.Read(buf); err != nil {
		// Without a random suffix two rounds could share an identifier, so
		// the request is refused rather than issued with a weak one.
		return ccontext.WithOperationID(ctx, "")
	}
	return ccontext.WithOperationID(ctx, "e2ee-mls-reconcile-"+hex.EncodeToString(buf))
}

// startMLSReconciliation keeps the groups of this device in line with the
// membership the server lists for as long as the group engine is installed.
//
// It is idempotent, it never fails the call that installs the engine and it
// never blocks it. It starts no round.
func (u *UserContext) startMLSReconciliation() {
	if u == nil || u.mlsEngineOrNil() == nil {
		return
	}
	u.mlsReconcileMu.Lock()
	if u.mlsReconcileRunner == nil {
		u.mlsReconcileRunner = newMLSReconciliationUpkeep(u.reconcileMLSGroups,
			mlsReconciliationInterval, mlsReconciliationTriggerGap, u.reportMLSReconciliation)
	}
	runner := u.mlsReconcileRunner
	u.mlsReconcileMu.Unlock()
	runner.start(u.Context())
}

// triggerMLSReconciliation asks the upkeep of this device for a round. It
// returns at once and it does nothing while no upkeep runs.
func (u *UserContext) triggerMLSReconciliation() {
	if u == nil {
		return
	}
	u.mlsReconcileMu.Lock()
	runner := u.mlsReconcileRunner
	u.mlsReconcileMu.Unlock()
	if runner == nil {
		return
	}
	runner.trigger()
}

// stopMLSReconciliation ends the upkeep of this device. It is idempotent.
func (u *UserContext) stopMLSReconciliation() {
	if u == nil {
		return
	}
	u.mlsReconcileMu.Lock()
	runner := u.mlsReconcileRunner
	u.mlsReconcileRunner = nil
	u.mlsReconcileMu.Unlock()
	if runner == nil {
		return
	}
	if !runner.stop(mlsReconciliationStopTimeout) {
		log.ZWarn(u.Context(), "the reconciliation of the groups of this device did not end in time", nil)
	}
}

// mlsReconciliationRunning reports whether the upkeep of this device runs.
func (u *UserContext) mlsReconciliationRunning() bool {
	if u == nil {
		return false
	}
	u.mlsReconcileMu.Lock()
	runner := u.mlsReconcileRunner
	u.mlsReconcileMu.Unlock()
	return runner != nil && runner.running()
}

// reportMLSReconciliation logs what one round found. It carries no key
// material, no body and no ciphertext: only the reason a round failed.
func (u *UserContext) reportMLSReconciliation(ctx context.Context, err error) {
	if err != nil {
		log.ZWarn(ctx, "the groups of this device could not be reconciled with the membership of the server", err)
		return
	}
	log.ZDebug(ctx, "the groups of this device were reconciled with the membership of the server")
}

// TriggerMLSReconciliation asks for a round of reconciliation of the groups
// of this device.
//
// An application that learned of a revocation from its own business system
// asks for a round here: a notice proves nothing until the evidence behind it
// was verified, and the round is what verifies it. It returns at once.
func TriggerMLSReconciliation() {
	if IMUserContext == nil {
		return
	}
	IMUserContext.triggerMLSReconciliation()
}
