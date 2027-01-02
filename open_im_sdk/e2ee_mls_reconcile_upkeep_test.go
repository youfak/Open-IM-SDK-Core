// Copyright © 2023 OpenIM SDK. All rights reserved.
// Licensed under the GNU Affero General Public License, version 3.

package open_im_sdk

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"
)

// The automatic reconciliation of the groups of this device.
//
// A round needs the server, so it is not started by the installation of the
// group engine: the long connection coming up is the first trigger, the
// interval covers a device that stays connected, and an application that
// learned of a revocation asks for a round itself.

// reconcileRecorder stands for one round: it records every round the upkeep
// asks for, and it can hold a round in flight, panic in one, or observe that
// a round was cancelled.
type reconcileRecorder struct {
	mu    sync.Mutex
	calls int

	gate      chan struct{}
	started   chan struct{}
	cancelled chan struct{}
	panicOn   int
	failOn    int
}

func newReconcileRecorder() *reconcileRecorder {
	return &reconcileRecorder{
		started:   make(chan struct{}, 64),
		cancelled: make(chan struct{}, 8),
	}
}

func (r *reconcileRecorder) run(ctx context.Context) error {
	r.mu.Lock()
	r.calls++
	call := r.calls
	gate, panicOn, failOn := r.gate, r.panicOn, r.failOn
	r.mu.Unlock()

	select {
	case r.started <- struct{}{}:
	default:
	}

	if gate != nil {
		select {
		case <-gate:
		case <-ctx.Done():
			select {
			case r.cancelled <- struct{}{}:
			default:
			}
			return ctx.Err()
		}
	}
	if panicOn == call {
		panic("test: the round panicked")
	}
	if failOn == call {
		return errors.New("test: the round failed")
	}
	return nil
}

func (r *reconcileRecorder) count() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.calls
}

func (r *reconcileRecorder) waitFor(t *testing.T, calls int) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if r.count() >= calls {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("%d rounds happened, want at least %d", r.count(), calls)
}

// Installing the group engine starts no round: a round needs the server, so
// the connection coming up is the first trigger.
func TestReconciliationWaitsForATriggerWhenItStarts(t *testing.T) {
	rec := newReconcileRecorder()
	k := newMLSReconciliationUpkeep(rec.run, time.Hour, 0, nil)
	k.start(context.Background())
	defer k.stop(time.Second)

	time.Sleep(50 * time.Millisecond)
	if got := rec.count(); got != 0 {
		t.Fatalf("%d rounds happened, want none before a trigger", got)
	}
	if !k.running() {
		t.Fatal("an upkeep that was started must run")
	}
	k.trigger()
	rec.waitFor(t, 1)
}

// Triggers that arrive while a round is in flight collapse into one round
// that follows it, and a trigger never blocks the caller.
func TestReconciliationCoalescesTheTriggersOfARoundInFlight(t *testing.T) {
	rec := newReconcileRecorder()
	rec.gate = make(chan struct{})
	k := newMLSReconciliationUpkeep(rec.run, time.Hour, 0, nil)
	k.start(context.Background())
	defer k.stop(time.Second)

	k.trigger()
	rec.waitFor(t, 1)
	for i := 0; i < 5; i++ {
		k.trigger()
	}
	close(rec.gate)

	rec.waitFor(t, 2)
	time.Sleep(100 * time.Millisecond)
	if got := rec.count(); got != 2 {
		t.Fatalf("%d rounds happened, want 2: five triggers during one round must collapse into one", got)
	}
}

// A trigger that follows a round too closely is dropped: a burst of triggers
// must not become a burst of directory reads.
func TestReconciliationDropsATriggerThatFollowsARoundTooClosely(t *testing.T) {
	rec := newReconcileRecorder()
	k := newMLSReconciliationUpkeep(rec.run, time.Hour, time.Hour, nil)
	k.start(context.Background())
	defer k.stop(time.Second)

	k.trigger()
	rec.waitFor(t, 1)
	time.Sleep(50 * time.Millisecond)
	k.trigger()
	time.Sleep(150 * time.Millisecond)
	if got := rec.count(); got != 1 {
		t.Fatalf("%d rounds happened, want 1: a trigger inside the minimum gap must not start a round", got)
	}
}

// The interval covers a device that stays connected.
func TestReconciliationRunsAgainAfterTheInterval(t *testing.T) {
	rec := newReconcileRecorder()
	k := newMLSReconciliationUpkeep(rec.run, 20*time.Millisecond, 0, nil)
	k.start(context.Background())
	defer k.stop(time.Second)

	rec.waitFor(t, 3)
}

// Closing the group engine ends the upkeep: it waits for the round that is in
// flight, that round is cancelled, and nothing runs afterwards.
func TestReconciliationStopsTheRoundInFlightAndNothingRunsAfterwards(t *testing.T) {
	rec := newReconcileRecorder()
	rec.gate = make(chan struct{})
	k := newMLSReconciliationUpkeep(rec.run, time.Hour, 0, nil)
	k.start(context.Background())
	k.trigger()
	rec.waitFor(t, 1)

	if !k.stop(2 * time.Second) {
		t.Fatal("stop must wait for the round that is in flight")
	}
	select {
	case <-rec.cancelled:
	case <-time.After(time.Second):
		t.Fatal("the round that was in flight must observe the cancellation")
	}

	k.trigger()
	time.Sleep(50 * time.Millisecond)
	if got := rec.count(); got != 1 {
		t.Fatalf("%d rounds happened, want 1: nothing may run after the upkeep was stopped", got)
	}
	if k.running() {
		t.Fatal("no upkeep may run after it was stopped")
	}
}

// A round that failed leaves the membership unknown, so a trigger that
// follows it runs at once instead of waiting out the minimum gap.
func TestReconciliationRunsAgainWhenTheLastRoundFailed(t *testing.T) {
	rec := newReconcileRecorder()
	rec.failOn = 1
	k := newMLSReconciliationUpkeep(rec.run, time.Hour, time.Hour, nil)
	k.start(context.Background())
	defer k.stop(time.Second)

	k.trigger()
	rec.waitFor(t, 1)
	k.trigger()
	rec.waitFor(t, 2)
}

// A round that panics is contained: the upkeep keeps running, so a failure
// can never take the application down.
func TestReconciliationSurvivesARoundThatPanics(t *testing.T) {
	rec := newReconcileRecorder()
	rec.panicOn = 1
	k := newMLSReconciliationUpkeep(rec.run, time.Hour, 0, nil)
	k.start(context.Background())
	defer k.stop(time.Second)

	k.trigger()
	rec.waitFor(t, 1)
	k.trigger()
	rec.waitFor(t, 2)
}

// A conversation that cannot be reconciled does not stop the others: a group
// that holds an undelivered change, or one whose membership cannot be read,
// must not leave every other group of this device unattended.
func TestReconcileConversationsIsolatesTheConversations(t *testing.T) {
	var seen []string
	err := reconcileConversations(context.Background(), []string{"g_a", "g_b", "g_c"},
		func(_ context.Context, conversation string) error {
			seen = append(seen, conversation)
			if conversation == "g_b" {
				return errors.New("test: the membership of g_b cannot be read")
			}
			return nil
		})
	if err == nil {
		t.Fatal("a round that could not reconcile a conversation must be reported")
	}
	if len(seen) != 3 || seen[0] != "g_a" || seen[1] != "g_b" || seen[2] != "g_c" {
		t.Fatalf("conversations = %v, want every conversation in order", seen)
	}
}

func TestReconcileConversationsDoesNothingForADeviceWithoutGroups(t *testing.T) {
	called := false
	err := reconcileConversations(context.Background(), nil,
		func(context.Context, string) error {
			called = true
			return nil
		})
	if err != nil {
		t.Fatalf("a device without a group has nothing to reconcile: %v", err)
	}
	if called {
		t.Fatal("no conversation means no round")
	}
}

// A session without a group engine reconciles nothing, and asking for a round
// or stopping an upkeep that does not run does nothing.
func TestReconciliationRefusesWithoutAnEngine(t *testing.T) {
	u := newE2EEContext()

	if err := u.reconcileMLSGroups(e2eeContext()); !errors.Is(err, errNoMLSEngine) {
		t.Fatalf("err = %v, want errNoMLSEngine", err)
	}
	u.triggerMLSReconciliation()
	u.stopMLSReconciliation()
	if u.mlsReconciliationRunning() {
		t.Fatal("no upkeep may run without a group engine")
	}
}

func TestTriggerMLSReconciliationDoesNothingBeforeInitSDK(t *testing.T) {
	previous := IMUserContext
	IMUserContext = nil
	defer func() { IMUserContext = previous }()

	TriggerMLSReconciliation()
}
