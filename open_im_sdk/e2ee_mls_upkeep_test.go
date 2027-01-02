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

// upkeepRecorder stands for the directory: it records every run the upkeep
// asks for, and it can hold a run in flight, panic in one, or observe that a
// run was cancelled.
type upkeepRecorder struct {
	mu      sync.Mutex
	calls   int
	targets []int

	gate      chan struct{}
	started   chan struct{}
	cancelled chan struct{}
	panicOn   int
	failOn    int
}

func newUpkeepRecorder() *upkeepRecorder {
	return &upkeepRecorder{
		started:   make(chan struct{}, 64),
		cancelled: make(chan struct{}, 8),
	}
}

func (r *upkeepRecorder) ensure(ctx context.Context, target int) (int, error) {
	r.mu.Lock()
	r.calls++
	call := r.calls
	r.targets = append(r.targets, target)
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
			return 0, ctx.Err()
		}
	}
	if panicOn == call {
		panic("test: the run panicked")
	}
	if failOn == call {
		return 0, errors.New("test: the run failed")
	}
	return target, nil
}

func (r *upkeepRecorder) count() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.calls
}

func (r *upkeepRecorder) targetOf(call int) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.targets[call-1]
}

func (r *upkeepRecorder) waitFor(t *testing.T, calls int) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if r.count() >= calls {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("%d runs happened, want at least %d", r.count(), calls)
}

// A device that installs its group engine brings its inventory up at once: a
// device that comes back must be addable without waiting for the next tick.
func TestUpkeepRunsOnceWhenItStarts(t *testing.T) {
	rec := newUpkeepRecorder()
	k := newMLSKeyPackageUpkeep(rec.ensure, 7, time.Hour, time.Hour, nil)
	k.start(context.Background())
	defer k.stop(time.Second)

	rec.waitFor(t, 1)
	if got := rec.count(); got != 1 {
		t.Fatalf("%d runs happened, want exactly 1", got)
	}
	if got := rec.targetOf(1); got != 7 {
		t.Fatalf("the run asked for an inventory of %d, want 7", got)
	}
	time.Sleep(50 * time.Millisecond)
	if got := rec.count(); got != 1 {
		t.Fatalf("%d runs happened, want exactly 1: a tick an hour away must not run", got)
	}
}

// Triggers that arrive while a run is in flight collapse into one run that
// follows it, and a trigger never blocks the caller.
func TestUpkeepCoalescesTheTriggersOfARunInFlight(t *testing.T) {
	rec := newUpkeepRecorder()
	rec.gate = make(chan struct{})
	k := newMLSKeyPackageUpkeep(rec.ensure, 3, time.Hour, 0, nil)
	k.start(context.Background())
	defer k.stop(time.Second)

	rec.waitFor(t, 1)
	for i := 0; i < 5; i++ {
		k.trigger()
	}
	close(rec.gate)

	rec.waitFor(t, 2)
	time.Sleep(100 * time.Millisecond)
	if got := rec.count(); got != 2 {
		t.Fatalf("%d runs happened, want 2: five triggers during one run must collapse into one", got)
	}
}

// A trigger that follows a run too closely is dropped: a burst of triggers
// must not become a burst of uploads.
func TestUpkeepDropsATriggerThatFollowsARunTooClosely(t *testing.T) {
	rec := newUpkeepRecorder()
	k := newMLSKeyPackageUpkeep(rec.ensure, 3, time.Hour, time.Hour, nil)
	k.start(context.Background())
	defer k.stop(time.Second)

	rec.waitFor(t, 1)
	time.Sleep(50 * time.Millisecond)
	k.trigger()
	time.Sleep(150 * time.Millisecond)
	if got := rec.count(); got != 1 {
		t.Fatalf("%d runs happened, want 1: a trigger inside the minimum gap must not start a run", got)
	}
}

// The interval is the low watermark and expiry check of a device that stays
// connected.
func TestUpkeepRunsAgainAfterTheInterval(t *testing.T) {
	rec := newUpkeepRecorder()
	k := newMLSKeyPackageUpkeep(rec.ensure, 3, 20*time.Millisecond, 0, nil)
	k.start(context.Background())
	defer k.stop(time.Second)

	rec.waitFor(t, 3)
}

// Closing the group engine ends the upkeep: it waits for the run that is in
// flight, that run is cancelled, and nothing runs afterwards.
func TestUpkeepStopsTheRunInFlightAndNothingRunsAfterwards(t *testing.T) {
	rec := newUpkeepRecorder()
	rec.gate = make(chan struct{})
	k := newMLSKeyPackageUpkeep(rec.ensure, 3, time.Hour, 0, nil)
	k.start(context.Background())
	rec.waitFor(t, 1)

	if !k.stop(2 * time.Second) {
		t.Fatal("stop must wait for the run that is in flight")
	}
	select {
	case <-rec.cancelled:
	case <-time.After(time.Second):
		t.Fatal("the run that was in flight must observe the cancellation")
	}

	k.trigger()
	time.Sleep(50 * time.Millisecond)
	if got := rec.count(); got != 1 {
		t.Fatalf("%d runs happened, want 1: nothing may run after the upkeep was stopped", got)
	}
	if k.running() {
		t.Fatal("no upkeep may run after it was stopped")
	}
}

// A run that failed leaves the inventory unknown, so a trigger that follows
// it runs at once instead of waiting out the minimum gap.
func TestUpkeepRunsAgainWhenTheLastRunFailed(t *testing.T) {
	rec := newUpkeepRecorder()
	rec.failOn = 1
	k := newMLSKeyPackageUpkeep(rec.ensure, 3, time.Hour, time.Hour, nil)
	k.start(context.Background())
	defer k.stop(time.Second)

	rec.waitFor(t, 1)
	k.trigger()
	rec.waitFor(t, 2)
}

// A run that panics is contained: the upkeep keeps running, so a failure can
// never take the application down and never leaves the inventory unattended.
func TestUpkeepSurvivesARunThatPanics(t *testing.T) {
	rec := newUpkeepRecorder()
	rec.panicOn = 1
	k := newMLSKeyPackageUpkeep(rec.ensure, 3, time.Hour, 0, nil)
	k.start(context.Background())
	defer k.stop(time.Second)

	rec.waitFor(t, 1)
	k.trigger()
	rec.waitFor(t, 2)
}
