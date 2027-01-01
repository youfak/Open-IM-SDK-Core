// Copyright © 2023 OpenIM SDK. All rights reserved.
// Licensed under the GNU Affero General Public License, version 3.

package open_im_sdk

import (
	"context"
	"errors"
	"testing"
	"time"
)

// renewerStub stands for the directory of the account and for the publish
// call of this device.
type renewerStub struct {
	expiresAt  int64
	found      bool
	readErr    error
	publishErr error
	reads      int
	publishes  int
}

func (s *renewerStub) read(context.Context) (int64, bool, error) {
	s.reads++
	return s.expiresAt, s.found, s.readErr
}

func (s *renewerStub) publish(context.Context) error {
	s.publishes++
	return s.publishErr
}

const renewNowMs int64 = 1_735_689_600_000

func newTestRenewer(nowMs int64, stub *renewerStub) *directoryEntryRenewer {
	return &directoryEntryRenewer{
		now:     func() time.Time { return time.UnixMilli(nowMs) },
		read:    stub.read,
		publish: stub.publish,
	}
}

// A published entry must carry a lifetime of its own: the validity window of
// the request signature is minutes, and an entry that inherits it lapses
// before any peer can rely on it.
func TestSignalDirectoryEntryOutlivesTheRequestSignature(t *testing.T) {
	if signalDirectoryEntryTTL <= signalDirectoryRenewLead {
		t.Fatalf("the entry lifetime %s must exceed the renewal lead %s",
			signalDirectoryEntryTTL, signalDirectoryRenewLead)
	}
	if signalDirectoryEntryTTL < 24*time.Hour {
		t.Fatalf("an entry lifetime of %s cannot survive an offline peer", signalDirectoryEntryTTL)
	}
	if signalDirectoryRetryInterval <= 0 || signalDirectoryRecheckInterval <= 0 {
		t.Fatal("a renewer that never waits again would spin")
	}
}

func TestDirectoryRenewerLeavesAFreshEntryAlone(t *testing.T) {
	stub := &renewerStub{found: true, expiresAt: renewNowMs + (6 * 24 * time.Hour).Milliseconds()}
	renewer := newTestRenewer(renewNowMs, stub)

	delay, err := renewer.step(context.Background())
	if err != nil {
		t.Fatalf("step: %v", err)
	}
	if stub.publishes != 0 {
		t.Fatalf("a fresh entry was republished %d times", stub.publishes)
	}
	if delay != signalDirectoryRecheckInterval {
		t.Fatalf("delay = %s, want the recheck interval %s", delay, signalDirectoryRecheckInterval)
	}
}

func TestDirectoryRenewerWaitsUntilTheRenewalLead(t *testing.T) {
	remaining := signalDirectoryRenewLead + 30*time.Minute
	stub := &renewerStub{found: true, expiresAt: renewNowMs + remaining.Milliseconds()}
	renewer := newTestRenewer(renewNowMs, stub)

	delay, err := renewer.step(context.Background())
	if err != nil {
		t.Fatalf("step: %v", err)
	}
	if stub.publishes != 0 {
		t.Fatalf("an entry outside the lead was republished %d times", stub.publishes)
	}
	if want := remaining - signalDirectoryRenewLead; delay != want {
		t.Fatalf("delay = %s, want %s", delay, want)
	}
}

func TestDirectoryRenewerRepublishesAnEntryInsideTheLead(t *testing.T) {
	stub := &renewerStub{found: true, expiresAt: renewNowMs + time.Hour.Milliseconds()}
	renewer := newTestRenewer(renewNowMs, stub)

	delay, err := renewer.step(context.Background())
	if err != nil {
		t.Fatalf("step: %v", err)
	}
	if stub.publishes != 1 {
		t.Fatalf("publishes = %d, want 1", stub.publishes)
	}
	if want := signalDirectoryEntryTTL - signalDirectoryRenewLead; delay != want {
		t.Fatalf("delay = %s, want %s", delay, want)
	}
}

// An entry that already lapsed is the reason a peer can no longer reach this
// device, so it is republished rather than waited on.
func TestDirectoryRenewerRepublishesALapsedEntry(t *testing.T) {
	stub := &renewerStub{found: true, expiresAt: renewNowMs - time.Hour.Milliseconds()}
	renewer := newTestRenewer(renewNowMs, stub)

	if _, err := renewer.step(context.Background()); err != nil {
		t.Fatalf("step: %v", err)
	}
	if stub.publishes != 1 {
		t.Fatalf("publishes = %d, want 1", stub.publishes)
	}
}

// Publishing an entry is a decision of the application: a device the account
// does not publish must never be given an entry by the renewer.
func TestDirectoryRenewerNeverPublishesForAnUnpublishedDevice(t *testing.T) {
	stub := &renewerStub{found: false}
	renewer := newTestRenewer(renewNowMs, stub)

	delay, err := renewer.step(context.Background())
	if err != nil {
		t.Fatalf("step: %v", err)
	}
	if stub.publishes != 0 {
		t.Fatalf("an unpublished device published %d entries", stub.publishes)
	}
	if delay != signalDirectoryRecheckInterval {
		t.Fatalf("delay = %s, want the recheck interval %s", delay, signalDirectoryRecheckInterval)
	}
}

func TestDirectoryRenewerRetriesAfterAFailedRead(t *testing.T) {
	stub := &renewerStub{found: true, readErr: errors.New("directory unavailable")}
	renewer := newTestRenewer(renewNowMs, stub)

	delay, err := renewer.step(context.Background())
	if err == nil {
		t.Fatal("a failed read must be reported")
	}
	if stub.publishes != 0 {
		t.Fatalf("a failed read published %d entries", stub.publishes)
	}
	if delay != signalDirectoryRetryInterval {
		t.Fatalf("delay = %s, want the retry interval %s", delay, signalDirectoryRetryInterval)
	}
}

// The renewal runs on a goroutine of its own: a step that panics must be
// reported and retried, never allowed to take the application down.
func TestDirectoryRenewerContainsAPanicOfItsOwnStep(t *testing.T) {
	renewer := &directoryEntryRenewer{
		now: func() time.Time { return time.UnixMilli(renewNowMs) },
		read: func(context.Context) (int64, bool, error) {
			panic("the transport is not usable")
		},
		publish: func(context.Context) error { return nil },
	}

	delay, err := renewer.stepSafely(context.Background())
	if err == nil {
		t.Fatal("a panicking step must be reported")
	}
	if delay != signalDirectoryRetryInterval {
		t.Fatalf("delay = %s, want the retry interval %s", delay, signalDirectoryRetryInterval)
	}
}

func TestDirectoryRenewerRetriesAfterAFailedPublish(t *testing.T) {
	stub := &renewerStub{found: true, expiresAt: renewNowMs, publishErr: errors.New("refused")}
	renewer := newTestRenewer(renewNowMs, stub)

	delay, err := renewer.step(context.Background())
	if err == nil {
		t.Fatal("a failed publication must be reported")
	}
	if stub.publishes != 1 {
		t.Fatalf("publishes = %d, want 1", stub.publishes)
	}
	if delay != signalDirectoryRetryInterval {
		t.Fatalf("delay = %s, want the retry interval %s", delay, signalDirectoryRetryInterval)
	}
}
