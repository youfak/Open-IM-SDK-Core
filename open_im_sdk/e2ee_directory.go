// Copyright © 2023 OpenIM SDK. All rights reserved.
// Licensed under the GNU Affero General Public License, version 3.

package open_im_sdk

import (
	"context"
	cryptorand "crypto/rand"
	"encoding/hex"
	"fmt"
	"time"

	"github.com/openimsdk/openim-sdk-core/v3/pkg/ccontext"
	"github.com/openimsdk/tools/log"
)

// Lifetime of the public key directory entry of this device.
//
// The entry tells a peer which identity to bind a session to. An entry that
// lapsed is not a revocation, but it does make every peer refuse to send to
// this device until it republishes, so the entry must outlive the minutes-long
// validity window of a request signature and it must be renewed before it
// lapses. A peer that is offline for days must still be able to send to this
// device, which is why the lifetime is days and not hours.
const (
	// signalDirectoryEntryTTL is how long one published entry stays valid.
	signalDirectoryEntryTTL = 7 * 24 * time.Hour
	// signalDirectoryRenewLead is how much validity must remain before the
	// renewal republishes the entry.
	signalDirectoryRenewLead = 24 * time.Hour
	// signalDirectoryRetryInterval is how long the renewal waits after a step
	// that failed. A failure is reported and retried; it is never treated as
	// an entry that is valid.
	signalDirectoryRetryInterval = 5 * time.Minute
	// signalDirectoryRecheckInterval bounds how long the renewal waits before
	// it reads the directory again when nothing has to be done.
	signalDirectoryRecheckInterval = time.Hour
)

// directoryEntryRenewer keeps the directory entry of this device valid.
//
// It renews only what this device already published: a device the account
// does not publish is never given an entry by the renewal, because publishing
// is a decision of the application.
type directoryEntryRenewer struct {
	now     func() time.Time
	read    func(ctx context.Context) (expiresAtMs int64, found bool, err error)
	publish func(ctx context.Context) error
}

// step performs at most one renewal action and reports how long to wait before
// the next one.
//
// A directory that cannot be read is an error and never "no entry", so a
// failed read can never be mistaken for a device that publishes nothing.
func (r *directoryEntryRenewer) step(ctx context.Context) (time.Duration, error) {
	expiresAtMs, found, err := r.read(ctx)
	if err != nil {
		return signalDirectoryRetryInterval, err
	}
	if !found {
		return signalDirectoryRecheckInterval, nil
	}
	remaining := time.Duration(expiresAtMs-r.now().UnixMilli()) * time.Millisecond
	if remaining > signalDirectoryRenewLead {
		wait := remaining - signalDirectoryRenewLead
		if wait > signalDirectoryRecheckInterval {
			wait = signalDirectoryRecheckInterval
		}
		return wait, nil
	}
	if err := r.publish(ctx); err != nil {
		return signalDirectoryRetryInterval, err
	}
	return signalDirectoryEntryTTL - signalDirectoryRenewLead, nil
}

// stepSafely performs one renewal step and contains a panic inside it.
//
// The renewal runs on a goroutine of its own, so a panic that escaped it would
// take the whole application down. An entry that could not be renewed must
// never become a reason to stop the application, and it must never be
// mistaken for an entry that is valid: the failure is reported and retried.
func (r *directoryEntryRenewer) stepSafely(ctx context.Context) (delay time.Duration, err error) {
	defer func() {
		if p := recover(); p != nil {
			delay = signalDirectoryRetryInterval
			err = fmt.Errorf("open_im_sdk: the renewal of the directory entry panicked: %v", p)
		}
	}()
	return r.step(ctx)
}

// directoryRenewer returns the renewer of the directory entry of this device.
func (u *UserContext) directoryRenewer() *directoryEntryRenewer {
	return &directoryEntryRenewer{
		now:     time.Now,
		read:    u.ownDirectoryEntryExpiry,
		publish: u.publishSignalDirectoryEntry,
	}
}

// ownDirectoryEntryExpiry reads how long the entry this device published
// stays valid, and whether the account still publishes one.
func (u *UserContext) ownDirectoryEntryExpiry(ctx context.Context) (int64, bool, error) {
	engine := u.signalEngineOrNil()
	if engine == nil {
		return 0, false, errNoSignalEngine
	}
	entry, err := engine.OwnEntry(ctx)
	if err != nil {
		return 0, false, err
	}
	if entry == nil {
		return 0, false, nil
	}
	return entry.GetExpiresAt(), true, nil
}

// renewSignalDirectoryEntry performs one renewal step of this device.
func (u *UserContext) renewSignalDirectoryEntry(ctx context.Context) error {
	_, err := u.directoryRenewer().stepSafely(ctx)
	return err
}

// startSignalDirectoryRenewal keeps the directory entry of this device valid
// for as long as the engine is installed. It replaces a renewal that is
// already running.
func (u *UserContext) startSignalDirectoryRenewal() {
	renewer := u.directoryRenewer()
	stop := make(chan struct{})

	u.signalMu.Lock()
	previous := u.signalRenewalStop
	u.signalRenewalStop = stop
	u.signalMu.Unlock()
	if previous != nil {
		close(previous)
	}

	go func() {
		// The first step runs at once: a device that comes back after its
		// entry lapsed must be reachable again without waiting.
		timer := time.NewTimer(0)
		defer timer.Stop()
		for {
			select {
			case <-stop:
				return
			case <-timer.C:
			}
			ctx := u.renewalContext()
			delay, err := renewer.stepSafely(ctx)
			if err != nil {
				log.ZWarn(ctx, "the directory entry of this device could not be renewed", err)
			}
			timer.Reset(delay)
		}
	}()
}

// stopSignalDirectoryRenewal ends the renewal of the directory entry of this
// device. It is idempotent.
func (u *UserContext) stopSignalDirectoryRenewal() {
	u.signalMu.Lock()
	stop := u.signalRenewalStop
	u.signalRenewalStop = nil
	u.signalMu.Unlock()
	if stop != nil {
		close(stop)
	}
}

// renewalContext returns a context that carries an operation identifier of its
// own: the server binds an operation identifier to exactly one request, so a
// renewal must never reuse one.
func (u *UserContext) renewalContext() context.Context {
	buf := make([]byte, 8)
	if _, err := cryptorand.Read(buf); err != nil {
		// Without a random suffix two renewals could share an identifier, so
		// the request is refused rather than issued with a weak one.
		return ccontext.WithOperationID(u.Context(), "")
	}
	return ccontext.WithOperationID(u.Context(), "e2ee-directory-renewal-"+hex.EncodeToString(buf))
}
