// Copyright © 2023 OpenIM SDK. All rights reserved.
// Licensed under the GNU Affero General Public License, version 3.

package open_im_sdk

import (
	"context"
	"errors"
	"fmt"

	"github.com/openimsdk/tools/log"
)

// The security events of the eligibility of this device. They are part of
// what a platform binding reads, so a type is never renamed and never reused
// for another meaning.
const (
	// SecurityEventDeviceNoLongerEligible reports that the account of this
	// device stopped publishing it, so it may no longer send and may no
	// longer be added to a group.
	SecurityEventDeviceNoLongerEligible = "deviceNoLongerEligible"
	// SecurityEventDeviceEligibilityCheckFailed reports that this device could
	// not find out whether its account still publishes it. An eligibility
	// that is unknown is never treated as an eligible device.
	SecurityEventDeviceEligibilityCheckFailed = "deviceEligibilityCheckFailed"
)

// ownDirectoryRead reads whether the account of this device still publishes
// it. It is the read the engine renews its own directory entry from, so it
// follows the rules of every directory read: one view, every page bound to
// its checkpoint, and an unreadable directory is an error rather than "no
// entry".
type ownDirectoryRead func(ctx context.Context) (expiresAtMs int64, found bool, err error)

// checkOwnDeviceEligibility looks at the directory of the account of this
// device and tells the application what it found.
//
// A device its account no longer publishes may not send: the engine refuses
// it at the boundary. This check is what turns that refusal into something
// the application learns about, and it runs every time the long connection
// comes back, because a revocation may have happened while this device was
// away.
//
// It decides nothing itself. A directory that could not be read is reported
// as a failed check and returned to the caller, never as a device that left
// the directory; a session without a Signal engine has no device identity in
// the directory, so there is nothing to check and nothing to report.
func checkOwnDeviceEligibility(ctx context.Context, read ownDirectoryRead, userID string,
	emit func(context.Context, SecurityEvent)) error {
	_, found, err := read(ctx)
	switch {
	case errors.Is(err, errNoSignalEngine):
		return nil
	case err != nil:
		emit(ctx, SecurityEvent{
			Type:   SecurityEventDeviceEligibilityCheckFailed,
			UserID: userID,
			Reason: err.Error(),
		})
		return err
	case !found:
		emit(ctx, SecurityEvent{
			Type:   SecurityEventDeviceNoLongerEligible,
			UserID: userID,
		})
	}
	return nil
}

// checkOwnDeviceEligibility reads the directory of the account of this device
// and reports what it found.
func (u *UserContext) checkOwnDeviceEligibility(ctx context.Context) error {
	if u == nil {
		return nil
	}
	return checkOwnDeviceEligibility(ctx, u.ownDirectoryEntryExpiry, u.loginUserID, u.emitSecurityEvent)
}

// checkOwnDeviceEligibilitySafely runs the check of this device and contains
// a panic inside it.
//
// The connection hook has to return at once, so the check runs on a
// goroutine of its own, and a panic that escaped it would take the whole
// application down.
func (u *UserContext) checkOwnDeviceEligibilitySafely(ctx context.Context) (err error) {
	defer func() {
		if p := recover(); p != nil {
			log.ZWarn(ctx, "the eligibility check of this device panicked", nil, "panic", fmt.Sprint(p))
			err = fmt.Errorf("the eligibility check panicked: %v", p)
		}
	}()
	if err := u.checkOwnDeviceEligibility(ctx); err != nil {
		log.ZWarn(ctx, "the eligibility of this device could not be established", err)
		return err
	}
	return nil
}
