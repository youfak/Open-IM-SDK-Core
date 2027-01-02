// Copyright © 2023 OpenIM SDK. All rights reserved.
// Licensed under the GNU Affero General Public License, version 3.

package open_im_sdk

import (
	"context"
	"errors"

	"github.com/openimsdk/openim-sdk-core/v3/pkg/deviceenroll"
	"github.com/openimsdk/tools/log"
)

// errDeviceNotInitialised is returned when a caller asks for the device
// enrollment before InitSDK supplied a configuration.
var errDeviceNotInitialised = errors.New("open_im_sdk: the SDK is not initialised")

// enrollDevice prepares the device identity of the logged-in account and the
// device trust client bound to it.
//
// It never fails the login. An installation without a platform secure store, a
// build without the crypto core, a revoked identity or a lost key all leave
// the session unset and record the reason, so a caller can see that this
// device holds no device identity instead of believing it holds one. Nothing
// is created in an unprotected place and no weaker path is taken instead.
//
// enrollDevice sends nothing to the server: registering the device is a
// separate, explicit call through DeviceSession.
func (u *UserContext) enrollDevice(ctx context.Context, userID string) {
	u.deviceMu.Lock()
	defer u.deviceMu.Unlock()
	u.deviceSession = nil
	u.deviceEnrollErr = nil

	cfg := u.info.IMConfig
	if cfg == nil {
		u.deviceEnrollErr = errDeviceNotInitialised
		return
	}
	if cfg.TenantID == "" {
		u.deviceEnrollErr = deviceenroll.ErrNoTenant
		log.ZWarn(ctx, "device enrollment skipped: no tenant is configured", deviceenroll.ErrNoTenant)
		return
	}
	session, err := deviceenroll.Open(ctx, deviceenroll.Config{
		AccountID: userID,
		TenantID:  cfg.TenantID,
		DataDir:   cfg.DataDir,
		// A platform that supplied its own protected store is enrolled into
		// that store. Without one the package falls back to the store of this
		// build, which on a platform that has none refuses rather than writes
		// in the clear.
		Storage: platformSecureStorage(),
	})
	if err != nil {
		u.deviceEnrollErr = err
		log.ZWarn(ctx, "device enrollment unavailable", err)
		return
	}
	u.deviceSession = session
	log.ZDebug(ctx, "device identity ready",
		"deviceID", session.DeviceID(), "storage", session.StorageName())
}

// prepareDeviceSession enrolls the device identity of the logged-in account
// and restores the end-to-end encryption policy recorded for it.
//
// It is the only place a session becomes usable, so it is the only place that
// decides whether this session may send. It never fails a login: an account
// whose policy cannot be confirmed ends in a state that refuses to send.
//
// A restored policy is not enough on its own: the login token must also belong
// to this device, otherwise the server cannot tell this session apart from any
// other session of the account and a revocation could not reach it.
func (u *UserContext) prepareDeviceSession(ctx context.Context, userID string) {
	u.enrollDevice(ctx, userID)
	u.restoreE2EEPolicy(ctx)
	u.enforceTokenDeviceBinding(ctx)
}

// DeviceSession returns the device identity and the device trust client of the
// logged-in account, or nil when this device holds none. A nil session is
// never a reason to send in the clear; it is a reason to refuse.
func (u *UserContext) DeviceSession() *deviceenroll.Session {
	u.deviceMu.Lock()
	defer u.deviceMu.Unlock()
	return u.deviceSession
}

// DeviceEnrollmentError returns why this device holds no device identity, or
// nil when it holds one.
func (u *UserContext) DeviceEnrollmentError() error {
	u.deviceMu.Lock()
	defer u.deviceMu.Unlock()
	return u.deviceEnrollErr
}

// closeDeviceSession releases the signing key of the device identity. The
// stored record is untouched, so the next login restores the same device.
func (u *UserContext) closeDeviceSession(ctx context.Context) {
	u.deviceMu.Lock()
	defer u.deviceMu.Unlock()
	if u.deviceSession == nil {
		return
	}
	if err := u.deviceSession.Close(); err != nil {
		log.ZWarn(ctx, "closing the device identity failed", err)
	}
	u.deviceSession = nil
	u.deviceEnrollErr = nil
}
