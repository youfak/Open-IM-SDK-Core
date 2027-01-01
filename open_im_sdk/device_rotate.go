// Copyright © 2023 OpenIM SDK. All rights reserved.
// Licensed under the GNU Affero General Public License, version 3.

package open_im_sdk

import (
	"context"
	"errors"
	"fmt"

	"github.com/openimsdk/openim-sdk-core/v3/pkg/ccontext"
	"github.com/openimsdk/openim-sdk-core/v3/pkg/deviceenroll"
	"github.com/openimsdk/openim-sdk-core/v3/pkg/identity"
	"github.com/openimsdk/openim-sdk-core/v3/pkg/sdkerrs"
	"github.com/openimsdk/tools/log"
	"github.com/openimsdk/tools/mcontext"
)

// errNoDeviceSession means this installation holds no device identity, so no
// device operation may be attempted. It is never a reason to send in the
// clear; it is a reason to refuse.
var errNoDeviceSession = errors.New("open_im_sdk: this device holds no device identity")

// RotateDeviceKeys replaces the device signing key of the logged-in account.
//
// The device identifier and the trust state never change. The new identity
// public key is supplied by the caller: this package does not create protocol
// key material.
func RotateDeviceKeys(operationID string, newIdentityPublicKey, newMLSSignaturePublicKey []byte) error {
	if operationID == "" {
		return sdkerrs.ErrArgs.WrapMsg("RotateDeviceKeys operationID is empty")
	}
	return IMUserContext.RotateDeviceKeys(
		ccontext.WithOperationID(context.Background(), operationID),
		newIdentityPublicKey, newMLSSignaturePublicKey)
}

// ResolvePendingDeviceRotation settles a key rotation a crash left pending.
func ResolvePendingDeviceRotation(operationID string) error {
	if operationID == "" {
		return sdkerrs.ErrArgs.WrapMsg("ResolvePendingDeviceRotation operationID is empty")
	}
	return IMUserContext.ResolvePendingDeviceRotation(
		ccontext.WithOperationID(context.Background(), operationID))
}

// RotateDeviceKeys replaces the device signing key of the logged-in account.
//
// The request is signed by the current key and is only committed once the
// server accepted it. When the outcome is unknown the rotation stays pending
// and this device keeps no usable key until ResolvePendingDeviceRotation
// settles it; the outgoing key is never handed out again in the meantime.
func (u *UserContext) RotateDeviceKeys(ctx context.Context, newIdentityPublicKey, newMLSSignaturePublicKey []byte) error {
	if err := CheckResourceLoad(u, "RotateDeviceKeys"); err != nil {
		return err
	}
	reqCtx, err := u.deviceRequestContext(ctx, "RotateDeviceKeys")
	if err != nil {
		return err
	}
	session, err := u.deviceSessionOrError()
	if err != nil {
		return err
	}
	if err := session.RotateKeys(reqCtx, newIdentityPublicKey, newMLSSignaturePublicKey); err != nil {
		log.ZWarn(reqCtx, "device key rotation failed", err)
		return err
	}
	log.ZDebug(reqCtx, "device key rotated",
		"deviceID", session.DeviceID(), "keyVersion", session.Identity().KeyVersion())
	return nil
}

// ResolvePendingDeviceRotation settles a key rotation that a crash left
// pending, using the key state the server holds for this device.
//
// When the login refused because a rotation is pending, no session exists;
// the pending rotation is then resolved without one, and the device session is
// reopened afterwards. Login itself never sends a request, so this call is the
// explicit way out of that state.
func (u *UserContext) ResolvePendingDeviceRotation(ctx context.Context) error {
	if err := CheckResourceLoad(u, "ResolvePendingDeviceRotation"); err != nil {
		return err
	}
	reqCtx, err := u.deviceRequestContext(ctx, "ResolvePendingDeviceRotation")
	if err != nil {
		return err
	}

	if session := u.DeviceSession(); session != nil {
		return session.ResolvePendingRotation(reqCtx)
	}

	u.deviceMu.Lock()
	enrollErr := u.deviceEnrollErr
	u.deviceMu.Unlock()
	if !errors.Is(enrollErr, identity.ErrRotationPending) {
		return fmt.Errorf("%w: %v", errNoDeviceSession, enrollErr)
	}

	cfg := u.info.IMConfig
	if cfg == nil {
		return errDeviceNotInitialised
	}
	if err := deviceenroll.RecoverPendingRotation(reqCtx, deviceenroll.Config{
		AccountID: u.info.UserID,
		TenantID:  cfg.TenantID,
		DataDir:   cfg.DataDir,
	}); err != nil {
		return err
	}
	u.enrollDevice(reqCtx, u.info.UserID)
	return u.DeviceEnrollmentError()
}

// deviceRequestContext returns the context a device request must run with: the
// operation identifier of the call, and the configuration and token of this
// SDK context. A call without an operation identifier is refused, because the
// device signature binds it.
func (u *UserContext) deviceRequestContext(ctx context.Context, funcName string) (context.Context, error) {
	operationID := mcontext.GetOperationID(ctx)
	if operationID == "" {
		return nil, sdkerrs.ErrArgs.WrapMsg(funcName + " operationID is empty")
	}
	return ccontext.WithOperationID(u.Context(), operationID), nil
}

// deviceSessionOrError returns the device session of the logged-in account, or
// the reason why this device holds none.
func (u *UserContext) deviceSessionOrError() (*deviceenroll.Session, error) {
	u.deviceMu.Lock()
	defer u.deviceMu.Unlock()
	if u.deviceSession == nil {
		if u.deviceEnrollErr != nil {
			return nil, fmt.Errorf("%w: %v", errNoDeviceSession, u.deviceEnrollErr)
		}
		return nil, errNoDeviceSession
	}
	return u.deviceSession, nil
}
