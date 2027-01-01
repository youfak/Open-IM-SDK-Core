// Copyright © 2023 OpenIM SDK. All rights reserved.
//
// Licensed under the GNU Affero General Public License, version 3.

package open_im_sdk

import (
	"context"
	"errors"
	"fmt"

	"github.com/openimsdk/openim-sdk-core/v3/pkg/api"
	"github.com/openimsdk/openim-sdk-core/v3/pkg/ccontext"
	"github.com/openimsdk/protocol/auth"
	"github.com/openimsdk/tools/log"
	"github.com/openimsdk/tools/mcontext"
)

// The server reports whether the login token is bound to a device
// (auth.ParseTokenResp.deviceBound, AGENTS.md sections 11 and 45). A token
// that is not bound to this very device cannot be told apart from any other
// session of the account, so a revocation could not reach it. This package
// therefore refuses to enter an encrypted session on such a token and ends in
// the recovery state, which refuses to send and never falls back to plaintext.

var (
	// ErrTokenNotDeviceBound means the server did not bind the login token to
	// a device. Every server that predates the field answers this way, which
	// is exactly why the answer must not be read as "no device to check".
	ErrTokenNotDeviceBound = errors.New("open_im_sdk: the login token is not bound to a device")
	// ErrTokenBoundToAnotherDevice means the token belongs to another device
	// of the account.
	ErrTokenBoundToAnotherDevice = errors.New("open_im_sdk: the login token is bound to another device")
	// ErrTokenBindingUnconfirmed means this session could not learn who the
	// login token belongs to.
	ErrTokenBindingUnconfirmed = errors.New("open_im_sdk: the device binding of the login token cannot be confirmed")
)

// parseTokenFn asks the server who a token belongs to. Production uses the
// real API; tests replace it. It never receives anything but the token, and
// nothing here ever logs it.
var parseTokenFn = func(ctx context.Context, token string) (*auth.ParseTokenResp, error) {
	return api.ParseToken.Invoke(ctx, &auth.ParseTokenReq{Token: token})
}

// checkTokenBinding decides whether the answer of the server allows this
// device to hold an encrypted session.
func checkTokenBinding(resp *auth.ParseTokenResp, deviceID string) error {
	// An answer this session cannot read, and a session that cannot name its
	// own device, are the same situation: nothing may be concluded.
	if resp == nil || deviceID == "" {
		return ErrTokenBindingUnconfirmed
	}
	// A server that does not bind tokens answers this way, which includes
	// every server that predates the field. It is never read as "nothing to
	// check": such a token cannot be told apart from any other session of the
	// account, so a revocation could not reach it.
	if !resp.DeviceBound || resp.DeviceID == "" {
		return ErrTokenNotDeviceBound
	}
	if resp.DeviceID != deviceID {
		return ErrTokenBoundToAnotherDevice
	}
	return nil
}

// verifyTokenDeviceBinding asks the server who the login token belongs to and
// requires that it is bound to deviceID.
func (u *UserContext) verifyTokenDeviceBinding(ctx context.Context, deviceID string) error {
	if u == nil || u.info == nil || u.info.Token == "" {
		return ErrTokenBindingUnconfirmed
	}
	// The request context must carry the configuration of this installation:
	// the API client reads the platform and the API address from it, and the
	// context of a caller does not.
	base := u.Context()
	if base == nil {
		base = ctx
	}
	operationID := mcontext.GetOperationID(ctx)
	if operationID == "" {
		operationID = "e2ee-token-binding"
	}
	reqCtx := ccontext.WithOperationID(base, operationID)
	resp, err := parseTokenFn(reqCtx, u.info.Token)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrTokenBindingUnconfirmed, err)
	}
	return checkTokenBinding(resp, deviceID)
}

// requireTokenDeviceBinding reports whether this session may hold an
// encrypted session on its login token.
//
// It applies to a logged-in session only: a context without a login token is
// not a session, cannot send and is already refused by the policy restore. The
// login path is the only place a token becomes present, and it enforces this
// check before the session is usable.
func (u *UserContext) requireTokenDeviceBinding(ctx context.Context) error {
	if u == nil || u.info == nil || u.info.Token == "" {
		return nil
	}
	session := u.DeviceSession()
	if session == nil {
		// The policy restore already refused this session and holds no engine.
		return nil
	}
	return u.verifyTokenDeviceBinding(ctx, session.DeviceID())
}

// enforceTokenDeviceBinding drops the encrypted session of this device when
// the login token does not belong to it, and records why.
func (u *UserContext) enforceTokenDeviceBinding(ctx context.Context) {
	if err := u.requireTokenDeviceBinding(ctx); err != nil {
		u.closeSignalEngine(ctx)
		u.closeMLSEngine(ctx)
		u.refuseE2EE(err)
		log.ZWarn(ctx, "this session refuses to enter an encrypted session on this token", err)
	}
}
