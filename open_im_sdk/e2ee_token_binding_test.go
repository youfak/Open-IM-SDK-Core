// Copyright © 2023 OpenIM SDK. All rights reserved.
//
// Licensed under the GNU Affero General Public License, version 3.

package open_im_sdk

import (
	"context"
	"errors"
	"testing"

	"github.com/openimsdk/openim-sdk-core/v3/pkg/ccontext"
	"github.com/openimsdk/protocol/auth"
)

func TestCheckTokenBindingRefusesAnUnboundToken(t *testing.T) {
	err := checkTokenBinding(&auth.ParseTokenResp{DeviceBound: false}, "device-1")
	if !errors.Is(err, ErrTokenNotDeviceBound) {
		t.Fatalf("err = %v, want %v", err, ErrTokenNotDeviceBound)
	}
}

func TestCheckTokenBindingRefusesATokenWithoutADeviceID(t *testing.T) {
	err := checkTokenBinding(&auth.ParseTokenResp{DeviceBound: true, DeviceID: ""}, "device-1")
	if !errors.Is(err, ErrTokenNotDeviceBound) {
		t.Fatalf("err = %v, want %v", err, ErrTokenNotDeviceBound)
	}
}

func TestCheckTokenBindingRefusesAnotherDevice(t *testing.T) {
	err := checkTokenBinding(&auth.ParseTokenResp{DeviceBound: true, DeviceID: "device-2"}, "device-1")
	if !errors.Is(err, ErrTokenBoundToAnotherDevice) {
		t.Fatalf("err = %v, want %v", err, ErrTokenBoundToAnotherDevice)
	}
}

func TestCheckTokenBindingRefusesAnUnknownDevice(t *testing.T) {
	err := checkTokenBinding(&auth.ParseTokenResp{DeviceBound: true, DeviceID: "device-1"}, "")
	if !errors.Is(err, ErrTokenBindingUnconfirmed) {
		t.Fatalf("err = %v, want %v", err, ErrTokenBindingUnconfirmed)
	}
}

func TestCheckTokenBindingRefusesAMissingAnswer(t *testing.T) {
	err := checkTokenBinding(nil, "device-1")
	if !errors.Is(err, ErrTokenBindingUnconfirmed) {
		t.Fatalf("err = %v, want %v", err, ErrTokenBindingUnconfirmed)
	}
}

func TestCheckTokenBindingAcceptsThisDevice(t *testing.T) {
	if err := checkTokenBinding(&auth.ParseTokenResp{DeviceBound: true, DeviceID: "device-1"}, "device-1"); err != nil {
		t.Fatalf("err = %v, want nil", err)
	}
}

func withParseToken(t *testing.T, fn func(ctx context.Context, token string) (*auth.ParseTokenResp, error)) {
	t.Helper()
	previous := parseTokenFn
	parseTokenFn = fn
	t.Cleanup(func() { parseTokenFn = previous })
}

func TestVerifyTokenDeviceBindingRefusesWithoutAToken(t *testing.T) {
	u := &UserContext{info: &ccontext.GlobalConfig{}}
	if err := u.verifyTokenDeviceBinding(context.Background(), "device-1"); !errors.Is(err, ErrTokenBindingUnconfirmed) {
		t.Fatalf("err = %v, want %v", err, ErrTokenBindingUnconfirmed)
	}
}

func TestVerifyTokenDeviceBindingRefusesWhenTheServerCannotAnswer(t *testing.T) {
	withParseToken(t, func(context.Context, string) (*auth.ParseTokenResp, error) {
		return nil, errors.New("network down")
	})
	u := &UserContext{info: &ccontext.GlobalConfig{Token: "token"}}
	if err := u.verifyTokenDeviceBinding(context.Background(), "device-1"); !errors.Is(err, ErrTokenBindingUnconfirmed) {
		t.Fatalf("err = %v, want %v", err, ErrTokenBindingUnconfirmed)
	}
}

func TestVerifyTokenDeviceBindingAsksWithTheLoginToken(t *testing.T) {
	var seen string
	withParseToken(t, func(_ context.Context, token string) (*auth.ParseTokenResp, error) {
		seen = token
		return &auth.ParseTokenResp{DeviceBound: true, DeviceID: "device-1"}, nil
	})
	u := &UserContext{info: &ccontext.GlobalConfig{Token: "token"}}
	if err := u.verifyTokenDeviceBinding(context.Background(), "device-1"); err != nil {
		t.Fatalf("err = %v, want nil", err)
	}
	if seen != "token" {
		t.Fatalf("the server was asked with %q, want the login token", seen)
	}
}
