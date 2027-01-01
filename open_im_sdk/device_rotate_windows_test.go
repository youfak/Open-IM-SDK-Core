// Copyright © 2023 OpenIM SDK. All rights reserved.
// Licensed under the GNU Affero General Public License, version 3.

//go:build e2ee_cgo && windows

package open_im_sdk

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/openimsdk/openim-sdk-core/v3/pkg/ccontext"
	"github.com/openimsdk/openim-sdk-core/v3/pkg/identity"
	"github.com/openimsdk/openim-sdk-core/v3/sdk_struct"
	pbdevice "github.com/openimsdk/protocol/device"
)

// TestResolvePendingDeviceRotationRecoversARefusedLogin drives the real
// transport: a crash left a pending rotation behind, the login therefore
// refuses to hand out the outgoing key, and the recovery reads the key state
// the server holds over HTTP.
func TestResolvePendingDeviceRotationRecoversARefusedLogin(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()

	platform, err := identity.NewDPAPIStore(filepath.Join(dir, "device-identity"))
	if err != nil {
		t.Fatalf("NewDPAPIStore: %v", err)
	}
	// The application writes through the sealed layer, so the pending rotation
	// this test leaves behind is written through it as well.
	store, err := identity.NewSealedStorage(ctx, platform, identity.NewStdAEAD())
	if err != nil {
		t.Fatalf("NewSealedStorage: %v", err)
	}
	manager, err := identity.NewManager(store)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	id, err := manager.Initialize(ctx, "user-1")
	if err != nil {
		t.Fatalf("Initialize: %v", err)
	}
	prepared, err := manager.PrepareRotation(ctx, "user-1")
	if err != nil {
		t.Fatalf("PrepareRotation: %v", err)
	}
	if err := manager.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	// The server applied the rotation before the process died.
	data, err := json.Marshal(&pbdevice.GetDeviceResp{Device: &pbdevice.DeviceIdentity{
		DeviceID:          id.DeviceID().String(),
		SigningPublicKey:  prepared.PublicKey(),
		SigningKeyVersion: int64(prepared.KeyVersion()),
		TrustState:        pbdevice.DeviceTrustState_DEVICE_TRUST_STATE_TRUSTED,
	}})
	if err != nil {
		t.Fatalf("marshal the device: %v", err)
	}
	var routes []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		routes = append(routes, r.URL.Path)
		if r.URL.Path != "/device/get_device" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"errCode":0,"errMsg":"","data":` + string(data) + `}`))
	}))
	defer srv.Close()

	u := NewLoginMgr()
	u.info = &ccontext.GlobalConfig{
		UserID: "user-1",
		IMConfig: &sdk_struct.IMConfig{
			TenantID:   "tenant-1",
			ApiAddr:    srv.URL,
			DataDir:    dir,
			PlatformID: 1,
		},
	}
	u.ctx = ccontext.WithInfo(context.Background(), u.info)
	u.setLoginStatus(Logged)

	u.enrollDevice(ctx, "user-1")
	if u.DeviceSession() != nil {
		t.Fatal("a pending rotation must not produce a device session")
	}
	if !errors.Is(u.DeviceEnrollmentError(), identity.ErrRotationPending) {
		t.Fatalf("enrollment error = %v, want ErrRotationPending", u.DeviceEnrollmentError())
	}

	if err := u.ResolvePendingDeviceRotation(ccontext.WithOperationID(ctx, "op-recover-1")); err != nil {
		t.Fatalf("ResolvePendingDeviceRotation: %v", err)
	}
	session := u.DeviceSession()
	if session == nil {
		t.Fatal("the recovery must reopen the device session")
	}
	defer func() { _ = session.Close() }()
	if session.Identity().KeyVersion() != prepared.KeyVersion() {
		t.Fatalf("key version = %d, want %d", session.Identity().KeyVersion(), prepared.KeyVersion())
	}
	if session.DeviceID() != id.DeviceID().String() {
		t.Fatalf("device id = %q, want %q", session.DeviceID(), id.DeviceID().String())
	}
	if u.DeviceEnrollmentError() != nil {
		t.Fatalf("the enrollment error must be cleared, got %v", u.DeviceEnrollmentError())
	}
	if len(routes) != 1 || routes[0] != "/device/get_device" {
		t.Fatalf("the recovery must read the device state exactly once, got %v", routes)
	}
}
