// Copyright © 2023 OpenIM SDK. All rights reserved.
// Licensed under the GNU Affero General Public License, version 3.

//go:build e2ee_cgo

package open_im_sdk

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"

	"github.com/openimsdk/openim-sdk-core/v3/pkg/ccontext"
	"github.com/openimsdk/openim-sdk-core/v3/pkg/deviceapi"
	"github.com/openimsdk/openim-sdk-core/v3/pkg/deviceenroll"
	"github.com/openimsdk/openim-sdk-core/v3/pkg/identity"
	"github.com/openimsdk/openim-sdk-core/v3/sdk_struct"
	pbdevice "github.com/openimsdk/protocol/device"
)

// memoryDeviceStorage keeps secure storage values in memory. It stands for a
// platform store in these tests; production never uses it.
type memoryDeviceStorage struct {
	mu     sync.Mutex
	values map[string][]byte
}

func newMemoryDeviceStorage() *memoryDeviceStorage {
	return &memoryDeviceStorage{values: make(map[string][]byte)}
}

func (m *memoryDeviceStorage) Name() string { return "memory" }

func (m *memoryDeviceStorage) Get(_ context.Context, key string) ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	value, ok := m.values[key]
	if !ok {
		return nil, identity.ErrNotFound
	}
	return append([]byte(nil), value...), nil
}

func (m *memoryDeviceStorage) Put(_ context.Context, key string, value []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.values[key] = append([]byte(nil), value...)
	return nil
}

func (m *memoryDeviceStorage) Delete(_ context.Context, key string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.values[key]; !ok {
		return identity.ErrNotFound
	}
	delete(m.values, key)
	return nil
}

func (m *memoryDeviceStorage) Exists(_ context.Context, key string) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	_, ok := m.values[key]
	return ok, nil
}

// stubDeviceServer stands for the device trust service.
type stubDeviceServer struct {
	mu     sync.Mutex
	calls  []string
	device *pbdevice.DeviceIdentity
}

func (s *stubDeviceServer) post(_ context.Context, api string, req, resp any) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls = append(s.calls, api)
	switch api {
	case deviceapi.RouteRotateDeviceKeys:
		r, ok := req.(*pbdevice.RotateDeviceKeysReq)
		if !ok {
			return fmt.Errorf("test: unexpected rotation request %T", req)
		}
		s.device = &pbdevice.DeviceIdentity{
			DeviceID:          r.DeviceID,
			SigningPublicKey:  r.NewSigningPublicKey,
			SigningKeyVersion: r.NewKeyVersion,
			IdentityPublicKey: r.NewIdentityPublicKey,
			TrustState:        pbdevice.DeviceTrustState_DEVICE_TRUST_STATE_TRUSTED,
		}
		out, ok := resp.(*pbdevice.RotateDeviceKeysResp)
		if !ok {
			return fmt.Errorf("test: unexpected rotation response %T", resp)
		}
		out.Device = s.device
		out.DirectoryVersion = 7
		return nil
	case deviceapi.RouteGetDevice:
		out, ok := resp.(*pbdevice.GetDeviceResp)
		if !ok {
			return fmt.Errorf("test: unexpected device response %T", resp)
		}
		out.Device = s.device
		return nil
	default:
		return fmt.Errorf("test: unexpected route %s", api)
	}
}

func (s *stubDeviceServer) hold(deviceID string, keyVersion uint32, publicKey []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.device = &pbdevice.DeviceIdentity{
		DeviceID:          deviceID,
		SigningPublicKey:  append([]byte(nil), publicKey...),
		SigningKeyVersion: int64(keyVersion),
		TrustState:        pbdevice.DeviceTrustState_DEVICE_TRUST_STATE_TRUSTED,
	}
}

func (s *stubDeviceServer) routeCalls() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.calls...)
}

// newLoggedInContext returns a user context that carries a configuration and
// is marked as logged in, without starting the connection machinery.
func newLoggedInContext(t *testing.T) *UserContext {
	t.Helper()
	u := NewLoginMgr()
	u.info = &ccontext.GlobalConfig{
		UserID: "user-1",
		IMConfig: &sdk_struct.IMConfig{
			TenantID:   "tenant-1",
			ApiAddr:    "http://127.0.0.1:1",
			PlatformID: 1,
		},
	}
	u.ctx = ccontext.WithInfo(context.Background(), u.info)
	u.setLoginStatus(Logged)
	return u
}

func rotateContext() context.Context {
	return ccontext.WithOperationID(context.Background(), "op-rotate-1")
}

func TestRotateDeviceKeysRefusesWithoutADeviceSession(t *testing.T) {
	u := newLoggedInContext(t)
	err := u.RotateDeviceKeys(rotateContext(), []byte("identity-key-after-rotation"), nil)
	if !errors.Is(err, errNoDeviceSession) {
		t.Fatalf("err = %v, want errNoDeviceSession", err)
	}
}

func TestRotateDeviceKeysRequiresALoggedInAccount(t *testing.T) {
	u := newLoggedInContext(t)
	u.setLoginStatus(LogoutStatus)
	err := u.RotateDeviceKeys(rotateContext(), []byte("identity-key-after-rotation"), nil)
	if err == nil {
		t.Fatal("a rotation without a logged-in account must be refused")
	}
	if errors.Is(err, errNoDeviceSession) {
		t.Fatalf("the refusal must come from the login check, got %v", err)
	}
}

func TestRotateDeviceKeysRefusesWithoutAnOperationID(t *testing.T) {
	u := newLoggedInContext(t)
	if err := u.RotateDeviceKeys(context.Background(), []byte("identity-key-after-rotation"), nil); err == nil {
		t.Fatal("a rotation without an operation identifier must be refused")
	}
}

func TestRotateDeviceKeysDelegatesToTheDeviceSession(t *testing.T) {
	server := &stubDeviceServer{}
	session, err := deviceenroll.Open(context.Background(), deviceenroll.Config{
		AccountID: "user-1",
		TenantID:  "tenant-1",
		Storage:   newMemoryDeviceStorage(),
		Post:      server.post,
	})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer func() { _ = session.Close() }()
	server.hold(session.DeviceID(), session.Identity().KeyVersion(), session.Identity().PublicKey())

	u := newLoggedInContext(t)
	u.deviceSession = session
	oldVersion := session.Identity().KeyVersion()

	if err := u.RotateDeviceKeys(rotateContext(), []byte("identity-key-after-rotation"), nil); err != nil {
		t.Fatalf("RotateDeviceKeys: %v", err)
	}
	if u.DeviceSession().Identity().KeyVersion() != oldVersion+1 {
		t.Fatalf("key version = %d, want %d", u.DeviceSession().Identity().KeyVersion(), oldVersion+1)
	}
	if u.DeviceSession().Client().KeyVersion() != int64(oldVersion+1) {
		t.Fatalf("the client must be rebound to key version %d", oldVersion+1)
	}
}

func TestResolvePendingDeviceRotationRefusesWhenNoRotationIsPending(t *testing.T) {
	u := newLoggedInContext(t)
	u.deviceEnrollErr = errors.New("test: this installation has no secure store")
	err := u.ResolvePendingDeviceRotation(rotateContext())
	if !errors.Is(err, errNoDeviceSession) {
		t.Fatalf("err = %v, want errNoDeviceSession", err)
	}
}

func TestResolvePendingDeviceRotationUsesTheSessionWhenOneExists(t *testing.T) {
	server := &stubDeviceServer{}
	session, err := deviceenroll.Open(context.Background(), deviceenroll.Config{
		AccountID: "user-1",
		TenantID:  "tenant-1",
		Storage:   newMemoryDeviceStorage(),
		Post:      server.post,
	})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer func() { _ = session.Close() }()
	server.hold(session.DeviceID(), session.Identity().KeyVersion(), session.Identity().PublicKey())

	u := newLoggedInContext(t)
	u.deviceSession = session

	err = u.ResolvePendingDeviceRotation(rotateContext())
	if !errors.Is(err, identity.ErrNoPendingRotation) {
		t.Fatalf("err = %v, want ErrNoPendingRotation", err)
	}
	if calls := server.routeCalls(); len(calls) != 0 {
		t.Fatalf("nothing may be sent when no rotation is pending, got %v", calls)
	}
}
