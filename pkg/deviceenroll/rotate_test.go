// Copyright © 2023 OpenIM SDK. All rights reserved.
// Licensed under the GNU Affero General Public License, version 3.

//go:build e2ee_cgo

package deviceenroll

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"

	"github.com/openimsdk/openim-sdk-core/v3/pkg/deviceapi"
	"github.com/openimsdk/openim-sdk-core/v3/pkg/identity"
	pbdevice "github.com/openimsdk/protocol/device"
)

// fakeDeviceServer stands for the device trust service. It records the routes
// a session calls and keeps the key state the server holds for the device.
type fakeDeviceServer struct {
	mu     sync.Mutex
	calls  []string
	device *pbdevice.DeviceIdentity

	// rotateErr makes the rotation request fail.
	rotateErr error
	// applyOnError makes the server apply the rotation anyway, which is what a
	// lost response looks like from the client side.
	applyOnError bool
	// getErr makes reading the device state fail.
	getErr error
}

func (f *fakeDeviceServer) post(_ context.Context, api string, req, resp any) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, api)

	switch api {
	case deviceapi.RouteRotateDeviceKeys:
		r, ok := req.(*pbdevice.RotateDeviceKeysReq)
		if !ok {
			return fmt.Errorf("test: unexpected rotation request %T", req)
		}
		if f.rotateErr != nil {
			if f.applyOnError {
				f.device = rotatedDevice(r)
			}
			return f.rotateErr
		}
		f.device = rotatedDevice(r)
		out, ok := resp.(*pbdevice.RotateDeviceKeysResp)
		if !ok {
			return fmt.Errorf("test: unexpected rotation response %T", resp)
		}
		out.Device = f.device
		out.DirectoryVersion = 42
		return nil
	case deviceapi.RouteGetDevice:
		if f.getErr != nil {
			return f.getErr
		}
		out, ok := resp.(*pbdevice.GetDeviceResp)
		if !ok {
			return fmt.Errorf("test: unexpected device response %T", resp)
		}
		out.Device = f.device
		return nil
	default:
		return fmt.Errorf("test: unexpected route %s", api)
	}
}

func rotatedDevice(r *pbdevice.RotateDeviceKeysReq) *pbdevice.DeviceIdentity {
	return &pbdevice.DeviceIdentity{
		DeviceID:          r.DeviceID,
		SigningPublicKey:  r.NewSigningPublicKey,
		SigningKeyVersion: r.NewKeyVersion,
		IdentityPublicKey: r.NewIdentityPublicKey,
		TrustState:        pbdevice.DeviceTrustState_DEVICE_TRUST_STATE_TRUSTED,
	}
}

func (f *fakeDeviceServer) hold(deviceID string, keyVersion uint32, publicKey []byte) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.device = &pbdevice.DeviceIdentity{
		DeviceID:          deviceID,
		SigningPublicKey:  append([]byte(nil), publicKey...),
		SigningKeyVersion: int64(keyVersion),
		TrustState:        pbdevice.DeviceTrustState_DEVICE_TRUST_STATE_TRUSTED,
	}
}

func (f *fakeDeviceServer) routeCalls() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.calls...)
}

func opContext() context.Context {
	return context.WithValue(context.Background(), "operationID", "op-rotate-1") //nolint:staticcheck // the transport reads this key
}

func openSession(t *testing.T, storage *memoryStorage, server *fakeDeviceServer) *Session {
	t.Helper()
	session, err := Open(context.Background(), Config{
		AccountID: "user-1",
		TenantID:  "tenant-1",
		Storage:   storage,
		Post:      server.post,
	})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	server.hold(session.DeviceID(), session.Identity().KeyVersion(), session.Identity().PublicKey())
	return session
}

func TestRotateKeysCommitsAndRebindsTheSession(t *testing.T) {
	storage := newMemoryStorage()
	server := &fakeDeviceServer{}
	session := openSession(t, storage, server)
	defer func() { _ = session.Close() }()

	oldVersion := session.Identity().KeyVersion()
	oldPublic := session.Identity().PublicKey()

	if err := session.RotateKeys(opContext(), []byte("identity-key-after-rotation"), nil); err != nil {
		t.Fatalf("RotateKeys: %v", err)
	}
	if session.Identity().KeyVersion() != oldVersion+1 {
		t.Fatalf("key version = %d, want %d", session.Identity().KeyVersion(), oldVersion+1)
	}
	if session.Client().KeyVersion() != int64(oldVersion+1) {
		t.Fatalf("the client still signs with key version %d", session.Client().KeyVersion())
	}
	if string(session.Identity().PublicKey()) == string(oldPublic) {
		t.Fatal("a rotation must install a new signing key")
	}

	// Nothing may stay pending, and the device must not have changed.
	if err := RecoverPendingRotation(opContext(), Config{
		AccountID: "user-1", TenantID: "tenant-1", Storage: storage, Post: server.post,
	}); !errors.Is(err, identity.ErrNoPendingRotation) {
		t.Fatalf("err = %v, want ErrNoPendingRotation", err)
	}
	if session.DeviceID() == "" {
		t.Fatal("a rotation must keep the device identifier")
	}
}

func TestRotateKeysDiscardsTheRotationWhenTheServerStillHoldsTheOldKey(t *testing.T) {
	storage := newMemoryStorage()
	server := &fakeDeviceServer{rotateErr: errors.New("test: the server refused the rotation")}
	session := openSession(t, storage, server)
	defer func() { _ = session.Close() }()

	oldVersion := session.Identity().KeyVersion()
	oldPublic := session.Identity().PublicKey()

	err := session.RotateKeys(opContext(), []byte("identity-key-after-rotation"), nil)
	if err == nil {
		t.Fatal("a refused rotation must be reported")
	}
	if session.Identity().KeyVersion() != oldVersion {
		t.Fatalf("key version = %d, want %d", session.Identity().KeyVersion(), oldVersion)
	}
	if string(session.Identity().PublicKey()) != string(oldPublic) {
		t.Fatal("a refused rotation must keep the current signing key")
	}
	if session.Client().KeyVersion() != int64(oldVersion) {
		t.Fatalf("the client must stay bound to key version %d", oldVersion)
	}
	if err := RecoverPendingRotation(opContext(), Config{
		AccountID: "user-1", TenantID: "tenant-1", Storage: storage, Post: server.post,
	}); !errors.Is(err, identity.ErrNoPendingRotation) {
		t.Fatalf("err = %v, want ErrNoPendingRotation", err)
	}
}

func TestRotateKeysCommitsWhenTheServerAppliedTheRotationDespiteATransportError(t *testing.T) {
	storage := newMemoryStorage()
	server := &fakeDeviceServer{
		rotateErr:    errors.New("test: the response was lost"),
		applyOnError: true,
	}
	session := openSession(t, storage, server)
	defer func() { _ = session.Close() }()

	oldVersion := session.Identity().KeyVersion()
	if err := session.RotateKeys(opContext(), []byte("identity-key-after-rotation"), nil); err != nil {
		t.Fatalf("a rotation the server applied must end committed: %v", err)
	}
	if session.Identity().KeyVersion() != oldVersion+1 {
		t.Fatalf("key version = %d, want %d", session.Identity().KeyVersion(), oldVersion+1)
	}
	if session.Client().KeyVersion() != int64(oldVersion+1) {
		t.Fatalf("the client must be rebound to key version %d", oldVersion+1)
	}
	if err := RecoverPendingRotation(opContext(), Config{
		AccountID: "user-1", TenantID: "tenant-1", Storage: storage, Post: server.post,
	}); !errors.Is(err, identity.ErrNoPendingRotation) {
		t.Fatalf("err = %v, want ErrNoPendingRotation", err)
	}
}

func TestRotateKeysLeavesTheRotationPendingWhenTheServerStateIsUnknown(t *testing.T) {
	storage := newMemoryStorage()
	server := &fakeDeviceServer{
		rotateErr: errors.New("test: the response was lost"),
		getErr:    errors.New("test: the device state is unavailable"),
	}
	session := openSession(t, storage, server)

	if err := session.RotateKeys(opContext(), []byte("identity-key-after-rotation"), nil); err == nil {
		t.Fatal("an unresolvable rotation must be reported")
	}
	if err := session.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	// The outgoing key must not be handed out again while the outcome is
	// unknown.
	reopened, err := Open(context.Background(), Config{
		AccountID: "user-1", TenantID: "tenant-1", Storage: storage, Post: server.post,
	})
	if !errors.Is(err, identity.ErrRotationPending) {
		t.Fatalf("err = %v, want ErrRotationPending", err)
	}
	if reopened != nil {
		t.Fatal("an unresolved rotation must not produce a session")
	}
}

func TestRecoverPendingRotationAfterARestart(t *testing.T) {
	storage := newMemoryStorage()
	server := &fakeDeviceServer{
		rotateErr:    errors.New("test: the response was lost"),
		applyOnError: true,
		getErr:       errors.New("test: the device state is unavailable"),
	}
	session := openSession(t, storage, server)
	oldVersion := session.Identity().KeyVersion()
	if err := session.RotateKeys(opContext(), []byte("identity-key-after-rotation"), nil); err == nil {
		t.Fatal("an unresolvable rotation must be reported")
	}
	if err := session.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	// The crash left a pending rotation behind; the server applied it.
	server.mu.Lock()
	server.getErr = nil
	server.mu.Unlock()

	if err := RecoverPendingRotation(opContext(), Config{
		AccountID: "user-1", TenantID: "tenant-1", Storage: storage, Post: server.post,
	}); err != nil {
		t.Fatalf("RecoverPendingRotation: %v", err)
	}

	reopened, err := Open(context.Background(), Config{
		AccountID: "user-1", TenantID: "tenant-1", Storage: storage, Post: server.post,
	})
	if err != nil {
		t.Fatalf("Open after the recovery: %v", err)
	}
	defer func() { _ = reopened.Close() }()
	if reopened.Identity().KeyVersion() != oldVersion+1 {
		t.Fatalf("key version = %d, want %d", reopened.Identity().KeyVersion(), oldVersion+1)
	}
	if reopened.Client().KeyVersion() != int64(oldVersion+1) {
		t.Fatalf("the client must be bound to key version %d", oldVersion+1)
	}
}

func TestRecoverPendingRotationDiscardsWhenTheServerNeverAppliedIt(t *testing.T) {
	storage := newMemoryStorage()
	server := &fakeDeviceServer{
		rotateErr: errors.New("test: the response was lost"),
		getErr:    errors.New("test: the device state is unavailable"),
	}
	session := openSession(t, storage, server)
	oldVersion := session.Identity().KeyVersion()
	oldPublic := session.Identity().PublicKey()
	if err := session.RotateKeys(opContext(), []byte("identity-key-after-rotation"), nil); err == nil {
		t.Fatal("an unresolvable rotation must be reported")
	}
	if err := session.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	server.mu.Lock()
	server.getErr = nil
	server.mu.Unlock()

	if err := RecoverPendingRotation(opContext(), Config{
		AccountID: "user-1", TenantID: "tenant-1", Storage: storage, Post: server.post,
	}); err != nil {
		t.Fatalf("RecoverPendingRotation: %v", err)
	}

	reopened, err := Open(context.Background(), Config{
		AccountID: "user-1", TenantID: "tenant-1", Storage: storage, Post: server.post,
	})
	if err != nil {
		t.Fatalf("Open after the recovery: %v", err)
	}
	defer func() { _ = reopened.Close() }()
	if reopened.Identity().KeyVersion() != oldVersion {
		t.Fatalf("key version = %d, want %d", reopened.Identity().KeyVersion(), oldVersion)
	}
	if string(reopened.Identity().PublicKey()) != string(oldPublic) {
		t.Fatal("a rotation the server never applied must keep the current key")
	}
}

func TestRecoverPendingRotationRefusesAnUnknownServerState(t *testing.T) {
	storage := newMemoryStorage()
	server := &fakeDeviceServer{
		rotateErr: errors.New("test: the response was lost"),
		getErr:    errors.New("test: the device state is unavailable"),
	}
	session := openSession(t, storage, server)
	if err := session.RotateKeys(opContext(), []byte("identity-key-after-rotation"), nil); err == nil {
		t.Fatal("an unresolvable rotation must be reported")
	}
	if err := session.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	server.mu.Lock()
	server.getErr = nil
	server.device = &pbdevice.DeviceIdentity{
		DeviceID:          session.DeviceID(),
		SigningPublicKey:  make([]byte, 32),
		SigningKeyVersion: 9,
		TrustState:        pbdevice.DeviceTrustState_DEVICE_TRUST_STATE_TRUSTED,
	}
	server.mu.Unlock()

	if err := RecoverPendingRotation(opContext(), Config{
		AccountID: "user-1", TenantID: "tenant-1", Storage: storage, Post: server.post,
	}); !errors.Is(err, identity.ErrRotationStateMismatch) {
		t.Fatalf("err = %v, want ErrRotationStateMismatch", err)
	}
	if _, err := Open(context.Background(), Config{
		AccountID: "user-1", TenantID: "tenant-1", Storage: storage, Post: server.post,
	}); !errors.Is(err, identity.ErrRotationPending) {
		t.Fatalf("err = %v, want ErrRotationPending", err)
	}
}

func TestRotateKeysRefusesAnEmptyIdentityKey(t *testing.T) {
	storage := newMemoryStorage()
	server := &fakeDeviceServer{}
	session := openSession(t, storage, server)
	defer func() { _ = session.Close() }()

	if err := session.RotateKeys(opContext(), nil, nil); !errors.Is(err, ErrNoIdentityKey) {
		t.Fatalf("err = %v, want ErrNoIdentityKey", err)
	}
	if calls := server.routeCalls(); len(calls) != 0 {
		t.Fatalf("a refused rotation must send nothing, got %v", calls)
	}
	if err := RecoverPendingRotation(opContext(), Config{
		AccountID: "user-1", TenantID: "tenant-1", Storage: storage, Post: server.post,
	}); !errors.Is(err, identity.ErrNoPendingRotation) {
		t.Fatalf("err = %v, want ErrNoPendingRotation", err)
	}
}
