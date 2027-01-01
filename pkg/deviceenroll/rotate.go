// Copyright © 2023 OpenIM SDK. All rights reserved.
// Licensed under the GNU Affero General Public License, version 3.

package deviceenroll

import (
	"context"
	"errors"
	"fmt"

	"github.com/openimsdk/openim-sdk-core/v3/pkg/deviceapi"
	"github.com/openimsdk/openim-sdk-core/v3/pkg/identity"
	"github.com/openimsdk/openim-sdk-core/v3/pkg/network"
	pbdevice "github.com/openimsdk/protocol/device"
)

// RotateKeys replaces the device signing key of this session and rebinds the
// device trust client to the new key.
//
// The order is fixed: the new key is created and persisted locally first, the
// rotation is then signed by the current key and sent, and only a server that
// accepted it makes the new key current. The device identifier never changes
// and trust is never touched.
//
// When the request fails, the outcome is unknown: the server may have applied
// the rotation and lost the response. The session never guesses. It reads the
// key state the server holds for this device and resolves the pending rotation
// with it:
//
//   - the server holds the new key: the rotation is committed;
//   - the server still holds the old key: the rotation is discarded and the
//     error of the request is returned;
//   - the server state is unavailable or matches neither key: the rotation
//     stays pending, the error is returned, and Open refuses to hand out the
//     outgoing key until RecoverPendingRotation resolves it.
//
// The context must carry the operationID the transport uses, because the
// rotation signature binds it.
func (s *Session) RotateKeys(ctx context.Context, newIdentityPublicKey, newMLSSignaturePublicKey []byte) error {
	if len(newIdentityPublicKey) == 0 {
		return ErrNoIdentityKey
	}
	prepared, err := s.manager.PrepareRotation(ctx, s.cfg.AccountID)
	if err != nil {
		return fmt.Errorf("deviceenroll: prepare rotation: %w", err)
	}
	if _, err := s.client.RotateDeviceKeys(ctx, deviceapi.RotateKeysRequest{
		NewSigningPublicKey:      prepared.PublicKey(),
		NewIdentityPublicKey:     newIdentityPublicKey,
		NewMLSSignaturePublicKey: newMLSSignaturePublicKey,
		NewKeyVersion:            int64(prepared.KeyVersion()),
	}); err != nil {
		if resolveErr := s.ResolvePendingRotation(ctx); resolveErr != nil {
			return fmt.Errorf("deviceenroll: rotate: %w (the rotation stays pending: %v)", err, resolveErr)
		}
		if s.identity.KeyVersion() == prepared.KeyVersion() {
			return nil
		}
		return fmt.Errorf("deviceenroll: rotate: %w", err)
	}

	id, err := s.manager.CommitRotation(ctx, s.cfg.AccountID, prepared)
	if err != nil {
		return fmt.Errorf("deviceenroll: commit rotation: %w", err)
	}
	return s.rebind(id)
}

// ResolvePendingRotation settles a rotation this session left pending, using
// the key state the server holds for this device.
func (s *Session) ResolvePendingRotation(ctx context.Context) error {
	pending, ok, err := s.manager.PendingRotation(ctx, s.cfg.AccountID)
	if err != nil {
		return fmt.Errorf("deviceenroll: pending rotation: %w", err)
	}
	if !ok {
		return fmt.Errorf("deviceenroll: %w", identity.ErrNoPendingRotation)
	}
	state, err := serverKeyState(ctx, s.cfg, pending.DeviceID().String())
	if err != nil {
		return err
	}
	id, err := s.manager.ResolvePendingRotation(ctx, s.cfg.AccountID, state)
	if err != nil {
		return fmt.Errorf("deviceenroll: resolve rotation: %w", err)
	}
	return s.rebind(id)
}

// RecoverPendingRotation settles a rotation that a crash left pending, without
// opening a session.
//
// It is the path for an installation that refuses to open because a rotation
// is pending: Open never hands out the outgoing key in that state, so the
// pending rotation has to be resolved first. Nothing here signs, so no key is
// needed to read the key state the server holds.
func RecoverPendingRotation(ctx context.Context, cfg Config) error {
	if cfg.AccountID == "" {
		return ErrNoAccount
	}
	if cfg.TenantID == "" {
		return ErrNoTenant
	}
	storage, err := openStorage(ctx, cfg)
	if err != nil {
		return err
	}
	manager, err := identity.NewManager(storage)
	if err != nil {
		return fmt.Errorf("deviceenroll: identity manager: %w", err)
	}
	defer func() { _ = manager.Close() }()

	pending, ok, err := manager.PendingRotation(ctx, cfg.AccountID)
	if err != nil {
		return fmt.Errorf("deviceenroll: pending rotation: %w", err)
	}
	if !ok {
		return fmt.Errorf("deviceenroll: %w", identity.ErrNoPendingRotation)
	}
	state, err := serverKeyState(ctx, cfg, pending.DeviceID().String())
	if err != nil {
		return err
	}
	if _, err := manager.ResolvePendingRotation(ctx, cfg.AccountID, state); err != nil {
		return fmt.Errorf("deviceenroll: resolve rotation: %w", err)
	}
	return nil
}

// serverKeyState reads the signing key the server holds for one device.
//
// It uses the transport directly instead of a device trust client, because a
// client is bound to a signing key and this must work while the key of this
// device is in question.
func serverKeyState(ctx context.Context, cfg Config, deviceID string) (identity.ServerKeyState, error) {
	post := cfg.Post
	if post == nil {
		post = network.ApiPost
	}
	resp := &pbdevice.GetDeviceResp{}
	if err := post(ctx, deviceapi.RouteGetDevice, &pbdevice.GetDeviceReq{
		UserID:   cfg.AccountID,
		DeviceID: deviceID,
	}, resp); err != nil {
		return identity.ServerKeyState{}, fmt.Errorf("deviceenroll: read the device state: %w", err)
	}
	if resp.Device == nil {
		return identity.ServerKeyState{}, errors.New("deviceenroll: the server returned no device")
	}
	if resp.Device.DeviceID != deviceID {
		return identity.ServerKeyState{}, fmt.Errorf("deviceenroll: the server returned device %q", resp.Device.DeviceID)
	}
	if resp.Device.SigningKeyVersion <= 0 || len(resp.Device.SigningPublicKey) == 0 {
		return identity.ServerKeyState{}, errors.New("deviceenroll: the server returned no signing key for this device")
	}
	return identity.ServerKeyState{
		KeyVersion:       uint32(resp.Device.SigningKeyVersion),
		SigningPublicKey: resp.Device.SigningPublicKey,
	}, nil
}

// rebind points this session at id and rebuilds the device trust client, so
// that no request is ever signed by a retired key.
func (s *Session) rebind(id *identity.Identity) error {
	client, err := deviceapi.New(id, deviceapi.Config{
		TenantID: s.cfg.TenantID,
		UserID:   s.cfg.AccountID,
		Now:      s.cfg.Now,
		Post:     s.cfg.Post,
		Verify:   s.cfg.Verify,
	})
	if err != nil {
		return fmt.Errorf("deviceenroll: device trust client: %w", err)
	}
	s.identity = id
	s.client = client
	return nil
}
