// Copyright © 2023 OpenIM SDK. All rights reserved.
// Licensed under the GNU Affero General Public License, version 3.

// Package deviceenroll joins the device identity of package identity with the
// device trust client of package deviceapi, so that a caller needs one call to
// hold a persisted device signing identity and a client bound to it.
//
// It owns no key material and makes no trust decision: the signing key stays
// inside the crypto core behind package identity, and every request the
// returned client makes is still signed and verified by package deviceapi.
//
// It never falls back. An installation without a platform secure store, a
// build without the crypto core, a revoked identity or a lost key all return
// an error; nothing is created in an unprotected place and no weaker path is
// taken instead.
package deviceenroll

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"time"

	"github.com/openimsdk/openim-sdk-core/v3/pkg/attachmentsecret"
	"github.com/openimsdk/openim-sdk-core/v3/pkg/crypto"
	"github.com/openimsdk/openim-sdk-core/v3/pkg/deviceapi"
	"github.com/openimsdk/openim-sdk-core/v3/pkg/identity"
)

// Errors of this package. None of them ever carries key material.
var (
	ErrNoAccount = errors.New("deviceenroll: the account is required")
	ErrNoTenant  = errors.New("deviceenroll: the tenant is required")
	ErrNoDataDir = errors.New("deviceenroll: the storage directory is required")
	// ErrNoIdentityKey means a key rotation was asked for without the identity
	// public key the device speaks with after the rotation.
	ErrNoIdentityKey = errors.New("deviceenroll: the new identity public key is required")
)

// Config describes the device enrollment of one account on one installation.
type Config struct {
	// AccountID is the authenticated account. The server takes the account
	// from the token; this value only builds the signed header.
	AccountID string
	// TenantID is the tenant of the deployment. There is no default: a
	// signature is bound to it, so a wrong tenant would produce a request the
	// server has to reject.
	TenantID string
	// DataDir is the directory of the platform secure store. It is used only
	// when Storage is nil.
	DataDir string
	// Storage overrides the platform secure store. Production leaves it nil
	// and gets the store of this build; tests replace it. Whatever is
	// supplied, the session seals every value it stores on top of it.
	Storage identity.SecureStorage
	// Now is the clock. Tests replace it.
	Now func() time.Time
	// Post is the transport of the device trust client. The default is the
	// redacting transport of package network.
	Post func(ctx context.Context, api string, req, resp any) error
	// Verify checks a signature. The default is the crypto core of this build.
	Verify deviceapi.Verifier
}

// Session is the device identity of one account together with the device trust
// client bound to it.
type Session struct {
	cfg      Config
	manager  *identity.Manager
	identity *identity.Identity
	client   *deviceapi.Client
	// signalState keeps the Signal protocol state of this device in the same
	// protected storage as the identity.
	signalState crypto.SignalStateStore
	// e2eePolicy keeps the record that states end-to-end encryption is enabled
	// for this account on this device, in the same protected storage.
	e2eePolicy *identity.E2EEPolicyStore
	// mlsState keeps the MLS protocol state of this device in the same
	// protected storage as the identity.
	mlsState crypto.MLSStateStore
	// pendingChange keeps the changes of the members of a group that this
	// device performed and could not deliver, in the same protected storage.
	pendingChange *identity.MLSPendingChangeStore
	// attachmentSecret keeps the secrets of the encrypted attachments of this
	// device, in the same protected storage.
	attachmentSecret *attachmentsecret.Store
	// peerDevices keeps what this device last saw an account publish, in the
	// same protected storage.
	peerDevices *identity.PeerDeviceStore
}

// openStorage returns the secure store of cfg: the injected one, or the
// platform store of this build under DataDir.
//
// The store is always wrapped in the sealed layer of package identity, so
// every value this session writes - the device identity and its seed, the
// Signal protocol state and the record that states encryption is enabled - is
// authenticated, bound to its key and protected against a rollback to an older
// generation. There is no unsealed path: a store that cannot be wrapped fails
// the session.
func openStorage(ctx context.Context, cfg Config) (identity.SecureStorage, error) {
	var inner identity.SecureStorage
	if cfg.Storage != nil {
		inner = cfg.Storage
	} else {
		if cfg.DataDir == "" {
			return nil, ErrNoDataDir
		}
		platform, err := identity.NewDPAPIStore(filepath.Join(cfg.DataDir, "device-identity"))
		if err != nil {
			return nil, fmt.Errorf("deviceenroll: secure storage: %w", err)
		}
		inner = platform
	}
	sealed, err := identity.NewSealedStorage(ctx, inner, identity.NewStdAEAD())
	if err != nil {
		return nil, fmt.Errorf("deviceenroll: sealed storage: %w", err)
	}
	return sealed, nil
}

// Open returns the device identity of cfg.AccountID, creating it on first use,
// together with a device trust client bound to it.
//
// The identity is restored from the secure store when one already exists, so
// the device identifier and the signing key survive a restart and an upgrade.
// Open never replaces an existing identity silently: a revoked identity
// returns an error wrapped around identity.ErrRevoked and a lost key returns
// one wrapped around identity.ErrKeyLost.
//
// Open sends nothing to the server. Registering the device is a separate,
// explicit call through Client.
func Open(ctx context.Context, cfg Config) (*Session, error) {
	if cfg.AccountID == "" {
		return nil, ErrNoAccount
	}
	if cfg.TenantID == "" {
		return nil, ErrNoTenant
	}
	storage, err := openStorage(ctx, cfg)
	if err != nil {
		return nil, err
	}
	manager, err := identity.NewManager(storage)
	if err != nil {
		return nil, fmt.Errorf("deviceenroll: identity manager: %w", err)
	}
	// The Signal protocol state holds the identity private key, every session
	// secret and every pre-key private record, so it goes into the same
	// protected storage as the device identity. There is no unprotected
	// alternative, so a store that cannot be built fails the session.
	signalState, err := identity.NewSignalStateStore(storage)
	if err != nil {
		_ = manager.Close()
		return nil, fmt.Errorf("deviceenroll: signal state store: %w", err)
	}
	// The MLS protocol state holds the signature private key, every group
	// secret and the private init key of every KeyPackage this device handed
	// out, so it goes into the same protected storage as the device identity.
	// There is no unprotected alternative, so a store that cannot be built
	// fails the session.
	mlsState, err := identity.NewMLSStateStore(storage)
	if err != nil {
		_ = manager.Close()
		return nil, fmt.Errorf("deviceenroll: mls state store: %w", err)
	}
	// The record that states end-to-end encryption is enabled is what keeps a
	// later run from sending in the clear, so it lives in the same protected
	// storage and a store that cannot be built fails the session.
	e2eePolicy, err := identity.NewE2EEPolicyStore(storage)
	if err != nil {
		_ = manager.Close()
		return nil, fmt.Errorf("deviceenroll: e2ee policy store: %w", err)
	}
	// A change of the members of a group that this device performed and could
	// not deliver must survive a restart, so it lives in the same protected
	// storage and a store that cannot be built fails the session.
	pendingChange, err := identity.NewMLSPendingChangeStore(storage)
	if err != nil {
		_ = manager.Close()
		return nil, fmt.Errorf("deviceenroll: mls pending change store: %w", err)
	}
	// The secret of an encrypted attachment is the only material this device
	// can open it with, so it lives in the same protected storage and a store
	// that cannot be built fails the session.
	attachmentSecret, err := attachmentsecret.New(storage)
	if err != nil {
		_ = manager.Close()
		return nil, fmt.Errorf("deviceenroll: attachment secret store: %w", err)
	}
	id, err := manager.Initialize(ctx, cfg.AccountID)
	if err != nil {
		_ = manager.Close()
		return nil, fmt.Errorf("deviceenroll: device identity: %w", err)
	}
	client, err := deviceapi.New(id, deviceapi.Config{
		TenantID: cfg.TenantID,
		UserID:   cfg.AccountID,
		Now:      cfg.Now,
		Post:     cfg.Post,
		Verify:   cfg.Verify,
	})
	if err != nil {
		_ = id.Close()
		_ = manager.Close()
		return nil, fmt.Errorf("deviceenroll: device trust client: %w", err)
	}
	// What this device last saw an account publish has to survive a restart,
	// otherwise every run would build a fresh baseline over a change it already
	// knew about, so it lives in the same protected storage and a store that
	// cannot be built fails the session.
	peerDevices, err := identity.NewPeerDeviceStore(storage, cfg.AccountID, id.DeviceID().String())
	if err != nil {
		_ = id.Close()
		_ = manager.Close()
		return nil, fmt.Errorf("deviceenroll: peer device store: %w", err)
	}
	return &Session{
		cfg:              cfg,
		manager:          manager,
		identity:         id,
		client:           client,
		signalState:      signalState,
		e2eePolicy:       e2eePolicy,
		mlsState:         mlsState,
		pendingChange:    pendingChange,
		attachmentSecret: attachmentSecret,
		peerDevices:      peerDevices,
	}, nil
}

// Identity returns the device identity of this session.
func (s *Session) Identity() *identity.Identity { return s.identity }

// Client returns the device trust client bound to this identity.
func (s *Session) Client() *deviceapi.Client { return s.client }

// DeviceID returns the logical device identifier of this installation.
func (s *Session) DeviceID() string { return s.identity.DeviceID().String() }

// StorageName identifies the secure store the identity lives in.
func (s *Session) StorageName() string { return s.manager.StorageName() }

// SignalStateStore returns the protected storage of the Signal protocol state
// of this device. It never returns nil for a session built by Open.
func (s *Session) SignalStateStore() crypto.SignalStateStore { return s.signalState }

// MLSStateStore returns the protected storage of the MLS protocol state of
// this device. It never returns nil for a session built by Open.
func (s *Session) MLSStateStore() crypto.MLSStateStore { return s.mlsState }

// E2EEPolicyStore returns the protected storage of the record that states
// end-to-end encryption is enabled for this account on this device. It never
// returns nil for a session built by Open.
func (s *Session) E2EEPolicyStore() *identity.E2EEPolicyStore { return s.e2eePolicy }

// Close releases the signing key. The stored record is untouched, so a later
// Open restores the same identity. Close is idempotent.
func (s *Session) Close() error {
	idErr := s.identity.Close()
	mgrErr := s.manager.Close()
	if idErr != nil {
		return idErr
	}
	return mgrErr
}
