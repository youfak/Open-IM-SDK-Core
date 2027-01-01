package identity

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/openimsdk/openim-sdk-core/v3/pkg/crypto"
)

// SignerFactory creates the signing keys this package uses.
//
// The only implementation is backed by the crypto core of this build. There is
// deliberately no way to inject another one: a second implementation would be
// a second place where key material lives, and a second set of rules about
// zeroization and storage.
type SignerFactory interface {
	Generate() (crypto.Signer, error)
	FromSeed(seed []byte) (crypto.Signer, error)
	Verify(publicKey, message, signature []byte) error
}

type coreFactory struct{}

func (coreFactory) Generate() (crypto.Signer, error) { return crypto.NewEd25519Signer() }

func (coreFactory) FromSeed(seed []byte) (crypto.Signer, error) {
	return crypto.NewEd25519SignerFromSeed(seed)
}

func (coreFactory) Verify(publicKey, message, signature []byte) error {
	return crypto.VerifyEd25519(publicKey, message, signature)
}

// CoreSignerFactory returns the factory backed by the crypto core.
func CoreSignerFactory() SignerFactory { return coreFactory{} }

// Option configures a Manager.
type Option func(*Manager)

// WithClock replaces the clock. It exists for tests.
func WithClock(now func() time.Time) Option {
	return func(m *Manager) {
		if now != nil {
			m.now = now
		}
	}
}

type accountState struct {
	mu       sync.Mutex
	identity *Identity
}

// Manager owns the device identities of every account on this installation.
//
// It is safe for concurrent use. Every operation on one account is serialised,
// so two concurrent Initialize calls create exactly one identity.
type Manager struct {
	store   *KeyStore
	factory SignerFactory
	now     func() time.Time

	mu       sync.Mutex
	accounts map[string]*accountState
	closed   bool
}

// NewManager returns a Manager over storage.
//
// A nil storage is refused with ErrSecureStorageUnavailable. There is no
// unprotected fallback: an installation without a platform secure store cannot
// hold a device key and must not pretend otherwise.
func NewManager(storage SecureStorage, opts ...Option) (*Manager, error) {
	store, err := NewKeyStore(storage)
	if err != nil {
		return nil, err
	}
	m := &Manager{
		store:    store,
		factory:  CoreSignerFactory(),
		now:      time.Now,
		accounts: make(map[string]*accountState),
	}
	for _, opt := range opts {
		opt(m)
	}
	return m, nil
}

// StorageName returns the name of the underlying storage implementation.
func (m *Manager) StorageName() string { return m.store.StorageName() }

func (m *Manager) checkOpen() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return ErrClosed
	}
	return nil
}

func (m *Manager) account(accountID string) *accountState {
	m.mu.Lock()
	defer m.mu.Unlock()
	st, ok := m.accounts[accountID]
	if !ok {
		st = &accountState{}
		m.accounts[accountID] = st
	}
	return st
}

// Initialize returns the device identity of accountID, creating it on first
// use.
//
// It never replaces an existing identity silently:
//
//   - an existing identity is restored from storage, so the device ID and the
//     public key survive a restart and an upgrade;
//   - a revoked identity returns ErrRevoked;
//   - an identity whose key is gone returns ErrKeyLost, and only Reset creates
//     a new one.
func (m *Manager) Initialize(ctx context.Context, accountID string) (*Identity, error) {
	if accountID == "" {
		return nil, ErrInvalidAccount
	}
	if err := m.checkOpen(); err != nil {
		return nil, err
	}
	st := m.account(accountID)
	st.mu.Lock()
	defer st.mu.Unlock()

	if st.identity != nil {
		return st.identity, nil
	}

	marker, err := m.store.LoadRevoked(ctx, accountID)
	if err != nil && !errors.Is(err, ErrNotFound) {
		return nil, err
	}
	if marker != nil {
		return nil, fmt.Errorf("identity: account %s: %w", accountID, ErrRevoked)
	}
	if err := m.repairOrRefusePending(ctx, accountID); err != nil {
		return nil, err
	}

	current, err := m.store.LoadCurrent(ctx, accountID)
	switch {
	case err == nil:
		id, err := m.restore(accountID, current)
		crypto.Wipe(current.Seed)
		if err != nil {
			return nil, err
		}
		st.identity = id
		return id, nil
	case errors.Is(err, ErrNotFound):
		retired, rerr := m.store.LoadRetired(ctx, accountID)
		if rerr != nil && !errors.Is(rerr, ErrNotFound) {
			return nil, rerr
		}
		if len(retired) > 0 {
			return nil, fmt.Errorf("identity: account %s: %w", accountID, ErrKeyLost)
		}
		id, err := m.create(ctx, accountID, 1, "")
		if err != nil {
			return nil, err
		}
		st.identity = id
		return id, nil
	default:
		return nil, err
	}
}

func (m *Manager) restore(accountID string, current storedIdentity) (*Identity, error) {
	signer, err := m.factory.FromSeed(current.Seed)
	if err != nil {
		return nil, fmt.Errorf("identity: restore: %w", err)
	}
	publicKey, err := signer.PublicKey()
	if err != nil {
		_ = signer.Close()
		return nil, fmt.Errorf("identity: restore: %w", err)
	}
	if !bytes.Equal(publicKey, current.PublicKey) {
		_ = signer.Close()
		return nil, fmt.Errorf("identity: restore: %w: the stored public key does not match the stored key",
			ErrStorageCorrupted)
	}
	return newIdentity(accountID, current.Record, signer), nil
}

func (m *Manager) create(ctx context.Context, accountID string, keyVersion uint32, deviceID DeviceID) (*Identity, error) {
	signer, err := m.factory.Generate()
	if err != nil {
		return nil, fmt.Errorf("identity: generate key: %w", err)
	}
	publicKey, err := signer.PublicKey()
	if err != nil {
		_ = signer.Close()
		return nil, fmt.Errorf("identity: generate key: %w", err)
	}
	seed, err := signer.ExportSeed()
	if err != nil {
		_ = signer.Close()
		return nil, fmt.Errorf("identity: export seed: %w", err)
	}
	if deviceID == "" {
		deviceID, err = NewDeviceID()
		if err != nil {
			crypto.Wipe(seed)
			_ = signer.Close()
			return nil, err
		}
	}

	rec := Record{
		FormatVersion: formatVersion,
		AccountID:     accountID,
		DeviceID:      deviceID,
		KeyVersion:    keyVersion,
		Algorithm:     AlgorithmEd25519,
		PublicKey:     publicKey,
		CreatedAtMs:   m.now().UnixMilli(),
	}
	err = m.store.StoreCurrent(ctx, accountID, storedIdentity{Record: rec, Seed: seed})
	crypto.Wipe(seed)
	if err != nil {
		_ = signer.Close()
		return nil, err
	}
	return newIdentity(accountID, rec, signer), nil
}

// Current returns the identity of accountID when it is already loaded.
func (m *Manager) Current(accountID string) (*Identity, bool) {
	m.mu.Lock()
	st, ok := m.accounts[accountID]
	m.mu.Unlock()
	if !ok {
		return nil, false
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.identity == nil {
		return nil, false
	}
	return st.identity, true
}

// Rotate replaces the signing key of accountID with a new version and keeps
// the device ID.
//
// The outgoing key is retired and its seed is dropped, so it can no longer
// sign. The retired record keeps the old public key, which is what verifying
// older signatures needs.
func (m *Manager) Rotate(ctx context.Context, accountID string) (*Identity, error) {
	if accountID == "" {
		return nil, ErrInvalidAccount
	}
	if err := m.checkOpen(); err != nil {
		return nil, err
	}
	st := m.account(accountID)
	st.mu.Lock()
	defer st.mu.Unlock()

	if err := m.repairOrRefusePending(ctx, accountID); err != nil {
		return nil, err
	}

	current, err := m.store.LoadCurrent(ctx, accountID)
	if err != nil {
		return nil, err
	}
	crypto.Wipe(current.Seed)

	if st.identity != nil {
		_ = st.identity.Close()
		st.identity = nil
	}

	// Retire first: if the process dies before the atomic switch below, the
	// retired list may contain the record that is still current. AppendRetired
	// skips duplicates, so the next rotation repairs it.
	if err := m.store.AppendRetired(ctx, accountID, current.Record); err != nil {
		return nil, err
	}

	id, err := m.create(ctx, accountID, current.KeyVersion+1, current.DeviceID)
	if err != nil {
		return nil, err
	}
	st.identity = id
	return id, nil
}

// Revoke marks the local identity of accountID revoked and drops its key.
//
// The identity stays revoked across restarts until an explicit Reset. This is
// the local half of a revocation; the server side is T2.3 and the linkage is
// T2.7.
func (m *Manager) Revoke(ctx context.Context, accountID, reason string) error {
	if accountID == "" {
		return ErrInvalidAccount
	}
	if err := m.checkOpen(); err != nil {
		return err
	}
	st := m.account(accountID)
	st.mu.Lock()
	defer st.mu.Unlock()

	if err := m.discardPending(ctx, accountID); err != nil {
		return err
	}

	current, err := m.store.LoadCurrent(ctx, accountID)
	if err != nil {
		return err
	}
	crypto.Wipe(current.Seed)

	if st.identity != nil {
		_ = st.identity.Close()
		st.identity = nil
	}
	if err := m.store.AppendRetired(ctx, accountID, current.Record); err != nil {
		return err
	}
	marker := revocationMarker{
		KeyVersion:  current.KeyVersion,
		RevokedAtMs: m.now().UnixMilli(),
		Reason:      reason,
	}
	if err := m.store.StoreRevoked(ctx, accountID, marker); err != nil {
		return err
	}
	return m.store.DeleteCurrent(ctx, accountID)
}

// Reset creates a brand new identity for accountID: a new device ID and key
// version 1.
//
// It is the explicit recovery path after a key was lost or the device was
// revoked. It never happens implicitly, and it keeps the retired history so
// that older signatures stay verifiable.
func (m *Manager) Reset(ctx context.Context, accountID string) (*Identity, error) {
	if accountID == "" {
		return nil, ErrInvalidAccount
	}
	if err := m.checkOpen(); err != nil {
		return nil, err
	}
	st := m.account(accountID)
	st.mu.Lock()
	defer st.mu.Unlock()

	if err := m.discardPending(ctx, accountID); err != nil {
		return nil, err
	}

	if st.identity != nil {
		_ = st.identity.Close()
		st.identity = nil
	}

	current, err := m.store.LoadCurrent(ctx, accountID)
	switch {
	case err == nil:
		crypto.Wipe(current.Seed)
		if err := m.store.AppendRetired(ctx, accountID, current.Record); err != nil {
			return nil, err
		}
		if err := m.store.DeleteCurrent(ctx, accountID); err != nil {
			return nil, err
		}
	case errors.Is(err, ErrNotFound):
		// Nothing to retire.
	default:
		return nil, err
	}

	if err := m.store.DeleteRevoked(ctx, accountID); err != nil && !errors.Is(err, ErrNotFound) {
		return nil, err
	}

	id, err := m.create(ctx, accountID, 1, "")
	if err != nil {
		return nil, err
	}
	st.identity = id
	return id, nil
}

// Verify verifies a signature with the crypto core of this build.
//
// The message is the canonical signing input produced by the protocol layer;
// this package never builds one.
func (m *Manager) Verify(publicKey, message, signature []byte) error {
	return m.factory.Verify(publicKey, message, signature)
}

// Trust returns the local trust store of this installation.
func (m *Manager) Trust() *TrustStore {
	return &TrustStore{store: m.store, now: m.now}
}

// Close releases every loaded signing key. The stored records are untouched.
func (m *Manager) Close() error {
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return nil
	}
	m.closed = true
	states := make([]*accountState, 0, len(m.accounts))
	for _, st := range m.accounts {
		states = append(states, st)
	}
	m.accounts = make(map[string]*accountState)
	m.mu.Unlock()

	var firstErr error
	for _, st := range states {
		st.mu.Lock()
		if st.identity != nil {
			if err := st.identity.Close(); err != nil && firstErr == nil {
				firstErr = err
			}
			st.identity = nil
		}
		st.mu.Unlock()
	}
	return firstErr
}
