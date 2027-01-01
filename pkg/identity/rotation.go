package identity

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/openimsdk/openim-sdk-core/v3/pkg/crypto"
)

// PreparedRotation is a key rotation that exists locally and is persisted, but
// is not the current key yet.
//
// It carries no seed: the private half of the new signing key stays in the
// secure store next to the record and is only read when the rotation is
// committed. A rotation must be prepared before it can be published, because
// the rotation request is signed by the current key and binds the new public
// material, and the current key must still be able to sign while it does.
type PreparedRotation struct {
	accountID  string
	deviceID   DeviceID
	keyVersion uint32
	algorithm  string
	publicKey  []byte
	createdAt  time.Time
}

func newPreparedRotation(rec Record) *PreparedRotation {
	return &PreparedRotation{
		accountID:  rec.AccountID,
		deviceID:   rec.DeviceID,
		keyVersion: rec.KeyVersion,
		algorithm:  rec.Algorithm,
		publicKey:  append([]byte(nil), rec.PublicKey...),
		createdAt:  time.UnixMilli(rec.CreatedAtMs),
	}
}

// AccountID returns the account this rotation belongs to.
func (p *PreparedRotation) AccountID() string { return p.accountID }

// DeviceID returns the device this rotation belongs to. A rotation never
// changes the device identifier.
func (p *PreparedRotation) DeviceID() DeviceID { return p.deviceID }

// KeyVersion returns the key version this rotation would install.
func (p *PreparedRotation) KeyVersion() uint32 { return p.keyVersion }

// Algorithm returns the signature algorithm, always AlgorithmEd25519.
func (p *PreparedRotation) Algorithm() string { return p.algorithm }

// CreatedAt returns when the new key was created.
func (p *PreparedRotation) CreatedAt() time.Time { return p.createdAt }

// PublicKey returns a copy of the 32 byte signing public key this rotation
// would install.
func (p *PreparedRotation) PublicKey() []byte { return append([]byte(nil), p.publicKey...) }

// Record returns the public record of this rotation.
func (p *PreparedRotation) Record() Record {
	return Record{
		FormatVersion: formatVersion,
		AccountID:     p.accountID,
		DeviceID:      p.deviceID,
		KeyVersion:    p.keyVersion,
		Algorithm:     p.algorithm,
		PublicKey:     p.PublicKey(),
		CreatedAtMs:   p.createdAt.UnixMilli(),
	}
}

// matches reports whether rec is the record this rotation was prepared from.
func (p *PreparedRotation) matches(rec Record) bool {
	return p != nil &&
		p.accountID == rec.AccountID &&
		p.deviceID == rec.DeviceID &&
		p.keyVersion == rec.KeyVersion &&
		p.algorithm == rec.Algorithm &&
		bytes.Equal(p.publicKey, rec.PublicKey)
}

// ServerKeyState is what the server reports about the signing key of this
// device. It is the only input a pending rotation may be resolved with: the
// local store alone cannot know whether the server applied the rotation.
type ServerKeyState struct {
	KeyVersion       uint32
	SigningPublicKey []byte
}

func sameRecord(a, b Record) bool {
	return a.AccountID == b.AccountID &&
		a.DeviceID == b.DeviceID &&
		a.KeyVersion == b.KeyVersion &&
		a.Algorithm == b.Algorithm &&
		bytes.Equal(a.PublicKey, b.PublicKey)
}

func serverMatches(server ServerKeyState, rec Record) bool {
	return server.KeyVersion == rec.KeyVersion &&
		len(server.SigningPublicKey) == crypto.Ed25519PublicKeyLen &&
		bytes.Equal(server.SigningPublicKey, rec.PublicKey)
}

// PrepareRotation creates the next signing key of accountID and persists it as
// a pending rotation, without touching the current key.
//
// The current identity keeps signing: the rotation request has to be signed by
// it and binds the new public material. A second preparation is refused while
// one is pending, so a caller can never publish two rotations from one state.
func (m *Manager) PrepareRotation(ctx context.Context, accountID string) (*PreparedRotation, error) {
	if accountID == "" {
		return nil, ErrInvalidAccount
	}
	if err := m.checkOpen(); err != nil {
		return nil, err
	}
	st := m.account(accountID)
	st.mu.Lock()
	defer st.mu.Unlock()

	marker, err := m.store.LoadRevoked(ctx, accountID)
	if err != nil && !errors.Is(err, ErrNotFound) {
		return nil, err
	}
	if marker != nil {
		return nil, fmt.Errorf("identity: account %s: %w", accountID, ErrRevoked)
	}

	pending, err := m.store.LoadPending(ctx, accountID)
	switch {
	case err == nil:
		crypto.Wipe(pending.Seed)
		return nil, fmt.Errorf("identity: account %s: %w", accountID, ErrRotationPending)
	case errors.Is(err, ErrNotFound):
	default:
		return nil, err
	}

	current, err := m.store.LoadCurrent(ctx, accountID)
	if err != nil {
		return nil, err
	}
	defer crypto.Wipe(current.Seed)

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
	_ = signer.Close()
	if err != nil {
		return nil, fmt.Errorf("identity: export seed: %w", err)
	}

	rec := Record{
		FormatVersion: formatVersion,
		AccountID:     accountID,
		DeviceID:      current.Record.DeviceID,
		KeyVersion:    current.Record.KeyVersion + 1,
		Algorithm:     AlgorithmEd25519,
		PublicKey:     publicKey,
		CreatedAtMs:   m.now().UnixMilli(),
	}
	err = m.store.StorePending(ctx, accountID, storedIdentity{Record: rec, Seed: seed})
	crypto.Wipe(seed)
	if err != nil {
		return nil, err
	}
	return newPreparedRotation(rec), nil
}

// CommitRotation makes the prepared rotation the current key of accountID and
// retires the outgoing one.
//
// expected must be the rotation this caller published: a pending record that
// is not the one that was prepared is refused, so a caller can never install a
// key it did not announce. The outgoing key is retired and can no longer sign.
//
// The switch of the current key is a single atomic write. If the cleanup of the
// pending record fails afterwards, the new key stays current and the error is
// returned; the next Initialize repairs the stale pending record.
func (m *Manager) CommitRotation(ctx context.Context, accountID string, expected *PreparedRotation) (*Identity, error) {
	if accountID == "" {
		return nil, ErrInvalidAccount
	}
	if err := m.checkOpen(); err != nil {
		return nil, err
	}
	st := m.account(accountID)
	st.mu.Lock()
	defer st.mu.Unlock()
	return m.commitLocked(ctx, accountID, st, expected)
}

func (m *Manager) commitLocked(ctx context.Context, accountID string, st *accountState, expected *PreparedRotation) (*Identity, error) {
	if expected == nil || expected.accountID != accountID {
		return nil, fmt.Errorf("identity: account %s: %w: no prepared rotation of this account was supplied",
			accountID, ErrRotationMismatch)
	}
	pending, err := m.store.LoadPending(ctx, accountID)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return nil, fmt.Errorf("identity: account %s: %w", accountID, ErrNoPendingRotation)
		}
		return nil, err
	}
	defer crypto.Wipe(pending.Seed)
	if !expected.matches(pending.Record) {
		return nil, fmt.Errorf("identity: account %s: %w: the stored pending rotation is not the prepared one",
			accountID, ErrRotationMismatch)
	}

	current, err := m.store.LoadCurrent(ctx, accountID)
	if err != nil {
		return nil, err
	}
	crypto.Wipe(current.Seed)

	if sameRecord(current.Record, pending.Record) {
		// An earlier commit switched the current key and died before the
		// cleanup. There is nothing left to retire.
		if err := m.store.DeletePending(ctx, accountID); err != nil {
			return nil, err
		}
		return m.installLocked(ctx, accountID, st)
	}

	if err := m.store.AppendRetired(ctx, accountID, current.Record); err != nil {
		return nil, err
	}
	if err := m.store.StoreCurrent(ctx, accountID, pending); err != nil {
		return nil, err
	}

	// From here on the new key is the current one and the old one is retired.
	// A failure below must never undo that.
	id, installErr := m.installLocked(ctx, accountID, st)
	if err := m.store.DeletePending(ctx, accountID); err != nil {
		if installErr != nil {
			return nil, installErr
		}
		return id, fmt.Errorf("identity: account %s: the new key is current but the pending record remains: %w",
			accountID, err)
	}
	if installErr != nil {
		return nil, installErr
	}
	return id, nil
}

// AbortRotation discards a prepared rotation and keeps the current key.
//
// It is the path for a rotation the server refused or never received. The
// current key is not touched, so it keeps signing.
func (m *Manager) AbortRotation(ctx context.Context, accountID string, expected *PreparedRotation) error {
	if accountID == "" {
		return ErrInvalidAccount
	}
	if err := m.checkOpen(); err != nil {
		return err
	}
	st := m.account(accountID)
	st.mu.Lock()
	defer st.mu.Unlock()

	if expected == nil || expected.accountID != accountID {
		return fmt.Errorf("identity: account %s: %w: no prepared rotation of this account was supplied",
			accountID, ErrRotationMismatch)
	}
	pending, err := m.store.LoadPending(ctx, accountID)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return fmt.Errorf("identity: account %s: %w", accountID, ErrNoPendingRotation)
		}
		return err
	}
	crypto.Wipe(pending.Seed)
	if !expected.matches(pending.Record) {
		return fmt.Errorf("identity: account %s: %w: the stored pending rotation is not the prepared one",
			accountID, ErrRotationMismatch)
	}
	return m.store.DeletePending(ctx, accountID)
}

// PendingRotation returns the persisted rotation of accountID when one exists.
//
// It returns the public record only: a pending rotation is never usable as an
// identity, and its seed never leaves the secure store.
func (m *Manager) PendingRotation(ctx context.Context, accountID string) (*PreparedRotation, bool, error) {
	if accountID == "" {
		return nil, false, ErrInvalidAccount
	}
	if err := m.checkOpen(); err != nil {
		return nil, false, err
	}
	st := m.account(accountID)
	st.mu.Lock()
	defer st.mu.Unlock()

	pending, err := m.store.LoadPending(ctx, accountID)
	switch {
	case errors.Is(err, ErrNotFound):
		return nil, false, nil
	case err != nil:
		return nil, false, err
	}
	crypto.Wipe(pending.Seed)
	return newPreparedRotation(pending.Record), true, nil
}

// ResolvePendingRotation settles a rotation that was left pending by a crash,
// using the key state the server reports for this device.
//
// The server state decides, never a local guess:
//
//   - it matches the prepared key: the rotation was applied, so it is
//     committed and the outgoing key is retired;
//   - it matches the current key: the rotation never reached the server, so it
//     is discarded and the current key keeps signing;
//   - it matches neither: nothing changes and ErrRotationStateMismatch is
//     returned, because committing would install a key the server does not
//     hold and discarding would keep a key the server no longer accepts.
func (m *Manager) ResolvePendingRotation(ctx context.Context, accountID string, server ServerKeyState) (*Identity, error) {
	if accountID == "" {
		return nil, ErrInvalidAccount
	}
	if err := m.checkOpen(); err != nil {
		return nil, err
	}
	st := m.account(accountID)
	st.mu.Lock()
	defer st.mu.Unlock()

	pending, err := m.store.LoadPending(ctx, accountID)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return nil, fmt.Errorf("identity: account %s: %w", accountID, ErrNoPendingRotation)
		}
		return nil, err
	}
	crypto.Wipe(pending.Seed)

	current, err := m.store.LoadCurrent(ctx, accountID)
	if err != nil {
		return nil, err
	}
	crypto.Wipe(current.Seed)

	switch {
	case serverMatches(server, pending.Record):
		return m.commitLocked(ctx, accountID, st, newPreparedRotation(pending.Record))
	case serverMatches(server, current.Record):
		if err := m.store.DeletePending(ctx, accountID); err != nil {
			return nil, err
		}
		return m.installLocked(ctx, accountID, st)
	default:
		return nil, fmt.Errorf("identity: account %s: %w", accountID, ErrRotationStateMismatch)
	}
}

// installLocked makes the stored current record the loaded identity of st.
//
// An identity that already holds exactly that record is returned unchanged, so
// a caller that kept the handle keeps a usable one.
func (m *Manager) installLocked(ctx context.Context, accountID string, st *accountState) (*Identity, error) {
	current, err := m.store.LoadCurrent(ctx, accountID)
	if err != nil {
		return nil, err
	}
	if st.identity != nil &&
		st.identity.accountID == current.Record.AccountID &&
		st.identity.deviceID == current.Record.DeviceID &&
		st.identity.keyVersion == current.Record.KeyVersion &&
		bytes.Equal(st.identity.publicKey, current.Record.PublicKey) {
		crypto.Wipe(current.Seed)
		return st.identity, nil
	}
	id, err := m.restore(accountID, current)
	crypto.Wipe(current.Seed)
	if err != nil {
		return nil, err
	}
	if st.identity != nil {
		_ = st.identity.Close()
		st.identity = nil
	}
	st.identity = id
	return id, nil
}

// repairOrRefusePending removes a pending record whose rotation already became
// the current key, and refuses everything else.
//
// An unresolved pending rotation must never hand out the outgoing key: the
// server may already hold the new one, and a signature by a retired key is
// refused there. The caller has to resolve it with ResolvePendingRotation.
func (m *Manager) repairOrRefusePending(ctx context.Context, accountID string) error {
	pending, err := m.store.LoadPending(ctx, accountID)
	switch {
	case errors.Is(err, ErrNotFound):
		return nil
	case err != nil:
		return err
	}
	current, cerr := m.store.LoadCurrent(ctx, accountID)
	if cerr == nil {
		crypto.Wipe(current.Seed)
	}
	if cerr == nil && sameRecord(current.Record, pending.Record) {
		crypto.Wipe(pending.Seed)
		return m.store.DeletePending(ctx, accountID)
	}
	crypto.Wipe(pending.Seed)
	if cerr != nil && !errors.Is(cerr, ErrNotFound) {
		return cerr
	}
	return fmt.Errorf("identity: account %s: %w", accountID, ErrRotationPending)
}

// discardPending removes a pending record without resolving it. It is used by
// the explicit recovery paths only, which replace the identity itself.
func (m *Manager) discardPending(ctx context.Context, accountID string) error {
	pending, err := m.store.LoadPending(ctx, accountID)
	switch {
	case errors.Is(err, ErrNotFound):
		return nil
	case err != nil:
		return err
	}
	crypto.Wipe(pending.Seed)
	return m.store.DeletePending(ctx, accountID)
}
