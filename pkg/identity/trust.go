package identity

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/openimsdk/openim-sdk-core/v3/pkg/crypto"
)

// TrustState is the local view of one device's trust.
//
// It mirrors the protocol states of T2.1. REVOKED is terminal: a revoked device
// never becomes trusted again, and a new authorization must use a new device
// identity.
type TrustState string

const (
	// TrustPending means the device is known but not authorized.
	TrustPending TrustState = "PENDING"
	// TrustActive means an authorized device signed for this one.
	TrustActive TrustState = "ACTIVE"
	// TrustRevoked means the device was revoked. It is terminal.
	TrustRevoked TrustState = "REVOKED"
)

// TrustRecord is what this device knows about another device.
//
// This package enforces the state machine and the directory version
// monotonicity. It does not build or check the canonical signing input of an
// authorization: that belongs to the protocol layer, which hands this package
// already verified evidence.
type TrustRecord struct {
	FormatVersion    int
	AccountID        string
	UserID           string
	DeviceID         DeviceID
	SigningPublicKey []byte
	KeyVersion       uint32
	State            TrustState
	AuthorizedBy     DeviceID
	DirectoryVersion int64
	UpdatedAtMs      int64
}

func (r *TrustRecord) validate(expectedAccount string) error {
	if r.FormatVersion != formatVersion {
		return fmt.Errorf("%w: format version %d", ErrInvalidRecord, r.FormatVersion)
	}
	if r.AccountID != expectedAccount {
		return fmt.Errorf("%w: the record belongs to another account", ErrInvalidRecord)
	}
	if _, err := ParseDeviceID(string(r.DeviceID)); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidRecord, err)
	}
	if r.KeyVersion == 0 {
		return fmt.Errorf("%w: key version 0", ErrInvalidRecord)
	}
	if len(r.SigningPublicKey) != crypto.Ed25519PublicKeyLen {
		return fmt.Errorf("%w: signing public key length %d", ErrInvalidRecord, len(r.SigningPublicKey))
	}
	switch r.State {
	case TrustPending, TrustActive, TrustRevoked:
	default:
		return fmt.Errorf("%w: unknown state %q", ErrInvalidRecord, r.State)
	}
	return nil
}

// TrustStore keeps the local trust records of one account.
type TrustStore struct {
	store *KeyStore
	now   func() time.Time
}

// List returns every trust record of accountID. An account that has no record
// yet returns an empty list, not an error.
func (t *TrustStore) List(ctx context.Context, accountID string) ([]TrustRecord, error) {
	if accountID == "" {
		return nil, ErrInvalidAccount
	}
	records, err := t.store.LoadTrust(ctx, accountID)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return nil, nil
		}
		return nil, err
	}
	return records, nil
}

// Get returns the record of one device, or ErrNotFound.
func (t *TrustStore) Get(ctx context.Context, accountID string, deviceID DeviceID) (TrustRecord, error) {
	records, err := t.List(ctx, accountID)
	if err != nil {
		return TrustRecord{}, err
	}
	for _, rec := range records {
		if rec.DeviceID == deviceID {
			return rec, nil
		}
	}
	return TrustRecord{}, fmt.Errorf("identity: trust %s: %w", deviceID, ErrNotFound)
}

// Put stores rec, enforcing the state machine.
//
// The rules are:
//
//   - a directory version may never move backwards;
//   - PENDING may become ACTIVE or REVOKED, and may be refreshed as PENDING;
//   - ACTIVE may become REVOKED, and may be updated as ACTIVE when the key
//     version does not move backwards, which is how a key rotation is applied;
//   - REVOKED is terminal: only an identical revocation may be written again,
//     and any other change is refused.
func (t *TrustStore) Put(ctx context.Context, accountID string, rec TrustRecord) error {
	if accountID == "" {
		return ErrInvalidAccount
	}
	rec.AccountID = accountID
	rec.FormatVersion = formatVersion
	if err := rec.validate(accountID); err != nil {
		return err
	}

	records, err := t.List(ctx, accountID)
	if err != nil {
		return err
	}
	idx := -1
	for i := range records {
		if records[i].DeviceID == rec.DeviceID {
			idx = i
			break
		}
	}

	rec.UpdatedAtMs = t.now().UnixMilli()
	if idx < 0 {
		records = append(records, rec)
		return t.store.StoreTrust(ctx, accountID, records)
	}

	existing := records[idx]
	if rec.DirectoryVersion < existing.DirectoryVersion {
		return fmt.Errorf("identity: trust %s: %w: %d < %d",
			rec.DeviceID, ErrDirectoryRollback, rec.DirectoryVersion, existing.DirectoryVersion)
	}

	switch existing.State {
	case TrustRevoked:
		if rec.State != TrustRevoked ||
			rec.KeyVersion != existing.KeyVersion ||
			!bytes.Equal(rec.SigningPublicKey, existing.SigningPublicKey) {
			return fmt.Errorf("identity: trust %s: %w: a revoked device cannot change",
				rec.DeviceID, ErrIllegalTransition)
		}
	case TrustPending:
		if rec.State != TrustPending && rec.State != TrustActive && rec.State != TrustRevoked {
			return fmt.Errorf("identity: trust %s: %w: %s -> %s",
				rec.DeviceID, ErrIllegalTransition, existing.State, rec.State)
		}
	case TrustActive:
		if rec.State != TrustActive && rec.State != TrustRevoked {
			return fmt.Errorf("identity: trust %s: %w: %s -> %s",
				rec.DeviceID, ErrIllegalTransition, existing.State, rec.State)
		}
	default:
		return fmt.Errorf("identity: trust %s: %w: unknown stored state %q",
			rec.DeviceID, ErrIllegalTransition, existing.State)
	}

	if rec.KeyVersion < existing.KeyVersion {
		return fmt.Errorf("identity: trust %s: %w: key version %d < %d",
			rec.DeviceID, ErrIllegalTransition, rec.KeyVersion, existing.KeyVersion)
	}

	records[idx] = rec
	return t.store.StoreTrust(ctx, accountID, records)
}

// Authorize records that an authorized device signed for rec.DeviceID.
func (t *TrustStore) Authorize(ctx context.Context, accountID string, rec TrustRecord) error {
	rec.State = TrustActive
	return t.Put(ctx, accountID, rec)
}

// Revoke marks one device revoked. A device that is not known is an error, so
// a revocation notice for an unknown device cannot silently create a record.
func (t *TrustStore) Revoke(ctx context.Context, accountID string, deviceID DeviceID, directoryVersion int64) error {
	rec, err := t.Get(ctx, accountID, deviceID)
	if err != nil {
		return err
	}
	rec.State = TrustRevoked
	rec.DirectoryVersion = directoryVersion
	return t.Put(ctx, accountID, rec)
}

// UpdateKey applies a key rotation of an active device.
func (t *TrustStore) UpdateKey(ctx context.Context, accountID string, deviceID DeviceID,
	publicKey []byte, keyVersion uint32, directoryVersion int64) error {
	rec, err := t.Get(ctx, accountID, deviceID)
	if err != nil {
		return err
	}
	if rec.State != TrustActive {
		return fmt.Errorf("identity: trust %s: %w: only an active device may rotate its key",
			deviceID, ErrIllegalTransition)
	}
	rec.SigningPublicKey = append([]byte(nil), publicKey...)
	rec.KeyVersion = keyVersion
	rec.DirectoryVersion = directoryVersion
	return t.Put(ctx, accountID, rec)
}
