package identity

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/openimsdk/openim-sdk-core/v3/pkg/crypto"
)

// formatVersion is the version of the stored record layout. A record with any
// other version is refused instead of being interpreted.
const formatVersion = 1

// AlgorithmEd25519 is the only signature algorithm this package accepts. There
// is no negotiation and no downgrade.
const AlgorithmEd25519 = "ed25519"

// Record is the public part of a device identity. It never contains a seed.
type Record struct {
	FormatVersion int
	AccountID     string
	DeviceID      DeviceID
	KeyVersion    uint32
	Algorithm     string
	PublicKey     []byte
	CreatedAtMs   int64
}

// validate refuses a record that cannot be trusted.
func (r *Record) validate(expectedAccount string) error {
	if r.FormatVersion != formatVersion {
		return fmt.Errorf("%w: format version %d", ErrStorageCorrupted, r.FormatVersion)
	}
	if r.Algorithm != AlgorithmEd25519 {
		return fmt.Errorf("%w: algorithm %q", ErrStorageCorrupted, r.Algorithm)
	}
	if r.AccountID != expectedAccount {
		return fmt.Errorf("%w: the record belongs to another account", ErrStorageCorrupted)
	}
	if _, err := ParseDeviceID(string(r.DeviceID)); err != nil {
		return fmt.Errorf("%w: %v", ErrStorageCorrupted, err)
	}
	if r.KeyVersion == 0 {
		return fmt.Errorf("%w: key version 0", ErrStorageCorrupted)
	}
	if len(r.PublicKey) != crypto.Ed25519PublicKeyLen {
		return fmt.Errorf("%w: public key length %d", ErrStorageCorrupted, len(r.PublicKey))
	}
	return nil
}

// storedIdentity is what the current key holds: the record and the seed in one
// value, so that a rotation is a single atomic Put and can never leave a
// record without its key.
type storedIdentity struct {
	Record
	Seed []byte
}

// storedList is the envelope of a stored collection.
type storedList[T any] struct {
	FormatVersion int
	Records       []T
}

// revocationMarker records that the local identity of an account was revoked.
type revocationMarker struct {
	FormatVersion int
	KeyVersion    uint32
	RevokedAtMs   int64
	Reason        string
}

// KeyStore maps this package's records onto a SecureStorage.
//
// Every key is namespaced by the SHA-256 of the account id, so two accounts on
// one installation can never read each other's records and a storage key never
// contains the account id itself.
type KeyStore struct {
	storage SecureStorage
}

// NewKeyStore returns a KeyStore over storage.
//
// A nil storage is refused: there is no unprotected fallback.
func NewKeyStore(storage SecureStorage) (*KeyStore, error) {
	if storage == nil {
		return nil, ErrSecureStorageUnavailable
	}
	return &KeyStore{storage: storage}, nil
}

// StorageName returns the name of the underlying storage implementation.
func (k *KeyStore) StorageName() string { return k.storage.Name() }

func namespace(accountID string) string {
	sum := sha256.Sum256([]byte(accountID))
	return "e2ee.identity.v1." + hex.EncodeToString(sum[:])
}

func currentKey(accountID string) string { return namespace(accountID) + ".current" }
func pendingKey(accountID string) string { return namespace(accountID) + ".pending" }
func retiredKey(accountID string) string { return namespace(accountID) + ".retired" }
func revokedKey(accountID string) string { return namespace(accountID) + ".revoked" }
func trustKey(accountID string) string   { return namespace(accountID) + ".trust" }

// get reads a raw value, keeping ErrNotFound distinguishable from a failure.
func (k *KeyStore) get(ctx context.Context, key string) ([]byte, error) {
	raw, err := k.storage.Get(ctx, key)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("identity: read %s: %w: %w", key, ErrStorageFailure, err)
	}
	return raw, nil
}

func (k *KeyStore) put(ctx context.Context, key string, value []byte) error {
	if err := k.storage.Put(ctx, key, value); err != nil {
		return fmt.Errorf("identity: write %s: %w: %w", key, ErrStorageFailure, err)
	}
	return nil
}

func (k *KeyStore) remove(ctx context.Context, key string) error {
	if err := k.storage.Delete(ctx, key); err != nil {
		if errors.Is(err, ErrNotFound) {
			return ErrNotFound
		}
		return fmt.Errorf("identity: delete %s: %w: %w", key, ErrStorageFailure, err)
	}
	return nil
}

func loadJSON[T any](ctx context.Context, k *KeyStore, key string, out *T) error {
	raw, err := k.get(ctx, key)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return fmt.Errorf("identity: %s: %w: %v", key, ErrStorageCorrupted, err)
	}
	return nil
}

func storeJSON[T any](ctx context.Context, k *KeyStore, key string, in T) error {
	raw, err := json.Marshal(in)
	if err != nil {
		return fmt.Errorf("identity: encode %s: %w: %v", key, ErrStorageFailure, err)
	}
	return k.put(ctx, key, raw)
}

// LoadCurrent returns the current identity of accountID, seed included.
//
// The caller owns the returned seed and must wipe it with crypto.Wipe.
func (k *KeyStore) LoadCurrent(ctx context.Context, accountID string) (storedIdentity, error) {
	var stored storedIdentity
	if err := loadJSON(ctx, k, currentKey(accountID), &stored); err != nil {
		return storedIdentity{}, err
	}
	if err := stored.Record.validate(accountID); err != nil {
		return storedIdentity{}, err
	}
	if len(stored.Seed) != crypto.Ed25519SeedLen {
		return storedIdentity{}, fmt.Errorf("identity: current record: %w: seed length %d",
			ErrStorageCorrupted, len(stored.Seed))
	}
	return stored, nil
}

// StoreCurrent atomically replaces the current identity of accountID.
func (k *KeyStore) StoreCurrent(ctx context.Context, accountID string, stored storedIdentity) error {
	if err := stored.Record.validate(accountID); err != nil {
		return err
	}
	if len(stored.Seed) != crypto.Ed25519SeedLen {
		return fmt.Errorf("identity: current record: %w: seed length %d",
			ErrInvalidRecord, len(stored.Seed))
	}
	return storeJSON(ctx, k, currentKey(accountID), stored)
}

// LoadPending returns the pending rotation of accountID, seed included.
//
// The caller owns the returned seed and must wipe it with crypto.Wipe.
func (k *KeyStore) LoadPending(ctx context.Context, accountID string) (storedIdentity, error) {
	var stored storedIdentity
	if err := loadJSON(ctx, k, pendingKey(accountID), &stored); err != nil {
		return storedIdentity{}, err
	}
	if err := stored.Record.validate(accountID); err != nil {
		return storedIdentity{}, err
	}
	if len(stored.Seed) != crypto.Ed25519SeedLen {
		return storedIdentity{}, fmt.Errorf("identity: pending record: %w: seed length %d",
			ErrStorageCorrupted, len(stored.Seed))
	}
	return stored, nil
}

// StorePending atomically replaces the pending rotation of accountID.
func (k *KeyStore) StorePending(ctx context.Context, accountID string, stored storedIdentity) error {
	if err := stored.Record.validate(accountID); err != nil {
		return err
	}
	if len(stored.Seed) != crypto.Ed25519SeedLen {
		return fmt.Errorf("identity: pending record: %w: seed length %d",
			ErrInvalidRecord, len(stored.Seed))
	}
	return storeJSON(ctx, k, pendingKey(accountID), stored)
}

// DeletePending removes the pending rotation of accountID.
func (k *KeyStore) DeletePending(ctx context.Context, accountID string) error {
	return k.remove(ctx, pendingKey(accountID))
}

// DeleteCurrent removes the current identity of accountID.
func (k *KeyStore) DeleteCurrent(ctx context.Context, accountID string) error {
	return k.remove(ctx, currentKey(accountID))
}

// LoadRetired returns the retired records of accountID, oldest first.
func (k *KeyStore) LoadRetired(ctx context.Context, accountID string) ([]Record, error) {
	var list storedList[Record]
	if err := loadJSON(ctx, k, retiredKey(accountID), &list); err != nil {
		return nil, err
	}
	if list.FormatVersion != formatVersion {
		return nil, fmt.Errorf("identity: retired list: %w: format version %d",
			ErrStorageCorrupted, list.FormatVersion)
	}
	for i := range list.Records {
		if err := list.Records[i].validate(accountID); err != nil {
			return nil, err
		}
	}
	return list.Records, nil
}

// AppendRetired adds rec to the retired list unless it is already there.
//
// A record may already be present when a rotation was interrupted between the
// retired write and the atomic switch; repeating it is harmless.
func (k *KeyStore) AppendRetired(ctx context.Context, accountID string, rec Record) error {
	if err := rec.validate(accountID); err != nil {
		return err
	}
	records, err := k.LoadRetired(ctx, accountID)
	if err != nil && !errors.Is(err, ErrNotFound) {
		return err
	}
	for _, existing := range records {
		if existing.DeviceID == rec.DeviceID && existing.KeyVersion == rec.KeyVersion {
			return nil
		}
	}
	records = append(records, rec)
	return storeJSON(ctx, k, retiredKey(accountID), storedList[Record]{
		FormatVersion: formatVersion,
		Records:       records,
	})
}

// LoadRevoked returns the revocation marker of accountID, or ErrNotFound.
func (k *KeyStore) LoadRevoked(ctx context.Context, accountID string) (*revocationMarker, error) {
	var marker revocationMarker
	if err := loadJSON(ctx, k, revokedKey(accountID), &marker); err != nil {
		return nil, err
	}
	if marker.FormatVersion != formatVersion {
		return nil, fmt.Errorf("identity: revocation marker: %w: format version %d",
			ErrStorageCorrupted, marker.FormatVersion)
	}
	return &marker, nil
}

// StoreRevoked writes the revocation marker of accountID.
func (k *KeyStore) StoreRevoked(ctx context.Context, accountID string, marker revocationMarker) error {
	marker.FormatVersion = formatVersion
	return storeJSON(ctx, k, revokedKey(accountID), marker)
}

// DeleteRevoked removes the revocation marker of accountID.
func (k *KeyStore) DeleteRevoked(ctx context.Context, accountID string) error {
	return k.remove(ctx, revokedKey(accountID))
}

// LoadTrust returns the trust records of accountID.
func (k *KeyStore) LoadTrust(ctx context.Context, accountID string) ([]TrustRecord, error) {
	var list storedList[TrustRecord]
	if err := loadJSON(ctx, k, trustKey(accountID), &list); err != nil {
		return nil, err
	}
	if list.FormatVersion != formatVersion {
		return nil, fmt.Errorf("identity: trust list: %w: format version %d",
			ErrStorageCorrupted, list.FormatVersion)
	}
	for i := range list.Records {
		if err := list.Records[i].validate(accountID); err != nil {
			return nil, fmt.Errorf("%w: %v", ErrStorageCorrupted, err)
		}
	}
	return list.Records, nil
}

// StoreTrust replaces the trust records of accountID.
func (k *KeyStore) StoreTrust(ctx context.Context, accountID string, records []TrustRecord) error {
	for i := range records {
		if err := records[i].validate(accountID); err != nil {
			return err
		}
	}
	return storeJSON(ctx, k, trustKey(accountID), storedList[TrustRecord]{
		FormatVersion: formatVersion,
		Records:       records,
	})
}
