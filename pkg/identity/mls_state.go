package identity

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"

	"github.com/openimsdk/openim-sdk-core/v3/pkg/crypto"
)

// mlsStateStore keeps the MLS protocol state of one device in a platform
// protected store.
//
// The blob it holds contains the MLS signature private key, every group
// secret and the private init key of every KeyPackage this device handed out,
// which is why it goes into exactly the same protected storage as the device
// identity itself and never into an ordinary file or database.
//
// The caller is crypto.OpenMLSDevice: it persists before it returns any
// result, and it zeroes the snapshot it handed over as soon as SaveMLSState
// returns.
type mlsStateStore struct {
	storage SecureStorage
}

// NewMLSStateStore returns a crypto.MLSStateStore over storage.
//
// A nil storage is refused: there is no unprotected fallback.
func NewMLSStateStore(storage SecureStorage) (crypto.MLSStateStore, error) {
	if storage == nil {
		return nil, ErrSecureStorageUnavailable
	}
	return &mlsStateStore{storage: storage}, nil
}

// mlsStateKey derives the storage key of one device identity.
//
// The key is the SHA-256 of the identity, so two devices can never read each
// other's state and the key itself never carries the identity.
func mlsStateKey(identity []byte) string {
	sum := sha256.Sum256(identity)
	return "e2ee.mls.v1." + hex.EncodeToString(sum[:])
}

// LoadMLSState implements crypto.MLSStateStore.
func (s *mlsStateStore) LoadMLSState(ctx context.Context, identity []byte) ([]byte, error) {
	if len(identity) == 0 {
		return nil, fmt.Errorf("identity: mls state: %w: the device identity is empty", ErrInvalidRecord)
	}
	raw, err := s.storage.Get(ctx, mlsStateKey(identity))
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return nil, crypto.ErrMLSStateNotFound
		}
		return nil, fmt.Errorf("identity: mls state read: %w: %w", ErrStorageFailure, err)
	}
	if len(raw) == 0 {
		// An empty value is a damaged record, not a missing one: reporting it
		// as missing would let a caller create a fresh device and silently
		// change the identity a peer already bound.
		return nil, fmt.Errorf("identity: mls state: %w: the stored value is empty", ErrStorageCorrupted)
	}
	return raw, nil
}

// SaveMLSState implements crypto.MLSStateStore.
//
// The value is copied before it reaches the platform store: the caller zeroes
// the slice it handed over as soon as this call returns, and a storage
// implementation is not required to copy what it was given. The copy itself is
// not zeroed here for the same reason.
func (s *mlsStateStore) SaveMLSState(ctx context.Context, identity []byte, state []byte) error {
	if len(identity) == 0 {
		return fmt.Errorf("identity: mls state: %w: the device identity is empty", ErrInvalidRecord)
	}
	if len(state) == 0 {
		return fmt.Errorf("identity: mls state: %w: the state is empty", ErrInvalidRecord)
	}
	stored := append([]byte(nil), state...)
	if err := s.storage.Put(ctx, mlsStateKey(identity), stored); err != nil {
		return fmt.Errorf("identity: mls state write: %w: %w", ErrStorageFailure, err)
	}
	return nil
}

// DeleteMLSState implements crypto.MLSStateStore.
func (s *mlsStateStore) DeleteMLSState(ctx context.Context, identity []byte) error {
	if len(identity) == 0 {
		return fmt.Errorf("identity: mls state: %w: the device identity is empty", ErrInvalidRecord)
	}
	if err := s.storage.Delete(ctx, mlsStateKey(identity)); err != nil {
		if errors.Is(err, ErrNotFound) {
			return crypto.ErrMLSStateNotFound
		}
		return fmt.Errorf("identity: mls state delete: %w: %w", ErrStorageFailure, err)
	}
	return nil
}
