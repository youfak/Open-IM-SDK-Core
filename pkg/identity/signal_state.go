package identity

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"

	"github.com/openimsdk/openim-sdk-core/v3/pkg/crypto"
)

// signalStateStore keeps the Signal protocol state of one device in a
// platform protected store.
//
// The blob it holds contains the identity private key, every session secret
// and every pre-key private record of that device, which is why it goes into
// exactly the same protected storage as the device identity itself and never
// into an ordinary file or database.
type signalStateStore struct {
	storage SecureStorage
}

// NewSignalStateStore returns a crypto.SignalStateStore over storage.
//
// A nil storage is refused: there is no unprotected fallback.
func NewSignalStateStore(storage SecureStorage) (crypto.SignalStateStore, error) {
	if storage == nil {
		return nil, ErrSecureStorageUnavailable
	}
	return &signalStateStore{storage: storage}, nil
}

// signalStateKey derives the storage key of one device.
//
// The key is the SHA-256 of the account and the device id, so two accounts on
// one installation and two devices of one account can never read each other's
// state, and the key itself never carries the account id.
func signalStateKey(account string, deviceID uint32) string {
	sum := sha256.Sum256([]byte(account + "\x00" + strconv.FormatUint(uint64(deviceID), 10)))
	return "e2ee.signal.v1." + hex.EncodeToString(sum[:])
}

// signalPreKeyCounterKey derives the storage key of the pre-key identifier
// counter of one device.
//
// It is derived the same way as the state key and with its own prefix, so it
// can never be read as a protocol state blob and never carries the account
// id.
func signalPreKeyCounterKey(account string, deviceID uint32) string {
	sum := sha256.Sum256([]byte(account + "\x00" + strconv.FormatUint(uint64(deviceID), 10)))
	return "e2ee.signal.prekey.v1." + hex.EncodeToString(sum[:])
}

// LoadPreKeyCounter implements crypto.SignalPreKeyCounterStore.
func (s *signalStateStore) LoadPreKeyCounter(ctx context.Context, account string, deviceID uint32) (uint32, error) {
	if account == "" {
		return 0, fmt.Errorf("identity: signal pre-key counter: %w: the account is empty", ErrInvalidRecord)
	}
	raw, err := s.storage.Get(ctx, signalPreKeyCounterKey(account, deviceID))
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return 0, crypto.ErrSignalStateNotFound
		}
		return 0, fmt.Errorf("identity: signal pre-key counter read: %w: %w", ErrStorageFailure, err)
	}
	if len(raw) != 4 {
		// A damaged counter is never read as "no identifier was ever
		// issued": that would let this device hand out an identifier a peer
		// already holds.
		return 0, fmt.Errorf("identity: signal pre-key counter: %w: the stored value is not an identifier", ErrStorageCorrupted)
	}
	return binary.BigEndian.Uint32(raw), nil
}

// SavePreKeyCounter implements crypto.SignalPreKeyCounterStore.
func (s *signalStateStore) SavePreKeyCounter(ctx context.Context, account string, deviceID uint32, last uint32) error {
	if account == "" {
		return fmt.Errorf("identity: signal pre-key counter: %w: the account is empty", ErrInvalidRecord)
	}
	buf := make([]byte, 4)
	binary.BigEndian.PutUint32(buf, last)
	if err := s.storage.Put(ctx, signalPreKeyCounterKey(account, deviceID), buf); err != nil {
		return fmt.Errorf("identity: signal pre-key counter write: %w: %w", ErrStorageFailure, err)
	}
	return nil
}

// LoadSignalState implements crypto.SignalStateStore.
func (s *signalStateStore) LoadSignalState(ctx context.Context, account string, deviceID uint32) ([]byte, error) {
	if account == "" {
		return nil, fmt.Errorf("identity: signal state: %w: the account is empty", ErrInvalidRecord)
	}
	raw, err := s.storage.Get(ctx, signalStateKey(account, deviceID))
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return nil, crypto.ErrSignalStateNotFound
		}
		return nil, fmt.Errorf("identity: signal state read: %w: %w", ErrStorageFailure, err)
	}
	if len(raw) == 0 {
		// An empty value is a damaged record, not a missing one: reporting it
		// as missing would let a caller create a fresh identity and silently
		// change the one a peer already bound.
		return nil, fmt.Errorf("identity: signal state: %w: the stored value is empty", ErrStorageCorrupted)
	}
	return raw, nil
}

// SaveSignalState implements crypto.SignalStateStore.
func (s *signalStateStore) SaveSignalState(ctx context.Context, account string, deviceID uint32, state []byte) error {
	if account == "" {
		return fmt.Errorf("identity: signal state: %w: the account is empty", ErrInvalidRecord)
	}
	if len(state) == 0 {
		return fmt.Errorf("identity: signal state: %w: the state is empty", ErrInvalidRecord)
	}
	if err := s.storage.Put(ctx, signalStateKey(account, deviceID), state); err != nil {
		return fmt.Errorf("identity: signal state write: %w: %w", ErrStorageFailure, err)
	}
	return nil
}

// DeleteSignalState implements crypto.SignalStateStore.
func (s *signalStateStore) DeleteSignalState(ctx context.Context, account string, deviceID uint32) error {
	if account == "" {
		return fmt.Errorf("identity: signal state: %w: the account is empty", ErrInvalidRecord)
	}
	if err := s.storage.Delete(ctx, signalStateKey(account, deviceID)); err != nil {
		if errors.Is(err, ErrNotFound) {
			return crypto.ErrSignalStateNotFound
		}
		return fmt.Errorf("identity: signal state delete: %w: %w", ErrStorageFailure, err)
	}
	return nil
}
