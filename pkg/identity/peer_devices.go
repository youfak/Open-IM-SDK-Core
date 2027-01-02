package identity

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sync"
)

// peerDevicesFormatVersion is the only record format this build writes and
// the only one it reads. A record of another version is never interpreted: it
// is reported as damaged.
const peerDevicesFormatVersion = 1

// peerDevicesMaxStoredBytes bounds one stored record. A directory of an
// account is a handful of devices; anything larger is not a record this build
// wrote.
const peerDevicesMaxStoredBytes = 256 * 1024

// peerDevicesRecord is the stored shape of one account.
type peerDevicesRecord struct {
	FormatVersion int               `json:"formatVersion"`
	Devices       map[string]string `json:"devices"`
}

// PeerDeviceStore keeps what this device last saw one account publish, in the
// same protected storage as the device identity.
//
// It holds no key material and no message content: only the device
// identifiers of an account and the identity key each of them published. It
// lives in protected storage because a record an attacker can rewrite would
// hide exactly the change a reader of it reports.
//
// # Rules
//
//   - A record that does not exist is reported as "no record", which is the
//     only outcome that means "this device never looked at the account".
//   - A record that exists and cannot be trusted is never reported as missing:
//     it is reported as ErrStorageCorrupted or ErrStorageFailure, so a caller
//     can never conclude from a damaged record that it never saw the account
//     and silently build a fresh baseline over a change it already knew about.
type PeerDeviceStore struct {
	storage  SecureStorage
	account  string
	deviceID string

	// mu serialises the calls of this store. The storage itself replaces a
	// value atomically, and every record has a key of its own, so this only
	// keeps two callers of one store from interleaving.
	mu sync.Mutex
}

// NewPeerDeviceStore returns a store over storage, scoped to one account on
// one device.
//
// A nil storage, an empty account and an empty device are refused: there is no
// unprotected fallback and no unscoped record.
func NewPeerDeviceStore(storage SecureStorage, account, deviceID string) (*PeerDeviceStore, error) {
	if storage == nil {
		return nil, ErrSecureStorageUnavailable
	}
	if account == "" {
		return nil, fmt.Errorf("identity: peer devices: %w: the account is empty", ErrInvalidRecord)
	}
	if deviceID == "" {
		return nil, fmt.Errorf("identity: peer devices: %w: the device is empty", ErrInvalidRecord)
	}
	return &PeerDeviceStore{storage: storage, account: account, deviceID: deviceID}, nil
}

// peerDevicesKey derives the storage key of one peer account on this device.
//
// The key is the SHA-256 of the local account, the local device and the peer
// account, so two accounts on one installation, two devices of one account and
// two peers of one device can never read each other's record, and the key
// itself carries none of the three identifiers.
func (s *PeerDeviceStore) peerDevicesKey(peerUserID string) string {
	sum := sha256.Sum256([]byte(s.account + "\x00" + s.deviceID + "\x00" + peerUserID))
	return "e2ee.peer.devices.v1." + hex.EncodeToString(sum[:])
}

// LoadPeerDevices returns the device identifiers this device last recorded for
// peerUserID, each mapped to the identity key it published, and whether a
// record exists at all.
func (s *PeerDeviceStore) LoadPeerDevices(ctx context.Context, peerUserID string) (map[string]string, bool, error) {
	if peerUserID == "" {
		return nil, false, fmt.Errorf("identity: peer devices: %w: the peer account is empty", ErrInvalidRecord)
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	record, err := s.loadRecord(ctx, peerUserID)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return nil, false, nil
		}
		return nil, false, err
	}
	out := make(map[string]string, len(record.Devices))
	for deviceID, identityKey := range record.Devices {
		out[deviceID] = identityKey
	}
	return out, true, nil
}

// SavePeerDevices records one complete directory view of peerUserID.
func (s *PeerDeviceStore) SavePeerDevices(ctx context.Context, peerUserID string, devices map[string]string) error {
	if peerUserID == "" {
		return fmt.Errorf("identity: peer devices: %w: the peer account is empty", ErrInvalidRecord)
	}
	if err := validatePeerDevices(devices); err != nil {
		return err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	// The caller keeps using the map it handed over, so the record owns a copy.
	stored := make(map[string]string, len(devices))
	for deviceID, identityKey := range devices {
		stored[deviceID] = identityKey
	}
	raw, err := json.Marshal(peerDevicesRecord{FormatVersion: peerDevicesFormatVersion, Devices: stored})
	if err != nil {
		return fmt.Errorf("identity: peer devices encode: %w: %w", ErrInvalidRecord, err)
	}
	if len(raw) > peerDevicesMaxStoredBytes {
		// Writing a record this build would later refuse to read would leave
		// the device unable to account for what it saw.
		return fmt.Errorf("identity: peer devices: %w: the record is larger than %d bytes",
			ErrInvalidRecord, peerDevicesMaxStoredBytes)
	}
	if err := s.storage.Put(ctx, s.peerDevicesKey(peerUserID), raw); err != nil {
		return fmt.Errorf("identity: peer devices write: %w: %w", ErrStorageFailure, err)
	}
	return nil
}

// validatePeerDevices refuses a view this build could not compare against.
func validatePeerDevices(devices map[string]string) error {
	for deviceID, identityKey := range devices {
		if deviceID == "" {
			return fmt.Errorf("identity: peer devices: %w: a device identifier is empty", ErrInvalidRecord)
		}
		if identityKey == "" {
			return fmt.Errorf("identity: peer devices: %w: a device publishes no identity key", ErrInvalidRecord)
		}
	}
	return nil
}

// loadRecord returns the record stored under the key of peerUserID.
func (s *PeerDeviceStore) loadRecord(ctx context.Context, peerUserID string) (peerDevicesRecord, error) {
	var rec peerDevicesRecord
	raw, err := s.storage.Get(ctx, s.peerDevicesKey(peerUserID))
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return rec, ErrNotFound
		}
		return rec, fmt.Errorf("identity: peer devices read: %w: %w", ErrStorageFailure, err)
	}
	if len(raw) == 0 {
		// An empty value is a damaged record, not a missing one: reporting it
		// as missing would let a later run build a fresh baseline over a change
		// this device already knew about.
		return rec, fmt.Errorf("identity: peer devices: %w: the stored value is empty", ErrStorageCorrupted)
	}
	if len(raw) > peerDevicesMaxStoredBytes {
		return rec, fmt.Errorf("identity: peer devices: %w: the stored value is larger than %d bytes",
			ErrStorageCorrupted, peerDevicesMaxStoredBytes)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&rec); err != nil {
		return peerDevicesRecord{}, fmt.Errorf("identity: peer devices: %w: the stored value does not parse", ErrStorageCorrupted)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return peerDevicesRecord{}, fmt.Errorf("identity: peer devices: %w: the stored value carries trailing bytes", ErrStorageCorrupted)
	}
	if rec.FormatVersion != peerDevicesFormatVersion {
		return peerDevicesRecord{}, fmt.Errorf("identity: peer devices: %w: the record format is not the one this build reads",
			ErrStorageCorrupted)
	}
	if rec.Devices == nil {
		return peerDevicesRecord{}, fmt.Errorf("identity: peer devices: %w: the stored record names no device set", ErrStorageCorrupted)
	}
	if err := validatePeerDevices(rec.Devices); err != nil {
		return peerDevicesRecord{}, fmt.Errorf("identity: peer devices: %w: the stored record names a device this build refuses", ErrStorageCorrupted)
	}
	return rec, nil
}
