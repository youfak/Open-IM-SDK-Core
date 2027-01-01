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
)

// e2eePolicyFormatVersion is the only record format this build writes and the
// only one it reads. A record of another version is never interpreted: it is
// reported as damaged, so a client whose record it cannot read refuses to send
// instead of deciding that encryption was never enabled.
const e2eePolicyFormatVersion = 1

// e2eePolicyMaxStoredBytes bounds one stored record. A record is a few dozen
// bytes; anything larger is not a record this build wrote.
const e2eePolicyMaxStoredBytes = 1024

// E2EEPolicyRecord states that end-to-end encryption is enabled for one
// account on one device, and names the cipher suite it was enabled with.
//
// The same record shape serves the single chat policy and the group policy,
// which are two records under two keys: recording one never replaces the
// other.
//
// The record has no field that could turn encryption off again. A caller that
// finds no record, a record it cannot read, or a record it cannot confirm
// must refuse to send in the clear; enabling encryption is the only way out.
type E2EEPolicyRecord struct {
	FormatVersion int    `json:"formatVersion"`
	CipherSuite   string `json:"cipherSuite"`
	EnabledAtMs   int64  `json:"enabledAtMs"`
}

// E2EEPolicyStore keeps the end-to-end encryption policy of one account on one
// device in a platform protected store.
//
// The record is what survives a logout, a new login, an application restart
// and an application upgrade, so it lives in exactly the same protected
// storage as the device identity and the Signal protocol state, and never in
// an ordinary file or database.
type E2EEPolicyStore struct {
	storage SecureStorage
}

// NewE2EEPolicyStore returns a policy store over storage.
//
// A nil storage is refused: there is no unprotected fallback.
func NewE2EEPolicyStore(storage SecureStorage) (*E2EEPolicyStore, error) {
	if storage == nil {
		return nil, ErrSecureStorageUnavailable
	}
	return &E2EEPolicyStore{storage: storage}, nil
}

// e2eePolicyKey derives the storage key of one account on one device.
//
// The key is the SHA-256 of the account and the device identifier, so two
// accounts on one installation and two devices of one account can never read
// each other's policy, and the key itself carries neither identifier.
func e2eePolicyKey(account, deviceID string) string {
	sum := sha256.Sum256([]byte(account + "\x00" + deviceID))
	return "e2ee.policy.v1." + hex.EncodeToString(sum[:])
}

// putRecord validates one record and writes it under key.
//
// It refuses an empty account, an empty device, an empty cipher suite and a
// moment that is not positive: none of them identifies a policy a later run
// could act on.
func (s *E2EEPolicyStore) putRecord(ctx context.Context, key, account, deviceID, cipherSuite string, enabledAtMs int64) error {
	if account == "" {
		return fmt.Errorf("identity: e2ee policy: %w: the account is empty", ErrInvalidRecord)
	}
	if deviceID == "" {
		return fmt.Errorf("identity: e2ee policy: %w: the device is empty", ErrInvalidRecord)
	}
	if cipherSuite == "" {
		return fmt.Errorf("identity: e2ee policy: %w: the cipher suite is empty", ErrInvalidRecord)
	}
	if enabledAtMs <= 0 {
		return fmt.Errorf("identity: e2ee policy: %w: the moment is not positive", ErrInvalidRecord)
	}
	raw, err := json.Marshal(E2EEPolicyRecord{
		FormatVersion: e2eePolicyFormatVersion,
		CipherSuite:   cipherSuite,
		EnabledAtMs:   enabledAtMs,
	})
	if err != nil {
		return fmt.Errorf("identity: e2ee policy encode: %w: %w", ErrInvalidRecord, err)
	}
	if len(raw) > e2eePolicyMaxStoredBytes {
		// Writing a record this build would later refuse to read would leave
		// the device unable to confirm its own policy.
		return fmt.Errorf("identity: e2ee policy: %w: the record is larger than %d bytes",
			ErrInvalidRecord, e2eePolicyMaxStoredBytes)
	}
	if err := s.storage.Put(ctx, key, raw); err != nil {
		return fmt.Errorf("identity: e2ee policy write: %w: %w", ErrStorageFailure, err)
	}
	return nil
}

// loadRecord returns the record stored under key.
//
// A record that does not exist is reported as ErrNotFound, which is the only
// outcome that means "this account and device never enabled encryption".
// Every other outcome is a record that exists and cannot be trusted: it is
// reported as ErrStorageCorrupted or ErrStorageFailure and never as
// ErrNotFound, so a caller can never conclude from a damaged record that
// encryption was never enabled.
func (s *E2EEPolicyStore) loadRecord(ctx context.Context, key, account, deviceID string) (E2EEPolicyRecord, error) {
	var rec E2EEPolicyRecord
	if account == "" {
		return rec, fmt.Errorf("identity: e2ee policy: %w: the account is empty", ErrInvalidRecord)
	}
	if deviceID == "" {
		return rec, fmt.Errorf("identity: e2ee policy: %w: the device is empty", ErrInvalidRecord)
	}
	raw, err := s.storage.Get(ctx, key)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return rec, ErrNotFound
		}
		return rec, fmt.Errorf("identity: e2ee policy read: %w: %w", ErrStorageFailure, err)
	}
	if len(raw) == 0 {
		// An empty value is a damaged record, not a missing one: reporting it
		// as missing would let a caller conclude that encryption was never
		// enabled for this account and device.
		return rec, fmt.Errorf("identity: e2ee policy: %w: the stored value is empty", ErrStorageCorrupted)
	}
	if len(raw) > e2eePolicyMaxStoredBytes {
		return rec, fmt.Errorf("identity: e2ee policy: %w: the stored value is larger than %d bytes",
			ErrStorageCorrupted, e2eePolicyMaxStoredBytes)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&rec); err != nil {
		return E2EEPolicyRecord{}, fmt.Errorf("identity: e2ee policy: %w: the stored value does not parse", ErrStorageCorrupted)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return E2EEPolicyRecord{}, fmt.Errorf("identity: e2ee policy: %w: the stored value carries trailing bytes", ErrStorageCorrupted)
	}
	if rec.FormatVersion != e2eePolicyFormatVersion {
		return E2EEPolicyRecord{}, fmt.Errorf("identity: e2ee policy: %w: the record format is not the one this build reads",
			ErrStorageCorrupted)
	}
	if rec.CipherSuite == "" {
		return E2EEPolicyRecord{}, fmt.Errorf("identity: e2ee policy: %w: the record names no cipher suite", ErrStorageCorrupted)
	}
	if rec.EnabledAtMs <= 0 {
		return E2EEPolicyRecord{}, fmt.Errorf("identity: e2ee policy: %w: the record names no moment", ErrStorageCorrupted)
	}
	return rec, nil
}

// Enable records that end-to-end encryption is enabled for account on
// deviceID, with the cipher suite it is enabled with.
//
// It refuses an empty account, an empty device, an empty cipher suite and a
// moment that is not positive: none of them identifies a policy a later run
// could act on.
func (s *E2EEPolicyStore) Enable(ctx context.Context, account, deviceID, cipherSuite string, enabledAtMs int64) error {
	return s.putRecord(ctx, e2eePolicyKey(account, deviceID), account, deviceID, cipherSuite, enabledAtMs)
}

// Load returns the recorded policy of account on deviceID.
//
// A record that does not exist is reported as ErrNotFound, which is the only
// outcome that means "this account and device never enabled encryption".
// Every other outcome is a record that exists and cannot be trusted: it is
// reported as ErrStorageCorrupted or ErrStorageFailure and never as
// ErrNotFound, so a caller can never conclude from a damaged record that
// encryption was never enabled.
func (s *E2EEPolicyStore) Load(ctx context.Context, account, deviceID string) (E2EEPolicyRecord, error) {
	return s.loadRecord(ctx, e2eePolicyKey(account, deviceID), account, deviceID)
}

// Delete removes the recorded policy of account on deviceID.
func (s *E2EEPolicyStore) Delete(ctx context.Context, account, deviceID string) error {
	if account == "" {
		return fmt.Errorf("identity: e2ee policy: %w: the account is empty", ErrInvalidRecord)
	}
	if deviceID == "" {
		return fmt.Errorf("identity: e2ee policy: %w: the device is empty", ErrInvalidRecord)
	}
	if err := s.storage.Delete(ctx, e2eePolicyKey(account, deviceID)); err != nil {
		if errors.Is(err, ErrNotFound) {
			return ErrNotFound
		}
		return fmt.Errorf("identity: e2ee policy delete: %w: %w", ErrStorageFailure, err)
	}
	return nil
}
