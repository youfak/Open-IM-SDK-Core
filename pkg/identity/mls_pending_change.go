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

// The changes of the members of a group that this device performed and could
// not deliver.
//
// A change of the members of a group produces a Commit every remaining member
// must apply and, when a device joins, a Welcome that device joins from. Once
// the group changed, this device holds a group the other members do not have
// until the server accepted every one of those control messages, so the change
// has to survive a logout, a new login, an application restart and an
// application upgrade: a later run must be able to tell that it holds an
// undelivered change, and it must be able to deliver it.
//
// The record lives in exactly the same protected storage as the device
// identity, the protocol state and the policy records, and never in an
// ordinary file or database.
//
// # Rules
//
//   - A record that does not exist is reported as ErrNotFound, which is the
//     only outcome that means "this device holds no undelivered change".
//   - A record that exists and cannot be trusted is never reported as missing:
//     it is reported as ErrStorageCorrupted or ErrStorageFailure, so a caller
//     can never conclude from a damaged record that nothing is undelivered.
//   - Nothing here decides what a caller does with a record: a caller that
//     cannot read it must refuse to send into a group instead of assuming that
//     the group is in sync.

const (
	// MLSPendingKindCommit names a Commit of a group.
	MLSPendingKindCommit = "commit"
	// MLSPendingKindWelcome names a Welcome of a group.
	MLSPendingKindWelcome = "welcome"
)

// mlsPendingChangeFormatVersion is the only record format this build writes
// and the only one it reads. A record of another version is never interpreted:
// it is reported as damaged.
const mlsPendingChangeFormatVersion = 1

// mlsPendingChangeMaxStoredBytes bounds one stored record. A Commit and a
// Welcome of a group are a few kilobytes; anything larger is not a record
// this build wrote.
const mlsPendingChangeMaxStoredBytes = 256 * 1024

// MLSPendingControlMessage is one control message of an undelivered change.
type MLSPendingControlMessage struct {
	ClientMsgID string `json:"clientMsgID"`
	Kind        string `json:"kind"`
	Message     []byte `json:"message"`
}

// MLSPendingChange is one change of the members of a group that was performed
// and not delivered yet.
type MLSPendingChange struct {
	ConversationID string                     `json:"conversationID"`
	GroupID        string                     `json:"groupID"`
	Messages       []MLSPendingControlMessage `json:"messages"`
}

// mlsPendingChangesRecord is the stored shape: every undelivered change of one
// account on one device, under one key.
type mlsPendingChangesRecord struct {
	FormatVersion int                `json:"formatVersion"`
	Changes       []MLSPendingChange `json:"changes"`
}

// MLSPendingChangeStore keeps the undelivered changes of the members of a group
// in a platform protected store.
type MLSPendingChangeStore struct {
	storage SecureStorage
	// mu serialises the read-modify-write of one record. The storage itself
	// replaces a value atomically, but two changes of two conversations must
	// not lose each other.
	mu sync.Mutex
}

// NewMLSPendingChangeStore returns a store over storage.
//
// A nil storage is refused: there is no unprotected fallback.
func NewMLSPendingChangeStore(storage SecureStorage) (*MLSPendingChangeStore, error) {
	if storage == nil {
		return nil, ErrSecureStorageUnavailable
	}
	return &MLSPendingChangeStore{storage: storage}, nil
}

// mlsPendingChangeKey derives the storage key of one account on one device.
//
// The key is the SHA-256 of the account and the device identifier, so two
// accounts on one installation and two devices of one account can never read
// each other's record, and the key itself carries neither identifier.
func mlsPendingChangeKey(account, deviceID string) string {
	sum := sha256.Sum256([]byte(account + "\x00" + deviceID))
	return "e2ee.mls.pending.v1." + hex.EncodeToString(sum[:])
}

// validatePendingChange refuses a change this build could not act on.
func validatePendingChange(change MLSPendingChange) error {
	if change.ConversationID == "" {
		return fmt.Errorf("identity: mls pending change: %w: the conversation is empty", ErrInvalidRecord)
	}
	if change.GroupID == "" {
		return fmt.Errorf("identity: mls pending change: %w: the group is empty", ErrInvalidRecord)
	}
	if len(change.Messages) == 0 {
		return fmt.Errorf("identity: mls pending change: %w: the change carries no control message", ErrInvalidRecord)
	}
	for _, message := range change.Messages {
		if message.ClientMsgID == "" {
			return fmt.Errorf("identity: mls pending change: %w: a control message carries no message id", ErrInvalidRecord)
		}
		if message.Kind != MLSPendingKindCommit && message.Kind != MLSPendingKindWelcome {
			return fmt.Errorf("identity: mls pending change: %w: %q is not a control message of a group", ErrInvalidRecord, message.Kind)
		}
		if len(message.Message) == 0 {
			return fmt.Errorf("identity: mls pending change: %w: a control message carries no body", ErrInvalidRecord)
		}
	}
	return nil
}

// Save records one undelivered change of a conversation, replacing the record
// of that conversation and leaving every other conversation alone.
//
// A stored record that cannot be trusted is never replaced silently: the
// caller learns that this device holds a record it cannot read.
func (s *MLSPendingChangeStore) Save(ctx context.Context, account, deviceID string, change MLSPendingChange) error {
	if account == "" {
		return fmt.Errorf("identity: mls pending change: %w: the account is empty", ErrInvalidRecord)
	}
	if deviceID == "" {
		return fmt.Errorf("identity: mls pending change: %w: the device is empty", ErrInvalidRecord)
	}
	if err := validatePendingChange(change); err != nil {
		return err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	record, err := s.loadRecord(ctx, account, deviceID)
	if err != nil && !errors.Is(err, ErrNotFound) {
		return err
	}
	changes := record.Changes
	replaced := false
	for i := range changes {
		if changes[i].ConversationID == change.ConversationID {
			changes[i] = change
			replaced = true
			break
		}
	}
	if !replaced {
		changes = append(changes, change)
	}
	return s.putRecord(ctx, account, deviceID, changes)
}

// Clear removes the record of one conversation.
//
// A conversation that is not recorded is reported as ErrNotFound, and a record
// that cannot be trusted is reported as it is: a caller must never conclude
// from a damaged record that a change was delivered.
func (s *MLSPendingChangeStore) Clear(ctx context.Context, account, deviceID, conversationID string) error {
	if account == "" {
		return fmt.Errorf("identity: mls pending change: %w: the account is empty", ErrInvalidRecord)
	}
	if deviceID == "" {
		return fmt.Errorf("identity: mls pending change: %w: the device is empty", ErrInvalidRecord)
	}
	if conversationID == "" {
		return fmt.Errorf("identity: mls pending change: %w: the conversation is empty", ErrInvalidRecord)
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	record, err := s.loadRecord(ctx, account, deviceID)
	if err != nil {
		return err
	}
	kept := make([]MLSPendingChange, 0, len(record.Changes))
	for _, change := range record.Changes {
		if change.ConversationID == conversationID {
			continue
		}
		kept = append(kept, change)
	}
	if len(kept) == len(record.Changes) {
		return ErrNotFound
	}
	if len(kept) == 0 {
		if err := s.storage.Delete(ctx, mlsPendingChangeKey(account, deviceID)); err != nil {
			if errors.Is(err, ErrNotFound) {
				return ErrNotFound
			}
			return fmt.Errorf("identity: mls pending change delete: %w: %w", ErrStorageFailure, err)
		}
		return nil
	}
	return s.putRecord(ctx, account, deviceID, kept)
}

// Load returns every undelivered change of account on deviceID.
//
// A record that does not exist is reported as ErrNotFound. Every other outcome
// that is not a list of changes is a record this device cannot trust.
func (s *MLSPendingChangeStore) Load(ctx context.Context, account, deviceID string) ([]MLSPendingChange, error) {
	if account == "" {
		return nil, fmt.Errorf("identity: mls pending change: %w: the account is empty", ErrInvalidRecord)
	}
	if deviceID == "" {
		return nil, fmt.Errorf("identity: mls pending change: %w: the device is empty", ErrInvalidRecord)
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	record, err := s.loadRecord(ctx, account, deviceID)
	if err != nil {
		return nil, err
	}
	return append([]MLSPendingChange(nil), record.Changes...), nil
}

// putRecord writes changes under the key of account and deviceID.
func (s *MLSPendingChangeStore) putRecord(ctx context.Context, account, deviceID string, changes []MLSPendingChange) error {
	raw, err := json.Marshal(mlsPendingChangesRecord{
		FormatVersion: mlsPendingChangeFormatVersion,
		Changes:       changes,
	})
	if err != nil {
		return fmt.Errorf("identity: mls pending change encode: %w: %w", ErrInvalidRecord, err)
	}
	if len(raw) > mlsPendingChangeMaxStoredBytes {
		// Writing a record this build would later refuse to read would leave
		// the device unable to account for a change it performed.
		return fmt.Errorf("identity: mls pending change: %w: the record is larger than %d bytes",
			ErrInvalidRecord, mlsPendingChangeMaxStoredBytes)
	}
	if err := s.storage.Put(ctx, mlsPendingChangeKey(account, deviceID), raw); err != nil {
		return fmt.Errorf("identity: mls pending change write: %w: %w", ErrStorageFailure, err)
	}
	return nil
}

// loadRecord returns the record stored under the key of account and deviceID.
func (s *MLSPendingChangeStore) loadRecord(ctx context.Context, account, deviceID string) (mlsPendingChangesRecord, error) {
	var rec mlsPendingChangesRecord
	raw, err := s.storage.Get(ctx, mlsPendingChangeKey(account, deviceID))
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return rec, ErrNotFound
		}
		return rec, fmt.Errorf("identity: mls pending change read: %w: %w", ErrStorageFailure, err)
	}
	if len(raw) == 0 {
		// An empty value is a damaged record, not a missing one: reporting it
		// as missing would let a later run conclude that it holds no
		// undelivered change.
		return rec, fmt.Errorf("identity: mls pending change: %w: the stored value is empty", ErrStorageCorrupted)
	}
	if len(raw) > mlsPendingChangeMaxStoredBytes {
		return rec, fmt.Errorf("identity: mls pending change: %w: the stored value is larger than %d bytes",
			ErrStorageCorrupted, mlsPendingChangeMaxStoredBytes)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&rec); err != nil {
		return mlsPendingChangesRecord{}, fmt.Errorf("identity: mls pending change: %w: the stored value does not parse", ErrStorageCorrupted)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return mlsPendingChangesRecord{}, fmt.Errorf("identity: mls pending change: %w: the stored value carries trailing bytes", ErrStorageCorrupted)
	}
	if rec.FormatVersion != mlsPendingChangeFormatVersion {
		return mlsPendingChangesRecord{}, fmt.Errorf("identity: mls pending change: %w: the record format is not the one this build reads",
			ErrStorageCorrupted)
	}
	seen := make(map[string]bool, len(rec.Changes))
	for _, change := range rec.Changes {
		if err := validatePendingChange(change); err != nil {
			return mlsPendingChangesRecord{}, fmt.Errorf("identity: mls pending change: %w: the stored record names a change this build refuses", ErrStorageCorrupted)
		}
		if seen[change.ConversationID] {
			return mlsPendingChangesRecord{}, fmt.Errorf("identity: mls pending change: %w: a conversation is recorded twice", ErrStorageCorrupted)
		}
		seen[change.ConversationID] = true
	}
	return rec, nil
}
