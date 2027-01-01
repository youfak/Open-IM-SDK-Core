// Copyright © 2023 OpenIM SDK. All rights reserved.
//
// Licensed under the GNU Affero General Public License, version 3.

package attachmentsecret

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"

	"github.com/openimsdk/openim-sdk-core/v3/pkg/identity"
)

// The objects one message holds.
//
// The protected storage cannot be enumerated, and the key of a secret is a
// hash of the conversation, the message and the object, so a removal by
// message needs a record of the objects that message holds. That record is an
// index entry: one entry per message, named by a hash of the conversation and
// the message, listing the object references of that message.
//
// # Rules
//
//   - An index entry carries object references only. It never carries a key,
//     a file name, a MIME type, a checksum or any other secret.
//   - An index entry this build cannot read is never overwritten and never
//     reported as a removal: overwriting it would drop the objects it lists,
//     and their secrets could never be removed again.
//   - A message is indexed before its secrets are written, so a secret is
//     never left behind a record that does not name it.
//   - A removal deletes the secrets first and the index last, so an
//     interrupted removal can simply be repeated.
//   - A message without an index entry holds no secret this build can find,
//     so removing it is not an error.
const keyIndexPrefix = "e2ee.att.index.v1."

// indexRecord is the stored shape of the objects of one message.
type indexRecord struct {
	FormatVersion  int      `json:"formatVersion"`
	ConversationID string   `json:"conversationID"`
	ClientMsgID    string   `json:"clientMsgID"`
	ObjectIDs      []string `json:"objectIDs"`
}

// indexStorageKey derives the storage key of the objects of one message.
//
// The key is a hash, so it carries neither the conversation nor the message.
func indexStorageKey(conversationID, clientMsgID string) string {
	sum := sha256.Sum256([]byte(conversationID + "\x00" + clientMsgID))
	return keyIndexPrefix + hex.EncodeToString(sum[:])
}

// decodeIndex reads an index entry of one message, or reports it as damaged.
func decodeIndex(raw []byte, conversationID, clientMsgID string) (indexRecord, error) {
	if len(raw) == 0 {
		return indexRecord{}, corrupted("the stored index is empty")
	}
	if len(raw) > MaxStoredBytes {
		return indexRecord{}, corrupted("the stored index is larger than this build reads")
	}
	var rec indexRecord
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&rec); err != nil {
		return indexRecord{}, corrupted("the stored index does not parse")
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return indexRecord{}, corrupted("the stored index carries trailing bytes")
	}
	if rec.FormatVersion != formatVersion {
		return indexRecord{}, corrupted("the index format is not the one this build reads")
	}
	if rec.ConversationID != conversationID || rec.ClientMsgID != clientMsgID {
		return indexRecord{}, corrupted("the index names another message")
	}
	if len(rec.ObjectIDs) == 0 {
		return indexRecord{}, corrupted("the index lists no object")
	}
	for _, objectID := range rec.ObjectIDs {
		if objectID == "" {
			return indexRecord{}, corrupted("the index lists an empty object reference")
		}
	}
	return rec, nil
}

// IndexMessage records the object references of the secrets of one message.
//
// The objects of earlier calls of the same message are kept, so a message
// that is opened again never loses the record of a secret it already holds.
func (s *Store) IndexMessage(ctx context.Context, conversationID, clientMsgID string, objectIDs []string) error {
	if conversationID == "" || clientMsgID == "" || len(objectIDs) == 0 {
		return fmt.Errorf("attachmentsecret: %w: the conversation, the message and at least one object are required",
			identity.ErrInvalidRecord)
	}
	for _, objectID := range objectIDs {
		if objectID == "" {
			return fmt.Errorf("attachmentsecret: %w: an object reference is empty", identity.ErrInvalidRecord)
		}
	}

	key := indexStorageKey(conversationID, clientMsgID)
	merged := make([]string, 0, len(objectIDs))
	seen := make(map[string]bool, len(objectIDs))

	raw, err := s.storage.Get(ctx, key)
	switch {
	case err == nil:
		rec, decodeErr := decodeIndex(raw, conversationID, clientMsgID)
		if decodeErr != nil {
			return decodeErr
		}
		for _, objectID := range rec.ObjectIDs {
			if !seen[objectID] {
				seen[objectID] = true
				merged = append(merged, objectID)
			}
		}
	case errors.Is(err, identity.ErrNotFound):
		// The first record of this message.
	default:
		return fmt.Errorf("attachmentsecret: read: %w: %w", identity.ErrStorageFailure, err)
	}
	for _, objectID := range objectIDs {
		if !seen[objectID] {
			seen[objectID] = true
			merged = append(merged, objectID)
		}
	}

	encoded, err := json.Marshal(indexRecord{
		FormatVersion:  formatVersion,
		ConversationID: conversationID,
		ClientMsgID:    clientMsgID,
		ObjectIDs:      merged,
	})
	if err != nil {
		return fmt.Errorf("attachmentsecret: encode: %w: %w", identity.ErrInvalidRecord, err)
	}
	if len(encoded) > MaxStoredBytes {
		return fmt.Errorf("attachmentsecret: %w: the index is larger than %d bytes",
			identity.ErrInvalidRecord, MaxStoredBytes)
	}
	if err := s.storage.Put(ctx, key, encoded); err != nil {
		return fmt.Errorf("attachmentsecret: write: %w: %w", identity.ErrStorageFailure, err)
	}
	return nil
}

// DeleteMessage removes every secret of one message.
//
// A message without an index entry holds no secret this build can find, so
// removing it is not an error and a removal can be repeated. An index entry
// this build cannot read is reported as identity.ErrStorageCorrupted: the
// secrets of that message must never stay behind unnoticed.
func (s *Store) DeleteMessage(ctx context.Context, conversationID, clientMsgID string) error {
	if conversationID == "" || clientMsgID == "" {
		return fmt.Errorf("attachmentsecret: %w: the conversation and the message are required",
			identity.ErrInvalidRecord)
	}

	key := indexStorageKey(conversationID, clientMsgID)
	raw, err := s.storage.Get(ctx, key)
	if err != nil {
		if errors.Is(err, identity.ErrNotFound) {
			return nil
		}
		return fmt.Errorf("attachmentsecret: read: %w: %w", identity.ErrStorageFailure, err)
	}
	rec, err := decodeIndex(raw, conversationID, clientMsgID)
	if err != nil {
		return err
	}

	for _, objectID := range rec.ObjectIDs {
		if err := s.storage.Delete(ctx, storageKey(conversationID, clientMsgID, objectID)); err != nil &&
			!errors.Is(err, identity.ErrNotFound) {
			return fmt.Errorf("attachmentsecret: delete: %w: %w", identity.ErrStorageFailure, err)
		}
	}
	// The index goes last: an interrupted removal can simply be repeated.
	if err := s.storage.Delete(ctx, key); err != nil && !errors.Is(err, identity.ErrNotFound) {
		return fmt.Errorf("attachmentsecret: delete: %w: %w", identity.ErrStorageFailure, err)
	}
	return nil
}
