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

// The objects one message holds, and what their containers are bound to.
//
// The protected storage cannot be enumerated, and the key of a secret is a
// hash of the conversation, the message and the object, so a removal by
// message needs a record of the objects that message holds. That record is an
// index entry: one entry per message, named by a hash of the conversation and
// the message, listing the object references of that message.
//
// The entry also records the binding of those objects. The associated data of
// a container names the sender of the message, the device that sealed it and
// the position the attachment holds in the message; the description of an
// attachment carries none of them, and the envelope that authenticated them
// is gone once the message was delivered. A device that kept only the key
// would therefore hold an object it could never open.
//
// # Rules
//
//   - An index entry carries object references, positions and the sender
//     identifiers of the message. It never carries a key, a file name, a MIME
//     type, a checksum or any other secret.
//   - An index entry this build cannot read is never overwritten and never
//     reported as a removal: overwriting it would drop the objects it lists,
//     and their secrets could never be removed again.
//   - A message is indexed before its secrets are written, so a secret is
//     never left behind a record that does not name it.
//   - An object already recorded keeps the position it was first recorded
//     with: a container is bound to one position, and a record that moved it
//     would name an object this device can no longer open.
//   - A removal deletes the secrets first and the index last, so an
//     interrupted removal can simply be repeated.
//   - A message without an index entry holds no secret this build can find,
//     so removing it is not an error.
const keyIndexPrefix = "e2ee.att.index.v1."

// indexFormatVersion is the only index format this build writes and reads. A
// record of another version is never interpreted: it names objects and
// positions this build cannot trust.
const indexFormatVersion = 2

// Binding is what the containers of the attachments of one message are bound
// to besides the objects themselves.
//
// Both values are authenticated by the envelope of the message they were read
// from, so recording them is a record of an authenticated fact and never a
// statement this device invented.
type Binding struct {
	SenderUserID   string
	SenderDeviceID string
}

// ObjectRef is one object of a message and the position it holds in it.
type ObjectRef struct {
	ObjectID string
	Index    uint64
}

// indexObject is the stored shape of one object of a message.
type indexObject struct {
	ObjectID string `json:"objectID"`
	Index    uint64 `json:"index"`
}

// indexRecord is the stored shape of the objects of one message.
type indexRecord struct {
	FormatVersion  int           `json:"formatVersion"`
	ConversationID string        `json:"conversationID"`
	ClientMsgID    string        `json:"clientMsgID"`
	SenderUserID   string        `json:"senderUserID"`
	SenderDeviceID string        `json:"senderDeviceID"`
	Objects        []indexObject `json:"objects"`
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
	if rec.FormatVersion != indexFormatVersion {
		return indexRecord{}, corrupted("the index format is not the one this build reads")
	}
	if rec.ConversationID != conversationID || rec.ClientMsgID != clientMsgID {
		return indexRecord{}, corrupted("the index names another message")
	}
	if rec.SenderUserID == "" || rec.SenderDeviceID == "" {
		return indexRecord{}, corrupted("the index names no sender")
	}
	if len(rec.Objects) == 0 {
		return indexRecord{}, corrupted("the index lists no object")
	}
	objects := make(map[string]bool, len(rec.Objects))
	positions := make(map[uint64]bool, len(rec.Objects))
	for _, object := range rec.Objects {
		if object.ObjectID == "" {
			return indexRecord{}, corrupted("the index lists an empty object reference")
		}
		if objects[object.ObjectID] {
			return indexRecord{}, corrupted("the index lists one object twice")
		}
		if positions[object.Index] {
			return indexRecord{}, corrupted("the index lists two objects at one position")
		}
		objects[object.ObjectID] = true
		positions[object.Index] = true
	}
	return rec, nil
}

// validateObjects refuses a set of objects this build must not record.
func validateObjects(objects []ObjectRef) error {
	if len(objects) == 0 {
		return fmt.Errorf("attachmentsecret: %w: at least one object is required", identity.ErrInvalidRecord)
	}
	seen := make(map[string]bool, len(objects))
	positions := make(map[uint64]bool, len(objects))
	for _, object := range objects {
		if object.ObjectID == "" {
			return fmt.Errorf("attachmentsecret: %w: an object reference is empty", identity.ErrInvalidRecord)
		}
		if seen[object.ObjectID] {
			return fmt.Errorf("attachmentsecret: %w: one object is listed twice", identity.ErrInvalidRecord)
		}
		if positions[object.Index] {
			return fmt.Errorf("attachmentsecret: %w: two objects share one position", identity.ErrInvalidRecord)
		}
		seen[object.ObjectID] = true
		positions[object.Index] = true
	}
	return nil
}

// IndexMessage records the objects of one message, the position each of them
// holds in it, and the sender the message was sealed by.
//
// The objects of earlier calls of the same message are kept, so a message
// that is opened again never loses the record of a secret it already holds.
// An object that is already recorded keeps the position it was first recorded
// with: moving it would name a binding no container was sealed under.
func (s *Store) IndexMessage(ctx context.Context, conversationID, clientMsgID string, binding Binding, objects []ObjectRef) error {
	if conversationID == "" || clientMsgID == "" {
		return fmt.Errorf("attachmentsecret: %w: the conversation and the message are required",
			identity.ErrInvalidRecord)
	}
	if binding.SenderUserID == "" || binding.SenderDeviceID == "" {
		return fmt.Errorf("attachmentsecret: %w: the sender and the device are required",
			identity.ErrInvalidRecord)
	}
	if err := validateObjects(objects); err != nil {
		return err
	}

	key := indexStorageKey(conversationID, clientMsgID)
	merged := make([]indexObject, 0, len(objects))
	recorded := make(map[string]uint64, len(objects))

	raw, err := s.storage.Get(ctx, key)
	switch {
	case err == nil:
		rec, decodeErr := decodeIndex(raw, conversationID, clientMsgID)
		if decodeErr != nil {
			return decodeErr
		}
		if rec.SenderUserID != binding.SenderUserID || rec.SenderDeviceID != binding.SenderDeviceID {
			// A message is sealed by one sender device. A second one would
			// mean the record describes a message this device never held.
			return fmt.Errorf("attachmentsecret: %w: the message is already recorded with another sender",
				identity.ErrInvalidRecord)
		}
		for _, object := range rec.Objects {
			recorded[object.ObjectID] = object.Index
			merged = append(merged, object)
		}
	case errors.Is(err, identity.ErrNotFound):
		// The first record of this message.
	default:
		return fmt.Errorf("attachmentsecret: read: %w: %w", identity.ErrStorageFailure, err)
	}
	for _, object := range objects {
		index, ok := recorded[object.ObjectID]
		if !ok {
			merged = append(merged, indexObject{ObjectID: object.ObjectID, Index: object.Index})
			continue
		}
		if index != object.Index {
			return fmt.Errorf("attachmentsecret: %w: an object is already recorded at another position",
				identity.ErrInvalidRecord)
		}
	}

	encoded, err := json.Marshal(indexRecord{
		FormatVersion:  indexFormatVersion,
		ConversationID: conversationID,
		ClientMsgID:    clientMsgID,
		SenderUserID:   binding.SenderUserID,
		SenderDeviceID: binding.SenderDeviceID,
		Objects:        merged,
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

// MessageObjects returns the binding of one message and every object it
// holds, with the position each of them was recorded with.
//
// A message without an index entry is reported as identity.ErrNotFound, which
// is the only outcome that means "this device holds no attachment of that
// message". An entry this build cannot read is never reported as missing.
func (s *Store) MessageObjects(ctx context.Context, conversationID, clientMsgID string) (Binding, []ObjectRef, error) {
	if conversationID == "" || clientMsgID == "" {
		return Binding{}, nil, fmt.Errorf(
			"attachmentsecret: %w: the conversation and the message are required",
			identity.ErrInvalidRecord)
	}

	raw, err := s.storage.Get(ctx, indexStorageKey(conversationID, clientMsgID))
	if err != nil {
		if errors.Is(err, identity.ErrNotFound) {
			return Binding{}, nil, identity.ErrNotFound
		}
		return Binding{}, nil, fmt.Errorf("attachmentsecret: read: %w: %w", identity.ErrStorageFailure, err)
	}
	rec, err := decodeIndex(raw, conversationID, clientMsgID)
	if err != nil {
		return Binding{}, nil, err
	}

	objects := make([]ObjectRef, 0, len(rec.Objects))
	for _, object := range rec.Objects {
		objects = append(objects, ObjectRef{ObjectID: object.ObjectID, Index: object.Index})
	}
	return Binding{SenderUserID: rec.SenderUserID, SenderDeviceID: rec.SenderDeviceID}, objects, nil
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

	for _, object := range rec.Objects {
		if err := s.storage.Delete(ctx, storageKey(conversationID, clientMsgID, object.ObjectID)); err != nil &&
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
