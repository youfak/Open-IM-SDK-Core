// Copyright © 2023 OpenIM SDK. All rights reserved.
//
// Licensed under the GNU Affero General Public License, version 3.

// Package attachmentsecret keeps the secrets of an encrypted attachment in the
// protected storage of this installation.
//
// A secret that arrived inside an encrypted message body is the only way this
// device can open the attachment later, so it has to survive a logout, a new
// login, an application restart and an application upgrade. It is written to
// the platform protected store and never to an ordinary file, a database, a
// configuration file or a log.
//
// # Shape
//
// One secret is one entry, so that a write of one attachment never rewrites
// another one and a removal of one attachment never touches another one. The
// storage key is the SHA-256 of the conversation, the message and the object
// reference, so the key carries no identifier in the clear and two accounts,
// two messages and two objects can never read each other's entry.
//
// # Rules
//
//   - A secret that does not exist is reported as identity.ErrNotFound, which
//     is the only outcome that means "this device holds no secret for that
//     attachment".
//   - An entry that exists and cannot be trusted is never reported as missing:
//     it is reported as identity.ErrStorageCorrupted, so a caller can never
//     conclude from a damaged entry that it holds no secret.
//   - A secret this build would refuse to produce is never stored and never
//     handed out.
//   - No error of this package carries a file name, a key or a checksum.
//
// # Confidentiality
//
// This package writes what it is given. Confidentiality, integrity and
// rollback detection come from the storage it is built over: a caller passes
// the sealed storage of package identity, which seals every value with an
// AEAD and records a generation next to it.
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

	"github.com/openimsdk/openim-sdk-core/v3/pkg/e2eebody"
	"github.com/openimsdk/openim-sdk-core/v3/pkg/identity"
)

// MaxStoredBytes bounds one stored secret. A description of one attachment is
// a few hundred bytes; anything larger is not a record this build wrote.
const MaxStoredBytes = 64 * 1024

// formatVersion is the only record format this build writes and the only one
// it reads. A record of another version is never interpreted.
const formatVersion = 1

// keyPrefix names the entries of this package.
const keyPrefix = "e2ee.att.secret.v1."

// record is the stored shape of one attachment secret.
type record struct {
	FormatVersion       int    `json:"formatVersion"`
	ConversationID      string `json:"conversationID"`
	ClientMsgID         string `json:"clientMsgID"`
	ObjectID            string `json:"objectID"`
	Role                uint32 `json:"role"`
	DerivedFromObjectID string `json:"derivedFromObjectID"`
	ContainerVersion    uint32 `json:"containerVersion"`
	ChunkSize           uint32 `json:"chunkSize"`
	CiphertextLength    uint64 `json:"ciphertextLength"`
	Key                 []byte `json:"key"`
	FileName            string `json:"fileName"`
	MIMEType            string `json:"mimeType"`
	PlaintextSHA256     []byte `json:"plaintextSHA256"`
	PlaintextLength     uint64 `json:"plaintextLength"`
}

// Store keeps the attachment secrets of this installation.
type Store struct {
	storage identity.SecureStorage
}

// New returns a store over storage.
//
// A nil storage is refused: there is no unprotected fallback.
func New(storage identity.SecureStorage) (*Store, error) {
	if storage == nil {
		return nil, fmt.Errorf("attachmentsecret: %w", identity.ErrSecureStorageUnavailable)
	}
	return &Store{storage: storage}, nil
}

// storageKey derives the storage key of one secret.
//
// The key is a hash, so it carries neither the conversation, nor the message,
// nor the object reference, and two of them can never collide in practice.
func storageKey(conversationID, clientMsgID, objectID string) string {
	sum := sha256.Sum256([]byte(conversationID + "\x00" + clientMsgID + "\x00" + objectID))
	return keyPrefix + hex.EncodeToString(sum[:])
}

// corrupted reports an entry that exists and cannot be trusted.
func corrupted(reason string) error {
	return fmt.Errorf("attachmentsecret: %w: %s", identity.ErrStorageCorrupted, reason)
}

// Save records the secret of one attachment of one message.
//
// A secret this build would refuse to deliver is refused here as well, and
// nothing is written for it.
func (s *Store) Save(ctx context.Context, conversationID, clientMsgID string, a e2eebody.Attachment) error {
	if conversationID == "" || clientMsgID == "" {
		return fmt.Errorf("attachmentsecret: %w: the conversation and the message are required",
			identity.ErrInvalidRecord)
	}
	if err := e2eebody.ValidateAttachment(a); err != nil {
		return fmt.Errorf("attachmentsecret: the secret was refused: %w", err)
	}

	raw, err := json.Marshal(record{
		FormatVersion:       formatVersion,
		ConversationID:      conversationID,
		ClientMsgID:         clientMsgID,
		ObjectID:            a.ObjectID,
		Role:                a.Role,
		DerivedFromObjectID: a.DerivedFromObjectID,
		ContainerVersion:    a.ContainerVersion,
		ChunkSize:           a.ChunkSize,
		CiphertextLength:    a.CiphertextLength,
		Key:                 a.Key,
		FileName:            a.FileName,
		MIMEType:            a.MIMEType,
		PlaintextSHA256:     a.PlaintextSHA256,
		PlaintextLength:     a.PlaintextLength,
	})
	if err != nil {
		return fmt.Errorf("attachmentsecret: encode: %w: %w", identity.ErrInvalidRecord, err)
	}
	if len(raw) > MaxStoredBytes {
		// Writing a record this build would later refuse to read would leave
		// the device unable to open an attachment it already announced.
		return fmt.Errorf("attachmentsecret: %w: the record is larger than %d bytes",
			identity.ErrInvalidRecord, MaxStoredBytes)
	}
	if err := s.storage.Put(ctx, storageKey(conversationID, clientMsgID, a.ObjectID), raw); err != nil {
		return fmt.Errorf("attachmentsecret: write: %w: %w", identity.ErrStorageFailure, err)
	}
	return nil
}

// Load returns the secret of one attachment of one message.
//
// An entry that does not exist is reported as identity.ErrNotFound. Every
// other outcome that is not a secret this build accepts is an entry this
// device cannot trust.
func (s *Store) Load(ctx context.Context, conversationID, clientMsgID, objectID string) (e2eebody.Attachment, error) {
	if conversationID == "" || clientMsgID == "" || objectID == "" {
		return e2eebody.Attachment{}, fmt.Errorf(
			"attachmentsecret: %w: the conversation, the message and the object are required",
			identity.ErrInvalidRecord)
	}

	raw, err := s.storage.Get(ctx, storageKey(conversationID, clientMsgID, objectID))
	if err != nil {
		if errors.Is(err, identity.ErrNotFound) {
			return e2eebody.Attachment{}, identity.ErrNotFound
		}
		return e2eebody.Attachment{}, fmt.Errorf("attachmentsecret: read: %w: %w", identity.ErrStorageFailure, err)
	}
	if len(raw) == 0 {
		// An empty value is a damaged entry, not a missing one.
		return e2eebody.Attachment{}, corrupted("the stored value is empty")
	}
	if len(raw) > MaxStoredBytes {
		return e2eebody.Attachment{}, corrupted("the stored value is larger than this build reads")
	}

	var rec record
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&rec); err != nil {
		return e2eebody.Attachment{}, corrupted("the stored value does not parse")
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return e2eebody.Attachment{}, corrupted("the stored value carries trailing bytes")
	}
	if rec.FormatVersion != formatVersion {
		return e2eebody.Attachment{}, corrupted("the record format is not the one this build reads")
	}
	if rec.ConversationID != conversationID || rec.ClientMsgID != clientMsgID || rec.ObjectID != objectID {
		return e2eebody.Attachment{}, corrupted("the record names another message")
	}

	a := e2eebody.Attachment{
		ObjectID:            rec.ObjectID,
		Role:                rec.Role,
		DerivedFromObjectID: rec.DerivedFromObjectID,
		ContainerVersion:    rec.ContainerVersion,
		ChunkSize:           rec.ChunkSize,
		CiphertextLength:    rec.CiphertextLength,
		Key:                 rec.Key,
		FileName:            rec.FileName,
		MIMEType:            rec.MIMEType,
		PlaintextSHA256:     rec.PlaintextSHA256,
		PlaintextLength:     rec.PlaintextLength,
	}
	if err := e2eebody.ValidateAttachment(a); err != nil {
		return e2eebody.Attachment{}, corrupted("the record names a secret this build refuses")
	}
	return a, nil
}

// Delete removes the secret of one attachment of one message.
//
// A secret that is not recorded is reported as identity.ErrNotFound.
func (s *Store) Delete(ctx context.Context, conversationID, clientMsgID, objectID string) error {
	if conversationID == "" || clientMsgID == "" || objectID == "" {
		return fmt.Errorf("attachmentsecret: %w: the conversation, the message and the object are required",
			identity.ErrInvalidRecord)
	}
	if err := s.storage.Delete(ctx, storageKey(conversationID, clientMsgID, objectID)); err != nil {
		if errors.Is(err, identity.ErrNotFound) {
			return identity.ErrNotFound
		}
		return fmt.Errorf("attachmentsecret: delete: %w: %w", identity.ErrStorageFailure, err)
	}
	return nil
}
