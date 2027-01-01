// Copyright © 2023 OpenIM SDK. All rights reserved.
//
// Licensed under the GNU Affero General Public License, version 3.

package attachmentsecret_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"strings"
	"sync"
	"testing"

	"github.com/openimsdk/openim-sdk-core/v3/pkg/attachmentsecret"
	"github.com/openimsdk/openim-sdk-core/v3/pkg/e2eebody"
	"github.com/openimsdk/openim-sdk-core/v3/pkg/identity"
)

// memStore is an unprotected store that only drives this package. The format
// of a stored record is asserted through it, so the record shape is a contract
// and not an implementation detail.
type memStore struct {
	mu     sync.Mutex
	values map[string][]byte
	fail   error
}

func newMemStore() *memStore { return &memStore{values: make(map[string][]byte)} }

func (m *memStore) Name() string { return "memory" }

func (m *memStore) Get(_ context.Context, key string) ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.fail != nil {
		return nil, m.fail
	}
	value, ok := m.values[key]
	if !ok {
		return nil, identity.ErrNotFound
	}
	return append([]byte(nil), value...), nil
}

func (m *memStore) Put(_ context.Context, key string, value []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.fail != nil {
		return m.fail
	}
	m.values[key] = append([]byte(nil), value...)
	return nil
}

func (m *memStore) Delete(_ context.Context, key string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.fail != nil {
		return m.fail
	}
	if _, ok := m.values[key]; !ok {
		return identity.ErrNotFound
	}
	delete(m.values, key)
	return nil
}

func (m *memStore) Exists(_ context.Context, key string) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.fail != nil {
		return false, m.fail
	}
	_, ok := m.values[key]
	return ok, nil
}

func (m *memStore) raw() map[string][]byte {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make(map[string][]byte, len(m.values))
	for k, v := range m.values {
		out[k] = append([]byte(nil), v...)
	}
	return out
}

func (m *memStore) setRaw(key string, value []byte) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.values[key] = append([]byte(nil), value...)
}

func (m *memStore) onlyKey(t *testing.T) string {
	t.Helper()
	raw := m.raw()
	if len(raw) != 1 {
		t.Fatalf("the store holds %d entries, want 1", len(raw))
	}
	for k := range raw {
		return k
	}
	return ""
}

func newStore(t *testing.T) (*attachmentsecret.Store, *memStore) {
	t.Helper()
	storage := newMemStore()
	store, err := attachmentsecret.New(storage)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return store, storage
}

func sample() e2eebody.Attachment {
	return e2eebody.Attachment{
		ObjectID:         "k3Jd9xQvT7mZpL2wR8nYcB4hF6sA1uE5gD0iWqXz",
		Role:             1,
		ContainerVersion: 1,
		ChunkSize:        65536,
		CiphertextLength: 1048864,
		Key:              bytes.Repeat([]byte{0x2a}, e2eebody.KeyLen),
		FileName:         "holiday photo.jpg",
		MIMEType:         "image/jpeg",
		PlaintextSHA256:  bytes.Repeat([]byte{0x11}, e2eebody.DigestLen),
		PlaintextLength:  1048576,
	}
}

// craftedRecord is the stored shape, written by hand so that a record of
// another format version or of an invalid description can be produced.
type craftedRecord struct {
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

func TestSaveAndLoadCarryEveryField(t *testing.T) {
	store, _ := newStore(t)
	ctx := context.Background()
	want := sample()
	want.DerivedFromObjectID = "Zq7Xn2Lp9Rt4Wv6Yb1Cd3Ef5Gh8Ij0Kl"

	if err := store.Save(ctx, "si_user-a_user-b", "client-msg-1", want); err != nil {
		t.Fatalf("Save: %v", err)
	}
	got, err := store.Load(ctx, "si_user-a_user-b", "client-msg-1", want.ObjectID)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if got.ObjectID != want.ObjectID || got.Role != want.Role ||
		got.DerivedFromObjectID != want.DerivedFromObjectID ||
		got.ContainerVersion != want.ContainerVersion || got.ChunkSize != want.ChunkSize ||
		got.CiphertextLength != want.CiphertextLength || got.FileName != want.FileName ||
		got.MIMEType != want.MIMEType || got.PlaintextLength != want.PlaintextLength {
		t.Fatalf("a field was lost: got %+v, want %+v", got, want)
	}
	if !bytes.Equal(got.Key, want.Key) {
		t.Fatalf("the key was lost")
	}
	if !bytes.Equal(got.PlaintextSHA256, want.PlaintextSHA256) {
		t.Fatalf("the plaintext checksum was lost")
	}
}

func TestLoadReportsAMissingSecret(t *testing.T) {
	store, _ := newStore(t)
	_, err := store.Load(context.Background(), "si_user-a_user-b", "client-msg-1", sample().ObjectID)
	if !errors.Is(err, identity.ErrNotFound) {
		t.Fatalf("err = %v, want ErrNotFound", err)
	}
}

func TestSaveRefusesAnInvalidAttachment(t *testing.T) {
	store, storage := newStore(t)
	bad := sample()
	bad.Key = bytes.Repeat([]byte{0x2a}, e2eebody.KeyLen-1)

	err := store.Save(context.Background(), "si_user-a_user-b", "client-msg-1", bad)
	if !errors.Is(err, e2eebody.ErrInvalidAttachment) {
		t.Fatalf("err = %v, want ErrInvalidAttachment", err)
	}
	if len(storage.raw()) != 0 {
		t.Fatalf("a refused secret was written")
	}
}

func TestSaveRefusesAnEmptyIdentifier(t *testing.T) {
	store, storage := newStore(t)
	ctx := context.Background()
	if err := store.Save(ctx, "", "client-msg-1", sample()); !errors.Is(err, identity.ErrInvalidRecord) {
		t.Fatalf("err = %v, want ErrInvalidRecord", err)
	}
	if err := store.Save(ctx, "si_user-a_user-b", "", sample()); !errors.Is(err, identity.ErrInvalidRecord) {
		t.Fatalf("err = %v, want ErrInvalidRecord", err)
	}
	if len(storage.raw()) != 0 {
		t.Fatalf("a refused secret was written")
	}
}

func TestLoadRefusesADamagedRecord(t *testing.T) {
	store, storage := newStore(t)
	ctx := context.Background()
	if err := store.Save(ctx, "si_user-a_user-b", "client-msg-1", sample()); err != nil {
		t.Fatalf("Save: %v", err)
	}
	storage.setRaw(storage.onlyKey(t), []byte("this is not a record"))

	if _, err := store.Load(ctx, "si_user-a_user-b", "client-msg-1", sample().ObjectID); !errors.Is(err, identity.ErrStorageCorrupted) {
		t.Fatalf("err = %v, want ErrStorageCorrupted", err)
	}
}

func TestLoadRefusesARecordOfAnotherFormatVersion(t *testing.T) {
	store, storage := newStore(t)
	ctx := context.Background()
	if err := store.Save(ctx, "si_user-a_user-b", "client-msg-1", sample()); err != nil {
		t.Fatalf("Save: %v", err)
	}
	rec := craftedRecord{
		FormatVersion:    2,
		ConversationID:   "si_user-a_user-b",
		ClientMsgID:      "client-msg-1",
		ObjectID:         sample().ObjectID,
		ContainerVersion: 1,
		ChunkSize:        65536,
		Key:              sample().Key,
	}
	raw, err := jsonMarshal(rec)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	storage.setRaw(storage.onlyKey(t), raw)

	if _, err := store.Load(ctx, "si_user-a_user-b", "client-msg-1", sample().ObjectID); !errors.Is(err, identity.ErrStorageCorrupted) {
		t.Fatalf("err = %v, want ErrStorageCorrupted", err)
	}
}

func TestLoadRefusesARecordThatNamesAnotherMessage(t *testing.T) {
	store, storage := newStore(t)
	ctx := context.Background()
	first := sample()
	if err := store.Save(ctx, "si_user-a_user-b", "client-msg-1", first); err != nil {
		t.Fatalf("Save: %v", err)
	}
	keyOfFirst := storage.onlyKey(t)
	rawOfFirst := storage.raw()[keyOfFirst]

	second := sample()
	second.ObjectID = "Zq7Xn2Lp9Rt4Wv6Yb1Cd3Ef5Gh8Ij0Kl"
	if err := store.Save(ctx, "si_user-a_user-b", "client-msg-2", second); err != nil {
		t.Fatalf("Save: %v", err)
	}
	keyOfSecond := ""
	for k := range storage.raw() {
		if k != keyOfFirst {
			keyOfSecond = k
		}
	}
	if keyOfSecond == "" {
		t.Fatalf("the second secret was not written")
	}
	storage.setRaw(keyOfSecond, rawOfFirst)

	if _, err := store.Load(ctx, "si_user-a_user-b", "client-msg-2", second.ObjectID); !errors.Is(err, identity.ErrStorageCorrupted) {
		t.Fatalf("err = %v, want ErrStorageCorrupted", err)
	}
}

func TestLoadRefusesARecordThisBuildWouldNotStore(t *testing.T) {
	store, storage := newStore(t)
	ctx := context.Background()
	if err := store.Save(ctx, "si_user-a_user-b", "client-msg-1", sample()); err != nil {
		t.Fatalf("Save: %v", err)
	}
	rec := craftedRecord{
		FormatVersion:    1,
		ConversationID:   "si_user-a_user-b",
		ClientMsgID:      "client-msg-1",
		ObjectID:         sample().ObjectID,
		ContainerVersion: 1,
		ChunkSize:        65536,
		Key:              bytes.Repeat([]byte{0x2a}, e2eebody.KeyLen-1),
	}
	raw, err := jsonMarshal(rec)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	storage.setRaw(storage.onlyKey(t), raw)

	if _, err := store.Load(ctx, "si_user-a_user-b", "client-msg-1", sample().ObjectID); !errors.Is(err, identity.ErrStorageCorrupted) {
		t.Fatalf("err = %v, want ErrStorageCorrupted", err)
	}
}

func TestLoadRefusesAnOversizedValue(t *testing.T) {
	store, storage := newStore(t)
	ctx := context.Background()
	if err := store.Save(ctx, "si_user-a_user-b", "client-msg-1", sample()); err != nil {
		t.Fatalf("Save: %v", err)
	}
	storage.setRaw(storage.onlyKey(t), make([]byte, attachmentsecret.MaxStoredBytes+1))

	if _, err := store.Load(ctx, "si_user-a_user-b", "client-msg-1", sample().ObjectID); !errors.Is(err, identity.ErrStorageCorrupted) {
		t.Fatalf("err = %v, want ErrStorageCorrupted", err)
	}
}

func TestSecretsAreNamespaced(t *testing.T) {
	store, _ := newStore(t)
	ctx := context.Background()
	first := sample()
	if err := store.Save(ctx, "si_user-a_user-b", "client-msg-1", first); err != nil {
		t.Fatalf("Save: %v", err)
	}

	for _, tc := range []struct {
		conversationID string
		clientMsgID    string
		objectID       string
	}{
		{"si_user-a_user-c", "client-msg-1", first.ObjectID},
		{"si_user-a_user-b", "client-msg-2", first.ObjectID},
		{"si_user-a_user-b", "client-msg-1", "Zq7Xn2Lp9Rt4Wv6Yb1Cd3Ef5Gh8Ij0Kl"},
	} {
		if _, err := store.Load(ctx, tc.conversationID, tc.clientMsgID, tc.objectID); !errors.Is(err, identity.ErrNotFound) {
			t.Fatalf("Load(%q, %q, %q) = %v, want ErrNotFound", tc.conversationID, tc.clientMsgID, tc.objectID, err)
		}
	}
}

func TestTheStorageKeyCarriesNoIdentifier(t *testing.T) {
	store, storage := newStore(t)
	if err := store.Save(context.Background(), "si_user-a_user-b", "client-msg-1", sample()); err != nil {
		t.Fatalf("Save: %v", err)
	}
	key := storage.onlyKey(t)
	for _, identifier := range []string{"si_user-a_user-b", "client-msg-1", sample().ObjectID} {
		if strings.Contains(key, identifier) {
			t.Fatalf("the storage key carries %q", identifier)
		}
	}
}

func TestDeleteRemovesTheSecret(t *testing.T) {
	store, _ := newStore(t)
	ctx := context.Background()
	if err := store.Save(ctx, "si_user-a_user-b", "client-msg-1", sample()); err != nil {
		t.Fatalf("Save: %v", err)
	}
	if err := store.Delete(ctx, "si_user-a_user-b", "client-msg-1", sample().ObjectID); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if _, err := store.Load(ctx, "si_user-a_user-b", "client-msg-1", sample().ObjectID); !errors.Is(err, identity.ErrNotFound) {
		t.Fatalf("err = %v, want ErrNotFound", err)
	}
	if err := store.Delete(ctx, "si_user-a_user-b", "client-msg-1", sample().ObjectID); !errors.Is(err, identity.ErrNotFound) {
		t.Fatalf("second Delete = %v, want ErrNotFound", err)
	}
}

func TestASecretSurvivesARestart(t *testing.T) {
	store, storage := newStore(t)
	ctx := context.Background()
	want := sample()
	if err := store.Save(ctx, "si_user-a_user-b", "client-msg-1", want); err != nil {
		t.Fatalf("Save: %v", err)
	}

	restarted, err := attachmentsecret.New(storage)
	if err != nil {
		t.Fatalf("New after a restart: %v", err)
	}
	got, err := restarted.Load(ctx, "si_user-a_user-b", "client-msg-1", want.ObjectID)
	if err != nil {
		t.Fatalf("Load after a restart: %v", err)
	}
	if !bytes.Equal(got.Key, want.Key) {
		t.Fatalf("the key did not survive a restart")
	}
}

func TestASealedStoreKeepsTheSecretOutOfTheStoredBytes(t *testing.T) {
	inner := newMemStore()
	sealed, err := identity.NewSealedStorage(context.Background(), inner, identity.NewStdAEAD())
	if err != nil {
		t.Fatalf("NewSealedStorage: %v", err)
	}
	store, err := attachmentsecret.New(sealed)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	want := sample()
	if err := store.Save(context.Background(), "si_user-a_user-b", "client-msg-1", want); err != nil {
		t.Fatalf("Save: %v", err)
	}

	encodedKey := base64.StdEncoding.EncodeToString(want.Key)
	for key, value := range inner.raw() {
		if bytes.Contains(value, []byte(want.FileName)) {
			t.Fatalf("the stored bytes of %q carry the file name", key)
		}
		if bytes.Contains(value, []byte(encodedKey)) {
			t.Fatalf("the stored bytes of %q carry the key", key)
		}
		if bytes.Contains(value, want.Key) {
			t.Fatalf("the stored bytes of %q carry the key", key)
		}
	}
}

func TestSaveReportsAStorageFailure(t *testing.T) {
	store, storage := newStore(t)
	storage.fail = errors.New("the platform store is unavailable")

	err := store.Save(context.Background(), "si_user-a_user-b", "client-msg-1", sample())
	if !errors.Is(err, identity.ErrStorageFailure) {
		t.Fatalf("err = %v, want ErrStorageFailure", err)
	}
}

func TestErrorsCarryNoSecret(t *testing.T) {
	store, _ := newStore(t)
	bad := sample()
	bad.Key = bytes.Repeat([]byte{0x2a}, e2eebody.KeyLen-1)

	err := store.Save(context.Background(), "si_user-a_user-b", "client-msg-1", bad)
	if err == nil {
		t.Fatalf("Save accepted an invalid key")
	}
	text := err.Error()
	if strings.Contains(text, "holiday photo") {
		t.Fatalf("the error carries the file name: %q", text)
	}
	if strings.Contains(text, base64.StdEncoding.EncodeToString(bad.Key)) {
		t.Fatalf("the error carries key material: %q", text)
	}
	if strings.Contains(text, bad.ObjectID) {
		t.Fatalf("the error carries the object reference: %q", text)
	}
}

func TestNewRefusesANilStorage(t *testing.T) {
	store, err := attachmentsecret.New(nil)
	if err == nil {
		t.Fatalf("New(nil) returned a store")
	}
	if store != nil {
		t.Fatalf("New(nil) returned a store")
	}
	if !errors.Is(err, identity.ErrSecureStorageUnavailable) {
		t.Fatalf("err = %v, want ErrSecureStorageUnavailable", err)
	}
}
