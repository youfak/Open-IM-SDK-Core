// Copyright © 2023 OpenIM SDK. All rights reserved.
//
// Licensed under the GNU Affero General Public License, version 3.

package attachmentsecret_test

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/openimsdk/openim-sdk-core/v3/pkg/attachmentsecret"
	"github.com/openimsdk/openim-sdk-core/v3/pkg/e2eebody"
	"github.com/openimsdk/openim-sdk-core/v3/pkg/identity"
)

// A message that carries attachments keeps one secret per object. When the
// message is deleted every secret of it has to go with it, so the store
// records which objects one message holds. The protected storage cannot be
// enumerated, so that record is what makes a removal by message possible.

const secondObjectID = "Zq7Xn2Lp9Rt4Wv6Yb1Cd3Ef5Gh8Ij0Kl"

func sampleWithObject(objectID string) e2eebody.Attachment {
	a := sample()
	a.ObjectID = objectID
	return a
}

// keepTwoSecrets indexes and stores the secrets of two objects of one message.
func keepTwoSecrets(t *testing.T, store *attachmentsecret.Store) (e2eebody.Attachment, e2eebody.Attachment) {
	t.Helper()
	ctx := context.Background()
	first := sample()
	second := sampleWithObject(secondObjectID)
	if err := store.IndexMessage(ctx, "si_user-a_user-b", "client-msg-1", []string{first.ObjectID, second.ObjectID}); err != nil {
		t.Fatalf("IndexMessage: %v", err)
	}
	if err := store.Save(ctx, "si_user-a_user-b", "client-msg-1", first); err != nil {
		t.Fatalf("Save: %v", err)
	}
	if err := store.Save(ctx, "si_user-a_user-b", "client-msg-1", second); err != nil {
		t.Fatalf("Save: %v", err)
	}
	return first, second
}

func TestDeleteMessageRemovesEverySecretOfTheMessage(t *testing.T) {
	store, _ := newStore(t)
	ctx := context.Background()
	first, second := keepTwoSecrets(t, store)

	if err := store.DeleteMessage(ctx, "si_user-a_user-b", "client-msg-1"); err != nil {
		t.Fatalf("DeleteMessage: %v", err)
	}
	for _, objectID := range []string{first.ObjectID, second.ObjectID} {
		if _, err := store.Load(ctx, "si_user-a_user-b", "client-msg-1", objectID); !errors.Is(err, identity.ErrNotFound) {
			t.Fatalf("Load(%q) = %v, want ErrNotFound", objectID, err)
		}
	}
	if err := store.DeleteMessage(ctx, "si_user-a_user-b", "client-msg-1"); err != nil {
		t.Fatalf("a second DeleteMessage must be a no-op: %v", err)
	}
}

func TestDeleteMessageKeepsTheSecretsOfAnotherMessage(t *testing.T) {
	store, _ := newStore(t)
	ctx := context.Background()
	other := sample()
	if err := store.IndexMessage(ctx, "si_user-a_user-b", "client-msg-2", []string{other.ObjectID}); err != nil {
		t.Fatalf("IndexMessage: %v", err)
	}
	if err := store.Save(ctx, "si_user-a_user-b", "client-msg-2", other); err != nil {
		t.Fatalf("Save: %v", err)
	}
	keepTwoSecrets(t, store)

	if err := store.DeleteMessage(ctx, "si_user-a_user-b", "client-msg-1"); err != nil {
		t.Fatalf("DeleteMessage: %v", err)
	}
	if _, err := store.Load(ctx, "si_user-a_user-b", "client-msg-2", other.ObjectID); err != nil {
		t.Fatalf("the secret of another message was removed: %v", err)
	}
}

func TestDeleteMessageNeedsNoRemovalForAMessageWithoutSecrets(t *testing.T) {
	store, _ := newStore(t)
	if err := store.DeleteMessage(context.Background(), "si_user-a_user-b", "client-msg-1"); err != nil {
		t.Fatalf("a message without secrets needs no removal: %v", err)
	}
}

func TestDeleteMessageToleratesASecretThatIsGoneAlready(t *testing.T) {
	store, _ := newStore(t)
	ctx := context.Background()
	first := sample()
	second := sampleWithObject(secondObjectID)
	if err := store.IndexMessage(ctx, "si_user-a_user-b", "client-msg-1", []string{first.ObjectID, second.ObjectID}); err != nil {
		t.Fatalf("IndexMessage: %v", err)
	}
	if err := store.Save(ctx, "si_user-a_user-b", "client-msg-1", first); err != nil {
		t.Fatalf("Save: %v", err)
	}
	// The secret of the second object is gone already: it was never written
	// because it was removed on its own before the message is deleted.

	if err := store.DeleteMessage(ctx, "si_user-a_user-b", "client-msg-1"); err != nil {
		t.Fatalf("a secret that is gone already must not stop the removal: %v", err)
	}
	if _, err := store.Load(ctx, "si_user-a_user-b", "client-msg-1", first.ObjectID); !errors.Is(err, identity.ErrNotFound) {
		t.Fatalf("err = %v, want ErrNotFound", err)
	}
	if err := store.DeleteMessage(ctx, "si_user-a_user-b", "client-msg-1"); err != nil {
		t.Fatalf("a second DeleteMessage must be a no-op: %v", err)
	}
}

func TestDeleteMessageReportsAStorageFailure(t *testing.T) {
	store, storage := newStore(t)
	ctx := context.Background()
	keepTwoSecrets(t, store)
	storage.fail = errors.New("the platform store is unavailable")

	if err := store.DeleteMessage(ctx, "si_user-a_user-b", "client-msg-1"); !errors.Is(err, identity.ErrStorageFailure) {
		t.Fatalf("err = %v, want ErrStorageFailure", err)
	}
}

func TestDeleteMessageRefusesACorruptedIndex(t *testing.T) {
	store, storage := newStore(t)
	ctx := context.Background()
	if err := store.IndexMessage(ctx, "si_user-a_user-b", "client-msg-1", []string{sample().ObjectID}); err != nil {
		t.Fatalf("IndexMessage: %v", err)
	}
	storage.setRaw(storage.onlyKey(t), []byte("this is not an index"))

	// A record this build cannot read must never be reported as a removal:
	// the secrets of that message would stay behind unnoticed.
	if err := store.DeleteMessage(ctx, "si_user-a_user-b", "client-msg-1"); !errors.Is(err, identity.ErrStorageCorrupted) {
		t.Fatalf("err = %v, want ErrStorageCorrupted", err)
	}
}

func TestIndexMessageKeepsTheObjectsOfEarlierCalls(t *testing.T) {
	store, _ := newStore(t)
	ctx := context.Background()
	first := sample()
	second := sampleWithObject(secondObjectID)
	if err := store.IndexMessage(ctx, "si_user-a_user-b", "client-msg-1", []string{first.ObjectID}); err != nil {
		t.Fatalf("IndexMessage: %v", err)
	}
	if err := store.IndexMessage(ctx, "si_user-a_user-b", "client-msg-1", []string{first.ObjectID, second.ObjectID}); err != nil {
		t.Fatalf("IndexMessage: %v", err)
	}
	if err := store.Save(ctx, "si_user-a_user-b", "client-msg-1", first); err != nil {
		t.Fatalf("Save: %v", err)
	}
	if err := store.Save(ctx, "si_user-a_user-b", "client-msg-1", second); err != nil {
		t.Fatalf("Save: %v", err)
	}

	if err := store.DeleteMessage(ctx, "si_user-a_user-b", "client-msg-1"); err != nil {
		t.Fatalf("DeleteMessage: %v", err)
	}
	for _, objectID := range []string{first.ObjectID, second.ObjectID} {
		if _, err := store.Load(ctx, "si_user-a_user-b", "client-msg-1", objectID); !errors.Is(err, identity.ErrNotFound) {
			t.Fatalf("Load(%q) = %v, want ErrNotFound", objectID, err)
		}
	}
}

func TestIndexMessageRefusesAnEmptyIdentifier(t *testing.T) {
	store, storage := newStore(t)
	ctx := context.Background()
	if err := store.IndexMessage(ctx, "", "client-msg-1", []string{sample().ObjectID}); !errors.Is(err, identity.ErrInvalidRecord) {
		t.Fatalf("err = %v, want ErrInvalidRecord", err)
	}
	if err := store.IndexMessage(ctx, "si_user-a_user-b", "", []string{sample().ObjectID}); !errors.Is(err, identity.ErrInvalidRecord) {
		t.Fatalf("err = %v, want ErrInvalidRecord", err)
	}
	if err := store.IndexMessage(ctx, "si_user-a_user-b", "client-msg-1", nil); !errors.Is(err, identity.ErrInvalidRecord) {
		t.Fatalf("err = %v, want ErrInvalidRecord", err)
	}
	if err := store.IndexMessage(ctx, "si_user-a_user-b", "client-msg-1", []string{""}); !errors.Is(err, identity.ErrInvalidRecord) {
		t.Fatalf("err = %v, want ErrInvalidRecord", err)
	}
	if len(storage.raw()) != 0 {
		t.Fatalf("a refused index was written")
	}
}

func TestIndexMessageRefusesACorruptedIndex(t *testing.T) {
	store, storage := newStore(t)
	ctx := context.Background()
	if err := store.IndexMessage(ctx, "si_user-a_user-b", "client-msg-1", []string{sample().ObjectID}); err != nil {
		t.Fatalf("IndexMessage: %v", err)
	}
	storage.setRaw(storage.onlyKey(t), []byte("this is not an index"))
	before := storage.raw()

	// Overwriting a record this build cannot read would drop the objects it
	// listed, and their secrets could never be removed again.
	if err := store.IndexMessage(ctx, "si_user-a_user-b", "client-msg-1", []string{secondObjectID}); !errors.Is(err, identity.ErrStorageCorrupted) {
		t.Fatalf("err = %v, want ErrStorageCorrupted", err)
	}
	if len(storage.raw()) != len(before) {
		t.Fatalf("a refused index was rewritten")
	}
}

func TestTheIndexCarriesNoSecretAndNoIdentifierInItsKey(t *testing.T) {
	store, storage := newStore(t)
	if err := store.IndexMessage(context.Background(), "si_user-a_user-b", "client-msg-1", []string{sample().ObjectID}); err != nil {
		t.Fatalf("IndexMessage: %v", err)
	}
	key := storage.onlyKey(t)
	for _, identifier := range []string{"si_user-a_user-b", "client-msg-1"} {
		if strings.Contains(key, identifier) {
			t.Fatalf("the index key carries %q", identifier)
		}
	}
	for _, value := range storage.raw() {
		if bytes.Contains(value, []byte(sample().FileName)) {
			t.Fatalf("the index carries the file name")
		}
		if bytes.Contains(value, sample().Key) {
			t.Fatalf("the index carries key material")
		}
	}
}
