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
//
// The record also carries the position of every object and the sender device
// of the message: a container is bound to both, and a device that kept only
// the key could never open the object again.

const secondObjectID = "Zq7Xn2Lp9Rt4Wv6Yb1Cd3Ef5Gh8Ij0Kl"

func sampleWithObject(objectID string) e2eebody.Attachment {
	a := sample()
	a.ObjectID = objectID
	return a
}

func sampleBinding() attachmentsecret.Binding {
	return attachmentsecret.Binding{SenderUserID: "user-a", SenderDeviceID: "device-a"}
}

func refs(objectIDs ...string) []attachmentsecret.ObjectRef {
	out := make([]attachmentsecret.ObjectRef, 0, len(objectIDs))
	for i, objectID := range objectIDs {
		out = append(out, attachmentsecret.ObjectRef{ObjectID: objectID, Index: uint64(i)})
	}
	return out
}

// keepTwoSecrets indexes and stores the secrets of two objects of one message.
func keepTwoSecrets(t *testing.T, store *attachmentsecret.Store) (e2eebody.Attachment, e2eebody.Attachment) {
	t.Helper()
	ctx := context.Background()
	first := sample()
	second := sampleWithObject(secondObjectID)
	if err := store.IndexMessage(ctx, "si_user-a_user-b", "client-msg-1", sampleBinding(),
		refs(first.ObjectID, second.ObjectID)); err != nil {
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

func TestMessageObjectsReportsTheBindingAndThePositionOfEveryObject(t *testing.T) {
	store, _ := newStore(t)
	ctx := context.Background()
	first, second := keepTwoSecrets(t, store)

	binding, objects, err := store.MessageObjects(ctx, "si_user-a_user-b", "client-msg-1")
	if err != nil {
		t.Fatalf("MessageObjects: %v", err)
	}
	if binding.SenderUserID != "user-a" || binding.SenderDeviceID != "device-a" {
		t.Fatalf("the binding was lost: %+v", binding)
	}
	if len(objects) != 2 {
		t.Fatalf("the record holds %d objects, want 2", len(objects))
	}
	if objects[0].ObjectID != first.ObjectID || objects[0].Index != 0 {
		t.Fatalf("the first object is not at position 0: %+v", objects[0])
	}
	if objects[1].ObjectID != second.ObjectID || objects[1].Index != 1 {
		t.Fatalf("the second object is not at position 1: %+v", objects[1])
	}
}

func TestMessageObjectsReportsAMessageWithoutAttachments(t *testing.T) {
	store, _ := newStore(t)
	_, _, err := store.MessageObjects(context.Background(), "si_user-a_user-b", "client-msg-1")
	if !errors.Is(err, identity.ErrNotFound) {
		t.Fatalf("err = %v, want ErrNotFound", err)
	}
}

func TestMessageObjectsRefusesADamagedIndex(t *testing.T) {
	store, storage := newStore(t)
	ctx := context.Background()
	if err := store.IndexMessage(ctx, "si_user-a_user-b", "client-msg-1", sampleBinding(),
		refs(sample().ObjectID)); err != nil {
		t.Fatalf("IndexMessage: %v", err)
	}
	storage.setRaw(storage.onlyKey(t), []byte("this is not an index"))

	// An entry this device cannot read must never look like an absent one: a
	// caller would conclude that the message carries no attachment.
	if _, _, err := store.MessageObjects(ctx, "si_user-a_user-b", "client-msg-1"); !errors.Is(err, identity.ErrStorageCorrupted) {
		t.Fatalf("err = %v, want ErrStorageCorrupted", err)
	}
}

func TestMessageObjectsRefusesAnIndexOfAnotherFormat(t *testing.T) {
	store, storage := newStore(t)
	ctx := context.Background()
	if err := store.IndexMessage(ctx, "si_user-a_user-b", "client-msg-1", sampleBinding(),
		refs(sample().ObjectID)); err != nil {
		t.Fatalf("IndexMessage: %v", err)
	}
	raw, err := jsonMarshal(map[string]any{
		"formatVersion":  1,
		"conversationID": "si_user-a_user-b",
		"clientMsgID":    "client-msg-1",
		"objectIDs":      []string{sample().ObjectID},
	})
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	storage.setRaw(storage.onlyKey(t), raw)

	if _, _, err := store.MessageObjects(ctx, "si_user-a_user-b", "client-msg-1"); !errors.Is(err, identity.ErrStorageCorrupted) {
		t.Fatalf("err = %v, want ErrStorageCorrupted", err)
	}
}

func TestIndexMessageRefusesABindingWithoutASender(t *testing.T) {
	store, storage := newStore(t)
	ctx := context.Background()
	for _, binding := range []attachmentsecret.Binding{
		{SenderDeviceID: "device-a"},
		{SenderUserID: "user-a"},
	} {
		err := store.IndexMessage(ctx, "si_user-a_user-b", "client-msg-1", binding, refs(sample().ObjectID))
		if !errors.Is(err, identity.ErrInvalidRecord) {
			t.Fatalf("err = %v, want ErrInvalidRecord", err)
		}
	}
	if len(storage.raw()) != 0 {
		t.Fatalf("a refused index was written")
	}
}

func TestIndexMessageRefusesAnObjectAtTwoPositions(t *testing.T) {
	store, storage := newStore(t)
	err := store.IndexMessage(context.Background(), "si_user-a_user-b", "client-msg-1", sampleBinding(),
		[]attachmentsecret.ObjectRef{
			{ObjectID: sample().ObjectID, Index: 0},
			{ObjectID: sample().ObjectID, Index: 1},
		})
	if !errors.Is(err, identity.ErrInvalidRecord) {
		t.Fatalf("err = %v, want ErrInvalidRecord", err)
	}
	if len(storage.raw()) != 0 {
		t.Fatalf("a refused index was written")
	}
}

func TestIndexMessageRefusesTwoObjectsAtOnePosition(t *testing.T) {
	store, storage := newStore(t)
	err := store.IndexMessage(context.Background(), "si_user-a_user-b", "client-msg-1", sampleBinding(),
		[]attachmentsecret.ObjectRef{
			{ObjectID: sample().ObjectID, Index: 0},
			{ObjectID: secondObjectID, Index: 0},
		})
	if !errors.Is(err, identity.ErrInvalidRecord) {
		t.Fatalf("err = %v, want ErrInvalidRecord", err)
	}
	if len(storage.raw()) != 0 {
		t.Fatalf("a refused index was written")
	}
}

func TestIndexMessageRefusesAnObjectThatMoved(t *testing.T) {
	store, _ := newStore(t)
	ctx := context.Background()
	if err := store.IndexMessage(ctx, "si_user-a_user-b", "client-msg-1", sampleBinding(),
		[]attachmentsecret.ObjectRef{{ObjectID: sample().ObjectID, Index: 0}}); err != nil {
		t.Fatalf("IndexMessage: %v", err)
	}

	// A container is sealed under the position it was uploaded with. Moving
	// the record would name a binding no container was sealed under.
	err := store.IndexMessage(ctx, "si_user-a_user-b", "client-msg-1", sampleBinding(),
		[]attachmentsecret.ObjectRef{{ObjectID: sample().ObjectID, Index: 3}})
	if !errors.Is(err, identity.ErrInvalidRecord) {
		t.Fatalf("err = %v, want ErrInvalidRecord", err)
	}
}

func TestIndexMessageRefusesAnotherSenderForTheSameMessage(t *testing.T) {
	store, _ := newStore(t)
	ctx := context.Background()
	if err := store.IndexMessage(ctx, "si_user-a_user-b", "client-msg-1", sampleBinding(),
		refs(sample().ObjectID)); err != nil {
		t.Fatalf("IndexMessage: %v", err)
	}

	err := store.IndexMessage(ctx, "si_user-a_user-b", "client-msg-1",
		attachmentsecret.Binding{SenderUserID: "user-a", SenderDeviceID: "device-b"},
		refs(sample().ObjectID))
	if !errors.Is(err, identity.ErrInvalidRecord) {
		t.Fatalf("err = %v, want ErrInvalidRecord", err)
	}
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
	if err := store.IndexMessage(ctx, "si_user-a_user-b", "client-msg-2", sampleBinding(),
		refs(other.ObjectID)); err != nil {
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
	if err := store.IndexMessage(ctx, "si_user-a_user-b", "client-msg-1", sampleBinding(),
		refs(first.ObjectID, second.ObjectID)); err != nil {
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
	if err := store.IndexMessage(ctx, "si_user-a_user-b", "client-msg-1", sampleBinding(),
		refs(sample().ObjectID)); err != nil {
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
	if err := store.IndexMessage(ctx, "si_user-a_user-b", "client-msg-1", sampleBinding(),
		refs(first.ObjectID)); err != nil {
		t.Fatalf("IndexMessage: %v", err)
	}
	if err := store.IndexMessage(ctx, "si_user-a_user-b", "client-msg-1", sampleBinding(),
		refs(first.ObjectID, second.ObjectID)); err != nil {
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
	if err := store.IndexMessage(ctx, "", "client-msg-1", sampleBinding(), refs(sample().ObjectID)); !errors.Is(err, identity.ErrInvalidRecord) {
		t.Fatalf("err = %v, want ErrInvalidRecord", err)
	}
	if err := store.IndexMessage(ctx, "si_user-a_user-b", "", sampleBinding(), refs(sample().ObjectID)); !errors.Is(err, identity.ErrInvalidRecord) {
		t.Fatalf("err = %v, want ErrInvalidRecord", err)
	}
	if err := store.IndexMessage(ctx, "si_user-a_user-b", "client-msg-1", sampleBinding(), nil); !errors.Is(err, identity.ErrInvalidRecord) {
		t.Fatalf("err = %v, want ErrInvalidRecord", err)
	}
	if err := store.IndexMessage(ctx, "si_user-a_user-b", "client-msg-1", sampleBinding(),
		[]attachmentsecret.ObjectRef{{ObjectID: ""}}); !errors.Is(err, identity.ErrInvalidRecord) {
		t.Fatalf("err = %v, want ErrInvalidRecord", err)
	}
	if len(storage.raw()) != 0 {
		t.Fatalf("a refused index was written")
	}
}

func TestIndexMessageRefusesACorruptedIndex(t *testing.T) {
	store, storage := newStore(t)
	ctx := context.Background()
	if err := store.IndexMessage(ctx, "si_user-a_user-b", "client-msg-1", sampleBinding(),
		refs(sample().ObjectID)); err != nil {
		t.Fatalf("IndexMessage: %v", err)
	}
	storage.setRaw(storage.onlyKey(t), []byte("this is not an index"))
	before := storage.raw()

	// Overwriting a record this build cannot read would drop the objects it
	// listed, and their secrets could never be removed again.
	if err := store.IndexMessage(ctx, "si_user-a_user-b", "client-msg-1", sampleBinding(),
		refs(secondObjectID)); !errors.Is(err, identity.ErrStorageCorrupted) {
		t.Fatalf("err = %v, want ErrStorageCorrupted", err)
	}
	if len(storage.raw()) != len(before) {
		t.Fatalf("a refused index was rewritten")
	}
}

func TestTheIndexCarriesNoSecretAndNoIdentifierInItsKey(t *testing.T) {
	store, storage := newStore(t)
	if err := store.IndexMessage(context.Background(), "si_user-a_user-b", "client-msg-1", sampleBinding(),
		refs(sample().ObjectID)); err != nil {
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

// craftedIndexObject is the stored shape of one object of a hand-written
// index entry.
type craftedIndexObject struct {
	ObjectID string `json:"objectID"`
	Index    uint64 `json:"index"`
}

// craftedIndex is the stored shape of an index entry, written by hand so that
// a record this build must refuse can be produced. Every field is one this
// build reads, so what refuses a record is the rule under test and never an
// unknown field.
type craftedIndex struct {
	FormatVersion  int                  `json:"formatVersion"`
	ConversationID string               `json:"conversationID"`
	ClientMsgID    string               `json:"clientMsgID"`
	SenderUserID   string               `json:"senderUserID"`
	SenderDeviceID string               `json:"senderDeviceID"`
	Objects        []craftedIndexObject `json:"objects"`
}

// writeIndexOf stores a hand-written index entry over the entry of the
// message it names.
func writeIndexOf(t *testing.T, rec craftedIndex) (*attachmentsecret.Store, *memStore) {
	t.Helper()
	store, storage := newStore(t)
	if err := store.IndexMessage(context.Background(), rec.ConversationID, rec.ClientMsgID,
		sampleBinding(), refs(sample().ObjectID)); err != nil {
		t.Fatalf("IndexMessage: %v", err)
	}
	raw, err := jsonMarshal(rec)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	storage.setRaw(storage.onlyKey(t), raw)
	return store, storage
}

func TestMessageObjectsRefusesAnIndexOfAnotherFormatVersion(t *testing.T) {
	for _, version := range []int{1, 3} {
		store, _ := writeIndexOf(t, craftedIndex{
			FormatVersion:  version,
			ConversationID: "si_user-a_user-b",
			ClientMsgID:    "client-msg-1",
			SenderUserID:   "user-a",
			SenderDeviceID: "device-a",
			Objects:        []craftedIndexObject{{ObjectID: sample().ObjectID, Index: 0}},
		})

		// A record of another version names objects and positions this
		// build cannot trust: reading it would report attachments this
		// device may hold no key for.
		if _, _, err := store.MessageObjects(context.Background(), "si_user-a_user-b", "client-msg-1"); !errors.Is(err, identity.ErrStorageCorrupted) {
			t.Fatalf("format %d: err = %v, want ErrStorageCorrupted", version, err)
		}
	}
}

func TestMessageObjectsRefusesAnIndexWithoutASender(t *testing.T) {
	for _, tc := range []struct {
		name   string
		user   string
		device string
	}{
		{"no user", "", "device-a"},
		{"no device", "user-a", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store, _ := writeIndexOf(t, craftedIndex{
				FormatVersion:  2,
				ConversationID: "si_user-a_user-b",
				ClientMsgID:    "client-msg-1",
				SenderUserID:   tc.user,
				SenderDeviceID: tc.device,
				Objects:        []craftedIndexObject{{ObjectID: sample().ObjectID, Index: 0}},
			})

			// A container is sealed under the sender and the device of the
			// message: a record that names neither names a binding no
			// container was sealed under.
			if _, _, err := store.MessageObjects(context.Background(), "si_user-a_user-b", "client-msg-1"); !errors.Is(err, identity.ErrStorageCorrupted) {
				t.Fatalf("err = %v, want ErrStorageCorrupted", err)
			}
		})
	}
}

func TestMessageObjectsRefusesAnIndexThatListsOneObjectTwice(t *testing.T) {
	store, _ := writeIndexOf(t, craftedIndex{
		FormatVersion:  2,
		ConversationID: "si_user-a_user-b",
		ClientMsgID:    "client-msg-1",
		SenderUserID:   "user-a",
		SenderDeviceID: "device-a",
		Objects: []craftedIndexObject{
			{ObjectID: sample().ObjectID, Index: 0},
			{ObjectID: sample().ObjectID, Index: 1},
		},
	})

	// One object holds one position: a record that lists it twice would
	// name two bindings for one container.
	if _, _, err := store.MessageObjects(context.Background(), "si_user-a_user-b", "client-msg-1"); !errors.Is(err, identity.ErrStorageCorrupted) {
		t.Fatalf("err = %v, want ErrStorageCorrupted", err)
	}
}

func TestMessageObjectsRefusesAnIndexThatListsTwoObjectsAtOnePosition(t *testing.T) {
	store, _ := writeIndexOf(t, craftedIndex{
		FormatVersion:  2,
		ConversationID: "si_user-a_user-b",
		ClientMsgID:    "client-msg-1",
		SenderUserID:   "user-a",
		SenderDeviceID: "device-a",
		Objects: []craftedIndexObject{
			{ObjectID: sample().ObjectID, Index: 0},
			{ObjectID: secondObjectID, Index: 0},
		},
	})

	// One position holds one object: a record that shares it would open one
	// of the two containers under the binding of the other.
	if _, _, err := store.MessageObjects(context.Background(), "si_user-a_user-b", "client-msg-1"); !errors.Is(err, identity.ErrStorageCorrupted) {
		t.Fatalf("err = %v, want ErrStorageCorrupted", err)
	}
}
