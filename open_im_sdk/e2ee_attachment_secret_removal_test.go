// Copyright © 2023 OpenIM SDK. All rights reserved.
//
// Licensed under the GNU Affero General Public License, version 3.

package open_im_sdk

import (
	"context"
	"errors"
	"testing"

	conv "github.com/openimsdk/openim-sdk-core/v3/internal/conversation_msg"
	"github.com/openimsdk/openim-sdk-core/v3/pkg/attachmentsecret"
	"github.com/openimsdk/openim-sdk-core/v3/pkg/identity"
)

// A message that is deleted must not leave the secrets of its attachments
// behind, so the adapter records the objects of a message and removes them
// with the message.

func TestAttachmentSecretStoreAdapterRemovesTheSecretsOfAMessage(t *testing.T) {
	ctx := context.Background()
	storage := newPendingChangeStorage()
	store, err := attachmentsecret.New(storage)
	if err != nil {
		t.Fatalf("attachmentsecret.New: %v", err)
	}
	adapter := newAttachmentSecretStore(store)
	want := attachmentSecretSample()

	if err := adapter.IndexMessageAttachmentSecrets(ctx, "si_user-a_user-b", "client-msg-1",
		conv.AttachmentBinding{SenderUserID: "user-a", SenderDeviceID: "device-a"},
		[]conv.AttachmentObjectRef{{ObjectID: want.ObjectID, Index: 0}}); err != nil {
		t.Fatalf("IndexMessageAttachmentSecrets: %v", err)
	}
	if err := adapter.SaveAttachmentSecret(ctx, "si_user-a_user-b", "client-msg-1", want); err != nil {
		t.Fatalf("SaveAttachmentSecret: %v", err)
	}

	if err := adapter.DeleteMessageAttachmentSecrets(ctx, "si_user-a_user-b", "client-msg-1"); err != nil {
		t.Fatalf("DeleteMessageAttachmentSecrets: %v", err)
	}
	if _, err := store.Load(ctx, "si_user-a_user-b", "client-msg-1", want.ObjectID); !errors.Is(err, identity.ErrNotFound) {
		t.Fatalf("err = %v, want ErrNotFound", err)
	}
	if err := adapter.DeleteMessageAttachmentSecrets(ctx, "si_user-a_user-b", "client-msg-1"); err != nil {
		t.Fatalf("a second removal must be a no-op: %v", err)
	}
}

func TestAttachmentSecretStoreAdapterRefusesTheRecordAndTheRemovalWithoutAStore(t *testing.T) {
	ctx := context.Background()

	var nilAdapter *attachmentSecretStore
	if err := nilAdapter.IndexMessageAttachmentSecrets(ctx, "si_user-a_user-b", "client-msg-1",
		conv.AttachmentBinding{SenderUserID: "user-a", SenderDeviceID: "device-a"},
		[]conv.AttachmentObjectRef{{ObjectID: "object-1"}}); !errors.Is(err, conv.ErrNoAttachmentSecretStore) {
		t.Fatalf("err = %v, want ErrNoAttachmentSecretStore", err)
	}
	if err := nilAdapter.DeleteMessageAttachmentSecrets(ctx, "si_user-a_user-b", "client-msg-1"); !errors.Is(err, conv.ErrNoAttachmentSecretStore) {
		t.Fatalf("err = %v, want ErrNoAttachmentSecretStore", err)
	}

	empty := &attachmentSecretStore{}
	if err := empty.IndexMessageAttachmentSecrets(ctx, "si_user-a_user-b", "client-msg-1",
		conv.AttachmentBinding{SenderUserID: "user-a", SenderDeviceID: "device-a"},
		[]conv.AttachmentObjectRef{{ObjectID: "object-1"}}); !errors.Is(err, conv.ErrNoAttachmentSecretStore) {
		t.Fatalf("err = %v, want ErrNoAttachmentSecretStore", err)
	}
	if err := empty.DeleteMessageAttachmentSecrets(ctx, "si_user-a_user-b", "client-msg-1"); !errors.Is(err, conv.ErrNoAttachmentSecretStore) {
		t.Fatalf("err = %v, want ErrNoAttachmentSecretStore", err)
	}
}
