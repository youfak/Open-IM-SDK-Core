// Copyright © 2023 OpenIM SDK. All rights reserved.
//
// Licensed under the GNU Affero General Public License, version 3.

package open_im_sdk

import (
	"bytes"
	"context"
	"errors"
	"testing"

	conv "github.com/openimsdk/openim-sdk-core/v3/internal/conversation_msg"
	"github.com/openimsdk/openim-sdk-core/v3/pkg/attachmentsecret"
	"github.com/openimsdk/openim-sdk-core/v3/pkg/e2eebody"
)

func attachmentSecretSample() e2eebody.Attachment {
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

func TestAttachmentSecretStoreAdapterKeepsTheSecret(t *testing.T) {
	ctx := context.Background()
	storage := newPendingChangeStorage()
	store, err := attachmentsecret.New(storage)
	if err != nil {
		t.Fatalf("attachmentsecret.New: %v", err)
	}
	adapter := newAttachmentSecretStore(store)
	want := attachmentSecretSample()

	if err := adapter.SaveAttachmentSecret(ctx, "si_user-a_user-b", "client-msg-1", want); err != nil {
		t.Fatalf("SaveAttachmentSecret: %v", err)
	}
	got, err := store.Load(ctx, "si_user-a_user-b", "client-msg-1", want.ObjectID)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if !bytes.Equal(got.Key, want.Key) {
		t.Fatalf("the kept secret lost the key")
	}
	if got.FileName != want.FileName {
		t.Fatalf("the kept secret lost the file name")
	}
}

func TestAttachmentSecretStoreAdapterRefusesWithoutAStore(t *testing.T) {
	ctx := context.Background()
	want := attachmentSecretSample()

	var nilAdapter *attachmentSecretStore
	if err := nilAdapter.SaveAttachmentSecret(ctx, "si_user-a_user-b", "client-msg-1", want); !errors.Is(err, conv.ErrNoAttachmentSecretStore) {
		t.Fatalf("err = %v, want ErrNoAttachmentSecretStore", err)
	}
	empty := &attachmentSecretStore{}
	if err := empty.SaveAttachmentSecret(ctx, "si_user-a_user-b", "client-msg-1", want); !errors.Is(err, conv.ErrNoAttachmentSecretStore) {
		t.Fatalf("err = %v, want ErrNoAttachmentSecretStore", err)
	}
}

func TestInstallAttachmentSecretStoreRefusesWithoutAConversationOrASession(t *testing.T) {
	var missing *UserContext
	if err := missing.installAttachmentSecretStore(nil); err == nil {
		t.Fatalf("a session without a conversation installed a store")
	}

	u := &UserContext{conversation: &conv.Conversation{}}
	if err := u.installAttachmentSecretStore(nil); !errors.Is(err, errNoDeviceSession) {
		t.Fatalf("err = %v, want errNoDeviceSession", err)
	}
}
