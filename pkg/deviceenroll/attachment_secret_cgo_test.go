// Copyright © 2023 OpenIM SDK. All rights reserved.
//
// Licensed under the GNU Affero General Public License, version 3.

//go:build e2ee_cgo

package deviceenroll

import (
	"bytes"
	"context"
	"testing"

	"github.com/openimsdk/openim-sdk-core/v3/pkg/e2eebody"
)

// The secret of an encrypted attachment must live in the same protected
// storage as the device identity, and it must survive a restart of the
// application: a later run has to be able to open the attachment again.
func TestSessionExposesAnAttachmentSecretStoreOnTheSameProtectedStorage(t *testing.T) {
	storage := newMemoryStorage()
	ctx := context.Background()

	session, err := Open(ctx, Config{
		AccountID: "user-1",
		TenantID:  "tenant-1",
		Storage:   storage,
	})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	store := session.AttachmentSecretStore()
	if store == nil {
		t.Fatal("a session must expose an attachment secret store")
	}
	secret := e2eebody.Attachment{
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
	if err := store.Save(ctx, "si_user-a_user-b", "client-msg-1", secret); err != nil {
		t.Fatalf("Save: %v", err)
	}
	if err := session.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	// The application restarts over the same protected storage.
	restarted, err := Open(ctx, Config{
		AccountID: "user-1",
		TenantID:  "tenant-1",
		Storage:   storage,
	})
	if err != nil {
		t.Fatalf("Open after restart: %v", err)
	}
	defer func() { _ = restarted.Close() }()

	got, err := restarted.AttachmentSecretStore().Load(ctx, "si_user-a_user-b", "client-msg-1", secret.ObjectID)
	if err != nil {
		t.Fatalf("Load after restart: %v", err)
	}
	if !bytes.Equal(got.Key, secret.Key) {
		t.Fatalf("the key did not survive a restart")
	}
	if got.FileName != secret.FileName {
		t.Fatalf("the file name did not survive a restart")
	}
}
