// Copyright © 2023 OpenIM SDK. All rights reserved.
// Licensed under the GNU Affero General Public License, version 3.

//go:build e2ee_cgo

package deviceenroll

import (
	"context"
	"testing"

	"github.com/openimsdk/openim-sdk-core/v3/pkg/identity"
)

// A change of the members of a group that was not delivered must live in the
// same protected storage as the device identity, and it must survive a restart
// of the application: a later run has to be able to deliver it.
func TestSessionExposesAPendingGroupChangeStoreOnTheSameProtectedStorage(t *testing.T) {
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
	store := session.MLSPendingChangeStore()
	if store == nil {
		t.Fatal("a session must expose a pending group change store")
	}
	change := identity.MLSPendingChange{
		ConversationID: "g_group-1",
		GroupID:        "group-1",
		Messages: []identity.MLSPendingControlMessage{
			{ClientMsgID: "commit-1", Kind: identity.MLSPendingKindCommit, Message: []byte("commit-bytes")},
		},
	}
	if err := store.Save(ctx, "user-1", session.DeviceID(), change); err != nil {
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

	got, err := restarted.MLSPendingChangeStore().Load(ctx, "user-1", restarted.DeviceID())
	if err != nil {
		t.Fatalf("Load after restart: %v", err)
	}
	if len(got) != 1 || got[0].ConversationID != "g_group-1" {
		t.Fatalf("changes after restart = %+v", got)
	}
	if string(got[0].Messages[0].Message) != "commit-bytes" {
		t.Fatalf("control message after restart = %+v", got[0].Messages[0])
	}
}
