// Copyright © 2023 OpenIM SDK. All rights reserved.
// Licensed under the GNU Affero General Public License, version 3.

//go:build e2ee_cgo

package open_im_sdk

import (
	"context"
	"errors"
	"strings"
	"testing"

	conv "github.com/openimsdk/openim-sdk-core/v3/internal/conversation_msg"
	"github.com/openimsdk/openim-sdk-core/v3/pkg/deviceenroll"
	"github.com/openimsdk/openim-sdk-core/v3/pkg/identity"
)

// A change of the members of a group that this device performed and could not
// deliver survives a restart: a later run keeps the send of that group blocked
// and can still deliver the change.

// pendingFailingStorage refuses to read the record of the undelivered changes
// and stores everything else.
type pendingFailingStorage struct {
	*memoryDeviceStorage
}

func (p *pendingFailingStorage) Get(ctx context.Context, key string) ([]byte, error) {
	if strings.HasPrefix(key, "e2ee.mls.pending.v1.") {
		return nil, identity.ErrStorageFailure
	}
	return p.memoryDeviceStorage.Get(ctx, key)
}

// recordPendingChange records one change this device performed and could not
// deliver.
func recordPendingChange(t *testing.T, session *deviceenroll.Session) {
	t.Helper()
	err := session.MLSPendingChangeStore().Save(context.Background(), "user-1", session.DeviceID(), identity.MLSPendingChange{
		ConversationID: pendingConversation,
		GroupID:        "group-1",
		Messages: []identity.MLSPendingControlMessage{
			{ClientMsgID: "commit-1", Kind: identity.MLSPendingKindCommit, Message: []byte("commit-bytes")},
		},
	})
	if err != nil {
		t.Fatalf("recording the change: %v", err)
	}
}

// A group whose change was not delivered stays blocked in this run and in
// every later run over the same protected storage.
func TestEnableMLSE2EEBlocksEveryGroupWhoseChangeWasNotDelivered(t *testing.T) {
	storage := newMemoryDeviceStorage()
	server := &stubKeyPackageServer{}
	ctx := context.Background()

	first := openPolicySession(t, storage, server)
	recordPendingChange(t, first)
	u1 := policyContextFor(first)
	if err := u1.EnableMLSE2EE(e2eeContext()); err != nil {
		t.Fatalf("first EnableMLSE2EE: %v", err)
	}
	if u1.mlsEngineOrNil() == nil {
		t.Fatal("the group engine must be installed")
	}
	if !u1.conversation.GroupSendBlocked(pendingConversation) {
		t.Fatal("a group whose change was not delivered must be blocked")
	}

	// The application shuts down.
	u1.closeMLSEngine(ctx)
	if err := first.Close(); err != nil {
		t.Fatalf("first session Close: %v", err)
	}

	// A later run logs in again over the same protected storage.
	second := openPolicySession(t, storage, server)
	defer func() { _ = second.Close() }()
	u2 := policyContextFor(second)
	defer u2.closeMLSEngine(ctx)
	if err := u2.EnableMLSE2EE(e2eeContext()); err != nil {
		t.Fatalf("second EnableMLSE2EE: %v", err)
	}
	if !u2.conversation.GroupSendBlocked(pendingConversation) {
		t.Fatal("a group whose change was not delivered must stay blocked after a restart")
	}
}

// A record that cannot be read is never read as "nothing is undelivered": the
// session keeps no group engine and refuses to send.
func TestEnableMLSE2EERefusesWhenThePendingChangeRecordCannotBeRead(t *testing.T) {
	storage := &pendingFailingStorage{memoryDeviceStorage: newMemoryDeviceStorage()}
	server := &stubKeyPackageServer{}
	session := openPolicySession(t, storage, server)
	defer func() { _ = session.Close() }()

	u := policyContextFor(session)
	err := u.EnableMLSE2EE(e2eeContext())
	if err == nil {
		t.Fatal("a record that cannot be read must be reported")
	}
	if u.mlsEngineOrNil() != nil {
		t.Fatal("no group engine may be held when the record cannot be read")
	}
	if u.conversation.E2EEPolicy().MLSEngine != nil {
		t.Fatal("no group engine may serve the message path when the record cannot be read")
	}
	if !u.conversation.E2EEPolicy().Required {
		t.Fatal("the message path must keep refusing plaintext")
	}
	if status := u.E2EEStatus(); status.State != E2EEStateRecovery {
		t.Fatalf("state = %q, want %q", status.State, E2EEStateRecovery)
	}
}

// A change that cannot be delivered stays recorded and its group stays
// blocked.
func TestRedeliverPendingMLSGroupChangeKeepsTheRecordWhenDeliveryFails(t *testing.T) {
	ctx := context.Background()
	storage := newMemoryDeviceStorage()
	server := &stubKeyPackageServer{}
	session := openPolicySession(t, storage, server)
	defer func() { _ = session.Close() }()
	recordPendingChange(t, session)

	u := policyContextFor(session)
	u.conversation.SetLoginUserID("user-1")
	if err := u.EnableMLSE2EE(e2eeContext()); err != nil {
		t.Fatalf("EnableMLSE2EE: %v", err)
	}
	defer u.closeMLSEngine(ctx)

	err := u.RedeliverPendingMLSGroupChange(e2eeContext(), pendingConversation)
	if !errors.Is(err, conv.ErrGroupChangeNotDelivered) {
		t.Fatalf("err = %v, want conv.ErrGroupChangeNotDelivered", err)
	}
	if !u.conversation.GroupSendBlocked(pendingConversation) {
		t.Fatal("a group whose change was not delivered must stay blocked")
	}
	if _, err := session.MLSPendingChangeStore().Load(ctx, "user-1", session.DeviceID()); err != nil {
		t.Fatalf("the record must stay: %v", err)
	}
}

// A conversation without a recorded change is refused and blocks nothing.
func TestRedeliverPendingMLSGroupChangeRefusesAnUnknownConversation(t *testing.T) {
	session := openPolicySession(t, newMemoryDeviceStorage(), &stubKeyPackageServer{})
	defer func() { _ = session.Close() }()

	u := policyContextFor(session)
	u.conversation.SetLoginUserID("user-1")
	if err := u.EnableMLSE2EE(e2eeContext()); err != nil {
		t.Fatalf("EnableMLSE2EE: %v", err)
	}
	defer u.closeMLSEngine(context.Background())

	err := u.RedeliverPendingMLSGroupChange(e2eeContext(), pendingConversation)
	if !errors.Is(err, conv.ErrNoPendingGroupChange) {
		t.Fatalf("err = %v, want conv.ErrNoPendingGroupChange", err)
	}
	if u.conversation.GroupSendBlocked(pendingConversation) {
		t.Fatal("a conversation without a recorded change must not be blocked")
	}
}

// The listed groups carry no control message: an application learns which
// groups it must not send to, and nothing about the group secrets.
func TestPendingMLSGroupChangesListsTheRecordedGroups(t *testing.T) {
	session := openPolicySession(t, newMemoryDeviceStorage(), &stubKeyPackageServer{})
	defer func() { _ = session.Close() }()
	recordPendingChange(t, session)

	u := policyContextFor(session)
	if err := u.EnableMLSE2EE(e2eeContext()); err != nil {
		t.Fatalf("EnableMLSE2EE: %v", err)
	}
	defer u.closeMLSEngine(context.Background())

	changes, err := u.PendingMLSGroupChanges(e2eeContext())
	if err != nil {
		t.Fatalf("PendingMLSGroupChanges: %v", err)
	}
	if len(changes) != 1 {
		t.Fatalf("changes = %+v, want exactly the recorded group", changes)
	}
	if changes[0].ConversationID != pendingConversation || changes[0].GroupID != "group-1" || changes[0].Messages != 1 {
		t.Fatalf("change = %+v", changes[0])
	}
}