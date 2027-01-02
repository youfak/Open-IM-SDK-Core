// Copyright © 2023 OpenIM SDK. All rights reserved.
//
// Licensed under the GNU Affero General Public License, version 3.

package conversation_msg

import (
	"context"
	"errors"
	"testing"

	"github.com/openimsdk/openim-sdk-core/v3/open_im_sdk_callback"
	"github.com/openimsdk/openim-sdk-core/v3/pkg/db/db_interface"
	"github.com/openimsdk/openim-sdk-core/v3/pkg/db/model_struct"
	"github.com/openimsdk/openim-sdk-core/v3/pkg/e2eebody"
	"github.com/openimsdk/openim-sdk-core/v3/pkg/e2eesignal"
	pbattachment "github.com/openimsdk/protocol/attachment"
	pbe2ee "github.com/openimsdk/protocol/e2ee"
)

// The secrets of the attachments of a message are the only material this
// device can open those attachments with. A message that is deleted must not
// leave them behind, so the store records the objects of every message it
// keeps a secret for, and the deletion of a message removes them.

func TestSealOutboundIndexesTheObjectsOfTheMessage(t *testing.T) {
	c := newConversationWith(E2EEPolicy{Engine: sealingEngine(), Required: true})
	store := newMemoryAttachmentSecretStore()
	c.SetAttachmentSecretStore(store)
	ws := outboundMessage()
	attachment := bodyTestAttachment()
	if err := c.SetOutboundAttachmentSecrets(ws.ClientMsgID, []e2eebody.Attachment{attachment}); err != nil {
		t.Fatalf("SetOutboundAttachmentSecrets: %v", err)
	}

	if err := c.sealOutbound(context.Background(), ws, "si_user-a_user-b"); err != nil {
		t.Fatalf("sealOutbound: %v", err)
	}
	indexed := store.allIndexed()
	if len(indexed) != 1 {
		t.Fatalf("the store recorded the objects of %d messages, want 1", len(indexed))
	}
	if indexed[0].conversationID != "si_user-a_user-b" || indexed[0].clientMsgID != ws.ClientMsgID {
		t.Fatalf("the objects were recorded under the wrong message: %+v", indexed[0])
	}
	if len(indexed[0].objects) != 1 ||
		indexed[0].objects[0].ObjectID != attachment.ObjectID ||
		indexed[0].objects[0].Index != 0 {
		t.Fatalf("the recorded objects are wrong: %+v", indexed[0].objects)
	}
	// The container is bound to the device that sealed it, so the record must
	// name that device and not merely the object.
	if indexed[0].binding.SenderUserID != "user-a" || indexed[0].binding.SenderDeviceID != "device-a" {
		t.Fatalf("the recorded binding is wrong: %+v", indexed[0].binding)
	}
}

func TestSealOutboundRefusesWhenTheObjectsCannotBeRecorded(t *testing.T) {
	c := newConversationWith(E2EEPolicy{Engine: sealingEngine(), Required: true})
	store := newMemoryAttachmentSecretStore()
	store.failIndex = errors.New("the protected storage is unavailable")
	c.SetAttachmentSecretStore(store)
	ws := outboundMessage()
	if err := c.SetOutboundAttachmentSecrets(ws.ClientMsgID, []e2eebody.Attachment{bodyTestAttachment()}); err != nil {
		t.Fatalf("SetOutboundAttachmentSecrets: %v", err)
	}

	if err := c.sealOutbound(context.Background(), ws, "si_user-a_user-b"); err == nil {
		t.Fatalf("a message whose objects could not be recorded was sent")
	}
	if ws.GetE2EeEnvelope() != nil {
		t.Fatalf("an envelope was bound to a message that must not be sent")
	}
	if len(store.all()) != 0 {
		t.Fatalf("a secret was kept for a message that must not be sent")
	}
}

func TestOpenInboundIndexesTheObjectsOfTheMessage(t *testing.T) {
	c := newConversationWith(E2EEPolicy{Engine: openingEngine(t), Required: true})
	store := newMemoryAttachmentSecretStore()
	c.SetAttachmentSecretStore(store)
	v := inboundMessage()
	v.Attachments = []*pbattachment.AttachmentDescriptor{bodyTestDescriptor()}

	got := c.openInbound(context.Background(), "si_user-a_user-b", v)
	if got.Err != nil || got.Skip {
		t.Fatalf("the message was refused: %+v", got)
	}
	indexed := store.allIndexed()
	if len(indexed) != 1 {
		t.Fatalf("the store recorded the objects of %d messages, want 1", len(indexed))
	}
	if indexed[0].conversationID != "si_user-a_user-b" || indexed[0].clientMsgID != v.ClientMsgID {
		t.Fatalf("the objects were recorded under the wrong message: %+v", indexed[0])
	}
	if len(indexed[0].objects) != 1 ||
		indexed[0].objects[0].ObjectID != bodyTestAttachment().ObjectID ||
		indexed[0].objects[0].Index != 0 {
		t.Fatalf("the recorded objects are wrong: %+v", indexed[0].objects)
	}
	// A receiver opens the container with the sender device the envelope
	// authenticated, so the record must carry it.
	if indexed[0].binding.SenderUserID != "user-b" || indexed[0].binding.SenderDeviceID != "device-b" {
		t.Fatalf("the recorded binding is wrong: %+v", indexed[0].binding)
	}
}

// A container is bound to the device that sealed it. A message whose envelope
// names no device would be kept as an object this device could never open
// again, so it is refused instead of being delivered.
func TestOpenInboundRefusesAnAttachmentWithoutASenderDevice(t *testing.T) {
	c := newConversationWith(E2EEPolicy{Engine: openingEngine(t), Required: true})
	store := newMemoryAttachmentSecretStore()
	c.SetAttachmentSecretStore(store)
	v := inboundMessage()
	v.Attachments = []*pbattachment.AttachmentDescriptor{bodyTestDescriptor()}
	v.E2EeEnvelope.SenderDeviceID = ""

	got := c.openInbound(context.Background(), "si_user-a_user-b", v)
	if !got.Skip || got.Err == nil {
		t.Fatalf("a message whose attachments carry no sender device was delivered: %+v", got)
	}
	if !errors.Is(got.Err, ErrE2EERejected) {
		t.Fatalf("err = %v, want ErrE2EERejected", got.Err)
	}
	if len(store.all()) != 0 || len(store.allIndexed()) != 0 {
		t.Fatalf("a secret was kept for a message that must not be delivered")
	}
}

func TestSealOutboundRefusesAnAttachmentWithoutASenderDevice(t *testing.T) {
	env := validEnvelope("user-a", "device-a", "si_user-a_user-b")
	env.SenderDeviceID = ""
	engine := &fakeEngine{seal: func(e2eesignal.Message) (*pbe2ee.EncryptedEnvelope, error) { return env, nil }}
	c := newConversationWith(E2EEPolicy{Engine: engine, Required: true})
	ws := outboundMessage()
	if err := c.SetOutboundAttachmentSecrets(ws.ClientMsgID, []e2eebody.Attachment{bodyTestAttachment()}); err != nil {
		t.Fatalf("SetOutboundAttachmentSecrets: %v", err)
	}

	if err := c.sealOutbound(context.Background(), ws, "si_user-a_user-b"); err == nil {
		t.Fatalf("a message whose attachments carry no sender device was sent")
	}
	if ws.GetE2EeEnvelope() != nil {
		t.Fatalf("an envelope was bound to a message that must not be sent")
	}
}

func TestRemoveAttachmentSecretsAsksTheStoreToRemoveTheMessage(t *testing.T) {
	c := newConversationWith(E2EEPolicy{})
	store := newMemoryAttachmentSecretStore()
	c.SetAttachmentSecretStore(store)

	if err := c.removeAttachmentSecrets(context.Background(), "si_user-a_user-b", "client-msg-1"); err != nil {
		t.Fatalf("removeAttachmentSecrets: %v", err)
	}
	removed := store.allRemoved()
	if len(removed) != 1 {
		t.Fatalf("the store removed the secrets of %d messages, want 1", len(removed))
	}
	if removed[0].conversationID != "si_user-a_user-b" || removed[0].clientMsgID != "client-msg-1" {
		t.Fatalf("the secrets of the wrong message were removed: %+v", removed[0])
	}
}

func TestRemoveAttachmentSecretsReportsAFailureOfTheStore(t *testing.T) {
	c := newConversationWith(E2EEPolicy{})
	store := newMemoryAttachmentSecretStore()
	store.failRemove = errors.New("the protected storage is unavailable")
	c.SetAttachmentSecretStore(store)

	if err := c.removeAttachmentSecrets(context.Background(), "si_user-a_user-b", "client-msg-1"); err == nil {
		t.Fatalf("a removal that did not happen was reported as done")
	}
}

func TestRemoveAttachmentSecretsNeedsNoStore(t *testing.T) {
	c := newConversationWithoutSecretStore(E2EEPolicy{})

	if err := c.removeAttachmentSecrets(context.Background(), "si_user-a_user-b", "client-msg-1"); err != nil {
		t.Fatalf("a session that keeps no secret needs no removal: %v", err)
	}
}

// stubAdvancedMsgListener records the deletions it is told about.
type stubAdvancedMsgListener struct {
	open_im_sdk_callback.OnAdvancedMsgListener
	deleted []string
}

func (s *stubAdvancedMsgListener) OnMsgDeleted(message string) {
	s.deleted = append(s.deleted, message)
}

// stubLocalDeleteDB serves the one message the local deletion reads.
type stubLocalDeleteDB struct {
	db_interface.DataBase
	message *model_struct.LocalChatLog
	updates int
}

func (s *stubLocalDeleteDB) GetMessage(_ context.Context, _, _ string) (*model_struct.LocalChatLog, error) {
	return s.message, nil
}

func (s *stubLocalDeleteDB) UpdateColumnsMessage(_ context.Context, _, _ string, _ map[string]interface{}) error {
	s.updates++
	return nil
}

func (s *stubLocalDeleteDB) GetConversation(_ context.Context, conversationID string) (*model_struct.LocalConversation, error) {
	return &model_struct.LocalConversation{ConversationID: conversationID, LatestMsg: "{}"}, nil
}

func newLocalDeleteConversation(store *memoryAttachmentSecretStore) (*Conversation, *stubLocalDeleteDB, *stubAdvancedMsgListener) {
	db := &stubLocalDeleteDB{message: &model_struct.LocalChatLog{
		ClientMsgID: "client-msg-1",
		SendID:      "user-a",
		IsRead:      true,
	}}
	listener := &stubAdvancedMsgListener{}
	c := &Conversation{}
	c.SetDataBase(db)
	c.SetLoginUserID("user-a")
	c.SetAttachmentSecretStore(store)
	c.SetMsgListener(func() open_im_sdk_callback.OnAdvancedMsgListener { return listener })
	return c, db, listener
}

func TestDeleteMessageFromLocalRemovesTheSecretsOfTheMessage(t *testing.T) {
	store := newMemoryAttachmentSecretStore()
	c, db, listener := newLocalDeleteConversation(store)

	if err := c.deleteMessageFromLocal(context.Background(), "si_user-a_user-b", "client-msg-1"); err != nil {
		t.Fatalf("deleteMessageFromLocal: %v", err)
	}
	removed := store.allRemoved()
	if len(removed) != 1 {
		t.Fatalf("the secrets of the deleted message were not removed")
	}
	if removed[0].conversationID != "si_user-a_user-b" || removed[0].clientMsgID != "client-msg-1" {
		t.Fatalf("the secrets of the wrong message were removed: %+v", removed[0])
	}
	if db.updates != 1 {
		t.Fatalf("the message was updated %d times, want 1", db.updates)
	}
	if len(listener.deleted) != 1 {
		t.Fatalf("the deletion was announced %d times, want 1", len(listener.deleted))
	}
}

func TestDeleteMessageFromLocalKeepsTheMessageWhenTheSecretsCannotBeRemoved(t *testing.T) {
	store := newMemoryAttachmentSecretStore()
	store.failRemove = errors.New("the protected storage is unavailable")
	c, db, listener := newLocalDeleteConversation(store)

	if err := c.deleteMessageFromLocal(context.Background(), "si_user-a_user-b", "client-msg-1"); err == nil {
		t.Fatalf("a message was deleted while the secrets of its attachments stayed behind")
	}
	if db.updates != 0 {
		t.Fatalf("the message was updated although its secrets were not removed")
	}
	if len(listener.deleted) != 0 {
		t.Fatalf("the deletion was announced although it did not happen")
	}
}
