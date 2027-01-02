// Copyright © 2023 OpenIM SDK. All rights reserved.
//
// Licensed under the GNU Affero General Public License, version 3.

package conversation_msg

import (
	"bytes"
	"context"
	"errors"
	"sync"
	"testing"

	"github.com/openimsdk/openim-sdk-core/v3/pkg/e2eebody"
	"github.com/openimsdk/openim-sdk-core/v3/pkg/e2eesignal"
	pbattachment "github.com/openimsdk/protocol/attachment"
	pbe2ee "github.com/openimsdk/protocol/e2ee"
)

// A message that carries an attachment carries the only material this device
// can open that attachment with inside its encrypted body. That material is
// kept in the protected storage of this device before the message is delivered
// and before the sender lets it leave.

type savedAttachmentSecret struct {
	conversationID string
	clientMsgID    string
	attachment     e2eebody.Attachment
}

// indexedMessage is one message whose objects were recorded.
type indexedMessage struct {
	conversationID string
	clientMsgID    string
	binding        AttachmentBinding
	objects        []AttachmentObjectRef
}

// removedMessage is one message whose secrets were removed.
type removedMessage struct {
	conversationID string
	clientMsgID    string
}

// memoryAttachmentSecretStore keeps the secrets in memory.
type memoryAttachmentSecretStore struct {
	mu         sync.Mutex
	saved      []savedAttachmentSecret
	indexed    []indexedMessage
	removed    []removedMessage
	fail       error
	failIndex  error
	failRemove error
}

func newMemoryAttachmentSecretStore() *memoryAttachmentSecretStore {
	return &memoryAttachmentSecretStore{}
}

func (m *memoryAttachmentSecretStore) SaveAttachmentSecret(_ context.Context, conversationID, clientMsgID string, a e2eebody.Attachment) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.fail != nil {
		return m.fail
	}
	m.saved = append(m.saved, savedAttachmentSecret{conversationID: conversationID, clientMsgID: clientMsgID, attachment: a})
	return nil
}

func (m *memoryAttachmentSecretStore) IndexMessageAttachmentSecrets(_ context.Context, conversationID, clientMsgID string,
	binding AttachmentBinding, objects []AttachmentObjectRef) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.failIndex != nil {
		return m.failIndex
	}
	m.indexed = append(m.indexed, indexedMessage{
		conversationID: conversationID,
		clientMsgID:    clientMsgID,
		binding:        binding,
		objects:        append([]AttachmentObjectRef(nil), objects...),
	})
	return nil
}

func (m *memoryAttachmentSecretStore) DeleteMessageAttachmentSecrets(_ context.Context, conversationID, clientMsgID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.failRemove != nil {
		return m.failRemove
	}
	m.removed = append(m.removed, removedMessage{conversationID: conversationID, clientMsgID: clientMsgID})
	return nil
}

func (m *memoryAttachmentSecretStore) allIndexed() []indexedMessage {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]indexedMessage(nil), m.indexed...)
}

func (m *memoryAttachmentSecretStore) allRemoved() []removedMessage {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]removedMessage(nil), m.removed...)
}

func (m *memoryAttachmentSecretStore) all() []savedAttachmentSecret {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]savedAttachmentSecret(nil), m.saved...)
}

func sealingEngine() *fakeEngine {
	env := validEnvelope("user-a", "device-a", "si_user-a_user-b")
	return &fakeEngine{seal: func(e2eesignal.Message) (*pbe2ee.EncryptedEnvelope, error) { return env, nil }}
}

func openingEngine(t *testing.T) *fakeEngine {
	t.Helper()
	body, err := e2eebody.Encode([]byte(`{"text":"hello"}`), []e2eebody.Attachment{bodyTestAttachment()})
	if err != nil {
		t.Fatalf("Encode: %v", err)
	}
	return &fakeEngine{open: func(*pbe2ee.EncryptedEnvelope) (*e2eesignal.Opened, error) {
		return &e2eesignal.Opened{Plaintext: body}, nil
	}}
}

func TestSealOutboundKeepsTheAttachmentSecretsOfTheMessage(t *testing.T) {
	engine := sealingEngine()
	c := newConversationWith(E2EEPolicy{Engine: engine, Required: true})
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
	saved := store.all()
	if len(saved) != 1 {
		t.Fatalf("the store kept %d secrets, want 1", len(saved))
	}
	if saved[0].conversationID != "si_user-a_user-b" || saved[0].clientMsgID != ws.ClientMsgID {
		t.Fatalf("the secret was kept under the wrong message: %+v", saved[0])
	}
	if !bytes.Equal(saved[0].attachment.Key, attachment.Key) {
		t.Fatalf("the kept secret lost the key")
	}
}

func TestSealOutboundRefusesWhenNoStoreKeepsTheSecrets(t *testing.T) {
	c := newConversationWithoutSecretStore(E2EEPolicy{Engine: sealingEngine(), Required: true})
	ws := outboundMessage()
	if err := c.SetOutboundAttachmentSecrets(ws.ClientMsgID, []e2eebody.Attachment{bodyTestAttachment()}); err != nil {
		t.Fatalf("SetOutboundAttachmentSecrets: %v", err)
	}

	err := c.sealOutbound(context.Background(), ws, "si_user-a_user-b")
	if !errors.Is(err, ErrNoAttachmentSecretStore) {
		t.Fatalf("err = %v, want ErrNoAttachmentSecretStore", err)
	}
	if ws.GetE2EeEnvelope() != nil {
		t.Fatalf("an envelope was bound to a message that must not be sent")
	}
	if _, ok := c.outboundAttachments.peek(ws.ClientMsgID); !ok {
		t.Fatalf("a refused send dropped the registration")
	}
}

func TestSealOutboundRefusesWhenTheSecretCannotBeKept(t *testing.T) {
	c := newConversationWith(E2EEPolicy{Engine: sealingEngine(), Required: true})
	store := newMemoryAttachmentSecretStore()
	store.fail = errors.New("the protected storage is unavailable")
	c.SetAttachmentSecretStore(store)
	ws := outboundMessage()
	if err := c.SetOutboundAttachmentSecrets(ws.ClientMsgID, []e2eebody.Attachment{bodyTestAttachment()}); err != nil {
		t.Fatalf("SetOutboundAttachmentSecrets: %v", err)
	}

	if err := c.sealOutbound(context.Background(), ws, "si_user-a_user-b"); err == nil {
		t.Fatalf("a secret that could not be kept was sent")
	}
	if ws.GetE2EeEnvelope() != nil {
		t.Fatalf("an envelope was bound to a message that must not be sent")
	}
	if _, ok := c.outboundAttachments.peek(ws.ClientMsgID); !ok {
		t.Fatalf("a refused send dropped the registration")
	}
}

func TestSealOutboundNeedsNoStoreWithoutAttachments(t *testing.T) {
	c := newConversationWithoutSecretStore(E2EEPolicy{Engine: sealingEngine(), Required: true})
	ws := outboundMessage()

	if err := c.sealOutbound(context.Background(), ws, "si_user-a_user-b"); err != nil {
		t.Fatalf("sealOutbound: %v", err)
	}
	if ws.GetE2EeEnvelope() == nil {
		t.Fatalf("a message without attachments was not sealed")
	}
}

func TestOpenInboundKeepsTheAttachmentSecretsOfTheMessage(t *testing.T) {
	c := newConversationWith(E2EEPolicy{Engine: openingEngine(t), Required: true})
	store := newMemoryAttachmentSecretStore()
	c.SetAttachmentSecretStore(store)
	v := inboundMessage()
	v.Attachments = []*pbattachment.AttachmentDescriptor{bodyTestDescriptor()}

	got := c.openInbound(context.Background(), "si_user-a_user-b", v)
	if got.Err != nil || got.Skip {
		t.Fatalf("the message was refused: %+v", got)
	}
	saved := store.all()
	if len(saved) != 1 {
		t.Fatalf("the store kept %d secrets, want 1", len(saved))
	}
	if saved[0].conversationID != "si_user-a_user-b" || saved[0].clientMsgID != v.ClientMsgID {
		t.Fatalf("the secret was kept under the wrong message: %+v", saved[0])
	}
	if !bytes.Equal(saved[0].attachment.Key, bodyTestAttachment().Key) {
		t.Fatalf("the kept secret lost the key")
	}
	if string(v.Content) != `{"text":"hello"}` {
		t.Fatalf("content = %q, want the original body", v.Content)
	}
}

func TestOpenInboundRefusesWhenNoStoreKeepsTheSecrets(t *testing.T) {
	c := newConversationWithoutSecretStore(E2EEPolicy{Engine: openingEngine(t), Required: true})
	v := inboundMessage()
	v.Attachments = []*pbattachment.AttachmentDescriptor{bodyTestDescriptor()}

	got := c.openInbound(context.Background(), "si_user-a_user-b", v)
	if !got.Skip || got.Err == nil {
		t.Fatalf("a message whose secrets cannot be kept was delivered: %+v", got)
	}
	if !errors.Is(got.Err, ErrNoAttachmentSecretStore) {
		t.Fatalf("err = %v, want ErrNoAttachmentSecretStore", got.Err)
	}
	if len(v.Content) != 0 {
		t.Fatalf("a refused message reached the wire message: %q", v.Content)
	}
	if len(got.Attachments) != 0 {
		t.Fatalf("a refused message returned attachments")
	}
}

func TestOpenInboundRefusesWhenTheSecretCannotBeKept(t *testing.T) {
	c := newConversationWith(E2EEPolicy{Engine: openingEngine(t), Required: true})
	store := newMemoryAttachmentSecretStore()
	store.fail = errors.New("the protected storage is unavailable")
	c.SetAttachmentSecretStore(store)
	v := inboundMessage()

	got := c.openInbound(context.Background(), "si_user-a_user-b", v)
	if !got.Skip || got.Err == nil {
		t.Fatalf("a message whose secrets cannot be kept was delivered: %+v", got)
	}
	if len(v.Content) != 0 {
		t.Fatalf("a refused message reached the wire message: %q", v.Content)
	}
}

func TestOpenInboundNeedsNoStoreWithoutAttachments(t *testing.T) {
	engine := &fakeEngine{open: func(*pbe2ee.EncryptedEnvelope) (*e2eesignal.Opened, error) {
		return &e2eesignal.Opened{Plaintext: []byte(`{"text":"hello"}`)}, nil
	}}
	c := newConversationWithoutSecretStore(E2EEPolicy{Engine: engine, Required: true})
	v := inboundMessage()

	got := c.openInbound(context.Background(), "si_user-a_user-b", v)
	if got.Err != nil || got.Skip || !got.Decrypted {
		t.Fatalf("a message without attachments was refused: %+v", got)
	}
	if string(v.Content) != `{"text":"hello"}` {
		t.Fatalf("content = %q, want the legacy body", v.Content)
	}
}
