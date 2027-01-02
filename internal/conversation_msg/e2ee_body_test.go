// Copyright © 2023 OpenIM SDK. All rights reserved.
//
// Licensed under the GNU Affero General Public License, version 3.

package conversation_msg

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"github.com/openimsdk/openim-sdk-core/v3/pkg/e2eebody"
	"github.com/openimsdk/openim-sdk-core/v3/pkg/e2eesignal"
	pbattachment "github.com/openimsdk/protocol/attachment"
	pbe2ee "github.com/openimsdk/protocol/e2ee"
	"github.com/openimsdk/protocol/sdkws"
)

func bodyTestAttachment() e2eebody.Attachment {
	return e2eebody.Attachment{
		ObjectID:          "k3Jd9xQvT7mZpL2wR8nYcB4hF6sA1uE5gD0iWqXz",
		Role:              1,
		ContainerVersion:  1,
		ChunkSize:         65536,
		CiphertextLength:  1048864,
		Key:               bytes.Repeat([]byte{0x2a}, e2eebody.KeyLen),
		FileName:          "holiday photo.jpg",
		MIMEType:          "image/jpeg",
		PlaintextSHA256:   bytes.Repeat([]byte{0x11}, e2eebody.DigestLen),
		PlaintextLength:   1048576,
	}
}

func TestSealOutboundEmbedsTheRegisteredAttachmentSecrets(t *testing.T) {
	env := validEnvelope("user-a", "device-a", "si_user-a_user-b")
	engine := &fakeEngine{seal: func(e2eesignal.Message) (*pbe2ee.EncryptedEnvelope, error) { return env, nil }}
	c := newConversationWith(E2EEPolicy{Engine: engine, Required: true})
	ws := outboundMessage()

	attachment := bodyTestAttachment()
	if err := c.SetOutboundAttachmentSecrets(ws.ClientMsgID, []e2eebody.Attachment{attachment}); err != nil {
		t.Fatalf("SetOutboundAttachmentSecrets: %v", err)
	}
	if err := c.sealOutbound(context.Background(), ws, "si_user-a_user-b"); err != nil {
		t.Fatalf("sealOutbound: %v", err)
	}

	sealed := engine.lastSeal.Plaintext
	if bytes.Equal(sealed, []byte(`{"text":"hello"}`)) {
		t.Fatalf("the engine received the raw body, the secrets were not embedded")
	}
	content, attachments, versioned, err := e2eebody.Decode(sealed)
	if err != nil {
		t.Fatalf("the sealed body does not decode: %v", err)
	}
	if !versioned {
		t.Fatalf("the sealed body is not versioned")
	}
	if string(content) != `{"text":"hello"}` {
		t.Fatalf("content = %q, want the original body", content)
	}
	if len(attachments) != 1 || attachments[0].ObjectID != attachment.ObjectID {
		t.Fatalf("the sealed body carries %d attachments", len(attachments))
	}
	if !bytes.Equal(attachments[0].Key, attachment.Key) {
		t.Fatalf("the sealed body lost the attachment key")
	}
	if len(ws.Content) != 0 {
		t.Fatalf("the plaintext body survived sealing")
	}
}

func TestSealOutboundLeavesTheBodyAloneWithoutSecrets(t *testing.T) {
	env := validEnvelope("user-a", "device-a", "si_user-a_user-b")
	engine := &fakeEngine{seal: func(e2eesignal.Message) (*pbe2ee.EncryptedEnvelope, error) { return env, nil }}
	c := newConversationWith(E2EEPolicy{Engine: engine, Required: true})
	ws := outboundMessage()

	if err := c.sealOutbound(context.Background(), ws, "si_user-a_user-b"); err != nil {
		t.Fatalf("sealOutbound: %v", err)
	}
	if string(engine.lastSeal.Plaintext) != `{"text":"hello"}` {
		t.Fatalf("an unregistered message was rewritten: %q", engine.lastSeal.Plaintext)
	}
}

func TestSealOutboundKeepsTheSecretsWhenTheEncryptionFails(t *testing.T) {
	failing := &fakeEngine{seal: func(e2eesignal.Message) (*pbe2ee.EncryptedEnvelope, error) {
		return nil, e2eesignal.ErrDeviceNotReady
	}}
	c := newConversationWith(E2EEPolicy{Engine: failing, Required: true})
	ws := outboundMessage()
	if err := c.SetOutboundAttachmentSecrets(ws.ClientMsgID, []e2eebody.Attachment{bodyTestAttachment()}); err != nil {
		t.Fatalf("SetOutboundAttachmentSecrets: %v", err)
	}
	if err := c.sealOutbound(context.Background(), ws, "si_user-a_user-b"); err == nil {
		t.Fatalf("a failed encryption must refuse the send")
	}

	// The registration survives, so the caller may seal the same message again.
	env := validEnvelope("user-a", "device-a", "si_user-a_user-b")
	working := &fakeEngine{seal: func(e2eesignal.Message) (*pbe2ee.EncryptedEnvelope, error) { return env, nil }}
	c.SetE2EEPolicy(E2EEPolicy{Engine: working, Required: true})
	retry := outboundMessage()
	if err := c.sealOutbound(context.Background(), retry, "si_user-a_user-b"); err != nil {
		t.Fatalf("sealOutbound after a failure: %v", err)
	}
	_, attachments, versioned, err := e2eebody.Decode(working.lastSeal.Plaintext)
	if err != nil || !versioned || len(attachments) != 1 {
		t.Fatalf("the retry lost the secrets: versioned = %v, attachments = %d, err = %v",
			versioned, len(attachments), err)
	}
}

func TestSealOutboundConsumesTheSecretsOfASealedMessage(t *testing.T) {
	env := validEnvelope("user-a", "device-a", "si_user-a_user-b")
	engine := &fakeEngine{seal: func(e2eesignal.Message) (*pbe2ee.EncryptedEnvelope, error) { return env, nil }}
	c := newConversationWith(E2EEPolicy{Engine: engine, Required: true})

	first := outboundMessage()
	if err := c.SetOutboundAttachmentSecrets(first.ClientMsgID, []e2eebody.Attachment{bodyTestAttachment()}); err != nil {
		t.Fatalf("SetOutboundAttachmentSecrets: %v", err)
	}
	if err := c.sealOutbound(context.Background(), first, "si_user-a_user-b"); err != nil {
		t.Fatalf("sealOutbound: %v", err)
	}

	second := outboundMessage()
	if err := c.sealOutbound(context.Background(), second, "si_user-a_user-b"); err != nil {
		t.Fatalf("sealOutbound: %v", err)
	}
	if string(engine.lastSeal.Plaintext) != `{"text":"hello"}` {
		t.Fatalf("the secrets of a sealed message leaked into the next message")
	}
}

func TestRegisteredSecretsAreCopied(t *testing.T) {
	env := validEnvelope("user-a", "device-a", "si_user-a_user-b")
	engine := &fakeEngine{seal: func(e2eesignal.Message) (*pbe2ee.EncryptedEnvelope, error) { return env, nil }}
	c := newConversationWith(E2EEPolicy{Engine: engine, Required: true})
	ws := outboundMessage()

	attachment := bodyTestAttachment()
	if err := c.SetOutboundAttachmentSecrets(ws.ClientMsgID, []e2eebody.Attachment{attachment}); err != nil {
		t.Fatalf("SetOutboundAttachmentSecrets: %v", err)
	}
	attachment.Key[0] ^= 0xff
	attachment.ObjectID = "Zq7Xn2Lp9Rt4Wv6Yb1Cd3Ef5Gh8Ij0Kl"

	if err := c.sealOutbound(context.Background(), ws, "si_user-a_user-b"); err != nil {
		t.Fatalf("sealOutbound: %v", err)
	}
	_, attachments, _, err := e2eebody.Decode(engine.lastSeal.Plaintext)
	if err != nil {
		t.Fatalf("Decode: %v", err)
	}
	if attachments[0].ObjectID == attachment.ObjectID {
		t.Fatalf("the caller changed a registered object reference")
	}
	if attachments[0].Key[0] == attachment.Key[0] {
		t.Fatalf("the caller changed a registered key")
	}
}

func TestOpenInboundRestoresTheContentAndTheAttachmentSecrets(t *testing.T) {
	body, err := e2eebody.Encode([]byte(`{"text":"hello"}`), []e2eebody.Attachment{bodyTestAttachment()})
	if err != nil {
		t.Fatalf("Encode: %v", err)
	}
	engine := &fakeEngine{open: func(*pbe2ee.EncryptedEnvelope) (*e2eesignal.Opened, error) {
		return &e2eesignal.Opened{Plaintext: body}, nil
	}}
	c := newConversationWith(E2EEPolicy{Engine: engine, Required: true})
	v := inboundMessage()
	v.Attachments = []*pbattachment.AttachmentDescriptor{bodyTestDescriptor()}

	got := c.openInbound(context.Background(), "si_user-a_user-b", v)
	if got.Err != nil || got.Skip {
		t.Fatalf("the message was refused: %+v", got)
	}
	if !got.Decrypted {
		t.Fatalf("the message was not reported as decrypted")
	}
	if string(v.Content) != `{"text":"hello"}` {
		t.Fatalf("content = %q, want the original body", v.Content)
	}
	if len(got.Attachments) != 1 {
		t.Fatalf("the opened message carried %d attachments", len(got.Attachments))
	}
	if got.Attachments[0].ObjectID != bodyTestAttachment().ObjectID {
		t.Fatalf("the opened message lost the object reference")
	}
	if v.GetE2EeEnvelope() != nil {
		t.Fatalf("the envelope survived opening")
	}
}

func TestOpenInboundRefusesABodyVersionItCannotRead(t *testing.T) {
	body, err := e2eebody.Encode([]byte(`{"text":"hello"}`), []e2eebody.Attachment{bodyTestAttachment()})
	if err != nil {
		t.Fatalf("Encode: %v", err)
	}
	body[len(e2eebody.Magic)] = e2eebody.Version + 1
	engine := &fakeEngine{open: func(*pbe2ee.EncryptedEnvelope) (*e2eesignal.Opened, error) {
		return &e2eesignal.Opened{Plaintext: body}, nil
	}}
	c := newConversationWith(E2EEPolicy{Engine: engine, Required: true})
	v := inboundMessage()

	got := c.openInbound(context.Background(), "si_user-a_user-b", v)
	if !got.Skip || got.Err == nil {
		t.Fatalf("a body of an unknown version was delivered: %+v", got)
	}
	if !errors.Is(got.Err, ErrE2EERejected) {
		t.Fatalf("err = %v, want ErrE2EERejected", got.Err)
	}
	if len(v.Content) != 0 {
		t.Fatalf("a refused body reached the message: %q", v.Content)
	}
	if len(got.Attachments) != 0 {
		t.Fatalf("a refused body returned attachments")
	}
}

func TestOpenInboundStillDeliversALegacyBody(t *testing.T) {
	engine := &fakeEngine{open: func(*pbe2ee.EncryptedEnvelope) (*e2eesignal.Opened, error) {
		return &e2eesignal.Opened{Plaintext: []byte(`{"text":"hello"}`)}, nil
	}}
	c := newConversationWith(E2EEPolicy{Engine: engine, Required: true})
	v := inboundMessage()

	got := c.openInbound(context.Background(), "si_user-a_user-b", v)
	if got.Err != nil || got.Skip || !got.Decrypted {
		t.Fatalf("a legacy body was refused: %+v", got)
	}
	if string(v.Content) != `{"text":"hello"}` {
		t.Fatalf("content = %q, want the legacy body", v.Content)
	}
	if len(got.Attachments) != 0 {
		t.Fatalf("a legacy body carried attachments")
	}
}

func TestSetOutboundAttachmentSecretsRefusesAnEmptyRegistration(t *testing.T) {
	c := newConversationWith(E2EEPolicy{Required: true})
	if err := c.SetOutboundAttachmentSecrets("", []e2eebody.Attachment{bodyTestAttachment()}); !errors.Is(err, ErrE2EERejected) {
		t.Fatalf("err = %v, want ErrE2EERejected", err)
	}
	if err := c.SetOutboundAttachmentSecrets("client-msg-1", nil); !errors.Is(err, ErrE2EERejected) {
		t.Fatalf("err = %v, want ErrE2EERejected", err)
	}
}

var _ = sdkws.MsgData{}