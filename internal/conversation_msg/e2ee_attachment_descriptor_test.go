// Copyright © 2023 OpenIM SDK. All rights reserved.
//
// Licensed under the GNU Affero General Public License, version 3.

package conversation_msg

import (
	"context"
	"errors"
	"math"
	"testing"

	"github.com/openimsdk/openim-sdk-core/v3/pkg/e2eebody"
	"github.com/openimsdk/openim-sdk-core/v3/pkg/e2eemls"
	"github.com/openimsdk/openim-sdk-core/v3/pkg/e2eesignal"
	pbattachment "github.com/openimsdk/protocol/attachment"
	pbe2ee "github.com/openimsdk/protocol/e2ee"
)

// bodyTestDescriptor returns the server-visible reference of the description
// bodyTestAttachment returns.
//
// It is built field by field instead of by calling the function under test,
// so an agreement test cannot pass because both sides share one mistake.
func bodyTestDescriptor() *pbattachment.AttachmentDescriptor {
	a := bodyTestAttachment()
	return &pbattachment.AttachmentDescriptor{
		ObjectID:         a.ObjectID,
		ContainerVersion: pbattachment.AttachmentContainerVersion(a.ContainerVersion),
		CiphertextLength: int64(a.CiphertextLength),
		ChunkSize:        a.ChunkSize,
		Role:             pbattachment.AttachmentRole(a.Role),
	}
}

func TestSealOutboundWritesTheServerVisibleReferenceOfEveryAttachment(t *testing.T) {
	env := validEnvelope("user-a", "device-a", "si_user-a_user-b")
	engine := &fakeEngine{seal: func(e2eesignal.Message) (*pbe2ee.EncryptedEnvelope, error) { return env, nil }}
	c := newConversationWith(E2EEPolicy{Engine: engine, Required: true})
	ws := outboundMessage()
	if err := c.SetOutboundAttachmentSecrets(ws.ClientMsgID, []e2eebody.Attachment{bodyTestAttachment()}); err != nil {
		t.Fatalf("SetOutboundAttachmentSecrets: %v", err)
	}

	if err := c.sealOutbound(context.Background(), ws, "si_user-a_user-b"); err != nil {
		t.Fatalf("sealOutbound: %v", err)
	}
	if len(ws.GetAttachments()) != 1 {
		t.Fatalf("the sealed message carries %d references, want 1", len(ws.GetAttachments()))
	}
	got := ws.GetAttachments()[0]
	want := bodyTestDescriptor()
	if got.GetObjectID() != want.GetObjectID() ||
		got.GetContainerVersion() != want.GetContainerVersion() ||
		got.GetCiphertextLength() != want.GetCiphertextLength() ||
		got.GetChunkSize() != want.GetChunkSize() ||
		got.GetRole() != want.GetRole() ||
		got.GetDerivedFromObjectID() != want.GetDerivedFromObjectID() {
		t.Fatalf("the reference does not describe the attachment of the body: %v", got)
	}
	// The lifetime fields are server authoritative: this device must not
	// invent them.
	if got.GetStorageExpiresAt() != 0 || got.GetAttachmentDestroyAt() != 0 {
		t.Fatalf("the reference carries a lifetime this device invented: %v", got)
	}
}

func TestSealOutboundRefusesAReferenceItCannotDescribe(t *testing.T) {
	env := validEnvelope("user-a", "device-a", "si_user-a_user-b")
	engine := &fakeEngine{seal: func(e2eesignal.Message) (*pbe2ee.EncryptedEnvelope, error) { return env, nil }}
	c := newConversationWith(E2EEPolicy{Engine: engine, Required: true})
	ws := outboundMessage()
	ws.Attachments = []*pbattachment.AttachmentDescriptor{bodyTestDescriptor()}

	err := c.sealOutbound(context.Background(), ws, "si_user-a_user-b")
	if err == nil {
		t.Fatal("a reference without a description must not be sent")
	}
	if !errors.Is(err, ErrE2EERejected) {
		t.Fatalf("err = %v, want ErrE2EERejected", err)
	}
}

func TestOpenInboundAcceptsAgreeingReferences(t *testing.T) {
	c := newConversationWith(E2EEPolicy{Engine: openingEngine(t), Required: true})
	v := inboundMessage()
	v.Attachments = []*pbattachment.AttachmentDescriptor{bodyTestDescriptor()}

	got := c.openInbound(context.Background(), "si_user-a_user-b", v)
	if got.Err != nil || got.Skip || !got.Decrypted {
		t.Fatalf("a message whose two sides agree was refused: %+v", got)
	}
	if len(got.Attachments) != 1 {
		t.Fatalf("the opened message carried %d attachments", len(got.Attachments))
	}
}

func TestOpenInboundRefusesWhenTheReferenceAndTheDescriptionDisagree(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*pbattachment.AttachmentDescriptor)
	}{
		{"another object", func(d *pbattachment.AttachmentDescriptor) { d.ObjectID = "another-object-reference" }},
		{"another container version", func(d *pbattachment.AttachmentDescriptor) {
			d.ContainerVersion = pbattachment.AttachmentContainerVersion(d.GetContainerVersion() + 1)
		}},
		{"another ciphertext length", func(d *pbattachment.AttachmentDescriptor) { d.CiphertextLength++ }},
		{"another chunk size", func(d *pbattachment.AttachmentDescriptor) { d.ChunkSize++ }},
		{"another role", func(d *pbattachment.AttachmentDescriptor) {
			d.Role = pbattachment.AttachmentRole(d.GetRole() + 1)
		}},
		{"a derived object", func(d *pbattachment.AttachmentDescriptor) { d.DerivedFromObjectID = "parent-object" }},
	}
	for _, one := range cases {
		t.Run(one.name, func(t *testing.T) {
			c := newConversationWith(E2EEPolicy{Engine: openingEngine(t), Required: true})
			v := inboundMessage()
			descriptor := bodyTestDescriptor()
			one.mutate(descriptor)
			v.Attachments = []*pbattachment.AttachmentDescriptor{descriptor}

			got := c.openInbound(context.Background(), "si_user-a_user-b", v)
			if !got.Skip || got.Err == nil {
				t.Fatalf("a message whose two sides disagree was delivered: %+v", got)
			}
			if !errors.Is(got.Err, ErrE2EERejected) {
				t.Fatalf("err = %v, want ErrE2EERejected", got.Err)
			}
			if len(v.Content) != 0 || len(got.Attachments) != 0 {
				t.Fatalf("a refused message delivered a body or an attachment")
			}
		})
	}
}

func TestOpenInboundRefusesAnAttachmentTheMessageDoesNotReference(t *testing.T) {
	c := newConversationWith(E2EEPolicy{Engine: openingEngine(t), Required: true})
	v := inboundMessage()

	got := c.openInbound(context.Background(), "si_user-a_user-b", v)
	if !got.Skip || got.Err == nil {
		t.Fatalf("a body attachment the message does not reference was delivered: %+v", got)
	}
}

func TestOpenInboundRefusesAReferenceNoBodyDescribes(t *testing.T) {
	engine := &fakeEngine{open: func(*pbe2ee.EncryptedEnvelope) (*e2eesignal.Opened, error) {
		return &e2eesignal.Opened{Plaintext: []byte(`{"text":"hello"}`)}, nil
	}}
	c := newConversationWith(E2EEPolicy{Engine: engine, Required: true})
	v := inboundMessage()
	v.Attachments = []*pbattachment.AttachmentDescriptor{bodyTestDescriptor()}

	got := c.openInbound(context.Background(), "si_user-a_user-b", v)
	if !got.Skip || got.Err == nil {
		t.Fatalf("a reference no body describes was delivered: %+v", got)
	}
}

func TestTheServerLifetimeFieldsAreNotPartOfTheAgreement(t *testing.T) {
	c := newConversationWith(E2EEPolicy{Engine: openingEngine(t), Required: true})
	v := inboundMessage()
	descriptor := bodyTestDescriptor()
	descriptor.StorageExpiresAt = 1893456000000
	descriptor.AttachmentDestroyAt = 1893459600000
	descriptor.RemoteAvailability = pbattachment.AttachmentRemoteAvailability_ATTACHMENT_REMOTE_AVAILABILITY_AVAILABLE
	v.Attachments = []*pbattachment.AttachmentDescriptor{descriptor}

	got := c.openInbound(context.Background(), "si_user-a_user-b", v)
	if got.Err != nil || got.Skip || !got.Decrypted {
		t.Fatalf("a message whose server lifetimes changed was refused: %+v", got)
	}
}

func TestOutboundDescriptorsRefuseALengthThatDoesNotFitTheWireMessage(t *testing.T) {
	a := bodyTestAttachment()
	a.CiphertextLength = math.MaxUint64
	if _, err := outboundDescriptors([]e2eebody.Attachment{a}); err == nil {
		t.Fatal("a ciphertext length that does not fit the wire message must be refused")
	}
}

// A group message is sealed and opened by a separate branch of the same
// wiring. It carries and verifies its server-visible references the same way
// a single chat message does, so it is covered the same way.

func groupSealingEngine() *fakeMLSEngine {
	env := validGroupEnvelope("user-a", "device-a", groupConversation)
	return &fakeMLSEngine{seal: func(e2eemls.Message) (*pbe2ee.EncryptedEnvelope, error) { return env, nil }}
}

func groupOpeningEngine(t *testing.T) *fakeMLSEngine {
	t.Helper()
	body, err := e2eebody.Encode([]byte(`{"text":"hello group"}`), []e2eebody.Attachment{bodyTestAttachment()})
	if err != nil {
		t.Fatalf("Encode: %v", err)
	}
	return &fakeMLSEngine{open: func(*pbe2ee.EncryptedEnvelope) (*e2eemls.Opened, error) {
		return &e2eemls.Opened{Plaintext: body}, nil
	}}
}

func TestGroupSealOutboundWritesTheServerVisibleReferenceOfEveryAttachment(t *testing.T) {
	c := newConversationWith(E2EEPolicy{MLSEngine: groupSealingEngine(), Required: true})
	ws := groupOutboundMessage()
	if err := c.SetOutboundAttachmentSecrets(ws.ClientMsgID, []e2eebody.Attachment{bodyTestAttachment()}); err != nil {
		t.Fatalf("SetOutboundAttachmentSecrets: %v", err)
	}

	if err := c.sealOutbound(context.Background(), ws, groupConversation); err != nil {
		t.Fatalf("sealOutbound: %v", err)
	}
	if len(ws.GetAttachments()) != 1 {
		t.Fatalf("the sealed group message carries %d references, want 1", len(ws.GetAttachments()))
	}
	got := ws.GetAttachments()[0]
	want := bodyTestDescriptor()
	if got.GetObjectID() != want.GetObjectID() ||
		got.GetContainerVersion() != want.GetContainerVersion() ||
		got.GetCiphertextLength() != want.GetCiphertextLength() ||
		got.GetChunkSize() != want.GetChunkSize() ||
		got.GetRole() != want.GetRole() ||
		got.GetDerivedFromObjectID() != want.GetDerivedFromObjectID() {
		t.Fatalf("the reference does not describe the attachment of the body: %v", got)
	}
	if got.GetStorageExpiresAt() != 0 || got.GetAttachmentDestroyAt() != 0 {
		t.Fatalf("the reference carries a lifetime this device invented: %v", got)
	}
}

func TestGroupSealOutboundRefusesAReferenceItCannotDescribe(t *testing.T) {
	c := newConversationWith(E2EEPolicy{MLSEngine: groupSealingEngine(), Required: true})
	ws := groupOutboundMessage()
	ws.Attachments = []*pbattachment.AttachmentDescriptor{bodyTestDescriptor()}

	err := c.sealOutbound(context.Background(), ws, groupConversation)
	if err == nil {
		t.Fatal("a reference without a description must not be sent")
	}
	if !errors.Is(err, ErrE2EERejected) {
		t.Fatalf("err = %v, want ErrE2EERejected", err)
	}
}

func TestGroupOpenInboundAcceptsAgreeingReferences(t *testing.T) {
	c := newConversationWith(E2EEPolicy{MLSEngine: groupOpeningEngine(t), Required: true})
	v := groupInboundMessage()
	v.Attachments = []*pbattachment.AttachmentDescriptor{bodyTestDescriptor()}

	got := c.openInbound(context.Background(), groupConversation, v)
	if got.Err != nil || got.Skip || !got.Decrypted {
		t.Fatalf("a group message whose two sides agree was refused: %+v", got)
	}
	if len(got.Attachments) != 1 {
		t.Fatalf("the opened group message carried %d attachments", len(got.Attachments))
	}
}

func TestGroupOpenInboundRefusesWhenTheReferenceAndTheDescriptionDisagree(t *testing.T) {
	c := newConversationWith(E2EEPolicy{MLSEngine: groupOpeningEngine(t), Required: true})
	v := groupInboundMessage()
	descriptor := bodyTestDescriptor()
	descriptor.ObjectID = "another-object-reference"
	v.Attachments = []*pbattachment.AttachmentDescriptor{descriptor}

	got := c.openInbound(context.Background(), groupConversation, v)
	if !got.Skip || got.Err == nil {
		t.Fatalf("a group message whose two sides disagree was delivered: %+v", got)
	}
	if !errors.Is(got.Err, ErrE2EERejected) {
		t.Fatalf("err = %v, want ErrE2EERejected", got.Err)
	}
	if len(v.Content) != 0 || len(got.Attachments) != 0 {
		t.Fatal("a refused group message delivered a body or an attachment")
	}
}

func TestGroupOpenInboundRefusesAnAttachmentTheMessageDoesNotReference(t *testing.T) {
	c := newConversationWith(E2EEPolicy{MLSEngine: groupOpeningEngine(t), Required: true})
	v := groupInboundMessage()

	got := c.openInbound(context.Background(), groupConversation, v)
	if !got.Skip || got.Err == nil {
		t.Fatalf("a body attachment the group message does not reference was delivered: %+v", got)
	}
}
