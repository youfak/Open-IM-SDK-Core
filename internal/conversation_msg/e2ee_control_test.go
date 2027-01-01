package conversation_msg

import (
	"context"
	"errors"
	"testing"

	"github.com/openimsdk/openim-sdk-core/v3/pkg/constant"
	"github.com/openimsdk/openim-sdk-core/v3/pkg/e2eemls"
	pbe2ee "github.com/openimsdk/protocol/e2ee"
	"github.com/openimsdk/protocol/sdkws"
)

// An MLS control message changes the group of this device and is never
// delivered as a chat message.

func controlGroupEnvelope(kind pbe2ee.MLSMessageKind, senderUser, senderDevice, conversationID string) *pbe2ee.EncryptedEnvelope {
	env := validGroupEnvelope(senderUser, senderDevice, conversationID)
	env.Mls.Kind = kind
	return env
}

func controlInboundMessage(kind pbe2ee.MLSMessageKind) *sdkws.MsgData {
	return &sdkws.MsgData{
		ClientMsgID:  "control-msg-1",
		ServerMsgID:  "server-control-1",
		SendID:       "user-b",
		GroupID:      "group-1",
		SessionType:  constant.ReadGroupChatType,
		ContentType:  constant.Text,
		E2EeEnvelope: controlGroupEnvelope(kind, "user-b", "device-b", groupConversation),
	}
}

func TestOpenInboundAppliesAControlMessage(t *testing.T) {
	engine := &fakeMLSEngine{apply: func(*pbe2ee.EncryptedEnvelope) (e2eemls.ControlOutcome, error) {
		return e2eemls.ControlOutcome{Kind: pbe2ee.MLSMessageKind_MLS_MESSAGE_KIND_COMMIT, Epoch: 2, ConversationID: groupConversation}, nil
	}}
	c := newConversationWith(E2EEPolicy{MLSEngine: engine, Required: true})
	v := controlInboundMessage(pbe2ee.MLSMessageKind_MLS_MESSAGE_KIND_COMMIT)

	got := c.openInbound(context.Background(), groupConversation, v)
	if !got.Skip || got.Err != nil {
		t.Fatalf("Skip=%v Err=%v", got.Skip, got.Err)
	}
	if !got.Control || !got.Applied {
		t.Fatalf("Control=%v Applied=%v, want both", got.Control, got.Applied)
	}
	if engine.controlCalls != 1 {
		t.Fatalf("control calls = %d, want 1", engine.controlCalls)
	}
	if engine.decryptCalls != 0 {
		t.Fatal("a control message must never be opened as a chat message")
	}
}

// A control message that carries a body is refused before the group is
// touched.
func TestOpenInboundRefusesAControlMessageThatCarriesABody(t *testing.T) {
	engine := &fakeMLSEngine{apply: func(*pbe2ee.EncryptedEnvelope) (e2eemls.ControlOutcome, error) {
		t.Fatal("a control message with a body must not reach the engine")
		return e2eemls.ControlOutcome{}, nil
	}}
	c := newConversationWith(E2EEPolicy{MLSEngine: engine, Required: true})
	v := controlInboundMessage(pbe2ee.MLSMessageKind_MLS_MESSAGE_KIND_COMMIT)
	v.Content = []byte("{\"text\":\"smuggled\"}")

	got := c.openInbound(context.Background(), groupConversation, v)
	if !got.Skip || !errors.Is(got.Err, ErrE2EERejected) {
		t.Fatalf("Skip=%v Err=%v, want ErrE2EERejected", got.Skip, got.Err)
	}
	if engine.controlCalls != 0 {
		t.Fatal("a refused control message must not reach the engine")
	}
}

func TestOpenInboundSkipsAControlMessageForAnotherDevice(t *testing.T) {
	engine := &fakeMLSEngine{apply: func(*pbe2ee.EncryptedEnvelope) (e2eemls.ControlOutcome, error) {
		return e2eemls.ControlOutcome{}, e2eemls.ErrControlNotForThisDevice
	}}
	c := newConversationWith(E2EEPolicy{MLSEngine: engine, Required: true})
	v := controlInboundMessage(pbe2ee.MLSMessageKind_MLS_MESSAGE_KIND_WELCOME)

	got := c.openInbound(context.Background(), groupConversation, v)
	if !got.Skip || got.Err != nil {
		t.Fatalf("Skip=%v Err=%v", got.Skip, got.Err)
	}
	if !got.Control || got.Applied {
		t.Fatalf("Control=%v Applied=%v, want Control without Applied", got.Control, got.Applied)
	}
}

func TestOpenInboundRefusesWhenAControlMessageCannotBeApplied(t *testing.T) {
	engine := &fakeMLSEngine{apply: func(*pbe2ee.EncryptedEnvelope) (e2eemls.ControlOutcome, error) {
		return e2eemls.ControlOutcome{}, errors.New("the commit does not apply")
	}}
	c := newConversationWith(E2EEPolicy{MLSEngine: engine, Required: true})
	v := controlInboundMessage(pbe2ee.MLSMessageKind_MLS_MESSAGE_KIND_COMMIT)

	got := c.openInbound(context.Background(), groupConversation, v)
	if !got.Skip || got.Err == nil {
		t.Fatalf("Skip=%v Err=%v, want a refusal", got.Skip, got.Err)
	}
}

func TestOpenInboundRefusesAControlMessageWithoutAnMLSEngine(t *testing.T) {
	c := newConversationWith(E2EEPolicy{Required: true})
	v := controlInboundMessage(pbe2ee.MLSMessageKind_MLS_MESSAGE_KIND_COMMIT)

	got := c.openInbound(context.Background(), groupConversation, v)
	if !got.Skip || !errors.Is(got.Err, ErrE2EENotReady) {
		t.Fatalf("Skip=%v Err=%v, want ErrE2EENotReady", got.Skip, got.Err)
	}
}

func TestOpenInboundRefusesAControlMessageInASingleChat(t *testing.T) {
	engine := &fakeMLSEngine{apply: func(*pbe2ee.EncryptedEnvelope) (e2eemls.ControlOutcome, error) {
		t.Fatal("a single chat must never reach the group control path")
		return e2eemls.ControlOutcome{}, nil
	}}
	c := newConversationWith(E2EEPolicy{Engine: &fakeEngine{}, MLSEngine: engine, Required: true})
	v := controlInboundMessage(pbe2ee.MLSMessageKind_MLS_MESSAGE_KIND_COMMIT)
	v.SessionType = constant.SingleChatType
	v.GroupID = ""

	got := c.openInbound(context.Background(), "si_user-a_user-b", v)
	if !got.Skip || !errors.Is(got.Err, ErrE2EERejected) {
		t.Fatalf("Skip=%v Err=%v, want ErrE2EERejected", got.Skip, got.Err)
	}
}

func TestOpenInboundRefusesAControlMessageFromAnotherSender(t *testing.T) {
	engine := &fakeMLSEngine{apply: func(*pbe2ee.EncryptedEnvelope) (e2eemls.ControlOutcome, error) {
		t.Fatal("a control message of another sender must not reach the engine")
		return e2eemls.ControlOutcome{}, nil
	}}
	c := newConversationWith(E2EEPolicy{MLSEngine: engine, Required: true})
	v := controlInboundMessage(pbe2ee.MLSMessageKind_MLS_MESSAGE_KIND_COMMIT)
	v.SendID = "user-c"

	got := c.openInbound(context.Background(), groupConversation, v)
	if !got.Skip || !errors.Is(got.Err, ErrE2EERejected) {
		t.Fatalf("Skip=%v Err=%v, want ErrE2EERejected", got.Skip, got.Err)
	}
}