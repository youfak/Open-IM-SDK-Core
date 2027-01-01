package conversation_msg

import (
	"context"
	"errors"
	"testing"

	"github.com/openimsdk/openim-sdk-core/v3/pkg/constant"
	"github.com/openimsdk/openim-sdk-core/v3/pkg/e2eemls"
	"github.com/openimsdk/openim-sdk-core/v3/pkg/e2eesignal"
	pbe2ee "github.com/openimsdk/protocol/e2ee"
	"github.com/openimsdk/protocol/sdkws"
)

// fakeMLSEngine records what the wiring asked of the MLS engine. Every
// cryptographic claim is verified in pkg/crypto and pkg/e2eemls against the
// real library.
type fakeMLSEngine struct {
	encryptCalls      int
	decryptCalls      int
	controlCalls      int
	lastSeal          e2eemls.Message
	seal              func(e2eemls.Message) (*pbe2ee.EncryptedEnvelope, error)
	open              func(*pbe2ee.EncryptedEnvelope) (*e2eemls.Opened, error)
	apply             func(*pbe2ee.EncryptedEnvelope) (e2eemls.ControlOutcome, error)
	control           func(string, pbe2ee.MLSMessageKind, []byte) (*pbe2ee.EncryptedEnvelope, error)
	controlBuildCalls int
}

func (f *fakeMLSEngine) ControlEnvelope(_ context.Context, conversationID string, kind pbe2ee.MLSMessageKind, message []byte) (*pbe2ee.EncryptedEnvelope, error) {
	f.controlBuildCalls++
	if f.control == nil {
		return nil, errors.New("fakeMLSEngine: no control envelope behaviour configured")
	}
	return f.control(conversationID, kind, message)
}

func (f *fakeMLSEngine) ApplyControl(_ context.Context, env *pbe2ee.EncryptedEnvelope) (e2eemls.ControlOutcome, error) {
	f.controlCalls++
	if f.apply == nil {
		return e2eemls.ControlOutcome{}, errors.New("fakeMLSEngine: no control behaviour configured")
	}
	return f.apply(env)
}

func (f *fakeMLSEngine) Encrypt(_ context.Context, msg e2eemls.Message) (*pbe2ee.EncryptedEnvelope, error) {
	f.encryptCalls++
	f.lastSeal = msg
	if f.seal == nil {
		return nil, errors.New("fakeMLSEngine: no seal behaviour configured")
	}
	return f.seal(msg)
}

func (f *fakeMLSEngine) Decrypt(_ context.Context, env *pbe2ee.EncryptedEnvelope) (*e2eemls.Opened, error) {
	f.decryptCalls++
	if f.open == nil {
		return nil, errors.New("fakeMLSEngine: no open behaviour configured")
	}
	return f.open(env)
}

const groupConversation = "g_group-1"

func validGroupEnvelope(senderUser, senderDevice, conversationID string) *pbe2ee.EncryptedEnvelope {
	groupID, err := e2eemls.GroupID(conversationID)
	if err != nil {
		panic(err)
	}
	return &pbe2ee.EncryptedEnvelope{
		EnvelopeVersion: e2eemls.EnvelopeVersion,
		Protocol:        pbe2ee.ProtocolKind_PROTOCOL_KIND_MLS,
		CipherSuite:     e2eemls.CipherSuite,
		SenderUserID:    senderUser,
		SenderDeviceID:  senderDevice,
		ConversationID:  conversationID,
		Mls: &pbe2ee.MLSMessage{
			Message: []byte("mls-ciphertext-bytes"),
			GroupID: string(groupID),
			Epoch:   1,
			Kind:    pbe2ee.MLSMessageKind_MLS_MESSAGE_KIND_APPLICATION,
		},
	}
}

func groupOutboundMessage() *sdkws.MsgData {
	return &sdkws.MsgData{
		ClientMsgID: "client-msg-g1",
		SendID:      "user-a",
		GroupID:     "group-1",
		SessionType: constant.ReadGroupChatType,
		ContentType: constant.Text,
		Content:     []byte(`{"text":"hello group"}`),
	}
}

func groupInboundMessage() *sdkws.MsgData {
	return &sdkws.MsgData{
		ClientMsgID:  "client-msg-g2",
		ServerMsgID:  "server-msg-g2",
		SendID:       "user-b",
		GroupID:      "group-1",
		SessionType:  constant.ReadGroupChatType,
		ContentType:  constant.Text,
		E2EeEnvelope: validGroupEnvelope("user-b", "device-b", groupConversation),
	}
}

func TestGroupSealOutboundEncryptsAndClearsTheBody(t *testing.T) {
	env := validGroupEnvelope("user-a", "device-a", groupConversation)
	engine := &fakeMLSEngine{seal: func(e2eemls.Message) (*pbe2ee.EncryptedEnvelope, error) { return env, nil }}
	c := newConversationWith(E2EEPolicy{MLSEngine: engine, Required: true})
	ws := groupOutboundMessage()

	if err := c.sealOutbound(context.Background(), ws, groupConversation); err != nil {
		t.Fatalf("sealOutbound: %v", err)
	}
	if ws.GetE2EeEnvelope() != env {
		t.Fatal("the envelope was not attached")
	}
	if len(ws.Content) != 0 {
		t.Fatalf("the plaintext body survived sealing: %q", ws.Content)
	}
	if engine.encryptCalls != 1 {
		t.Fatalf("engine called %d times, want 1", engine.encryptCalls)
	}
	if engine.lastSeal.ConversationID != groupConversation ||
		engine.lastSeal.MessageID != "client-msg-g1" ||
		string(engine.lastSeal.Plaintext) != `{"text":"hello group"}` {
		t.Fatalf("engine got %+v", engine.lastSeal)
	}
}

func TestGroupSealOutboundRefusesWithoutAnMLSEngine(t *testing.T) {
	c := newConversationWith(E2EEPolicy{Required: true})
	ws := groupOutboundMessage()

	err := c.sealOutbound(context.Background(), ws, groupConversation)
	if !errors.Is(err, ErrE2EERejected) {
		t.Fatalf("want ErrE2EERejected, got %v", err)
	}
	if len(ws.Content) == 0 || ws.GetE2EeEnvelope() != nil {
		t.Fatal("a refused message must be left untouched")
	}
}

func TestGroupSealOutboundRefusesWhenEncryptionFails(t *testing.T) {
	engine := &fakeMLSEngine{seal: func(e2eemls.Message) (*pbe2ee.EncryptedEnvelope, error) {
		return nil, e2eemls.ErrLocalDeviceNotEligible
	}}
	c := newConversationWith(E2EEPolicy{MLSEngine: engine, Required: true})
	ws := groupOutboundMessage()

	err := c.sealOutbound(context.Background(), ws, groupConversation)
	if !errors.Is(err, e2eemls.ErrLocalDeviceNotEligible) {
		t.Fatalf("the cause was lost: %v", err)
	}
	if ws.GetE2EeEnvelope() != nil {
		t.Fatal("a refused message must not carry an envelope")
	}
}

func TestGroupSealOutboundRefusesAnEnvelopeItDidNotBuild(t *testing.T) {
	engine := &fakeMLSEngine{seal: func(e2eemls.Message) (*pbe2ee.EncryptedEnvelope, error) {
		return validGroupEnvelope("user-a", "device-a", groupConversation), nil
	}}
	c := newConversationWith(E2EEPolicy{MLSEngine: engine, Required: true})
	ws := groupOutboundMessage()
	ws.E2EeEnvelope = validGroupEnvelope("user-a", "device-a", groupConversation)

	if err := c.sealOutbound(context.Background(), ws, groupConversation); !errors.Is(err, ErrE2EERejected) {
		t.Fatalf("want ErrE2EERejected, got %v", err)
	}
	if engine.encryptCalls != 0 {
		t.Fatal("the engine must not be asked to seal a message that already carries an envelope")
	}
}

func TestGroupSealOutboundRefusesAnIncompleteMessage(t *testing.T) {
	engine := &fakeMLSEngine{seal: func(e2eemls.Message) (*pbe2ee.EncryptedEnvelope, error) {
		return validGroupEnvelope("user-a", "device-a", groupConversation), nil
	}}
	c := newConversationWith(E2EEPolicy{MLSEngine: engine, Required: true})

	for name, mutate := range map[string]func(*sdkws.MsgData){
		"no client message id": func(m *sdkws.MsgData) { m.ClientMsgID = "" },
		"no sender":            func(m *sdkws.MsgData) { m.SendID = "" },
		"no body":              func(m *sdkws.MsgData) { m.Content = nil },
	} {
		ws := groupOutboundMessage()
		mutate(ws)
		if err := c.sealOutbound(context.Background(), ws, groupConversation); !errors.Is(err, ErrE2EERejected) {
			t.Fatalf("%s: want ErrE2EERejected, got %v", name, err)
		}
	}
	if err := c.sealOutbound(context.Background(), groupOutboundMessage(), ""); !errors.Is(err, ErrE2EERejected) {
		t.Fatalf("no conversation: want ErrE2EERejected, got %v", err)
	}
	if engine.encryptCalls != 0 {
		t.Fatal("an incomplete message must not reach the engine")
	}
}

func TestGroupOpenInboundRestoresTheBodyAndDropsTheEnvelope(t *testing.T) {
	engine := &fakeMLSEngine{open: func(*pbe2ee.EncryptedEnvelope) (*e2eemls.Opened, error) {
		return &e2eemls.Opened{Plaintext: []byte(`{"text":"hi group"}`)}, nil
	}}
	c := newConversationWith(E2EEPolicy{MLSEngine: engine, Required: true})
	v := groupInboundMessage()

	got := c.openInbound(context.Background(), groupConversation, v)
	if got.Skip || got.Err != nil || !got.Decrypted {
		t.Fatalf("Skip=%v Err=%v Decrypted=%v", got.Skip, got.Err, got.Decrypted)
	}
	if string(v.Content) != `{"text":"hi group"}` {
		t.Fatalf("the body was not restored: %q", v.Content)
	}
	if v.GetE2EeEnvelope() != nil {
		t.Fatal("the envelope must not survive decryption")
	}
	if engine.decryptCalls != 1 {
		t.Fatalf("engine called %d times, want 1", engine.decryptCalls)
	}
}

func TestGroupOpenInboundRefusesASignalEnvelope(t *testing.T) {
	engine := &fakeMLSEngine{open: func(*pbe2ee.EncryptedEnvelope) (*e2eemls.Opened, error) {
		return &e2eemls.Opened{Plaintext: []byte("never")}, nil
	}}
	c := newConversationWith(E2EEPolicy{MLSEngine: engine, Required: true})
	v := groupInboundMessage()
	v.E2EeEnvelope = validEnvelope("user-b", "device-b", groupConversation)

	got := c.openInbound(context.Background(), groupConversation, v)
	if !got.Skip || !errors.Is(got.Err, ErrE2EERejected) {
		t.Fatalf("Skip=%v Err=%v", got.Skip, got.Err)
	}
	if engine.decryptCalls != 0 {
		t.Fatal("a refusal must happen before any key material is touched")
	}
}

func TestGroupOpenInboundRefusesAnEnvelopeWithoutEngine(t *testing.T) {
	c := newConversationWith(E2EEPolicy{Required: true})
	v := groupInboundMessage()

	got := c.openInbound(context.Background(), groupConversation, v)
	if !got.Skip || !errors.Is(got.Err, ErrE2EENotReady) {
		t.Fatalf("Skip=%v Err=%v", got.Skip, got.Err)
	}
	if len(v.Content) != 0 {
		t.Fatal("a refused message must not gain a body")
	}
}

func TestGroupOpenInboundRefusesPlaintextWhenRequired(t *testing.T) {
	c := newConversationWith(E2EEPolicy{Required: true})
	v := groupInboundMessage()
	v.E2EeEnvelope = nil
	v.Content = []byte(`{"text":"plain"}`)

	got := c.openInbound(context.Background(), groupConversation, v)
	if !got.Skip || !errors.Is(got.Err, ErrE2EEPlaintextRefused) {
		t.Fatalf("Skip=%v Err=%v", got.Skip, got.Err)
	}
}

func TestGroupOpenInboundRefusesBeforeTouchingKeys(t *testing.T) {
	engine := &fakeMLSEngine{open: func(*pbe2ee.EncryptedEnvelope) (*e2eemls.Opened, error) {
		return &e2eemls.Opened{Plaintext: []byte("never")}, nil
	}}
	c := newConversationWith(E2EEPolicy{MLSEngine: engine, Required: true})

	cases := map[string]func(*sdkws.MsgData){
		"another sender":       func(m *sdkws.MsgData) { m.SendID = "user-c" },
		"another conversation": func(m *sdkws.MsgData) { m.E2EeEnvelope = validGroupEnvelope("user-b", "device-b", "g_group-2") },
	}
	for name, mutate := range cases {
		v := groupInboundMessage()
		mutate(v)
		got := c.openInbound(context.Background(), groupConversation, v)
		if !got.Skip || !errors.Is(got.Err, ErrE2EERejected) {
			t.Fatalf("%s: Skip=%v Err=%v", name, got.Skip, got.Err)
		}
		if len(v.Content) != 0 {
			t.Fatalf("%s: a refused message must not gain a body", name)
		}
	}
	if engine.decryptCalls != 0 {
		t.Fatal("a refusal must happen before any key material is touched")
	}
}

func TestGroupOpenInboundRefusesWhenDecryptionFails(t *testing.T) {
	engine := &fakeMLSEngine{open: func(*pbe2ee.EncryptedEnvelope) (*e2eemls.Opened, error) {
		return nil, errors.New("tampered")
	}}
	c := newConversationWith(E2EEPolicy{MLSEngine: engine, Required: true})
	v := groupInboundMessage()

	got := c.openInbound(context.Background(), groupConversation, v)
	if !got.Skip || got.Err == nil {
		t.Fatalf("Skip=%v Err=%v", got.Skip, got.Err)
	}
	if len(v.Content) != 0 {
		t.Fatal("a refused message must not gain a body")
	}
	if v.GetE2EeEnvelope() == nil {
		t.Fatal("a refused message must keep its envelope for diagnosis")
	}
}

func TestSingleChatOpenInboundRefusesAnMLSEnvelope(t *testing.T) {
	engine := &fakeEngine{open: func(*pbe2ee.EncryptedEnvelope) (*e2eesignal.Opened, error) {
		return nil, errors.New("must not be reached")
	}}
	c := newConversationWith(E2EEPolicy{Engine: engine, Required: true})
	v := inboundMessage()
	v.E2EeEnvelope = validGroupEnvelope("user-b", "device-b", "si_user-a_user-b")

	got := c.openInbound(context.Background(), "si_user-a_user-b", v)
	if !got.Skip || !errors.Is(got.Err, ErrE2EERejected) {
		t.Fatalf("Skip=%v Err=%v", got.Skip, got.Err)
	}
	if engine.decryptCalls != 0 {
		t.Fatal("a single chat must never be opened with the group protocol")
	}
}
