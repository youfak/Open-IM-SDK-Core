package conversation_msg

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/openimsdk/openim-sdk-core/v3/pkg/constant"
	"github.com/openimsdk/openim-sdk-core/v3/pkg/db/model_struct"
	"github.com/openimsdk/openim-sdk-core/v3/pkg/e2eesignal"
	"github.com/openimsdk/openim-sdk-core/v3/sdk_struct"
	pbe2ee "github.com/openimsdk/protocol/e2ee"
	"github.com/openimsdk/protocol/sdkws"
)

// fakeEngine records what the wiring asked of the engine. It exists only to
// observe the wiring; every cryptographic claim is verified in pkg/crypto and
// pkg/e2eesignal against the real library.
type fakeEngine struct {
	encryptCalls int
	decryptCalls int
	lastSeal     e2eesignal.Message
	lastOpen     *pbe2ee.EncryptedEnvelope
	seal         func(e2eesignal.Message) (*pbe2ee.EncryptedEnvelope, error)
	open         func(*pbe2ee.EncryptedEnvelope) (*e2eesignal.Opened, error)
}

func (f *fakeEngine) Encrypt(_ context.Context, msg e2eesignal.Message) (*pbe2ee.EncryptedEnvelope, error) {
	f.encryptCalls++
	f.lastSeal = msg
	if f.seal == nil {
		return nil, errors.New("fakeEngine: no seal behaviour configured")
	}
	return f.seal(msg)
}

func (f *fakeEngine) Decrypt(_ context.Context, env *pbe2ee.EncryptedEnvelope) (*e2eesignal.Opened, error) {
	f.decryptCalls++
	f.lastOpen = env
	if f.open == nil {
		return nil, errors.New("fakeEngine: no open behaviour configured")
	}
	return f.open(env)
}

func validEnvelope(senderUser, senderDevice, conversationID string) *pbe2ee.EncryptedEnvelope {
	return &pbe2ee.EncryptedEnvelope{
		EnvelopeVersion: e2eesignal.EnvelopeVersion,
		Protocol:        pbe2ee.ProtocolKind_PROTOCOL_KIND_SIGNAL,
		CipherSuite:     "signal-pqxdh-triple-ratchet",
		SenderUserID:    senderUser,
		SenderDeviceID:  senderDevice,
		ConversationID:  conversationID,
		DeviceCiphertexts: []*pbe2ee.DeviceCiphertext{{
			TargetDeviceID: "device-b",
			Ciphertext:     []byte("ciphertext-bytes"),
			KeyID:          "key-1",
			Kind:           pbe2ee.SignalMessageKind_SIGNAL_MESSAGE_KIND_PREKEY,
		}},
	}
}

func outboundMessage() *sdkws.MsgData {
	return &sdkws.MsgData{
		ClientMsgID: "client-msg-1",
		SendID:      "user-a",
		RecvID:      "user-b",
		SessionType: constant.SingleChatType,
		ContentType: constant.Text,
		Content:     []byte(`{"text":"hello"}`),
	}
}

func inboundMessage() *sdkws.MsgData {
	return &sdkws.MsgData{
		ClientMsgID:  "client-msg-2",
		ServerMsgID:  "server-msg-2",
		SendID:       "user-b",
		RecvID:       "user-a",
		SessionType:  constant.SingleChatType,
		ContentType:  constant.Text,
		E2EeEnvelope: validEnvelope("user-b", "device-b", "si_user-a_user-b"),
	}
}

func newConversationWith(policy E2EEPolicy) *Conversation {
	c := newConversationWithoutSecretStore(policy)
	c.SetAttachmentSecretStore(newMemoryAttachmentSecretStore())
	return c
}

// newConversationWithoutSecretStore builds a conversation layer without a
// store that keeps the attachment secrets.
func newConversationWithoutSecretStore(policy E2EEPolicy) *Conversation {
	c := &Conversation{}
	c.SetE2EEPolicy(policy)
	return c
}

func TestSealOutboundEncryptsAndClearsTheBody(t *testing.T) {
	env := validEnvelope("user-a", "device-a", "si_user-a_user-b")
	engine := &fakeEngine{seal: func(e2eesignal.Message) (*pbe2ee.EncryptedEnvelope, error) { return env, nil }}
	c := newConversationWith(E2EEPolicy{Engine: engine, Required: true})
	ws := outboundMessage()

	if err := c.sealOutbound(context.Background(), ws, "si_user-a_user-b"); err != nil {
		t.Fatalf("sealOutbound: %v", err)
	}
	if ws.GetE2EeEnvelope() != env {
		t.Fatalf("the envelope was not attached")
	}
	if len(ws.Content) != 0 {
		t.Fatalf("the plaintext body survived sealing: %q", ws.Content)
	}
	if engine.encryptCalls != 1 {
		t.Fatalf("engine called %d times, want 1", engine.encryptCalls)
	}
	want := e2eesignal.Message{
		ConversationID: "si_user-a_user-b",
		MessageID:      "client-msg-1",
		PeerUserID:     "user-b",
		Plaintext:      []byte(`{"text":"hello"}`),
	}
	if engine.lastSeal.ConversationID != want.ConversationID || engine.lastSeal.MessageID != want.MessageID ||
		engine.lastSeal.PeerUserID != want.PeerUserID || string(engine.lastSeal.Plaintext) != string(want.Plaintext) {
		t.Fatalf("engine got %+v, want %+v", engine.lastSeal, want)
	}
}

func TestSealOutboundRefusesToSendWhenEncryptionFails(t *testing.T) {
	engine := &fakeEngine{seal: func(e2eesignal.Message) (*pbe2ee.EncryptedEnvelope, error) {
		return nil, e2eesignal.ErrDeviceNotReady
	}}
	c := newConversationWith(E2EEPolicy{Engine: engine, Required: true})
	ws := outboundMessage()

	err := c.sealOutbound(context.Background(), ws, "si_user-a_user-b")
	if err == nil {
		t.Fatalf("a failed encryption must refuse the send")
	}
	if !errors.Is(err, e2eesignal.ErrDeviceNotReady) {
		t.Fatalf("the cause was lost: %v", err)
	}
	if ws.GetE2EeEnvelope() != nil {
		t.Fatalf("a refused message must not carry an envelope")
	}
}

func TestSealOutboundRefusesPlaintextWhenRequiredWithoutEngine(t *testing.T) {
	c := newConversationWith(E2EEPolicy{Required: true})
	ws := outboundMessage()

	err := c.sealOutbound(context.Background(), ws, "si_user-a_user-b")
	if !errors.Is(err, ErrE2EENotReady) {
		t.Fatalf("want ErrE2EENotReady, got %v", err)
	}
	if len(ws.Content) == 0 {
		t.Fatalf("a refused message must be left untouched")
	}
}

func TestSealOutboundLeavesLegacyPlaintextAlone(t *testing.T) {
	c := newConversationWith(E2EEPolicy{})
	ws := outboundMessage()

	if err := c.sealOutbound(context.Background(), ws, "si_user-a_user-b"); err != nil {
		t.Fatalf("sealOutbound: %v", err)
	}
	if ws.GetE2EeEnvelope() != nil {
		t.Fatalf("no engine and no requirement must not attach an envelope")
	}
	if string(ws.Content) != `{"text":"hello"}` {
		t.Fatalf("the body was changed: %q", ws.Content)
	}
}

func TestSealOutboundRefusesGroupsWhenRequired(t *testing.T) {
	c := newConversationWith(E2EEPolicy{Required: true})
	ws := outboundMessage()
	ws.SessionType = constant.ReadGroupChatType
	ws.GroupID = "group-1"

	if err := c.sealOutbound(context.Background(), ws, "g_group-1"); !errors.Is(err, ErrE2EERejected) {
		t.Fatalf("want ErrE2EERejected, got %v", err)
	}
}

func TestSealOutboundRefusesAnEnvelopeItDidNotBuild(t *testing.T) {
	engine := &fakeEngine{seal: func(e2eesignal.Message) (*pbe2ee.EncryptedEnvelope, error) {
		return validEnvelope("user-a", "device-a", "si_user-a_user-b"), nil
	}}
	c := newConversationWith(E2EEPolicy{Engine: engine, Required: true})
	ws := outboundMessage()
	ws.E2EeEnvelope = validEnvelope("user-a", "device-a", "si_user-a_user-b")

	if err := c.sealOutbound(context.Background(), ws, "si_user-a_user-b"); !errors.Is(err, ErrE2EERejected) {
		t.Fatalf("want ErrE2EERejected, got %v", err)
	}
	if engine.encryptCalls != 0 {
		t.Fatalf("the engine must not be asked to seal a message that already carries an envelope")
	}
}

func TestSealOutboundRefusesAnIncompleteMessage(t *testing.T) {
	engine := &fakeEngine{seal: func(e2eesignal.Message) (*pbe2ee.EncryptedEnvelope, error) {
		return validEnvelope("user-a", "device-a", "si_user-a_user-b"), nil
	}}
	c := newConversationWith(E2EEPolicy{Engine: engine, Required: true})

	for name, mutate := range map[string]func(*sdkws.MsgData){
		"no conversation":      func(m *sdkws.MsgData) {},
		"no client message id": func(m *sdkws.MsgData) { m.ClientMsgID = "" },
		"no receiver":          func(m *sdkws.MsgData) { m.RecvID = "" },
		"no body":              func(m *sdkws.MsgData) { m.Content = nil },
	} {
		ws := outboundMessage()
		mutate(ws)
		conversationID := "si_user-a_user-b"
		if name == "no conversation" {
			conversationID = ""
		}
		if err := c.sealOutbound(context.Background(), ws, conversationID); !errors.Is(err, ErrE2EERejected) {
			t.Fatalf("%s: want ErrE2EERejected, got %v", name, err)
		}
	}
	if engine.encryptCalls != 0 {
		t.Fatalf("an incomplete message must not reach the engine")
	}
}

func TestOpenInboundRestoresTheBodyAndDropsTheEnvelope(t *testing.T) {
	engine := &fakeEngine{open: func(*pbe2ee.EncryptedEnvelope) (*e2eesignal.Opened, error) {
		return &e2eesignal.Opened{Plaintext: []byte(`{"text":"hi"}`)}, nil
	}}
	c := newConversationWith(E2EEPolicy{Engine: engine, Required: true})
	v := inboundMessage()

	got := c.openInbound(context.Background(), "si_user-a_user-b", v)
	if got.Skip || got.Err != nil {
		t.Fatalf("Skip=%v Err=%v", got.Skip, got.Err)
	}
	if !got.Decrypted {
		t.Fatalf("the message must be reported as decrypted")
	}
	if string(v.Content) != `{"text":"hi"}` {
		t.Fatalf("the body was not restored: %q", v.Content)
	}
	if v.GetE2EeEnvelope() != nil {
		t.Fatalf("the envelope must not survive decryption")
	}
	if engine.decryptCalls != 1 {
		t.Fatalf("engine called %d times, want 1", engine.decryptCalls)
	}
}

func TestOpenInboundRefusesAnEnvelopeWithoutEngine(t *testing.T) {
	c := newConversationWith(E2EEPolicy{})
	v := inboundMessage()

	got := c.openInbound(context.Background(), "si_user-a_user-b", v)
	if !got.Skip || !errors.Is(got.Err, ErrE2EENotReady) {
		t.Fatalf("Skip=%v Err=%v", got.Skip, got.Err)
	}
	if len(v.Content) != 0 {
		t.Fatalf("a refused message must not gain a body")
	}
}

func TestOpenInboundSkipsAMessageForAnotherDevice(t *testing.T) {
	engine := &fakeEngine{open: func(*pbe2ee.EncryptedEnvelope) (*e2eesignal.Opened, error) {
		return nil, e2eesignal.ErrNotAddressedToThisDevice
	}}
	c := newConversationWith(E2EEPolicy{Engine: engine, Required: true})
	v := inboundMessage()

	got := c.openInbound(context.Background(), "si_user-a_user-b", v)
	if !got.Skip {
		t.Fatalf("a message for another device must not be delivered")
	}
	if got.Err != nil {
		t.Fatalf("a message for another device is not a failure: %v", got.Err)
	}
}

func TestOpenInboundRefusesWhenDecryptionFails(t *testing.T) {
	engine := &fakeEngine{open: func(*pbe2ee.EncryptedEnvelope) (*e2eesignal.Opened, error) {
		return nil, errors.New("tampered")
	}}
	c := newConversationWith(E2EEPolicy{Engine: engine, Required: true})
	v := inboundMessage()

	got := c.openInbound(context.Background(), "si_user-a_user-b", v)
	if !got.Skip || got.Err == nil {
		t.Fatalf("Skip=%v Err=%v", got.Skip, got.Err)
	}
	if len(v.Content) != 0 {
		t.Fatalf("a refused message must not gain a body")
	}
	if v.GetE2EeEnvelope() == nil {
		t.Fatalf("a refused message must keep its envelope for diagnosis")
	}
}

func TestOpenInboundRefusesPlaintextInARequiredSingleChat(t *testing.T) {
	c := newConversationWith(E2EEPolicy{Required: true})
	v := inboundMessage()
	v.E2EeEnvelope = nil
	v.Content = []byte(`{"text":"plain"}`)

	got := c.openInbound(context.Background(), "si_user-a_user-b", v)
	if !got.Skip || !errors.Is(got.Err, ErrE2EEPlaintextRefused) {
		t.Fatalf("Skip=%v Err=%v", got.Skip, got.Err)
	}
}

func TestOpenInboundLeavesLegacyPlaintextAlone(t *testing.T) {
	c := newConversationWith(E2EEPolicy{})
	v := inboundMessage()
	v.E2EeEnvelope = nil
	v.Content = []byte(`{"text":"plain"}`)

	got := c.openInbound(context.Background(), "si_user-a_user-b", v)
	if got.Skip || got.Err != nil || got.Decrypted {
		t.Fatalf("Skip=%v Err=%v Decrypted=%v", got.Skip, got.Err, got.Decrypted)
	}
	if string(v.Content) != `{"text":"plain"}` {
		t.Fatalf("the body was changed: %q", v.Content)
	}
}

func TestOpenInboundRefusesBeforeTouchingKeys(t *testing.T) {
	engine := &fakeEngine{open: func(*pbe2ee.EncryptedEnvelope) (*e2eesignal.Opened, error) {
		return &e2eesignal.Opened{Plaintext: []byte("never")}, nil
	}}
	c := newConversationWith(E2EEPolicy{Engine: engine, Required: true})

	cases := map[string]func(*sdkws.MsgData){
		"another sender":       func(m *sdkws.MsgData) { m.SendID = "user-c" },
		"another conversation": func(m *sdkws.MsgData) { m.E2EeEnvelope = validEnvelope("user-b", "device-b", "si_other") },
		"a group message":      func(m *sdkws.MsgData) { m.SessionType = constant.ReadGroupChatType; m.GroupID = "group-1" },
	}
	for name, mutate := range cases {
		v := inboundMessage()
		mutate(v)
		got := c.openInbound(context.Background(), "si_user-a_user-b", v)
		if !got.Skip || !errors.Is(got.Err, ErrE2EERejected) {
			t.Fatalf("%s: Skip=%v Err=%v", name, got.Skip, got.Err)
		}
		if len(v.Content) != 0 {
			t.Fatalf("%s: a refused message must not gain a body", name)
		}
	}
	if engine.decryptCalls != 0 {
		t.Fatalf("a refusal must happen before any key material is touched")
	}
}

func TestOpenInboundRefusesAnEmptyBody(t *testing.T) {
	engine := &fakeEngine{open: func(*pbe2ee.EncryptedEnvelope) (*e2eesignal.Opened, error) {
		return &e2eesignal.Opened{Plaintext: nil}, nil
	}}
	c := newConversationWith(E2EEPolicy{Engine: engine, Required: true})
	v := inboundMessage()

	got := c.openInbound(context.Background(), "si_user-a_user-b", v)
	if !got.Skip || !errors.Is(got.Err, ErrE2EERejected) {
		t.Fatalf("Skip=%v Err=%v", got.Skip, got.Err)
	}
}

func TestLogViewsNeverCarryABody(t *testing.T) {
	encrypted := inboundMessage()
	encrypted.Content = []byte(`{"text":"secret-body"}`)
	plain := outboundMessage()

	for name, v := range map[string]*sdkws.MsgData{"encrypted": encrypted, "plaintext": plain} {
		view := fmt.Sprintf("%+v", logWireMessage(v))
		for _, forbidden := range []string{"secret-body", "ciphertext-bytes", "hello"} {
			if strings.Contains(view, forbidden) {
				t.Fatalf("%s: the wire view leaked %q: %s", name, forbidden, view)
			}
		}
		if !strings.Contains(view, v.ClientMsgID) {
			t.Fatalf("%s: the wire view lost the identifiers: %s", name, view)
		}
	}

	views := fmt.Sprintf("%+v", logWireMessages([]*sdkws.MsgData{encrypted, plain}))
	for _, forbidden := range []string{"secret-body", "ciphertext-bytes", "hello"} {
		if strings.Contains(views, forbidden) {
			t.Fatalf("the wire list view leaked %q: %s", forbidden, views)
		}
	}

	m := &sdk_struct.MsgStruct{
		ClientMsgID: "client-msg-3",
		Content:     `{"text":"secret-body"}`,
		TextElem:    &sdk_struct.TextElem{Content: "secret-body"},
	}
	structView := fmt.Sprintf("%+v", logMessageStruct(m))
	if strings.Contains(structView, "secret-body") {
		t.Fatalf("the message view leaked the body: %s", structView)
	}
	if !strings.Contains(structView, "client-msg-3") {
		t.Fatalf("the message view lost the identifiers: %s", structView)
	}

	cl := &model_struct.LocalChatLog{ClientMsgID: "client-msg-4", Content: "secret-body"}
	chatView := fmt.Sprintf("%+v", logChatLog(cl))
	if strings.Contains(chatView, "secret-body") {
		t.Fatalf("the chat log view leaked the body: %s", chatView)
	}
	if !strings.Contains(chatView, "client-msg-4") {
		t.Fatalf("the chat log view lost the identifiers: %s", chatView)
	}

	listView := fmt.Sprintf("%+v", logChatLogs([]*model_struct.LocalChatLog{cl}))
	if strings.Contains(listView, "secret-body") {
		t.Fatalf("the chat log list view leaked the body: %s", listView)
	}
}
