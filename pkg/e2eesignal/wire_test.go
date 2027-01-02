package e2eesignal

import (
	"testing"

	"github.com/openimsdk/openim-sdk-core/v3/pkg/constant"
	pbe2ee "github.com/openimsdk/protocol/e2ee"
	"github.com/openimsdk/protocol/sdkws"
)

func wireEnvelope() *pbe2ee.EncryptedEnvelope {
	return &pbe2ee.EncryptedEnvelope{
		EnvelopeVersion: EnvelopeVersion,
		Protocol:        pbe2ee.ProtocolKind_PROTOCOL_KIND_SIGNAL,
		CipherSuite:     testSuite,
		SenderUserID:    "alice",
		SenderDeviceID:  "alice-1",
		ConversationID:  testConversation,
		SentAt:          testNowMs,
		DeviceCiphertexts: []*pbe2ee.DeviceCiphertext{
			{TargetDeviceID: "bob-1", Ciphertext: []byte("ct"), Kind: pbe2ee.SignalMessageKind_SIGNAL_MESSAGE_KIND_PREKEY},
		},
	}
}

func wireMessage() *sdkws.MsgData {
	return &sdkws.MsgData{
		SendID:      "alice",
		RecvID:      "bob",
		SessionType: constant.SingleChatType,
		ClientMsgID: "client-1",
		ContentType: 101,
		Content:     []byte("{\"content\":\"hello\"}"),
	}
}

func TestAttachEnvelopeClearsThePlaintextBodyAndBindsTheEnvelope(t *testing.T) {
	msg := wireMessage()
	env := wireEnvelope()

	if err := AttachEnvelope(msg, env); err != nil {
		t.Fatalf("AttachEnvelope: %v", err)
	}
	if len(msg.Content) != 0 {
		t.Fatalf("a message that carries an envelope must never carry a plaintext body, got %q", msg.Content)
	}
	if msg.E2EeEnvelope != env {
		t.Fatal("the envelope must be bound to the message")
	}
	if !HasEnvelope(msg) {
		t.Fatal("HasEnvelope must report the bound envelope")
	}
	if EnvelopeOf(msg) != env {
		t.Fatal("EnvelopeOf must return the bound envelope")
	}
}

func TestAttachEnvelopeRefusesAGroupMessage(t *testing.T) {
	msg := wireMessage()
	msg.SessionType = 2 // group chat
	msg.GroupID = "group-1"

	if err := AttachEnvelope(msg, wireEnvelope()); err == nil {
		t.Fatal("Signal is single chat only: a group message must be refused")
	}
	if msg.E2EeEnvelope != nil {
		t.Fatal("a refused message must carry no envelope")
	}
	if len(msg.Content) == 0 {
		t.Fatal("a refused message must keep its body untouched")
	}
}

func TestAttachEnvelopeRefusesAnEnvelopeOfAnotherSender(t *testing.T) {
	msg := wireMessage()
	env := wireEnvelope()
	env.SenderUserID = "carol"

	if err := AttachEnvelope(msg, env); err == nil {
		t.Fatal("an envelope whose sender is not the sending account must be refused")
	}
	if msg.E2EeEnvelope != nil {
		t.Fatal("a refused message must carry no envelope")
	}
}

func TestAttachEnvelopeRefusesAnIncompleteEnvelope(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(env *pbe2ee.EncryptedEnvelope)
	}{
		{"unknown version", func(env *pbe2ee.EncryptedEnvelope) { env.EnvelopeVersion = EnvelopeVersion + 1 }},
		{"wrong protocol", func(env *pbe2ee.EncryptedEnvelope) { env.Protocol = pbe2ee.ProtocolKind_PROTOCOL_KIND_MLS }},
		{"no cipher suite", func(env *pbe2ee.EncryptedEnvelope) { env.CipherSuite = "" }},
		{"no sender device", func(env *pbe2ee.EncryptedEnvelope) { env.SenderDeviceID = "" }},
		{"no conversation", func(env *pbe2ee.EncryptedEnvelope) { env.ConversationID = "" }},
		{"no ciphertext", func(env *pbe2ee.EncryptedEnvelope) { env.DeviceCiphertexts = nil }},
		{"empty device entry", func(env *pbe2ee.EncryptedEnvelope) { env.DeviceCiphertexts = []*pbe2ee.DeviceCiphertext{nil} }},
		{"no target device", func(env *pbe2ee.EncryptedEnvelope) {
			env.DeviceCiphertexts[0].TargetDeviceID = ""
		}},
		{"no ciphertext bytes", func(env *pbe2ee.EncryptedEnvelope) {
			env.DeviceCiphertexts[0].Ciphertext = nil
		}},
		{"unspecified kind", func(env *pbe2ee.EncryptedEnvelope) {
			env.DeviceCiphertexts[0].Kind = pbe2ee.SignalMessageKind_SIGNAL_MESSAGE_KIND_UNSPECIFIED
		}},
	}
	for _, tc := range cases {
		msg := wireMessage()
		env := wireEnvelope()
		tc.mutate(env)
		if err := AttachEnvelope(msg, env); err == nil {
			t.Fatalf("%s: the envelope must be refused", tc.name)
		}
		if msg.E2EeEnvelope != nil {
			t.Fatalf("%s: a refused message must carry no envelope", tc.name)
		}
		if len(msg.Content) == 0 {
			t.Fatalf("%s: a refused message must keep its body untouched", tc.name)
		}
	}

	if err := AttachEnvelope(nil, wireEnvelope()); err == nil {
		t.Fatal("a nil message must be refused")
	}
	if err := AttachEnvelope(wireMessage(), nil); err == nil {
		t.Fatal("a nil envelope must be refused")
	}
}

func TestAttachEnvelopeRefusesToOverwriteAnExistingEnvelope(t *testing.T) {
	msg := wireMessage()
	first := wireEnvelope()
	if err := AttachEnvelope(msg, first); err != nil {
		t.Fatalf("AttachEnvelope: %v", err)
	}

	second := wireEnvelope()
	second.DeviceCiphertexts[0].Ciphertext = []byte("other")
	if err := AttachEnvelope(msg, second); err == nil {
		t.Fatal("an existing envelope must never be silently replaced")
	}
	if msg.E2EeEnvelope != first {
		t.Fatal("the bound envelope must stay the first one")
	}
}

func TestEnvelopeOfReturnsNothingWithoutAnEnvelope(t *testing.T) {
	msg := wireMessage()
	if HasEnvelope(msg) {
		t.Fatal("a plaintext message carries no envelope")
	}
	if EnvelopeOf(msg) != nil {
		t.Fatal("EnvelopeOf must return nothing for a plaintext message")
	}
	if EnvelopeOf(nil) != nil {
		t.Fatal("EnvelopeOf must be nil safe")
	}
}

// The push information an application hands to the SDK.
func callerPushInfo() *sdkws.OfflinePushInfo {
	return &sdkws.OfflinePushInfo{
		Title:         "alice",
		Desc:          "the body of the message",
		Ex:            "an extension the application wrote",
		SignalInfo:    "a signal payload the application wrote",
		IOSPushSound:  "ding.caf",
		IOSBadgeCount: true,
	}
}

// A message that carries an envelope must not carry the text an application
// wrote for a push notification: the server turns that text into the
// notification it sends and stores it next to the message.
func TestAttachEnvelopeClearsThePushTextTheCallerProvided(t *testing.T) {
	msg := wireMessage()
	caller := callerPushInfo()
	msg.OfflinePushInfo = caller

	if err := AttachEnvelope(msg, wireEnvelope()); err != nil {
		t.Fatalf("AttachEnvelope: %v", err)
	}

	got := msg.OfflinePushInfo
	if got == nil {
		t.Fatal("the push options must stay: only the text is removed")
	}
	if got.Title != "" || got.Desc != "" || got.Ex != "" || got.SignalInfo != "" {
		t.Fatalf("the push text reached the wire: title=%q desc=%q ex=%q signalInfo=%q",
			got.Title, got.Desc, got.Ex, got.SignalInfo)
	}
	if got.IOSPushSound != "ding.caf" || !got.IOSBadgeCount {
		t.Fatalf("the push options were lost: sound=%q badge=%v", got.IOSPushSound, got.IOSBadgeCount)
	}
	if caller.Title != "alice" {
		t.Fatalf("the push information of the caller was rewritten: %+v", caller)
	}
}

func TestARefusedMessageKeepsItsPushInformation(t *testing.T) {
	msg := wireMessage()
	msg.SessionType = 2 // group chat
	msg.GroupID = "group-1"
	msg.OfflinePushInfo = callerPushInfo()

	if err := AttachEnvelope(msg, wireEnvelope()); err == nil {
		t.Fatal("Signal is single chat only: a group message must be refused")
	}

	info := msg.OfflinePushInfo
	if info.Title != "alice" || info.Desc != "the body of the message" ||
		info.Ex != "an extension the application wrote" ||
		info.SignalInfo != "a signal payload the application wrote" {
		t.Fatalf("a refused message must keep its push information: %+v", info)
	}
}

func TestAMessageWithoutPushInformationStaysWithoutOne(t *testing.T) {
	msg := wireMessage()

	if err := AttachEnvelope(msg, wireEnvelope()); err != nil {
		t.Fatalf("AttachEnvelope: %v", err)
	}

	if msg.OfflinePushInfo != nil {
		t.Fatalf("a message that carried no push information must carry none: %+v", msg.OfflinePushInfo)
	}
}
