package e2eemls

import (
	"testing"

	"github.com/openimsdk/openim-sdk-core/v3/pkg/constant"
	pbe2ee "github.com/openimsdk/protocol/e2ee"
	"github.com/openimsdk/protocol/sdkws"
)

func wireGroupMessage() *sdkws.MsgData {
	return &sdkws.MsgData{
		ClientMsgID: "client-msg-1",
		SendID:      "user-a",
		GroupID:     "group-1",
		SessionType: constant.ReadGroupChatType,
		ContentType: constant.Text,
		Content:     []byte(`{"text":"hello"}`),
	}
}

func wireEnvelope(conversationID string) *pbe2ee.EncryptedEnvelope {
	groupID, err := GroupID(conversationID)
	if err != nil {
		panic(err)
	}
	return &pbe2ee.EncryptedEnvelope{
		EnvelopeVersion: EnvelopeVersion,
		Protocol:        pbe2ee.ProtocolKind_PROTOCOL_KIND_MLS,
		CipherSuite:     CipherSuite,
		SenderUserID:    "user-a",
		SenderDeviceID:  "device-a",
		ConversationID:  conversationID,
		Mls: &pbe2ee.MLSMessage{
			Message: []byte("mls-ciphertext"),
			GroupID: string(groupID),
			Epoch:   3,
			Kind:    pbe2ee.MLSMessageKind_MLS_MESSAGE_KIND_APPLICATION,
		},
	}
}

func TestAttachEnvelopeBindsAndClearsTheBody(t *testing.T) {
	msg := wireGroupMessage()
	env := wireEnvelope("g_group-1")

	if err := AttachEnvelope(msg, env); err != nil {
		t.Fatalf("AttachEnvelope: %v", err)
	}
	if msg.GetE2EeEnvelope() != env {
		t.Fatal("the envelope was not attached")
	}
	if len(msg.Content) != 0 {
		t.Fatalf("the plaintext body survived sealing: %q", msg.Content)
	}
	if !HasEnvelope(msg) || EnvelopeOf(msg) != env {
		t.Fatal("the message must report its envelope")
	}
}

func TestAttachEnvelopeRefusesASingleChat(t *testing.T) {
	msg := wireGroupMessage()
	msg.SessionType = constant.SingleChatType
	msg.GroupID = ""
	env := wireEnvelope("g_group-1")

	if err := AttachEnvelope(msg, env); err == nil {
		t.Fatal("mls carries group chats only")
	}
	if len(msg.Content) == 0 || msg.GetE2EeEnvelope() != nil {
		t.Fatal("a refused message must be left untouched")
	}
}

func TestAttachEnvelopeRefusesAMessageThatAlreadyCarriesAnEnvelope(t *testing.T) {
	msg := wireGroupMessage()
	msg.E2EeEnvelope = wireEnvelope("g_group-1")
	env := wireEnvelope("g_group-1")

	if err := AttachEnvelope(msg, env); err == nil {
		t.Fatal("a message that already carries an envelope must be refused")
	}
	if msg.GetE2EeEnvelope() == env {
		t.Fatal("the envelope must not be replaced")
	}
}

func TestAttachEnvelopeRefusesAnotherSender(t *testing.T) {
	msg := wireGroupMessage()
	msg.SendID = "user-b"
	env := wireEnvelope("g_group-1")

	if err := AttachEnvelope(msg, env); err == nil {
		t.Fatal("an envelope of another sender must be refused")
	}
}

func TestAttachEnvelopeRefusesAnEnvelopeThatMustNotReachTheWire(t *testing.T) {
	for name, mutate := range map[string]func(*pbe2ee.EncryptedEnvelope){
		"another version": func(e *pbe2ee.EncryptedEnvelope) { e.EnvelopeVersion = 2 },
		"another protocol": func(e *pbe2ee.EncryptedEnvelope) {
			e.Protocol = pbe2ee.ProtocolKind_PROTOCOL_KIND_SIGNAL
		},
		"no cipher suite": func(e *pbe2ee.EncryptedEnvelope) { e.CipherSuite = "" },
		"no sender":       func(e *pbe2ee.EncryptedEnvelope) { e.SenderUserID = "" },
		"no conversation": func(e *pbe2ee.EncryptedEnvelope) { e.ConversationID = "" },
		"no mls message":  func(e *pbe2ee.EncryptedEnvelope) { e.Mls = nil },
		"an empty mls message": func(e *pbe2ee.EncryptedEnvelope) {
			e.Mls.Message = nil
		},
		"a commit": func(e *pbe2ee.EncryptedEnvelope) {
			e.Mls.Kind = pbe2ee.MLSMessageKind_MLS_MESSAGE_KIND_COMMIT
		},
		"a group of another conversation": func(e *pbe2ee.EncryptedEnvelope) {
			other, err := GroupID("g_group-2")
			if err != nil {
				panic(err)
			}
			e.Mls.GroupID = string(other)
		},
	} {
		msg := wireGroupMessage()
		env := wireEnvelope("g_group-1")
		mutate(env)
		if err := AttachEnvelope(msg, env); err == nil {
			t.Fatalf("%s must be refused", name)
		}
		if len(msg.Content) == 0 || msg.GetE2EeEnvelope() != nil {
			t.Fatalf("%s: a refused message must be left untouched", name)
		}
	}
}

func TestAttachEnvelopeRefusesAMissingMessageOrEnvelope(t *testing.T) {
	if err := AttachEnvelope(nil, wireEnvelope("g_group-1")); err == nil {
		t.Fatal("a missing message must be refused")
	}
	if err := AttachEnvelope(wireGroupMessage(), nil); err == nil {
		t.Fatal("a missing envelope must be refused")
	}
	if EnvelopeOf(nil) != nil || HasEnvelope(nil) {
		t.Fatal("a missing message carries no envelope")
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
	msg := wireGroupMessage()
	caller := callerPushInfo()
	msg.OfflinePushInfo = caller

	if err := AttachEnvelope(msg, wireEnvelope("g_group-1")); err != nil {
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
	msg := wireGroupMessage()
	msg.SessionType = constant.SingleChatType
	msg.GroupID = ""
	msg.OfflinePushInfo = callerPushInfo()

	if err := AttachEnvelope(msg, wireEnvelope("g_group-1")); err == nil {
		t.Fatal("mls carries group chats only")
	}

	info := msg.OfflinePushInfo
	if info.Title != "alice" || info.Desc != "the body of the message" ||
		info.Ex != "an extension the application wrote" ||
		info.SignalInfo != "a signal payload the application wrote" {
		t.Fatalf("a refused message must keep its push information: %+v", info)
	}
}

func TestAMessageWithoutPushInformationStaysWithoutOne(t *testing.T) {
	msg := wireGroupMessage()

	if err := AttachEnvelope(msg, wireEnvelope("g_group-1")); err != nil {
		t.Fatalf("AttachEnvelope: %v", err)
	}

	if msg.OfflinePushInfo != nil {
		t.Fatalf("a message that carried no push information must carry none: %+v", msg.OfflinePushInfo)
	}
}
