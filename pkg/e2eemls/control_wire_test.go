package e2eemls

import (
	"testing"

	"github.com/openimsdk/openim-sdk-core/v3/pkg/constant"
	pbe2ee "github.com/openimsdk/protocol/e2ee"
)

// A control message changes who holds the secrets of a group. It carries no
// body, and it must carry no push text either.

// controlWireEnvelope is the envelope of a Commit of a group of this package.
func controlWireEnvelope(conversationID string) *pbe2ee.EncryptedEnvelope {
	env := wireEnvelope(conversationID)
	env.Mls.Kind = pbe2ee.MLSMessageKind_MLS_MESSAGE_KIND_COMMIT
	return env
}

func TestAttachControlEnvelopeClearsThePushTextTheCallerProvided(t *testing.T) {
	msg := wireGroupMessage()
	caller := callerPushInfo()
	msg.OfflinePushInfo = caller

	if err := AttachControlEnvelope(msg, controlWireEnvelope("g_group-1")); err != nil {
		t.Fatalf("AttachControlEnvelope: %v", err)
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

func TestARefusedControlMessageKeepsItsPushInformation(t *testing.T) {
	msg := wireGroupMessage()
	msg.SessionType = constant.SingleChatType
	msg.GroupID = ""
	msg.OfflinePushInfo = callerPushInfo()

	if err := AttachControlEnvelope(msg, controlWireEnvelope("g_group-1")); err == nil {
		t.Fatal("mls carries group chats only")
	}

	info := msg.OfflinePushInfo
	if info.Title != "alice" || info.Desc != "the body of the message" ||
		info.Ex != "an extension the application wrote" ||
		info.SignalInfo != "a signal payload the application wrote" {
		t.Fatalf("a refused control message must keep its push information: %+v", info)
	}
}
