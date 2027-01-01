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

// A control message of a group is sent without a body, without an unread
// count and without a push: it is not chat.

const (
	sendKindCommit  = pbe2ee.MLSMessageKind_MLS_MESSAGE_KIND_COMMIT
	sendKindWelcome = pbe2ee.MLSMessageKind_MLS_MESSAGE_KIND_WELCOME
	sendKindApp     = pbe2ee.MLSMessageKind_MLS_MESSAGE_KIND_APPLICATION
)

func controlBuildingEngine() *fakeMLSEngine {
	return &fakeMLSEngine{
		control: func(conversationID string, kind pbe2ee.MLSMessageKind, message []byte) (*pbe2ee.EncryptedEnvelope, error) {
			env := controlGroupEnvelope(kind, "user-a", "device-a", conversationID)
			env.Mls.Message = append([]byte(nil), message...)
			return env, nil
		},
	}
}

func TestBuildMLSControlMessageCarriesTheEnvelopeWithoutABody(t *testing.T) {
	engine := controlBuildingEngine()

	ws, err := buildMLSControlMessage(context.Background(), engine, "user-a", groupConversation, "group-1", "control-1",
		sendKindCommit, []byte("commit-bytes"))
	if err != nil {
		t.Fatalf("buildMLSControlMessage: %v", err)
	}
	if ws.GetE2EeEnvelope() == nil {
		t.Fatal("the wire message must carry the envelope")
	}
	if len(ws.Content) != 0 {
		t.Fatalf("a control message must carry no body: %q", ws.Content)
	}
	if ws.SendID != "user-a" || ws.GroupID != "group-1" || ws.ClientMsgID != "control-1" {
		t.Fatalf("wire identity = %s/%s/%s", ws.SendID, ws.GroupID, ws.ClientMsgID)
	}
	if ws.SessionType != constant.ReadGroupChatType {
		t.Fatalf("session type = %d, want a group chat", ws.SessionType)
	}
	if ws.ContentType < constant.NotificationBegin || ws.ContentType > constant.NotificationEnd {
		t.Fatalf("content type = %d, want a notification type", ws.ContentType)
	}
	if engine.controlBuildCalls != 1 {
		t.Fatalf("control envelope calls = %d, want 1", engine.controlBuildCalls)
	}
}

func TestBuildMLSControlMessageSuppressesUnreadAndPush(t *testing.T) {
	ws, err := buildMLSControlMessage(context.Background(), controlBuildingEngine(), "user-a", groupConversation,
		"group-1", "control-2", sendKindWelcome, []byte("welcome-bytes"))
	if err != nil {
		t.Fatalf("buildMLSControlMessage: %v", err)
	}
	for _, key := range []string{constant.IsUnreadCount, constant.IsOfflinePush, constant.IsConversationUpdate} {
		if value, ok := ws.Options[key]; !ok || value {
			t.Fatalf("option %q = %v (set %v), want false", key, value, ok)
		}
	}
}

// A control message must not update the conversation of the sender either:
// it is not chat, and a change of the members of a group must leave no trace
// in a conversation list.
func TestBuildMLSControlMessageSuppressesTheSenderConversationUpdate(t *testing.T) {
	ws, err := buildMLSControlMessage(context.Background(), controlBuildingEngine(), "user-a", groupConversation,
		"group-1", "control-8", sendKindCommit, []byte("commit-bytes"))
	if err != nil {
		t.Fatalf("buildMLSControlMessage: %v", err)
	}
	if value, ok := ws.Options[constant.IsSenderConversationUpdate]; !ok || value {
		t.Fatalf("option %q = %v (set %v), want false", constant.IsSenderConversationUpdate, value, ok)
	}
}

func TestBuildMLSControlMessageRefusesAnApplicationKind(t *testing.T) {
	engine := controlBuildingEngine()

	_, err := buildMLSControlMessage(context.Background(), engine, "user-a", groupConversation, "group-1", "control-3",
		sendKindApp, []byte("bytes"))
	if !errors.Is(err, ErrE2EERejected) {
		t.Fatalf("err = %v, want ErrE2EERejected", err)
	}
	if engine.controlBuildCalls != 0 {
		t.Fatal("a refused kind must not reach the engine")
	}
}

func TestBuildMLSControlMessageRefusesAnIncompleteRequest(t *testing.T) {
	engine := controlBuildingEngine()

	cases := map[string]func() error{
		"no conversation": func() error {
			_, err := buildMLSControlMessage(context.Background(), engine, "user-a", "", "group-1", "c", sendKindCommit, []byte("b"))
			return err
		},
		"no group": func() error {
			_, err := buildMLSControlMessage(context.Background(), engine, "user-a", groupConversation, "", "c", sendKindCommit, []byte("b"))
			return err
		},
		"no message id": func() error {
			_, err := buildMLSControlMessage(context.Background(), engine, "user-a", groupConversation, "group-1", "", sendKindCommit, []byte("b"))
			return err
		},
		"no control message": func() error {
			_, err := buildMLSControlMessage(context.Background(), engine, "user-a", groupConversation, "group-1", "c", sendKindCommit, nil)
			return err
		},
	}
	for name, run := range cases {
		if err := run(); !errors.Is(err, ErrE2EERejected) {
			t.Fatalf("%s: err = %v, want ErrE2EERejected", name, err)
		}
	}
	if engine.controlBuildCalls != 0 {
		t.Fatal("an incomplete request must not reach the engine")
	}
}

func TestBuildMLSControlMessageRefusesWithoutAnEngine(t *testing.T) {
	_, err := buildMLSControlMessage(context.Background(), nil, "user-a", groupConversation, "group-1", "control-4",
		sendKindCommit, []byte("bytes"))
	if !errors.Is(err, ErrE2EENotReady) {
		t.Fatalf("err = %v, want ErrE2EENotReady", err)
	}
}

func TestBuildMLSControlMessageRefusesWhenTheEnvelopeCannotBeBuilt(t *testing.T) {
	engine := &fakeMLSEngine{
		control: func(string, pbe2ee.MLSMessageKind, []byte) (*pbe2ee.EncryptedEnvelope, error) {
			return nil, e2eemls.ErrLocalDeviceNotEligible
		},
	}

	_, err := buildMLSControlMessage(context.Background(), engine, "user-a", groupConversation, "group-1", "control-5",
		sendKindCommit, []byte("bytes"))
	if !errors.Is(err, e2eemls.ErrLocalDeviceNotEligible) {
		t.Fatalf("err = %v, want e2eemls.ErrLocalDeviceNotEligible", err)
	}
}

// A session without a connection sends nothing, and a control message it
// cannot build is never sent.
func TestSendMLSControlMessageRefusesWithoutAConnection(t *testing.T) {
	c := newConversationWith(E2EEPolicy{MLSEngine: controlBuildingEngine(), Required: true})

	err := c.SendMLSControlMessage(context.Background(), groupConversation, "group-1", "control-6", sendKindCommit, []byte("bytes"))
	if err == nil {
		t.Fatal("a session without a connection must not report a sent control message")
	}
}

func TestSendMLSControlMessageRefusesWhenTheEnvelopeCannotBeBuilt(t *testing.T) {
	engine := &fakeMLSEngine{
		control: func(string, pbe2ee.MLSMessageKind, []byte) (*pbe2ee.EncryptedEnvelope, error) {
			return nil, errors.New("no envelope")
		},
	}
	c := newConversationWith(E2EEPolicy{MLSEngine: engine, Required: true})

	if err := c.SendMLSControlMessage(context.Background(), groupConversation, "group-1", "control-7", sendKindCommit, []byte("bytes")); err == nil {
		t.Fatal("a control message that cannot be built must not be sent")
	}
}

var _ = sdkws.MsgData{}