package conversation_msg

import (
	"context"
	"errors"
	"testing"

	"github.com/openimsdk/openim-sdk-core/v3/open_im_sdk_callback"
	"github.com/openimsdk/openim-sdk-core/v3/pkg/constant"
	"github.com/openimsdk/openim-sdk-core/v3/pkg/db/model_struct"
	"github.com/openimsdk/protocol/sdkws"
)

// An input state is not chat, but it is a message this device sends to the
// server and a message it accepts from it. While end-to-end encryption is
// active it must not leave this process in plaintext and an input state that
// arrives must not drive the state of this device: nothing authenticates the
// account it names.

// recordingConversationListener records what the conversation layer reported
// to the application.
type recordingConversationListener struct {
	inputStates []string
}

func (r *recordingConversationListener) OnSyncServerStart(bool)                 {}
func (r *recordingConversationListener) OnSyncServerFinish(bool)                {}
func (r *recordingConversationListener) OnSyncServerProgress(int)               {}
func (r *recordingConversationListener) OnSyncServerFailed(bool)                {}
func (r *recordingConversationListener) OnNewConversation(string)               {}
func (r *recordingConversationListener) OnConversationChanged(string)           {}
func (r *recordingConversationListener) OnTotalUnreadMessageCountChanged(int32) {}

func (r *recordingConversationListener) OnConversationUserInputStatusChanged(change string) {
	r.inputStates = append(r.inputStates, change)
}

func TestTypingStatusUpdateIsRefusedWhileEncryptionIsActive(t *testing.T) {
	c := newConversationWith(E2EEPolicy{Engine: &fakeEngine{}, Required: true})

	err := c.typingStatusUpdate(context.Background(), "user-b", "a tip the caller supplied")
	if !errors.Is(err, ErrE2EETypingRefused) {
		t.Fatalf("err = %v, want ErrE2EETypingRefused", err)
	}
}

func TestChangeInputStatesIsRefusedWhileEncryptionIsActive(t *testing.T) {
	c := newConversationWith(E2EEPolicy{Engine: &fakeEngine{}, Required: true})
	e := newTyping(c)

	err := e.sendMsg(context.Background(), &model_struct.LocalConversation{
		ConversationID:   "si_user-a_user-b",
		UserID:           "user-b",
		ConversationType: constant.SingleChatType,
	}, true)
	if !errors.Is(err, ErrE2EETypingRefused) {
		t.Fatalf("err = %v, want ErrE2EETypingRefused", err)
	}
}

// The refusal must not reach past the boundary: a session without encryption
// keeps its input states exactly as before.
func TestTheInputStateGuardAllowsASessionWithoutEncryption(t *testing.T) {
	c := newConversationWith(E2EEPolicy{})

	if err := c.refuseInputStateWhenEncrypted(); err != nil {
		t.Fatalf("a session without encryption must keep its input states: %v", err)
	}
}

func TestAnInputStateThatArrivesWhileEncryptionIsActiveChangesNothing(t *testing.T) {
	c := newConversationWith(E2EEPolicy{Engine: &fakeEngine{}, Required: true})
	c.loginUserID = "user-a"
	listener := &recordingConversationListener{}
	c.ConversationListener = func() open_im_sdk_callback.OnConversationListener { return listener }
	e := newTyping(c)
	if len(e.platformIDs) == 0 {
		t.Fatal("this build names no platform, so no input state could ever arrive")
	}
	msg := &sdkws.MsgData{
		ClientMsgID:      "typing-1",
		SendID:           "user-b",
		RecvID:           "user-a",
		SessionType:      constant.SingleChatType,
		ContentType:      constant.Typing,
		SenderPlatformID: e.platformIDs[0],
		Content:          []byte(`{"msgTips":"yes"}`),
	}

	e.onNewMsg(context.Background(), msg)

	if states := e.GetInputStates("si_user-a_user-b", "user-b"); len(states) != 0 {
		t.Fatalf("an unauthenticated input state changed the state of this device: %v", states)
	}
	if len(listener.inputStates) != 0 {
		t.Fatalf("an unauthenticated input state reached the application: %v", listener.inputStates)
	}
}

// A session without encryption keeps accepting input states: the refusal
// must not reach past the boundary.
func TestAnInputStateThatArrivesWithoutEncryptionStillChangesTheState(t *testing.T) {
	c := newConversationWith(E2EEPolicy{})
	c.loginUserID = "user-a"
	listener := &recordingConversationListener{}
	c.ConversationListener = func() open_im_sdk_callback.OnConversationListener { return listener }
	e := newTyping(c)
	if len(e.platformIDs) == 0 {
		t.Fatal("this build names no platform, so no input state could ever arrive")
	}
	msg := &sdkws.MsgData{
		ClientMsgID:      "typing-2",
		SendID:           "user-b",
		RecvID:           "user-a",
		SessionType:      constant.SingleChatType,
		ContentType:      constant.Typing,
		SenderPlatformID: e.platformIDs[0],
		Content:          []byte(`{"msgTips":"yes"}`),
	}

	e.onNewMsg(context.Background(), msg)

	if states := e.GetInputStates("si_user-a_user-b", "user-b"); len(states) != 1 {
		t.Fatalf("a session without encryption must keep its input states, got %v", states)
	}
	if len(listener.inputStates) != 1 {
		t.Fatalf("the application was told %d times, want 1", len(listener.inputStates))
	}
}
