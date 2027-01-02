package conversation_msg

import (
	"context"
	"errors"
	"testing"

	"github.com/openimsdk/openim-sdk-core/v3/pkg/constant"
	"github.com/openimsdk/openim-sdk-core/v3/pkg/db/db_interface"
	"github.com/openimsdk/openim-sdk-core/v3/pkg/db/model_struct"
	"github.com/openimsdk/openim-sdk-core/v3/pkg/e2eesignal"
	"github.com/openimsdk/openim-sdk-core/v3/sdk_struct"
	pbe2ee "github.com/openimsdk/protocol/e2ee"
	pbmsg "github.com/openimsdk/protocol/msg"
	"github.com/openimsdk/protocol/sdkws"
)

// The boundary of what the server may put into this device.
//
// A message the inbound boundary refused must not reach the application
// through a side door: not through the list a history page returns, not
// through a notification that rewrites a stored message and not through the
// answer to a message this device sent.

// stubInboundBoundaryDB records what the boundary let through to the store.
// Every method it does not implement is the embedded nil interface, so a call
// to one of them panics: a test that must not touch the store fails loudly.
type stubInboundBoundaryDB struct {
	db_interface.DataBase
	inserted []*model_struct.LocalChatLog
	updated  []*model_struct.LocalChatLog
}

func (s *stubInboundBoundaryDB) GetMessagesByClientMsgIDs(context.Context, string, []string) ([]*model_struct.LocalChatLog, error) {
	return nil, nil
}

func (s *stubInboundBoundaryDB) GetConversation(context.Context, string) (*model_struct.LocalConversation, error) {
	return nil, errors.New("stubInboundBoundaryDB: this device knows no conversation")
}

func (s *stubInboundBoundaryDB) BatchInsertMessageList(_ context.Context, _ string, list []*model_struct.LocalChatLog) error {
	s.inserted = append(s.inserted, list...)
	return nil
}

func (s *stubInboundBoundaryDB) UpdateMessage(_ context.Context, _ string, message *model_struct.LocalChatLog) error {
	s.updated = append(s.updated, message)
	return nil
}

// TestARefusedPulledMessageNeverReachesTheHistoryList pins the side door of
// the history: the pull result the caller turns into the list of a history
// page must hold only the messages the boundary opened.
func TestARefusedPulledMessageNeverReachesTheHistoryList(t *testing.T) {
	engine := &fakeEngine{open: func(*pbe2ee.EncryptedEnvelope) (*e2eesignal.Opened, error) {
		return &e2eesignal.Opened{Plaintext: []byte(`{"text":"opened by this device"}`)}, nil
	}}
	c := newConversationWith(E2EEPolicy{Engine: engine, Required: true})
	c.loginUserID = "user-a"
	store := &stubInboundBoundaryDB{}
	c.SetDataBase(store)

	// A message that arrived without an envelope while encryption is active:
	// nothing authenticates it and the boundary refuses it.
	refused := &sdkws.MsgData{
		ClientMsgID: "refused-1",
		SendID:      "user-b",
		RecvID:      "user-a",
		SessionType: constant.SingleChatType,
		ContentType: constant.Text,
		Content:     []byte(`{"text":"a body the server wrote"}`),
	}
	opened := inboundMessage()
	pulled := &sdkws.PullMsgs{Msgs: []*sdkws.MsgData{refused, opened}}
	pullData := map[string]*sdkws.PullMsgs{"si_user-a_user-b": pulled}
	var list []*model_struct.LocalChatLog

	c.pullMessageIntoTable(context.Background(), pullData, &list)

	if len(pulled.Msgs) != 1 || pulled.Msgs[0].ClientMsgID != opened.ClientMsgID {
		t.Fatalf("the pull result carries %d messages, want only the opened one", len(pulled.Msgs))
	}
	if len(store.inserted) != 1 {
		t.Fatalf("the store received %d messages, want 1", len(store.inserted))
	}
	if store.inserted[0].ClientMsgID != opened.ClientMsgID {
		t.Fatalf("the store received %q, want %q", store.inserted[0].ClientMsgID, opened.ClientMsgID)
	}
	if store.inserted[0].Content != `{"text":"opened by this device"}` {
		t.Fatalf("the stored body is %q, want the body this device opened", store.inserted[0].Content)
	}
	if len(list) != 0 {
		t.Fatalf("the pull path added %d messages to the history list", len(list))
	}
}

// modifyNotification builds a notification that asks this device to replace
// the body of a stored message.
func modifyNotification() *sdkws.MsgData {
	return &sdkws.MsgData{
		ContentType: constant.ModifyMessageNotification,
		Content:     []byte(`{"detail":"{}"}`),
	}
}

// TestAModifyNotificationIsRefusedWhileEncryptionIsActive pins the side door
// of a notification: the server holds no key, so what it asks this device to
// write into a stored message is never applied.
func TestAModifyNotificationIsRefusedWhileEncryptionIsActive(t *testing.T) {
	c := newConversationWith(E2EEPolicy{Engine: &fakeEngine{}, Required: true})
	store := &stubInboundBoundaryDB{}
	c.SetDataBase(store)

	err := c.doModifyMessage(context.Background(), modifyNotification())

	if !errors.Is(err, ErrE2EEServerRewriteRefused) {
		t.Fatalf("err = %v, want ErrE2EEServerRewriteRefused", err)
	}
	if len(store.inserted)+len(store.updated) != 0 {
		t.Fatalf("a refused notification reached the store")
	}
}

// TestAStreamNotificationIsRefusedWhileEncryptionIsActive pins the same door
// for the packets of a streaming message.
func TestAStreamNotificationIsRefusedWhileEncryptionIsActive(t *testing.T) {
	c := newConversationWith(E2EEPolicy{Engine: &fakeEngine{}, Required: true})
	store := &stubInboundBoundaryDB{}
	c.SetDataBase(store)
	msg := &sdkws.MsgData{
		ContentType: constant.StreamMsgNotification,
		Content:     []byte(`{"detail":"{}"}`),
	}

	err := c.doStreamMsgNotification(context.Background(), msg)

	if !errors.Is(err, ErrE2EEServerRewriteRefused) {
		t.Fatalf("err = %v, want ErrE2EEServerRewriteRefused", err)
	}
	if len(store.inserted)+len(store.updated) != 0 {
		t.Fatalf("a refused notification reached the store")
	}
}

// The refusal must not reach past the boundary.
func TestTheServerRewriteGuardAllowsASessionWithoutEncryption(t *testing.T) {
	c := newConversationWith(E2EEPolicy{})

	if err := c.refuseServerRewriteWhenEncrypted(); err != nil {
		t.Fatalf("a session without encryption must keep these notifications: %v", err)
	}
}

// A session without encryption still reads these notifications: the guard
// must not answer for them.
func TestAModifyNotificationIsStillReadWithoutEncryption(t *testing.T) {
	c := newConversationWith(E2EEPolicy{})
	msg := &sdkws.MsgData{
		ContentType: constant.ModifyMessageNotification,
		Content:     []byte("this is not a notification"),
	}

	err := c.doModifyMessage(context.Background(), msg)

	if err == nil {
		t.Fatalf("a notification this build cannot read must fail")
	}
	if errors.Is(err, ErrE2EEServerRewriteRefused) {
		t.Fatalf("a session without encryption must keep reading these notifications: %v", err)
	}
}

// sentMessage is the local record of a message this device sent.
func sentMessage() *sdk_struct.MsgStruct {
	return &sdk_struct.MsgStruct{
		ClientMsgID: "client-msg-1",
		SendID:      "user-a",
		RecvID:      "user-b",
		SessionType: constant.SingleChatType,
		ContentType: constant.Text,
		Content:     `{"text":"hello"}`,
	}
}

// rewriteAnswer is the answer of a server that rewrote the message.
func rewriteAnswer() *pbmsg.SendMsgResp {
	return &pbmsg.SendMsgResp{
		SendTime:    42,
		ServerMsgID: "server-1",
		Modify: &sdkws.MsgData{
			ClientMsgID: "client-msg-1",
			SendID:      "user-a",
			RecvID:      "user-b",
			SessionType: constant.SingleChatType,
			ContentType: constant.Text,
			Content:     []byte(`{"text":"rewritten by the server"}`),
		},
	}
}

// TestARewriteOfASentMessageIsNotAppliedWhileEncryptionIsActive pins the side
// door of the answer to a message this device sent: what the server sends
// back must not replace the record of an encrypted message.
func TestARewriteOfASentMessageIsNotAppliedWhileEncryptionIsActive(t *testing.T) {
	c := newConversationWith(E2EEPolicy{Engine: &fakeEngine{}, Required: true})
	store := &stubInboundBoundaryDB{}
	c.SetDataBase(store)
	s := sentMessage()

	if err := c.applySendResponse(context.Background(), s, outboundMessage(), rewriteAnswer()); err != nil {
		t.Fatalf("applySendResponse: %v", err)
	}

	if s.Content != `{"text":"hello"}` {
		t.Fatalf("the record of the message was rewritten: %q", s.Content)
	}
	if len(store.updated) != 0 {
		t.Fatalf("the rewrite reached the store")
	}
	if s.SendTime != 42 || s.ServerMsgID != "server-1" || s.Status != constant.MsgStatusSendSuccess {
		t.Fatalf("the answer of the server was lost: %+v", s)
	}
}

// A session without encryption still applies what the server sends back.
func TestARewriteOfASentMessageIsStillAppliedWithoutEncryption(t *testing.T) {
	c := newConversationWith(E2EEPolicy{})
	store := &stubInboundBoundaryDB{}
	c.SetDataBase(store)
	s := sentMessage()

	if err := c.applySendResponse(context.Background(), s, outboundMessage(), rewriteAnswer()); err != nil {
		t.Fatalf("applySendResponse: %v", err)
	}

	if len(store.updated) != 1 {
		t.Fatalf("the store received %d rewrites, want 1", len(store.updated))
	}
	if store.updated[0].Content != `{"text":"rewritten by the server"}` {
		t.Fatalf("the store received %q, want the body the server sent", store.updated[0].Content)
	}
}
