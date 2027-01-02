package conversation_msg

import (
	"context"
	"errors"
	"testing"

	"github.com/openimsdk/openim-sdk-core/v3/open_im_sdk_callback"
	"github.com/openimsdk/openim-sdk-core/v3/pkg/constant"
	"github.com/openimsdk/openim-sdk-core/v3/pkg/converter"
	"github.com/openimsdk/openim-sdk-core/v3/pkg/db/db_interface"
	"github.com/openimsdk/openim-sdk-core/v3/pkg/db/model_struct"
	"github.com/openimsdk/openim-sdk-core/v3/pkg/e2eesignal"
	"github.com/openimsdk/openim-sdk-core/v3/pkg/utils"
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

// A session without encryption is entitled to what the server sends: the
// refusals above must not cost it the rewrite of a stored message or the
// packets of a streaming message.

// stubRewriteMsgListener records the rewrites the layer announced.
type stubRewriteMsgListener struct {
	open_im_sdk_callback.OnAdvancedMsgListener
	modified []string
}

func (s *stubRewriteMsgListener) OnMessageModified(message string) {
	s.modified = append(s.modified, message)
}

// stubRewriteConversationListener records the conversations the layer changed.
type stubRewriteConversationListener struct {
	open_im_sdk_callback.OnConversationListener
	changed []string
}

func (s *stubRewriteConversationListener) OnConversationChanged(conversations string) {
	s.changed = append(s.changed, conversations)
}

// stubServerRewriteDB serves the one message a rewrite reads and records
// what the layer wrote. Every method it does not implement is the embedded
// nil interface, so a call to one of them panics.
type stubServerRewriteDB struct {
	db_interface.DataBase
	message      *model_struct.LocalChatLog
	conversation *model_struct.LocalConversation
	updated      []*model_struct.LocalChatLog
	columns      map[string]interface{}
}

func (s *stubServerRewriteDB) GetMessage(_ context.Context, _, _ string) (*model_struct.LocalChatLog, error) {
	return s.message, nil
}

func (s *stubServerRewriteDB) GetMessageBySeq(_ context.Context, _ string, _ int64) (*model_struct.LocalChatLog, error) {
	return s.message, nil
}

func (s *stubServerRewriteDB) UpdateMessage(_ context.Context, _ string, message *model_struct.LocalChatLog) error {
	s.updated = append(s.updated, message)
	return nil
}

func (s *stubServerRewriteDB) GetConversation(_ context.Context, _ string) (*model_struct.LocalConversation, error) {
	return s.conversation, nil
}

func (s *stubServerRewriteDB) UpdateColumnsConversation(_ context.Context, _ string, args map[string]interface{}) error {
	s.columns = args
	return nil
}

// newRewriteConversation builds a session without encryption that holds one
// stored message and whose conversation previews exactly that message.
func newRewriteConversation(message *model_struct.LocalChatLog) (*Conversation, *stubServerRewriteDB, *stubRewriteMsgListener, *stubRewriteConversationListener) {
	store := &stubServerRewriteDB{
		message: message,
		conversation: &model_struct.LocalConversation{
			ConversationID: "si_user-a_user-b",
			LatestMsg:      utils.StructToJsonString(converter.LocalChatLogToMsgStruct(message)),
		},
	}
	msgListener := &stubRewriteMsgListener{}
	conversationListener := &stubRewriteConversationListener{}
	c := newConversationWith(E2EEPolicy{})
	c.SetDataBase(store)
	c.SetMsgListener(func() open_im_sdk_callback.OnAdvancedMsgListener { return msgListener })
	c.ConversationListener = func() open_im_sdk_callback.OnConversationListener { return conversationListener }
	c.streamHandler = newStreamHandler(c)
	return c, store, msgListener, conversationListener
}

// previewOf returns the message the conversation previews after a rewrite.
func previewOf(t *testing.T, store *stubServerRewriteDB) *sdk_struct.MsgStruct {
	t.Helper()
	raw, ok := store.columns["latest_msg"].(string)
	if !ok {
		t.Fatalf("the preview of the conversation was not written: %v", store.columns)
	}
	var preview sdk_struct.MsgStruct
	if err := utils.JsonStringToStruct(raw, &preview); err != nil {
		t.Fatalf("parse the preview of the conversation: %v", err)
	}
	return &preview
}

// TestAModifyNotificationIsStillAppliedWithoutEncryption pins that the
// refusal cost a session without encryption nothing: the body of the stored
// message is replaced, the rewrite is recorded, the preview follows and the
// application is told.
func TestAModifyNotificationIsStillAppliedWithoutEncryption(t *testing.T) {
	stored := &model_struct.LocalChatLog{
		ClientMsgID: "client-msg-1",
		SendID:      "user-a",
		RecvID:      "user-b",
		SessionType: constant.SingleChatType,
		ContentType: constant.Text,
		Seq:         7,
		Content:     `{"content":"the body this device stored"}`,
	}
	c, store, msgListener, conversationListener := newRewriteConversation(stored)
	tips := &sdkws.ModifyMsgTips{
		ConversationID: "si_user-a_user-b",
		ClientMsgID:    "client-msg-1",
		NewContent:     `{"content":"the body the server sent"}`,
		Seq:            7,
		ModifiedTime:   42,
		UserID:         "user-a",
		ModifiedCount:  1,
	}
	msg := &sdkws.MsgData{
		ContentType: constant.ModifyMessageNotification,
		Content:     []byte(utils.StructToJsonString(&sdk_struct.NotificationElem{Detail: utils.StructToJsonString(tips)})),
	}

	if err := c.doModifyMessage(context.Background(), msg); err != nil {
		t.Fatalf("doModifyMessage: %v", err)
	}

	if len(store.updated) != 1 {
		t.Fatalf("the store received %d rewrites, want 1", len(store.updated))
	}
	if store.updated[0].Content != tips.NewContent {
		t.Fatalf("the stored body is %q, want %q", store.updated[0].Content, tips.NewContent)
	}
	var attached sdk_struct.AttachedInfoElem
	if err := utils.JsonStringToStruct(store.updated[0].AttachedInfo, &attached); err != nil {
		t.Fatalf("parse the attached info: %v", err)
	}
	if attached.LastModified == nil || attached.LastModified.UserID != "user-a" || attached.LastModified.ModifiedCount != 1 {
		t.Fatalf("the rewrite was not recorded: %+v", attached.LastModified)
	}
	if len(msgListener.modified) != 1 {
		t.Fatalf("the rewrite was announced %d times, want 1", len(msgListener.modified))
	}
	if len(conversationListener.changed) != 1 {
		t.Fatalf("the change of the conversation was announced %d times, want 1", len(conversationListener.changed))
	}
	preview := previewOf(t, store)
	if preview.TextElem == nil || preview.TextElem.Content != "the body the server sent" {
		t.Fatalf("the preview of the conversation still shows %+v", preview.TextElem)
	}
}

// TestAStreamNotificationIsStillAppliedWithoutEncryption pins the same for
// the packets of a streaming message: without encryption the server
// completes the message and this device merges what it sent.
func TestAStreamNotificationIsStillAppliedWithoutEncryption(t *testing.T) {
	stored := &model_struct.LocalChatLog{
		ClientMsgID: "stream-1",
		SendID:      "user-a",
		RecvID:      "user-b",
		SessionType: constant.SingleChatType,
		ContentType: constant.Stream,
		Seq:         7,
		Content:     utils.StructToJsonString(&sdk_struct.StreamElem{Content: "hel", Packets: []string{"hel"}}),
	}
	c, store, msgListener, conversationListener := newRewriteConversation(stored)
	tips := &sdkws.StreamMsgTips{
		ConversationID: "si_user-a_user-b",
		ClientMsgID:    "stream-1",
		StartIndex:     1,
		Packets:        []string{"lo"},
		End:            true,
	}
	msg := &sdkws.MsgData{
		ContentType: constant.StreamMsgNotification,
		Content:     []byte(utils.StructToJsonString(&sdk_struct.NotificationElem{Detail: utils.StructToJsonString(tips)})),
	}

	if err := c.doStreamMsgNotification(context.Background(), msg); err != nil {
		t.Fatalf("doStreamMsgNotification: %v", err)
	}

	if len(store.updated) != 1 {
		t.Fatalf("the store received %d rewrites, want 1", len(store.updated))
	}
	var merged sdk_struct.StreamElem
	if err := utils.JsonStringToStruct(store.updated[0].Content, &merged); err != nil {
		t.Fatalf("parse the merged message: %v", err)
	}
	if len(merged.Packets) != 2 || merged.Packets[0] != "hel" || merged.Packets[1] != "lo" {
		t.Fatalf("the merged packets are %v, want [hel lo]", merged.Packets)
	}
	if !merged.End {
		t.Fatal("the merged message is not finished")
	}
	if len(msgListener.modified) != 1 {
		t.Fatalf("the rewrite was announced %d times, want 1", len(msgListener.modified))
	}
	if len(conversationListener.changed) != 1 {
		t.Fatalf("the change of the conversation was announced %d times, want 1", len(conversationListener.changed))
	}
	preview := previewOf(t, store)
	if preview.StreamElem == nil || len(preview.StreamElem.Packets) != 2 || !preview.StreamElem.End {
		t.Fatalf("the preview of the conversation still shows %+v", preview.StreamElem)
	}
}
