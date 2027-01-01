// Copyright © 2023 OpenIM SDK. All rights reserved.
//
// Licensed under the GNU Affero General Public License, version 3.

package conversation_msg

import (
	"context"
	"errors"
	"testing"

	"github.com/openimsdk/openim-sdk-core/v3/internal/group"
	"github.com/openimsdk/openim-sdk-core/v3/open_im_sdk_callback"
	"github.com/openimsdk/openim-sdk-core/v3/pkg/constant"
	"github.com/openimsdk/openim-sdk-core/v3/pkg/db/db_interface"
	"github.com/openimsdk/openim-sdk-core/v3/pkg/db/model_struct"
	"github.com/openimsdk/openim-sdk-core/v3/pkg/utils"
	"github.com/openimsdk/openim-sdk-core/v3/sdk_struct"

	"github.com/openimsdk/protocol/sdkws"
	"github.com/openimsdk/tools/errs"
	"gorm.io/gorm"
)

// A destruction that names something this device does not hold destroys
// nothing here and is applied. Every other failure must stop the notifications
// of the conversation before it, because the messages it names are gone
// everywhere else and would stay here for good.

// TestNothingToDestroyLocallyClassifiesTheFailuresOfTheDatabase pins the
// classification every destruction depends on: a record this device never
// held against a database that cannot answer.
func TestNothingToDestroyLocallyClassifiesTheFailuresOfTheDatabase(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want bool
	}{
		{"no failure", nil, false},
		{"a database that cannot answer", errors.New("the database is unreachable"), false},
		{"a wrapped record this device never held", errs.WrapMsg(gorm.ErrRecordNotFound, "GetMessage failed"), true},
		{"a record this device never held", errs.ErrRecordNotFound, true},
		{"a wrapped database that cannot answer", errs.WrapMsg(errors.New("the database is unreachable"), "GetMessage failed"), false},
	}
	for _, tc := range cases {
		if got := nothingToDestroyLocally(tc.err); got != tc.want {
			t.Errorf("%s: nothingToDestroyLocally = %v, want %v", tc.name, got, tc.want)
		}
	}
}

// A destruction without a sequence takes no part in the sequence of the
// notifications, so it must not block the notifications that follow it.
func TestADestructionWithoutASequenceSetsNoBarrier(t *testing.T) {
	db := &stubNotificationDB{}
	rec := &recordingBusinessListener{}
	c := newNotificationTestConversation(db, rec)

	c.doNotificationManager(notificationCmd(unreadableDeletion(0)))
	c.doNotificationManager(notificationCmd(businessNotification(6, "after")))

	if len(rec.calls) != 1 || rec.calls[0] != "after" {
		t.Fatalf("applied notifications = %v, want [after]: a destruction without a sequence must not block the notifications of the conversation", rec.calls)
	}
	if len(db.seqs) != 1 || db.seqs[0] != 6 {
		t.Fatalf("the notification sequence is %v, want [6]", db.seqs)
	}
}

// stubNamedDeletionDB serves a deletion that names one message this device
// holds.
type stubNamedDeletionDB struct {
	db_interface.DataBase
	seqs     []int64
	reads    int
	failRead error
	deleted  int
}

func (s *stubNamedDeletionDB) SetNotificationSeq(_ context.Context, _ string, seq int64) error {
	s.seqs = append(s.seqs, seq)
	return nil
}

func (s *stubNamedDeletionDB) GetMessageBySeq(_ context.Context, _ string, seq int64) (*model_struct.LocalChatLog, error) {
	s.reads++
	if s.failRead != nil {
		return nil, s.failRead
	}
	return &model_struct.LocalChatLog{ClientMsgID: "client-msg-1", SendID: "user-b", Seq: seq, IsRead: true}, nil
}

func (s *stubNamedDeletionDB) GetMessage(_ context.Context, _, clientMsgID string) (*model_struct.LocalChatLog, error) {
	return &model_struct.LocalChatLog{ClientMsgID: clientMsgID, SendID: "user-b", IsRead: true}, nil
}

func (s *stubNamedDeletionDB) UpdateColumnsMessage(_ context.Context, _, _ string, _ map[string]interface{}) error {
	s.deleted++
	return nil
}

func (s *stubNamedDeletionDB) GetConversation(_ context.Context, conversationID string) (*model_struct.LocalConversation, error) {
	return &model_struct.LocalConversation{ConversationID: conversationID, LatestMsg: "{}"}, nil
}

// The notifications of a conversation resume only when the destruction that
// stopped them is applied, and that destruction has to destroy the messages it
// names.
func TestTheNotificationsResumeWhenADestructionThatNamesMessagesIsApplied(t *testing.T) {
	db := &stubNamedDeletionDB{failRead: errors.New("the database is unreachable")}
	listener := &stubAdvancedMsgListener{}
	rec := &recordingBusinessListener{}
	c := &Conversation{}
	c.SetDataBase(db)
	c.SetMsgListener(func() open_im_sdk_callback.OnAdvancedMsgListener { return listener })
	c.businessListener = func() open_im_sdk_callback.OnCustomBusinessListener { return rec }

	c.doNotificationManager(notificationCmd(deletionNotificationOf(5, 11)))
	if len(db.seqs) != 0 {
		t.Fatalf("the notification sequence advanced to %v although the deletion was not applied", db.seqs)
	}
	if db.deleted != 0 {
		t.Fatalf("a message was deleted although the deletion was not applied")
	}

	db.failRead = nil
	c.doNotificationManager(notificationCmd(deletionNotificationOf(5, 11), businessNotification(6, "after")))

	if db.deleted != 1 {
		t.Fatalf("the message the deletion names was deleted %d times, want 1", db.deleted)
	}
	if len(listener.deleted) != 1 {
		t.Fatalf("the deletion was announced %d times, want 1", len(listener.deleted))
	}
	if len(rec.calls) != 1 || rec.calls[0] != "after" {
		t.Fatalf("applied notifications = %v, want [after]", rec.calls)
	}
	if len(db.seqs) != 1 || db.seqs[0] != 6 {
		t.Fatalf("the notification sequence is %v, want [6]", db.seqs)
	}
}

// clearNotificationOf builds a clear notification this build can read.
func clearNotificationOf(seq int64, conversationIDs ...string) *sdkws.MsgData {
	elem := sdk_struct.NotificationElem{
		Detail: utils.StructToJsonString(sdkws.ClearConversationTips{ConversationIDs: conversationIDs}),
	}
	return &sdkws.MsgData{
		ContentType: constant.ClearConversationNotification,
		Content:     []byte(utils.StructToJsonString(elem)),
		Seq:         seq,
	}
}

// stubClearNotificationDB serves one conversation whose clearing fails before
// anything is destroyed.
//
// The row of a conversation and the messages of a conversation live apart: a
// row that is gone says nothing about the messages that are still here.
type stubClearNotificationDB struct {
	db_interface.DataBase
	seqs            []int64
	conversation    *model_struct.LocalConversation
	conversationErr error
	clientMsgIDs    []string
	idsErr          error
	readSeqErr      error
	clearErr        error
	deleted         int
	cleared         int
}

func (s *stubClearNotificationDB) SetNotificationSeq(_ context.Context, _ string, seq int64) error {
	s.seqs = append(s.seqs, seq)
	return nil
}

func (s *stubClearNotificationDB) GetConversationNormalMsgSeq(_ context.Context, _ string) (int64, error) {
	if s.readSeqErr != nil {
		return 0, s.readSeqErr
	}
	return 0, nil
}

func (s *stubClearNotificationDB) GetConversation(_ context.Context, _ string) (*model_struct.LocalConversation, error) {
	if s.conversationErr != nil {
		return nil, s.conversationErr
	}
	if s.conversation == nil {
		return nil, errs.WrapMsg(gorm.ErrRecordNotFound, "GetConversation failed")
	}
	return s.conversation, nil
}

func (s *stubClearNotificationDB) GetConversationAllMessageClientMsgIDs(_ context.Context, _ string) ([]string, error) {
	if s.idsErr != nil {
		return nil, s.idsErr
	}
	return append([]string(nil), s.clientMsgIDs...), nil
}

func (s *stubClearNotificationDB) DeleteConversationAllMessages(_ context.Context, _ string) error {
	s.deleted++
	return nil
}

func (s *stubClearNotificationDB) ClearConversation(_ context.Context, _ string) error {
	s.cleared++
	return s.clearErr
}

func (s *stubClearNotificationDB) GetMultipleConversationDB(_ context.Context, _ []string) ([]*model_struct.LocalConversation, error) {
	return nil, errors.New("the conversations are not served by this stub")
}

func (s *stubClearNotificationDB) GetTotalUnreadMsgCountDB(_ context.Context) (int32, error) {
	return 0, errors.New("the unread count is not served by this stub")
}

// A conversation whose row is gone keeps its messages: the clear must not be
// reported as applied while they, and the secrets of their attachments, stay
// on this device.
func TestAClearOfAConversationThatLostItsRowButKeepsItsMessagesStopsTheSequence(t *testing.T) {
	db := &stubClearNotificationDB{
		readSeqErr:   errors.New("the read sequence could not be set"),
		clientMsgIDs: []string{"client-msg-1"},
	}
	c := &Conversation{}
	c.SetDataBase(db)

	c.doNotificationManager(notificationCmd(clearNotificationOf(4, "si_user-a_user-b")))

	if len(db.seqs) != 0 {
		t.Fatalf("the notification sequence advanced to %v although the messages of the conversation stayed on this device", db.seqs)
	}
	if db.deleted != 0 || db.cleared != 0 {
		t.Fatalf("the conversation was cleared although its messages were not removed")
	}
}

// A conversation this device holds nothing of destroys nothing here, so the
// clear is applied and the notifications of the conversation go on.
func TestAClearOfAConversationThatHoldsNothingOnThisDeviceIsApplied(t *testing.T) {
	db := &stubClearNotificationDB{readSeqErr: errors.New("the read sequence could not be set")}
	c := &Conversation{}
	c.SetDataBase(db)

	c.doNotificationManager(notificationCmd(clearNotificationOf(4, "si_user-a_user-b")))

	if len(db.seqs) != 1 || db.seqs[0] != 4 {
		t.Fatalf("the notification sequence is %v, want [4]: a clear that destroys nothing here must not stall the conversation", db.seqs)
	}
}

// A conversation that still has its row was not cleared, whatever the failure
// was.
func TestAClearOfAConversationThatStillHasItsRowStopsTheSequence(t *testing.T) {
	db := &stubClearNotificationDB{
		readSeqErr:   errors.New("the read sequence could not be set"),
		conversation: &model_struct.LocalConversation{ConversationID: "si_user-a_user-b"},
	}
	c := &Conversation{}
	c.SetDataBase(db)

	c.doNotificationManager(notificationCmd(clearNotificationOf(4, "si_user-a_user-b")))

	if len(db.seqs) != 0 {
		t.Fatalf("the notification sequence advanced to %v although the conversation was not cleared", db.seqs)
	}
}

// A device that cannot name the messages of the conversation must not be told
// that the conversation holds nothing.
func TestAClearStopsTheSequenceWhenTheMessagesOfTheConversationCannotBeNamed(t *testing.T) {
	db := &stubClearNotificationDB{
		readSeqErr: errors.New("the read sequence could not be set"),
		idsErr:     errors.New("naming every message of a conversation is not implemented in the browser store"),
	}
	c := &Conversation{}
	c.SetDataBase(db)

	c.doNotificationManager(notificationCmd(clearNotificationOf(4, "si_user-a_user-b")))

	if len(db.seqs) != 0 {
		t.Fatalf("the notification sequence advanced to %v although this device cannot tell whether the conversation still holds messages", db.seqs)
	}
}

// A clear that works keeps working.
func TestAClearThatSucceedsAdvancesTheSequence(t *testing.T) {
	db := &stubClearNotificationDB{clientMsgIDs: []string{"client-msg-1"}}
	c := &Conversation{}
	c.SetDataBase(db)

	c.doNotificationManager(notificationCmd(clearNotificationOf(4, "si_user-a_user-b")))

	if len(db.seqs) != 1 || db.seqs[0] != 4 {
		t.Fatalf("the notification sequence is %v, want [4]", db.seqs)
	}
	if db.deleted != 1 || db.cleared != 1 {
		t.Fatalf("the conversation was cleared %d times and its messages removed %d times, want 1 and 1", db.cleared, db.deleted)
	}
}

// stubDecorativeRevokeDB serves the one message that is revoked, and refuses
// the reads that only decorate the revocation.
type stubDecorativeRevokeDB struct {
	db_interface.DataBase
	message         *model_struct.LocalChatLog
	conversation    *model_struct.LocalConversation
	conversationErr error
	// afterRewriteErr fails only the read of the conversation that follows the
	// rewrite of the message.
	afterRewriteErr        error
	updates                int
	searches               int
	searchedConversationID string
}

func (s *stubDecorativeRevokeDB) GetMessageBySeq(_ context.Context, _ string, _ int64) (*model_struct.LocalChatLog, error) {
	return s.message, nil
}

func (s *stubDecorativeRevokeDB) UpdateMessageBySeq(_ context.Context, _ string, _ *model_struct.LocalChatLog) error {
	s.updates++
	return nil
}

func (s *stubDecorativeRevokeDB) GetConversation(_ context.Context, _ string) (*model_struct.LocalConversation, error) {
	if s.updates > 0 && s.afterRewriteErr != nil {
		return nil, s.afterRewriteErr
	}
	if s.conversationErr != nil {
		return nil, s.conversationErr
	}
	return s.conversation, nil
}

func (s *stubDecorativeRevokeDB) SearchAllMessageByContentType(_ context.Context, conversationID string, _ int) ([]*model_struct.LocalChatLog, error) {
	s.searches++
	s.searchedConversationID = conversationID
	return nil, nil
}

// stubVersionSyncRefusingDB refuses the read that names the groups of this
// device.
type stubVersionSyncRefusingDB struct {
	db_interface.DataBase
}

func (s *stubVersionSyncRefusingDB) GetVersionSync(_ context.Context, _, _ string) (*model_struct.LocalVersionSync, error) {
	return nil, errors.New("the local database is unavailable")
}

func newDecorativeRevokeConversation(db *stubDecorativeRevokeDB) (*Conversation, *stubRevokeListener) {
	listener := &stubRevokeListener{}
	c := &Conversation{}
	c.SetDataBase(db)
	c.SetAttachmentSecretStore(newMemoryAttachmentSecretStore())
	c.SetMsgListener(func() open_im_sdk_callback.OnAdvancedMsgListener { return listener })
	return c, listener
}

// The conversation of a group message is read only to find the group whose
// member revoked it: a failure there must not keep the revocation from being
// applied.
func TestARevokeOfAGroupMessageIsAppliedWhenTheConversationCannotBeRead(t *testing.T) {
	db := &stubDecorativeRevokeDB{
		message:         &model_struct.LocalChatLog{ClientMsgID: "client-msg-1", SendID: "user-b", Seq: 5},
		conversationErr: errors.New("the local database is unavailable"),
	}
	c, listener := newDecorativeRevokeConversation(db)

	tips := &sdkws.RevokeMsgTips{
		ConversationID: "si_user-a_user-b",
		Seq:            5,
		RevokerUserID:  "user-b",
		SesstionType:   constant.ReadGroupChatType,
	}
	if err := c.revokeMessage(context.Background(), tips); err != nil {
		t.Fatalf("a failure that only decorates the revocation must not undo it: %v", err)
	}
	if db.updates != 1 {
		t.Fatalf("the message was rewritten %d times, want 1", db.updates)
	}
	if len(listener.revoked) != 1 {
		t.Fatalf("the revocation was announced %d times, want 1", len(listener.revoked))
	}
	if db.searchedConversationID != "si_user-a_user-b" {
		t.Fatalf("the quotes of conversation %q were refreshed, want the conversation of the revocation", db.searchedConversationID)
	}
}

// The nickname and the role of the revoker decorate the revocation: a member
// that cannot be read must not keep it from being applied.
func TestARevokeOfAGroupMessageIsAppliedWhenTheRevokerCannotBeRead(t *testing.T) {
	db := &stubDecorativeRevokeDB{
		message: &model_struct.LocalChatLog{ClientMsgID: "client-msg-1", SendID: "user-b", Seq: 5},
		conversation: &model_struct.LocalConversation{
			ConversationID: "si_user-a_user-b",
			GroupID:        "group-1",
			LatestMsg:      utils.StructToJsonString(sdk_struct.MsgStruct{Seq: 99}),
		},
	}
	c, listener := newDecorativeRevokeConversation(db)
	g := group.NewGroup(nil)
	g.SetDataBase(&stubVersionSyncRefusingDB{})
	c.group = g

	tips := &sdkws.RevokeMsgTips{
		ConversationID: "si_user-a_user-b",
		Seq:            5,
		RevokerUserID:  "user-b",
		SesstionType:   constant.ReadGroupChatType,
	}
	if err := c.revokeMessage(context.Background(), tips); err != nil {
		t.Fatalf("a failure that only decorates the revocation must not undo it: %v", err)
	}
	if db.updates != 1 {
		t.Fatalf("the message was rewritten %d times, want 1", db.updates)
	}
	if len(listener.revoked) != 1 {
		t.Fatalf("the revocation was announced %d times, want 1", len(listener.revoked))
	}
}

// The preview of the conversation is refreshed after the message was
// rewritten: a failure there must not undo a revocation that happened.
func TestARevokeIsAppliedWhenTheConversationCannotBeReadAfterTheRewrite(t *testing.T) {
	db := &stubDecorativeRevokeDB{
		message:         &model_struct.LocalChatLog{ClientMsgID: "client-msg-1", SendID: "user-b", Seq: 5},
		conversation:    &model_struct.LocalConversation{ConversationID: "si_user-a_user-b"},
		afterRewriteErr: errors.New("the local database is unavailable"),
	}
	c, listener := newDecorativeRevokeConversation(db)

	tips := &sdkws.RevokeMsgTips{ConversationID: "si_user-a_user-b", Seq: 5, RevokerUserID: "user-b"}
	if err := c.revokeMessage(context.Background(), tips); err != nil {
		t.Fatalf("a failure that only decorates the revocation must not undo it: %v", err)
	}
	if db.updates != 1 {
		t.Fatalf("the message was rewritten %d times, want 1", db.updates)
	}
	if len(listener.revoked) != 1 {
		t.Fatalf("the revocation was announced %d times, want 1", len(listener.revoked))
	}
	if db.searchedConversationID != "si_user-a_user-b" {
		t.Fatalf("the quotes of conversation %q were refreshed, want the conversation of the revocation", db.searchedConversationID)
	}
}

// A device that cannot read the row of the conversation must not be told
// that the conversation holds nothing.
func TestAClearStopsTheSequenceWhenTheConversationCannotBeRead(t *testing.T) {
	db := &stubClearNotificationDB{
		readSeqErr:      errors.New("the read sequence could not be set"),
		conversationErr: errors.New("the database is unreachable"),
	}
	c := &Conversation{}
	c.SetDataBase(db)

	c.doNotificationManager(notificationCmd(clearNotificationOf(4, "si_user-a_user-b")))

	if len(db.seqs) != 0 {
		t.Fatalf("the notification sequence advanced to %v although this device cannot tell whether the conversation still holds messages", db.seqs)
	}
}

// A clear that destroyed everything it had to destroy and failed only while
// resetting a row this device no longer holds leaves nothing behind: it must
// not stall the notifications of the conversation.
func TestAClearThatLeftNothingBehindIsAppliedWhenTheRowIsGone(t *testing.T) {
	db := &stubClearNotificationDB{clearErr: errors.New("RowsAffected == 0")}
	c := &Conversation{}
	c.SetDataBase(db)

	c.doNotificationManager(notificationCmd(clearNotificationOf(4, "si_user-a_user-b")))

	if db.deleted != 1 {
		t.Fatalf("the messages of the conversation were removed %d times, want 1", db.deleted)
	}
	if len(db.seqs) != 1 || db.seqs[0] != 4 {
		t.Fatalf("the notification sequence is %v, want [4]: a clear that left nothing behind must not stall the conversation", db.seqs)
	}
}
