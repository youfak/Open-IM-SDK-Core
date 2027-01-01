// Copyright © 2023 OpenIM SDK. All rights reserved.
//
// Licensed under the GNU Affero General Public License, version 3.

package conversation_msg

import (
	"context"
	"errors"
	"testing"

	"github.com/openimsdk/openim-sdk-core/v3/open_im_sdk_callback"
	"github.com/openimsdk/openim-sdk-core/v3/pkg/common"
	"github.com/openimsdk/openim-sdk-core/v3/pkg/constant"
	"github.com/openimsdk/openim-sdk-core/v3/pkg/db/db_interface"
	"github.com/openimsdk/openim-sdk-core/v3/pkg/db/model_struct"
	"github.com/openimsdk/openim-sdk-core/v3/pkg/utils"
	"github.com/openimsdk/openim-sdk-core/v3/sdk_struct"

	"github.com/openimsdk/protocol/sdkws"
	"gorm.io/gorm"
)

// A notification that destroys messages must never be skipped. The sequence
// of the notifications of a conversation is what decides which notifications
// are delivered again, so a destruction that could not be applied has to stop
// the sequence before it.

// stubNotificationDB records the notification sequence it is given.
type stubNotificationDB struct {
	db_interface.DataBase
	seqs     []int64
	getErr   error
	getCalls []int64
}

func (s *stubNotificationDB) SetNotificationSeq(_ context.Context, _ string, seq int64) error {
	s.seqs = append(s.seqs, seq)
	return nil
}

func (s *stubNotificationDB) GetMessageBySeq(_ context.Context, _ string, seq int64) (*model_struct.LocalChatLog, error) {
	s.getCalls = append(s.getCalls, seq)
	if s.getErr != nil {
		return nil, s.getErr
	}
	return &model_struct.LocalChatLog{}, nil
}

func notificationCmd(msgs ...*sdkws.MsgData) common.Cmd2Value {
	return common.Cmd2Value{
		Ctx: context.Background(),
		Cmd: constant.CmdNotification,
		Value: sdk_struct.CmdNewMsgComeToConversation{
			Msgs: map[string]*sdkws.PullMsgs{"si_user-a_user-b": {Msgs: msgs}},
		},
	}
}

// deletionNotification builds a deletion notification this build can read.
// An empty list of sequences destroys nothing and is applied.
func deletionNotification(seq int64) *sdkws.MsgData {
	elem := sdk_struct.NotificationElem{
		Detail: utils.StructToJsonString(sdkws.DeleteMsgsTips{ConversationID: "si_user-a_user-b"}),
	}
	return &sdkws.MsgData{
		ContentType: constant.DeleteMsgsNotification,
		Content:     []byte(utils.StructToJsonString(elem)),
		Seq:         seq,
	}
}

func TestTheNotificationSequenceDoesNotAdvanceOverADestructionThatFailed(t *testing.T) {
	db := &stubNotificationDB{}
	c := &Conversation{}
	c.SetDataBase(db)

	// A deletion notification this build cannot read: every other device
	// destroyed those messages, so this device must not skip it.
	c.doNotificationManager(notificationCmd(&sdkws.MsgData{
		ContentType: constant.DeleteMsgsNotification,
		Content:     []byte("this is not a notification"),
		Seq:         7,
	}))

	if len(db.seqs) != 0 {
		t.Fatalf("the notification sequence advanced to %v although the destruction was not applied", db.seqs)
	}
}

func TestTheNotificationSequenceStopsBeforeADestructionThatFailed(t *testing.T) {
	db := &stubNotificationDB{}
	c := &Conversation{}
	c.SetDataBase(db)

	c.doNotificationManager(notificationCmd(
		deletionNotification(3),
		&sdkws.MsgData{
			ContentType: constant.DeleteMsgsNotification,
			Content:     []byte("this is not a notification"),
			Seq:         7,
		},
	))

	if len(db.seqs) != 1 || db.seqs[0] != 3 {
		t.Fatalf("the notification sequence is %v, want [3]: it advanced over a destruction that failed", db.seqs)
	}
}

func TestTheNotificationSequenceAdvancesOverANotificationThatDoesNotDestroy(t *testing.T) {
	db := &stubNotificationDB{}
	c := &Conversation{}
	c.SetDataBase(db)

	// A notification this build cannot read that destroys nothing is skipped,
	// as it was before: it must not stall the notifications of the
	// conversation.
	c.doNotificationManager(notificationCmd(&sdkws.MsgData{
		ContentType: constant.BusinessNotification,
		Content:     []byte("this is not a notification"),
		Seq:         7,
	}))

	if len(db.seqs) != 1 || db.seqs[0] != 7 {
		t.Fatalf("the notification sequence is %v, want [7]", db.seqs)
	}
}

// recordingBusinessListener records the business notifications that were
// applied.
type recordingBusinessListener struct {
	calls []string
}

func (r *recordingBusinessListener) OnRecvCustomBusinessMessage(businessMessage string) {
	r.calls = append(r.calls, businessMessage)
}

// businessNotification builds a notification this build can read whose
// application is observable.
func businessNotification(seq int64, detail string) *sdkws.MsgData {
	elem := sdk_struct.NotificationElem{Detail: detail}
	return &sdkws.MsgData{
		ContentType: constant.BusinessNotification,
		Content:     []byte(utils.StructToJsonString(elem)),
		Seq:         seq,
	}
}

// deletionNotificationOf builds a deletion notification that names messages.
func deletionNotificationOf(seq int64, msgSeqs ...int64) *sdkws.MsgData {
	elem := sdk_struct.NotificationElem{
		Detail: utils.StructToJsonString(sdkws.DeleteMsgsTips{
			ConversationID: "si_user-a_user-b",
			Seqs:           msgSeqs,
		}),
	}
	return &sdkws.MsgData{
		ContentType: constant.DeleteMsgsNotification,
		Content:     []byte(utils.StructToJsonString(elem)),
		Seq:         seq,
	}
}

// revokeNotificationOf builds a revoke notification this build can read.
func revokeNotificationOf(seq int64) *sdkws.MsgData {
	elem := sdk_struct.NotificationElem{
		Detail: utils.StructToJsonString(sdkws.RevokeMsgTips{
			ConversationID: "si_user-a_user-b",
			Seq:            11,
			RevokerUserID:  "user-b",
			SesstionType:   constant.SingleChatType,
		}),
	}
	return &sdkws.MsgData{
		ContentType: constant.RevokeNotification,
		Content:     []byte(utils.StructToJsonString(elem)),
		Seq:         seq,
	}
}

// unreadableDeletion builds a deletion notification this build cannot read.
func unreadableDeletion(seq int64) *sdkws.MsgData {
	return &sdkws.MsgData{
		ContentType: constant.DeleteMsgsNotification,
		Content:     []byte("this is not a notification"),
		Seq:         seq,
	}
}

func newNotificationTestConversation(db *stubNotificationDB, rec *recordingBusinessListener) *Conversation {
	c := &Conversation{}
	c.SetDataBase(db)
	if rec != nil {
		c.businessListener = func() open_im_sdk_callback.OnCustomBusinessListener { return rec }
	}
	return c
}

func TestTheNotificationSequenceStopsOverADestructionThatFailedInAnEarlierBatch(t *testing.T) {
	db := &stubNotificationDB{}
	rec := &recordingBusinessListener{}
	c := newNotificationTestConversation(db, rec)

	c.doNotificationManager(notificationCmd(businessNotification(3, "before"), unreadableDeletion(5)))
	if len(db.seqs) != 1 || db.seqs[0] != 3 {
		t.Fatalf("the notification sequence is %v, want [3]", db.seqs)
	}

	c.doNotificationManager(notificationCmd(businessNotification(6, "after")))

	if len(db.seqs) != 1 || db.seqs[0] != 3 {
		t.Fatalf("the notification sequence is %v, want [3]: a later batch advanced it over a destruction that was not applied", db.seqs)
	}
	if len(rec.calls) != 1 || rec.calls[0] != "before" {
		t.Fatalf("applied notifications = %v, want only the one before the destruction", rec.calls)
	}
}

func TestTheNotificationSequenceContinuesWhenTheDestructionIsAppliedLater(t *testing.T) {
	db := &stubNotificationDB{}
	rec := &recordingBusinessListener{}
	c := newNotificationTestConversation(db, rec)

	c.doNotificationManager(notificationCmd(unreadableDeletion(5)))
	if len(db.seqs) != 0 {
		t.Fatalf("the notification sequence advanced to %v although the destruction was not applied", db.seqs)
	}

	c.doNotificationManager(notificationCmd(deletionNotification(5), businessNotification(6, "after")))

	if len(db.seqs) != 1 || db.seqs[0] != 6 {
		t.Fatalf("the notification sequence is %v, want [6]", db.seqs)
	}
	if len(rec.calls) != 1 || rec.calls[0] != "after" {
		t.Fatalf("applied notifications = %v, want [after]", rec.calls)
	}
}

func TestADestructionThatNamesAMessageThisDeviceDoesNotHoldIsApplied(t *testing.T) {
	db := &stubNotificationDB{getErr: gorm.ErrRecordNotFound}
	c := newNotificationTestConversation(db, nil)

	c.doNotificationManager(notificationCmd(deletionNotificationOf(4, 11)))

	if len(db.seqs) != 1 || db.seqs[0] != 4 {
		t.Fatalf("the notification sequence is %v, want [4]: a destruction that names nothing on this device destroys nothing", db.seqs)
	}
}

func TestADestructionThatTheDatabaseRefusesStopsTheSequence(t *testing.T) {
	db := &stubNotificationDB{getErr: errors.New("the database is unreachable")}
	c := newNotificationTestConversation(db, nil)

	c.doNotificationManager(notificationCmd(deletionNotificationOf(4, 11)))

	if len(db.seqs) != 0 {
		t.Fatalf("the notification sequence advanced to %v although the destruction was not applied", db.seqs)
	}
}

func TestARevokeThatNamesAMessageThisDeviceDoesNotHoldIsApplied(t *testing.T) {
	db := &stubNotificationDB{getErr: gorm.ErrRecordNotFound}
	c := newNotificationTestConversation(db, nil)

	c.doNotificationManager(notificationCmd(revokeNotificationOf(4)))

	if len(db.seqs) != 1 || db.seqs[0] != 4 {
		t.Fatalf("the notification sequence is %v, want [4]: a revoke that names nothing on this device revokes nothing", db.seqs)
	}
}

func TestARevokeThatTheDatabaseRefusesStopsTheSequence(t *testing.T) {
	db := &stubNotificationDB{getErr: errors.New("the database is unreachable")}
	c := newNotificationTestConversation(db, nil)

	c.doNotificationManager(notificationCmd(revokeNotificationOf(4)))

	if len(db.seqs) != 0 {
		t.Fatalf("the notification sequence advanced to %v although the revoke was not applied", db.seqs)
	}
}
