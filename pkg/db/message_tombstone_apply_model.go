//go:build !js
// +build !js

package db

import (
	"context"
	"errors"
	"time"

	"github.com/openimsdk/openim-sdk-core/v3/pkg/db/model_struct"
	"github.com/openimsdk/openim-sdk-core/v3/pkg/utils"
	"github.com/openimsdk/tools/errs"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// recordConversationTombstoneRangeTx records one tombstone covering the whole
// interval [fromSeq, throughSeq]. It runs inside the caller's transaction so
// that the tombstone and the deletion of the rows succeed or fail together.
func recordConversationTombstoneRangeTx(tx *gorm.DB, conversationID string, fromSeq, throughSeq int64) error {
	if fromSeq <= 0 || throughSeq < fromSeq {
		return errs.WrapMsg(errors.New("invalid sequence range"), "record conversation tombstone range failed",
			"conversationID", conversationID, "fromSeq", fromSeq, "throughSeq", throughSeq)
	}
	tombstone := &model_struct.LocalMessageTombstone{
		ConversationID: conversationID,
		StartSeq:       fromSeq,
		EndSeq:         throughSeq,
		CreatedAt:      time.Now().UnixMilli(),
	}
	if err := tx.Table(model_struct.LocalMessageTombstone{}.TableName()).
		Clauses(clause.OnConflict{DoNothing: true}).
		Create(tombstone).Error; err != nil {
		return errs.WrapMsg(err, "record conversation tombstone range failed",
			"conversationID", conversationID, "fromSeq", fromSeq, "throughSeq", throughSeq)
	}
	return nil
}

// DeleteConversationMsgsByRange records a tombstone covering
// [fromSeq, throughSeq] and physically deletes the local rows of that range in
// one transaction. Either both happen or neither does.
func (d *DataBase) DeleteConversationMsgsByRange(ctx context.Context, conversationID string, fromSeq, throughSeq int64) error {
	if fromSeq <= 0 || throughSeq < fromSeq {
		return errs.WrapMsg(errors.New("invalid sequence range"), "DeleteConversationMsgsByRange failed",
			"conversationID", conversationID, "fromSeq", fromSeq, "throughSeq", throughSeq)
	}
	if err := d.initChatLog(ctx, conversationID); err != nil {
		return err
	}
	d.mRWMutex.Lock()
	defer d.mRWMutex.Unlock()
	tableName := utils.GetTableName(conversationID)
	return errs.WrapMsg(d.conn.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		if err := recordConversationTombstoneRangeTx(tx, conversationID, fromSeq, throughSeq); err != nil {
			return err
		}
		return tx.Table(tableName).Where("seq >= ? AND seq <= ?", fromSeq, throughSeq).Delete(model_struct.LocalChatLog{}).Error
	}), "DeleteConversationMsgsByRange failed")
}

// GetConversationMessageClientMsgIDsBySeqRange returns the client message
// identifiers of the local messages in [fromSeq, throughSeq]. It is read
// before the messages are deleted so that the secrets of their attachments can
// be removed first.
func (d *DataBase) GetConversationMessageClientMsgIDsBySeqRange(ctx context.Context, conversationID string, fromSeq, throughSeq int64) ([]string, error) {
	if fromSeq <= 0 || throughSeq < fromSeq {
		return nil, errs.WrapMsg(errors.New("invalid sequence range"), "GetConversationMessageClientMsgIDsBySeqRange failed",
			"conversationID", conversationID, "fromSeq", fromSeq, "throughSeq", throughSeq)
	}
	if err := d.initChatLog(ctx, conversationID); err != nil {
		return nil, err
	}
	d.mRWMutex.RLock()
	defer d.mRWMutex.RUnlock()
	var ids []string
	err := d.conn.WithContext(ctx).Table(utils.GetTableName(conversationID)).
		Model(model_struct.LocalChatLog{}).
		Where("seq >= ? AND seq <= ?", fromSeq, throughSeq).
		Pluck("client_msg_id", &ids).Error
	if err != nil {
		return nil, errs.WrapMsg(err, "GetConversationMessageClientMsgIDsBySeqRange failed",
			"conversationID", conversationID, "fromSeq", fromSeq, "throughSeq", throughSeq)
	}
	return ids, nil
}

// ResetConversationMessagesWithoutTombstone physically deletes every local
// message of the conversation and the local tombstones that the conversation
// still holds, recording no new tombstone. It is the full trusted snapshot
// reset: a device whose cursor fell behind the retention window takes the
// server state as the truth and lets the normal pull fetch the messages again,
// so neither a tombstone nor a cursor is left behind to block them.
func (d *DataBase) ResetConversationMessagesWithoutTombstone(ctx context.Context, conversationID string) error {
	if err := d.initChatLog(ctx, conversationID); err != nil {
		return err
	}
	d.mRWMutex.Lock()
	defer d.mRWMutex.Unlock()
	tableName := utils.GetTableName(conversationID)
	return errs.WrapMsg(d.conn.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		if err := tx.Table(tableName).Where("1 = 1").Delete(model_struct.LocalChatLog{}).Error; err != nil {
			return err
		}
		return tx.Table(model_struct.LocalMessageTombstone{}.TableName()).
			Where("conversation_id = ?", conversationID).
			Delete(model_struct.LocalMessageTombstone{}).Error
	}), "ResetConversationMessagesWithoutTombstone failed")
}
