//go:build !js
// +build !js

package db

import (
	"context"
	"time"

	"github.com/openimsdk/openim-sdk-core/v3/pkg/db/model_struct"
	"github.com/openimsdk/tools/errs"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// A message deleted on this device is remembered as a tombstone so that a
// later pull or sync cannot write it back. Only sequences greater than zero
// are tombstoned: local-only messages never got a server sequence.

func recordMessageTombstonesTx(tx *gorm.DB, conversationID string, seqs []int64) error {
	now := time.Now().UnixMilli()
	seen := make(map[int64]struct{}, len(seqs))
	tombstones := make([]*model_struct.LocalMessageTombstone, 0, len(seqs))
	for _, seq := range seqs {
		if seq <= 0 {
			continue
		}
		if _, ok := seen[seq]; ok {
			continue
		}
		seen[seq] = struct{}{}
		tombstones = append(tombstones, &model_struct.LocalMessageTombstone{
			ConversationID: conversationID,
			StartSeq:       seq,
			EndSeq:         seq,
			CreatedAt:      now,
		})
	}
	if len(tombstones) == 0 {
		return nil
	}
	if err := tx.Table(model_struct.LocalMessageTombstone{}.TableName()).
		Clauses(clause.OnConflict{DoNothing: true}).
		Create(&tombstones).Error; err != nil {
		return errs.WrapMsg(err, "record message tombstones failed", "conversationID", conversationID)
	}
	return nil
}

func recordConversationTombstoneUpToSeqTx(tx *gorm.DB, conversationID string, seq int64) error {
	if seq <= 0 {
		return nil
	}
	tombstone := &model_struct.LocalMessageTombstone{
		ConversationID: conversationID,
		StartSeq:       1,
		EndSeq:         seq,
		CreatedAt:      time.Now().UnixMilli(),
	}
	if err := tx.Table(model_struct.LocalMessageTombstone{}.TableName()).
		Clauses(clause.OnConflict{DoNothing: true}).
		Create(tombstone).Error; err != nil {
		return errs.WrapMsg(err, "record conversation tombstone failed", "conversationID", conversationID, "seq", seq)
	}
	return nil
}

func getMessageTombstonesTx(tx *gorm.DB, conversationID string, minSeq, maxSeq int64) ([]*model_struct.LocalMessageTombstone, error) {
	if maxSeq < 1 || minSeq > maxSeq {
		return nil, nil
	}
	if minSeq < 1 {
		minSeq = 1
	}
	var tombstones []*model_struct.LocalMessageTombstone
	if err := tx.Table(model_struct.LocalMessageTombstone{}.TableName()).
		Where("conversation_id = ? AND start_seq <= ? AND end_seq >= ?", conversationID, maxSeq, minSeq).
		Find(&tombstones).Error; err != nil {
		return nil, errs.WrapMsg(err, "GetMessageTombstones failed", "conversationID", conversationID)
	}
	return tombstones, nil
}

// tombstonedSeqsLocked returns the positive sequences among seqs that a
// tombstone of the conversation hides. The caller must hold d.mRWMutex. An
// error is returned when the tombstones cannot be read so that the caller
// refuses the write instead of treating the messages as visible.
func (d *DataBase) tombstonedSeqsLocked(ctx context.Context, conversationID string, seqs []int64) (map[int64]bool, error) {
	var minSeq, maxSeq int64
	positive := make([]int64, 0, len(seqs))
	for _, seq := range seqs {
		if seq <= 0 {
			continue
		}
		positive = append(positive, seq)
		if minSeq == 0 || seq < minSeq {
			minSeq = seq
		}
		if seq > maxSeq {
			maxSeq = seq
		}
	}
	if len(positive) == 0 {
		return nil, nil
	}
	tombstones, err := getMessageTombstonesTx(d.conn.WithContext(ctx), conversationID, minSeq, maxSeq)
	if err != nil {
		return nil, err
	}
	if len(tombstones) == 0 {
		return nil, nil
	}
	blocked := make(map[int64]bool)
	for _, seq := range positive {
		for _, tombstone := range tombstones {
			if tombstone.StartSeq <= seq && seq <= tombstone.EndSeq {
				blocked[seq] = true
				break
			}
		}
	}
	return blocked, nil
}

// GetMessageTombstones returns the tombstones of the conversation that overlap
// [minSeq, maxSeq].
func (d *DataBase) GetMessageTombstones(ctx context.Context, conversationID string, minSeq, maxSeq int64) ([]*model_struct.LocalMessageTombstone, error) {
	d.mRWMutex.RLock()
	defer d.mRWMutex.RUnlock()
	return getMessageTombstonesTx(d.conn.WithContext(ctx), conversationID, minSeq, maxSeq)
}

// RecordMessageTombstones records that the messages with these server
// sequences were deleted locally.
func (d *DataBase) RecordMessageTombstones(ctx context.Context, conversationID string, seqs []int64) error {
	d.mRWMutex.Lock()
	defer d.mRWMutex.Unlock()
	return errs.WrapMsg(recordMessageTombstonesTx(d.conn.WithContext(ctx), conversationID, seqs), "RecordMessageTombstones failed")
}

// RecordConversationTombstonesUpToSeq records that every message of the
// conversation up to and including seq was deleted locally.
func (d *DataBase) RecordConversationTombstonesUpToSeq(ctx context.Context, conversationID string, seq int64) error {
	d.mRWMutex.Lock()
	defer d.mRWMutex.Unlock()
	return errs.WrapMsg(recordConversationTombstoneUpToSeqTx(d.conn.WithContext(ctx), conversationID, seq), "RecordConversationTombstonesUpToSeq failed")
}
