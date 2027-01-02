// Copyright © 2023 OpenIM SDK. All rights reserved.
// Licensed under the GNU Affero General Public License, version 3.

package conversation_msg

import (
	"context"
	"errors"
	"fmt"

	"github.com/openimsdk/openim-sdk-core/v3/pkg/db/db_interface"
	pblifecycle "github.com/openimsdk/protocol/lifecycle"
)

// ErrTombstoneApplyUnsupported means the local store of this session cannot
// apply server tombstones. A deletion that cannot be applied is never treated
// as applied.
var ErrTombstoneApplyUnsupported = errors.New("conversation_msg: the local store cannot apply server tombstones")

// ApplyServerTombstones applies the deletions a server page describes to the
// local store.
//
// Every local message a tombstone hides loses the secrets of its attachments
// before any message is deleted: a deletion that cannot remove them does not
// happen at all, and a message is never deleted while the material that opens
// its attachments stays behind. The local tombstones recorded by the deletion
// cover the sequences of the page, so a later pull cannot treat them as a gap
// or write them back.
func (c *Conversation) ApplyServerTombstones(ctx context.Context, conversationID string,
	tombstones []*pblifecycle.MessageTombstone, ranges []*pblifecycle.TombstoneRange) error {
	if conversationID == "" {
		return errors.New("conversation_msg: a tombstone page names no conversation")
	}
	if c.db == nil {
		return ErrTombstoneApplyUnsupported
	}
	applier, ok := c.db.(db_interface.MessageTombstoneApplier)
	if !ok {
		return ErrTombstoneApplyUnsupported
	}

	seqs := make([]int64, 0, len(tombstones))
	seenSeq := make(map[int64]struct{}, len(tombstones))
	for _, tombstone := range tombstones {
		if tombstone == nil {
			continue
		}
		if tombstone.ConversationID != "" && tombstone.ConversationID != conversationID {
			return fmt.Errorf("conversation_msg: tombstone names conversation %q, want %q", tombstone.ConversationID, conversationID)
		}
		if tombstone.Seq <= 0 {
			return fmt.Errorf("conversation_msg: tombstone has non-positive sequence %d", tombstone.Seq)
		}
		if _, ok := seenSeq[tombstone.Seq]; ok {
			continue
		}
		seenSeq[tombstone.Seq] = struct{}{}
		seqs = append(seqs, tombstone.Seq)
	}
	validRanges := make([]*pblifecycle.TombstoneRange, 0, len(ranges))
	for _, r := range ranges {
		if r == nil {
			continue
		}
		if r.ConversationID != "" && r.ConversationID != conversationID {
			return fmt.Errorf("conversation_msg: tombstone range names conversation %q, want %q", r.ConversationID, conversationID)
		}
		if r.FromSeq <= 0 || r.ThroughSeq < r.FromSeq {
			return fmt.Errorf("conversation_msg: tombstone range [%d,%d] is invalid", r.FromSeq, r.ThroughSeq)
		}
		validRanges = append(validRanges, r)
	}
	if len(seqs) == 0 && len(validRanges) == 0 {
		return nil
	}

	// Collect every affected local message first, then remove their attachment
	// secrets before deleting any row. A removal that fails stops the whole page
	// with the rows untouched, so a message is never deleted while its secrets
	// stay behind.
	clientMsgIDs := make([]string, 0)
	seenClient := map[string]struct{}{}
	addClientMsgID := func(clientMsgID string) {
		if clientMsgID == "" {
			return
		}
		if _, ok := seenClient[clientMsgID]; ok {
			return
		}
		seenClient[clientMsgID] = struct{}{}
		clientMsgIDs = append(clientMsgIDs, clientMsgID)
	}
	if len(seqs) > 0 {
		messages, err := c.db.GetMessagesBySeqs(ctx, conversationID, seqs)
		if err != nil {
			return fmt.Errorf("conversation_msg: the local messages of the tombstoned sequences could not be read: %w", err)
		}
		for _, message := range messages {
			if message != nil {
				addClientMsgID(message.ClientMsgID)
			}
		}
	}
	for _, r := range validRanges {
		ids, err := applier.GetConversationMessageClientMsgIDsBySeqRange(ctx, conversationID, r.FromSeq, r.ThroughSeq)
		if err != nil {
			return fmt.Errorf("conversation_msg: the local messages of range [%d,%d] could not be read: %w", r.FromSeq, r.ThroughSeq, err)
		}
		for _, clientMsgID := range ids {
			addClientMsgID(clientMsgID)
		}
	}
	for _, clientMsgID := range clientMsgIDs {
		if err := c.removeAttachmentSecrets(ctx, conversationID, clientMsgID); err != nil {
			return err
		}
	}

	if len(seqs) > 0 {
		if err := applier.DeleteConversationMsgsBySeqs(ctx, conversationID, seqs); err != nil {
			return err
		}
	}
	for _, r := range validRanges {
		if err := applier.DeleteConversationMsgsByRange(ctx, conversationID, r.FromSeq, r.ThroughSeq); err != nil {
			return err
		}
	}
	return nil
}

// ResetConversationForFullSnapshot clears the local messages, the local
// tombstones and the tombstone cursor of one conversation for a full trusted
// snapshot. The secrets of every local message are removed first, and no new
// tombstone is recorded: the normal pull fetches the conversation again.
func (c *Conversation) ResetConversationForFullSnapshot(ctx context.Context, conversationID string) error {
	if conversationID == "" {
		return errors.New("conversation_msg: a snapshot reset names no conversation")
	}
	if c.db == nil {
		return ErrTombstoneApplyUnsupported
	}
	applier, ok := c.db.(db_interface.MessageTombstoneApplier)
	if !ok {
		return ErrTombstoneApplyUnsupported
	}
	if err := c.removeConversationAttachmentSecrets(ctx, conversationID); err != nil {
		return err
	}
	if err := applier.ResetConversationMessagesWithoutTombstone(ctx, conversationID); err != nil {
		return err
	}
	if err := c.db.DeleteVersionSync(ctx, db_interface.LifecycleTombstoneVersionTable, conversationID); err != nil {
		return fmt.Errorf("conversation_msg: the tombstone cursor could not be cleared: %w", err)
	}
	return nil
}
