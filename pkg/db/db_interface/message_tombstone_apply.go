// Copyright © 2023 OpenIM SDK. All rights reserved.
// Licensed under the GNU Affero General Public License, version 3.

package db_interface

import "context"

// LifecycleTombstoneVersionTable is the table name under which
// VersionSyncModel stores the deleteVersion a device has already applied for
// one conversation.
const LifecycleTombstoneVersionTable = "local_lifecycle_tombstone_version"

// LifecycleTombstoneRoundTable is the table name under which VersionSyncModel
// stores the conversation a round of the tombstone sync stopped at, so that the
// next round continues there instead of starting again from the first
// conversation of the account.
const LifecycleTombstoneRoundTable = "local_lifecycle_tombstone_round"

// MessageTombstoneApplier applies deletions recorded by another device to the
// local store. It is optional: a backend that does not implement it keeps its
// local deletion behaviour and refuses the pull instead of dropping the
// deletion silently.
type MessageTombstoneApplier interface {
	// DeleteConversationMsgsBySeqs records a tombstone for each sequence and
	// physically deletes the local rows with those sequences in one
	// transaction. It is a no-op for a sequence that holds no row, but the
	// tombstone still blocks a later write of that sequence.
	DeleteConversationMsgsBySeqs(ctx context.Context, conversationID string, seqs []int64) error
	// DeleteConversationMsgsByRange records a tombstone covering
	// [fromSeq, throughSeq] and physically deletes the local rows of that
	// range in one transaction. Either both happen or neither does.
	DeleteConversationMsgsByRange(ctx context.Context, conversationID string, fromSeq, throughSeq int64) error
	// GetConversationMessageClientMsgIDsBySeqRange returns the client message
	// identifiers of the local messages in [fromSeq, throughSeq]. It is read
	// before the messages are deleted so that the secrets of their attachments
	// can be removed first.
	GetConversationMessageClientMsgIDsBySeqRange(ctx context.Context, conversationID string, fromSeq, throughSeq int64) ([]string, error)
	// ResetConversationMessagesWithoutTombstone physically deletes every local
	// message and the local tombstones of the conversation, recording no new
	// tombstone. It is the full trusted snapshot reset and differs from
	// DeleteConversationAllMessages, which records a tombstone up to the
	// cleared sequence.
	ResetConversationMessagesWithoutTombstone(ctx context.Context, conversationID string) error
}
