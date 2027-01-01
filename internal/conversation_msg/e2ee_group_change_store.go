package conversation_msg

import (
	"context"
	"errors"
	"fmt"

	pbe2ee "github.com/openimsdk/protocol/e2ee"
)

// Undelivered changes of the members of a group.
//
// A change of the members of a group is performed by the engine before its
// control messages reach the server. A process that ends in between leaves a
// group this device already changed and that nobody else knows: every member
// that never received the Commit refuses the messages of the new epoch, and a
// device that was removed keeps receiving group messages.
//
// The change is therefore recorded before the first control message leaves,
// and the record is removed only after the server accepted the last one. A
// later run keeps the send of that group blocked and can still deliver the
// change.
//
// # Rules
//
//   - A change that cannot be recorded is never delivered: a later run could
//     not account for a group this device already changed.
//   - A record that cannot be removed keeps the group blocked: this device
//     cannot prove that a later run will not deliver the change again.
//   - A record that cannot be read is never read as "nothing is undelivered".
//   - A group whose change is undelivered never changes again: a second
//     change would replace a record this device still has to deliver.
var (
	// ErrGroupChangePending means a change of the members of a group was not
	// delivered yet, so the group may neither change again nor be sent to.
	ErrGroupChangePending = errors.New("conversation_msg: a change of the members of this group was not delivered yet")
	// ErrNoPendingGroupChange means no undelivered change is recorded for a
	// conversation.
	ErrNoPendingGroupChange = errors.New("conversation_msg: no undelivered change is recorded for this conversation")
	// ErrNoGroupChangeStore means no store keeps the undelivered changes of
	// this session.
	ErrNoGroupChangeStore = errors.New("conversation_msg: no store keeps the undelivered changes of a group")
)

// GroupControlMessage is one control message of a change of the members of a
// group.
type GroupControlMessage struct {
	ClientMsgID string
	Kind        pbe2ee.MLSMessageKind
	Message     []byte
}

// GroupChangeRecord is one change of the members of a group that this device
// performed and did not deliver yet.
type GroupChangeRecord struct {
	ConversationID string
	GroupID        string
	Messages       []GroupControlMessage
}

// GroupChangeStore is where an undelivered change survives a logout, a new
// login, an application restart and an application upgrade.
type GroupChangeStore interface {
	// LoadGroupChanges returns every undelivered change. An error that is not
	// "nothing is recorded" must never be read as an empty list.
	LoadGroupChanges(ctx context.Context) ([]GroupChangeRecord, error)
	// SaveGroupChange records one undelivered change of a conversation.
	SaveGroupChange(ctx context.Context, record GroupChangeRecord) error
	// ClearGroupChange removes the record of one conversation.
	ClearGroupChange(ctx context.Context, conversationID string) error
}

// SetGroupChangeStore installs the store that keeps the undelivered changes.
func (c *Conversation) SetGroupChangeStore(store GroupChangeStore) {
	c.changeStoreMu.Lock()
	c.groupChangeStore = store
	c.changeStoreMu.Unlock()
}

// changeStore returns the installed store, or nil when none is installed.
func (c *Conversation) changeStore() GroupChangeStore {
	c.changeStoreMu.RLock()
	defer c.changeStoreMu.RUnlock()
	return c.groupChangeStore
}

// PendingGroupChanges returns the undelivered changes this device holds.
//
// A record that cannot be read is an error and never an empty list: a session
// that cannot tell what it already changed must not send to a group it may
// have changed.
func (c *Conversation) PendingGroupChanges(ctx context.Context) ([]GroupChangeRecord, error) {
	store := c.changeStore()
	if store == nil {
		return nil, ErrNoGroupChangeStore
	}
	records, err := store.LoadGroupChanges(ctx)
	if err != nil {
		return nil, fmt.Errorf("conversation_msg: the undelivered changes were not read: %w", err)
	}
	return records, nil
}

// pendingGroupChange returns the recorded change of one conversation. A
// session without a store holds no record.
func (c *Conversation) pendingGroupChange(ctx context.Context, conversationID string) (GroupChangeRecord, bool, error) {
	store := c.changeStore()
	if store == nil {
		return GroupChangeRecord{}, false, nil
	}
	records, err := store.LoadGroupChanges(ctx)
	if err != nil {
		return GroupChangeRecord{}, false, fmt.Errorf("conversation_msg: the undelivered changes were not read: %w", err)
	}
	for _, record := range records {
		if record.ConversationID == conversationID {
			return record, true, nil
		}
	}
	return GroupChangeRecord{}, false, nil
}

// RestorePendingGroupChanges blocks every group whose change was not
// delivered yet.
//
// It is idempotent: a group that is already blocked takes no second block
// that nothing would release.
func (c *Conversation) RestorePendingGroupChanges(ctx context.Context) error {
	records, err := c.PendingGroupChanges(ctx)
	if err != nil {
		return err
	}
	for _, record := range records {
		if _, err := c.ensurePendingBlock(record.ConversationID); err != nil {
			return fmt.Errorf("conversation_msg: the group of %q was not blocked: %w", record.ConversationID, err)
		}
	}
	return nil
}

// RedeliverPendingGroupChange delivers the recorded change of a conversation.
//
// It never changes the group again: the recorded control messages are the ones
// the engine already produced. A change that was not delivered in full stays
// recorded and its group stays blocked.
func (c *Conversation) RedeliverPendingGroupChange(ctx context.Context, conversationID string) error {
	store := c.changeStore()
	if store == nil {
		return ErrNoGroupChangeStore
	}
	record, ok, err := c.pendingGroupChange(ctx, conversationID)
	if err != nil {
		return err
	}
	if !ok {
		return fmt.Errorf("%w: %s", ErrNoPendingGroupChange, conversationID)
	}
	if _, err := c.ensurePendingBlock(conversationID); err != nil {
		return err
	}
	for _, message := range record.Messages {
		if err := c.SendMLSControlMessage(ctx, record.ConversationID, record.GroupID,
			message.ClientMsgID, message.Kind, message.Message); err != nil {
			return fmt.Errorf("%w: %v was not delivered: %w", ErrGroupChangeNotDelivered, message.Kind, err)
		}
	}
	if err := store.ClearGroupChange(ctx, conversationID); err != nil {
		return fmt.Errorf("%w: the record of the change was not cleared: %w", ErrGroupChangeNotDelivered, err)
	}
	c.releasePendingBlock(conversationID)
	return nil
}

// refuseWhileGroupChangePending refuses a change of the members of a group
// that still holds an undelivered change.
//
// It runs before the group is touched: the engine must not replace a change
// this device still has to deliver.
func (c *Conversation) refuseWhileGroupChangePending(ctx context.Context, conversationID string) error {
	if c.GroupSendBlocked(conversationID) {
		return fmt.Errorf("%w: %s", ErrGroupChangePending, conversationID)
	}
	_, ok, err := c.pendingGroupChange(ctx, conversationID)
	if err != nil {
		return err
	}
	if ok {
		return fmt.Errorf("%w: %s", ErrGroupChangePending, conversationID)
	}
	return nil
}

// ensurePendingBlock returns the block of the undelivered change of a
// conversation and takes it when it does not exist yet.
func (c *Conversation) ensurePendingBlock(conversationID string) (*GroupSendBlock, error) {
	c.pendingMu.Lock()
	defer c.pendingMu.Unlock()
	if block, ok := c.pendingBlocks[conversationID]; ok && block != nil {
		return block, nil
	}
	block, err := c.BlockGroupSend(conversationID)
	if err != nil {
		return nil, err
	}
	if c.pendingBlocks == nil {
		c.pendingBlocks = make(map[string]*GroupSendBlock)
	}
	c.pendingBlocks[conversationID] = block
	return block, nil
}

// releasePendingBlock releases the block of the undelivered change of a
// conversation.
func (c *Conversation) releasePendingBlock(conversationID string) {
	c.pendingMu.Lock()
	block, ok := c.pendingBlocks[conversationID]
	delete(c.pendingBlocks, conversationID)
	c.pendingMu.Unlock()
	if ok && block != nil {
		block.Release()
	}
}