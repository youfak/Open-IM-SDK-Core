package conversation_msg

import (
	"context"
	"errors"
	"fmt"
	"sort"

	"github.com/openimsdk/openim-sdk-core/v3/pkg/e2eemls"
	pbe2ee "github.com/openimsdk/protocol/e2ee"
)

// Changing the members of a group.
//
// A change of the members of a group produces a Commit every remaining member
// must apply and, when a device joins, a Welcome that device joins from. Until
// the server accepted every one of them, this device holds a group the other
// members do not have: a message of the new epoch would be refused by a member
// that never received the Commit, and a device that was removed would keep
// receiving group messages.
//
// The send of a group conversation is therefore blocked from the moment its
// group changes until every control message of that change was delivered. The
// block is taken before the group changes and released only after the last
// control message was accepted, so no message can be sealed in between.
//
// # Rules
//
//   - A request that is incomplete, a session without a group engine and a
//     session whose engine cannot change members are all refused before the
//     group is touched, and they block nothing.
//   - A group whose membership cannot be read is never changed: this device
//     could neither tell what it changed nor release a block it took.
//   - A group that still holds an undelivered change never changes again.
//   - A change the engine refused releases its block only when the group is
//     proven to be what it was. An engine that changed the group and then
//     failed leaves the group blocked, because the change cannot be delivered.
//   - A change that cannot be delivered in full is never delivered in part.
//   - A change is recorded before its first control message leaves and its
//     record is removed only after the last one was accepted.
//   - The block of one change never releases the block of another.
var (
	// ErrGroupSendBlocked means the group of a conversation may not be sent
	// to while a change of its members was not delivered.
	ErrGroupSendBlocked = errors.New("conversation_msg: the group send is blocked until the membership change is delivered")
	// ErrGroupChangeNotDelivered means a change of the members of a group was
	// not delivered, so the group stays blocked.
	ErrGroupChangeNotDelivered = errors.New("conversation_msg: a membership change of a group was not delivered")
)

// MLSGroupEngine is what the conversation layer needs to change the members
// of a group.
//
// *e2eemls.Engine satisfies it.
type MLSGroupEngine interface {
	Members(ctx context.Context, conversationID string) ([]e2eemls.Member, error)
	AddMember(ctx context.Context, conversationID, userID, deviceID string) ([]byte, []byte, error)
	RemoveMember(ctx context.Context, conversationID, userID, deviceID string) ([]byte, error)
}

// GroupSendBlock is one undelivered change of the members of a group. Only
// the caller that took it may release it.
type GroupSendBlock struct {
	c              *Conversation
	conversationID string
	released       bool
}

// BlockGroupSend blocks the send of one group conversation until the change
// it belongs to was delivered.
func (c *Conversation) BlockGroupSend(conversationID string) (*GroupSendBlock, error) {
	if conversationID == "" {
		return nil, fmt.Errorf("%w: the conversation is required", ErrE2EERejected)
	}
	c.groupBlockMu.Lock()
	defer c.groupBlockMu.Unlock()
	if c.groupSendBlocks == nil {
		c.groupSendBlocks = make(map[string]int)
	}
	c.groupSendBlocks[conversationID]++
	return &GroupSendBlock{c: c, conversationID: conversationID}, nil
}

// Release ends this block. Releasing a block twice releases nothing, so one
// change can never unblock a group that holds another undelivered change.
func (b *GroupSendBlock) Release() {
	if b == nil || b.c == nil {
		return
	}
	b.c.groupBlockMu.Lock()
	defer b.c.groupBlockMu.Unlock()
	if b.released {
		return
	}
	b.released = true
	n := b.c.groupSendBlocks[b.conversationID]
	if n <= 1 {
		delete(b.c.groupSendBlocks, b.conversationID)
		return
	}
	b.c.groupSendBlocks[b.conversationID] = n - 1
}

// GroupSendBlocked reports whether the group of a conversation may not be
// sent to.
func (c *Conversation) GroupSendBlocked(conversationID string) bool {
	c.groupBlockMu.Lock()
	defer c.groupBlockMu.Unlock()
	return c.groupSendBlocks[conversationID] > 0
}

// AddGroupMember adds one device to the group of a conversation and delivers
// the Commit and the Welcome, with the send of that group blocked until the
// server accepted both.
func (c *Conversation) AddGroupMember(ctx context.Context, conversationID, groupID, userID, deviceID, commitMsgID, welcomeMsgID string) error {
	if conversationID == "" || groupID == "" || userID == "" || deviceID == "" || commitMsgID == "" || welcomeMsgID == "" {
		return fmt.Errorf("%w: the conversation, the group, the device and both message ids are required", ErrE2EERejected)
	}
	return c.changeGroupMembers(ctx, conversationID, groupID, func(engine MLSGroupEngine) ([]GroupControlMessage, error) {
		commit, welcome, err := engine.AddMember(ctx, conversationID, userID, deviceID)
		if err != nil {
			return nil, err
		}
		return []GroupControlMessage{
			{ClientMsgID: commitMsgID, Kind: pbe2ee.MLSMessageKind_MLS_MESSAGE_KIND_COMMIT, Message: commit},
			{ClientMsgID: welcomeMsgID, Kind: pbe2ee.MLSMessageKind_MLS_MESSAGE_KIND_WELCOME, Message: welcome},
		}, nil
	})
}

// RemoveGroupMember removes one device from the group of a conversation and
// delivers the Commit, with the send of that group blocked until the server
// accepted it.
func (c *Conversation) RemoveGroupMember(ctx context.Context, conversationID, groupID, userID, deviceID, clientMsgID string) error {
	if conversationID == "" || groupID == "" || userID == "" || deviceID == "" || clientMsgID == "" {
		return fmt.Errorf("%w: the conversation, the group, the device and the message id are required", ErrE2EERejected)
	}
	return c.changeGroupMembers(ctx, conversationID, groupID, func(engine MLSGroupEngine) ([]GroupControlMessage, error) {
		commit, err := engine.RemoveMember(ctx, conversationID, userID, deviceID)
		if err != nil {
			return nil, err
		}
		return []GroupControlMessage{
			{ClientMsgID: clientMsgID, Kind: pbe2ee.MLSMessageKind_MLS_MESSAGE_KIND_COMMIT, Message: commit},
		}, nil
	})
}

// changeGroupMembers performs one change of the members of a group and
// delivers every control message it produced.
func (c *Conversation) changeGroupMembers(ctx context.Context, conversationID, groupID string,
	change func(engine MLSGroupEngine) ([]GroupControlMessage, error)) error {
	engine, err := c.groupEngine()
	if err != nil {
		return err
	}
	if c.loginUserID == "" {
		// Nothing could be delivered, so the group must not change and no
		// block may be taken.
		return fmt.Errorf("%w: no sender delivers a control message", ErrE2EENotReady)
	}
	// A group that still holds an undelivered change never changes again: the
	// engine would replace a change this device still has to deliver.
	if err := c.refuseWhileGroupChangePending(ctx, conversationID); err != nil {
		return err
	}
	before, err := engine.Members(ctx, conversationID)
	if err != nil {
		return fmt.Errorf("conversation_msg: the membership of the group was not read: %w", err)
	}

	if _, err := c.ensurePendingBlock(conversationID); err != nil {
		return err
	}

	messages, changeErr := change(engine)
	if changeErr != nil {
		// The block is released only when the group is proven to be what it
		// was. An engine that changed the group and then failed leaves this
		// device holding a change it cannot deliver.
		after, readErr := engine.Members(ctx, conversationID)
		if readErr == nil && sameMembers(before, after) {
			c.releasePendingBlock(conversationID)
			return fmt.Errorf("conversation_msg: the members of the group were not changed: %w", changeErr)
		}
		return fmt.Errorf("%w: the members of the group changed and the change cannot be delivered: %w",
			ErrGroupChangeNotDelivered, changeErr)
	}

	// A change that cannot be delivered in full is never delivered in part.
	for _, message := range messages {
		if len(message.Message) == 0 {
			return fmt.Errorf("%w: the engine produced no %v", ErrGroupChangeNotDelivered, message.Kind)
		}
	}

	// The change is recorded before its first control message leaves: a run
	// that ends while the change travels must still be able to deliver it.
	store := c.changeStore()
	if store != nil {
		record := GroupChangeRecord{ConversationID: conversationID, GroupID: groupID, Messages: messages}
		if err := store.SaveGroupChange(ctx, record); err != nil {
			return fmt.Errorf("%w: the change was not recorded: %w", ErrGroupChangeNotDelivered, err)
		}
	}
	for _, message := range messages {
		if err := c.SendMLSControlMessage(ctx, conversationID, groupID, message.ClientMsgID,
			message.Kind, message.Message); err != nil {
			return fmt.Errorf("%w: %v was not delivered: %w", ErrGroupChangeNotDelivered, message.Kind, err)
		}
	}
	// A record that cannot be removed keeps the group blocked: this device
	// cannot prove that a later run will not deliver the change again.
	if store != nil {
		if err := store.ClearGroupChange(ctx, conversationID); err != nil {
			return fmt.Errorf("%w: the record of the change was not cleared: %w", ErrGroupChangeNotDelivered, err)
		}
	}

	c.releasePendingBlock(conversationID)
	return nil
}

// groupEngine returns the installed engine that can change the members of a
// group, or the reason why none is installed.
func (c *Conversation) groupEngine() (MLSGroupEngine, error) {
	p := c.E2EEPolicy()
	if p.MLSEngine == nil {
		return nil, ErrE2EENotReady
	}
	engine, ok := p.MLSEngine.(MLSGroupEngine)
	if !ok {
		return nil, ErrE2EENotReady
	}
	return engine, nil
}

// sameMembers reports whether two memberships hold the same devices.
func sameMembers(a, b []e2eemls.Member) bool {
	if len(a) != len(b) {
		return false
	}
	left := append([]e2eemls.Member(nil), a...)
	right := append([]e2eemls.Member(nil), b...)
	sortMembers(left)
	sortMembers(right)
	for i := range left {
		if left[i] != right[i] {
			return false
		}
	}
	return true
}

// sortMembers orders members by account and then by device, so that two
// readings of one group compare equal whatever order they arrived in.
func sortMembers(members []e2eemls.Member) {
	sort.Slice(members, func(i, j int) bool {
		if members[i].UserID != members[j].UserID {
			return members[i].UserID < members[j].UserID
		}
		return members[i].DeviceID < members[j].DeviceID
	})
}