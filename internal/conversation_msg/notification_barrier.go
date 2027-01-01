package conversation_msg

import (
	"context"
	"errors"

	"github.com/openimsdk/tools/errs"
	"gorm.io/gorm"
)

// Destroying what a notification names.
//
// A notification that removes or hides messages must never be skipped: the
// messages are gone everywhere else, so a device that misses it keeps them,
// and keeps the secrets of their attachments, for good. The sequence of the
// notifications of a conversation decides which ones are delivered again, so
// the sequence must never move over a destruction that was not applied.
//
// A destruction that names something this device never received destroys
// nothing here, so it is applied. Every other failure stops the notifications
// of the conversation until it is delivered again.
func nothingToDestroyLocally(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, gorm.ErrRecordNotFound) || errs.ErrRecordNotFound.Is(err) {
		return true
	}
	return errors.Is(errs.Unwrap(err), errs.ErrRecordNotFound)
}

// holdsNothingToClear reports whether this device holds nothing a clear of the
// conversation would have to destroy.
//
// The row of a conversation and the messages of a conversation live apart: a
// row that is gone says nothing about the messages that are still here, and a
// device that cannot name them must not be told that the conversation holds
// nothing. An error means the state of this device could not be read, so
// nothing may be concluded from it.
func (c *Conversation) holdsNothingToClear(ctx context.Context, conversationID string) (bool, error) {
	if _, err := c.db.GetConversation(ctx, conversationID); err == nil {
		// The row of the conversation is here: it was not cleared.
		return false, nil
	} else if !nothingToDestroyLocally(err) {
		return false, err
	}
	clientMsgIDs, err := c.db.GetConversationAllMessageClientMsgIDs(ctx, conversationID)
	if err != nil {
		return false, err
	}
	return len(clientMsgIDs) == 0, nil
}

// notificationBarrier returns the sequence of the destructive notification of a
// conversation that could not be applied.
//
// The barrier lives in memory only: the sequence that is stored stays before
// it, so the notification is delivered again after a restart.
func (c *Conversation) notificationBarrier(conversationID string) (int64, bool) {
	c.notificationBarrierMu.Lock()
	defer c.notificationBarrierMu.Unlock()
	seq, ok := c.notificationBarriers[conversationID]
	return seq, ok
}

// setNotificationBarrier records that the destruction of seq could not be
// applied.
func (c *Conversation) setNotificationBarrier(conversationID string, seq int64) {
	c.notificationBarrierMu.Lock()
	defer c.notificationBarrierMu.Unlock()
	if c.notificationBarriers == nil {
		c.notificationBarriers = make(map[string]int64)
	}
	c.notificationBarriers[conversationID] = seq
}

// clearNotificationBarrier forgets a destruction that was applied.
func (c *Conversation) clearNotificationBarrier(conversationID string) {
	c.notificationBarrierMu.Lock()
	defer c.notificationBarrierMu.Unlock()
	delete(c.notificationBarriers, conversationID)
}
