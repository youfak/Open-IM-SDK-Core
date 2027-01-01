// Copyright © 2023 OpenIM SDK. All rights reserved.
//
// Licensed under the GNU Affero General Public License, version 3.

package conversation_msg

import (
	"context"
	"errors"
	"testing"

	"github.com/openimsdk/openim-sdk-core/v3/pkg/db/db_interface"
)

// A conversation that is cleared must not leave the secrets of the
// attachments of its messages behind, so every message of the conversation is
// named before the messages are removed.

// stubClearConversationDB serves the one conversation that is cleared.
type stubClearConversationDB struct {
	db_interface.DataBase
	clientMsgIDs []string
	enumerated   int
	deleted      int
	marked       int
}

func (s *stubClearConversationDB) GetConversationNormalMsgSeq(_ context.Context, _ string) (int64, error) {
	return 0, nil
}

func (s *stubClearConversationDB) GetConversationAllMessageClientMsgIDs(_ context.Context, _ string) ([]string, error) {
	s.enumerated++
	return append([]string(nil), s.clientMsgIDs...), nil
}

func (s *stubClearConversationDB) DeleteConversationAllMessages(_ context.Context, _ string) error {
	s.deleted++
	return nil
}

func (s *stubClearConversationDB) MarkDeleteConversationAllMessages(_ context.Context, _ string) error {
	s.marked++
	return nil
}

func newClearConversation(store *memoryAttachmentSecretStore) (*Conversation, *stubClearConversationDB, *int) {
	db := &stubClearConversationDB{clientMsgIDs: []string{"client-msg-1", "client-msg-2"}}
	c := &Conversation{}
	c.SetDataBase(db)
	if store != nil {
		c.SetAttachmentSecretStore(store)
	}
	cleared := 0
	return c, db, &cleared
}

func TestClearConversationRemovesTheSecretsOfEveryMessage(t *testing.T) {
	store := newMemoryAttachmentSecretStore()
	c, db, cleared := newClearConversation(store)

	err := c.clearConversationAndDeleteAllMsg(context.Background(), "si_user-a_user-b", false,
		func(context.Context, string) error { *cleared++; return nil })
	if err != nil {
		t.Fatalf("clearConversationAndDeleteAllMsg: %v", err)
	}
	removed := store.allRemoved()
	if len(removed) != 2 {
		t.Fatalf("the secrets of %d messages were removed, want 2", len(removed))
	}
	for _, message := range removed {
		if message.conversationID != "si_user-a_user-b" {
			t.Fatalf("the secrets of another conversation were removed: %+v", message)
		}
	}
	if db.deleted != 1 {
		t.Fatalf("the messages were removed %d times, want 1", db.deleted)
	}
	if *cleared != 1 {
		t.Fatalf("the conversation was cleared %d times, want 1", *cleared)
	}
}

func TestMarkDeleteConversationRemovesTheSecretsOfEveryMessage(t *testing.T) {
	store := newMemoryAttachmentSecretStore()
	c, db, cleared := newClearConversation(store)

	err := c.clearConversationAndDeleteAllMsg(context.Background(), "si_user-a_user-b", true,
		func(context.Context, string) error { *cleared++; return nil })
	if err != nil {
		t.Fatalf("clearConversationAndDeleteAllMsg: %v", err)
	}
	if len(store.allRemoved()) != 2 {
		t.Fatalf("the secrets of the marked messages were not removed")
	}
	if db.marked != 1 {
		t.Fatalf("the messages were marked %d times, want 1", db.marked)
	}
	if *cleared != 1 {
		t.Fatalf("the conversation was cleared %d times, want 1", *cleared)
	}
}

func TestClearConversationKeepsTheMessagesWhenTheSecretsCannotBeRemoved(t *testing.T) {
	store := newMemoryAttachmentSecretStore()
	store.failRemove = errors.New("the protected storage is unavailable")
	c, db, cleared := newClearConversation(store)

	err := c.clearConversationAndDeleteAllMsg(context.Background(), "si_user-a_user-b", false,
		func(context.Context, string) error { *cleared++; return nil })
	if err == nil {
		t.Fatalf("a conversation was cleared while the secrets of its attachments stayed behind")
	}
	if db.deleted != 0 {
		t.Fatalf("the messages were removed although their secrets were not")
	}
	if *cleared != 0 {
		t.Fatalf("the conversation was cleared although its messages were not removed")
	}
}

func TestClearConversationNeedsNoStore(t *testing.T) {
	c, db, cleared := newClearConversation(nil)

	err := c.clearConversationAndDeleteAllMsg(context.Background(), "si_user-a_user-b", false,
		func(context.Context, string) error { *cleared++; return nil })
	if err != nil {
		t.Fatalf("a session that keeps no secret must still clear a conversation: %v", err)
	}
	if db.deleted != 1 {
		t.Fatalf("the messages were removed %d times, want 1", db.deleted)
	}
	if db.enumerated != 0 {
		t.Fatalf("a session that keeps no secret must not read the messages of the conversation")
	}
}
