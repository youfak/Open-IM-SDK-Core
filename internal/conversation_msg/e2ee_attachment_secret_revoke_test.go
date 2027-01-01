// Copyright © 2023 OpenIM SDK. All rights reserved.
//
// Licensed under the GNU Affero General Public License, version 3.

package conversation_msg

import (
	"context"
	"errors"
	"testing"

	"github.com/openimsdk/openim-sdk-core/v3/open_im_sdk_callback"
	"github.com/openimsdk/openim-sdk-core/v3/pkg/db/db_interface"
	"github.com/openimsdk/openim-sdk-core/v3/pkg/db/model_struct"
	"github.com/openimsdk/openim-sdk-core/v3/pkg/utils"
	"github.com/openimsdk/openim-sdk-core/v3/sdk_struct"

	"github.com/openimsdk/protocol/sdkws"
)

// A revoked message keeps no attachment: the secrets that open the
// attachments of that message have to go before the message is rewritten.

// stubRevokeListener records the revocations it is told about.
type stubRevokeListener struct {
	open_im_sdk_callback.OnAdvancedMsgListener
	revoked []string
}

func (s *stubRevokeListener) OnNewRecvMessageRevoked(message string) {
	s.revoked = append(s.revoked, message)
}

// stubRevokeDB serves the one message that is revoked.
type stubRevokeDB struct {
	db_interface.DataBase
	message      *model_struct.LocalChatLog
	conversation *model_struct.LocalConversation
	quotes       []*model_struct.LocalChatLog
	searchErr    error
	updates      int
}

func (s *stubRevokeDB) GetMessageBySeq(_ context.Context, _ string, _ int64) (*model_struct.LocalChatLog, error) {
	return s.message, nil
}

func (s *stubRevokeDB) UpdateMessageBySeq(_ context.Context, _ string, _ *model_struct.LocalChatLog) error {
	s.updates++
	return nil
}

func (s *stubRevokeDB) GetConversation(_ context.Context, _ string) (*model_struct.LocalConversation, error) {
	return s.conversation, nil
}

func (s *stubRevokeDB) SearchAllMessageByContentType(_ context.Context, _ string, _ int) ([]*model_struct.LocalChatLog, error) {
	if s.searchErr != nil {
		return nil, s.searchErr
	}
	return s.quotes, nil
}

func newRevokeConversation(store *memoryAttachmentSecretStore) (*Conversation, *stubRevokeDB, *stubRevokeListener) {
	db := &stubRevokeDB{
		message: &model_struct.LocalChatLog{
			ClientMsgID: "client-msg-1",
			SendID:      "user-b",
			Seq:         5,
		},
		// A later message is the latest one, so the revocation does not have
		// to rewrite the conversation.
		conversation: &model_struct.LocalConversation{
			ConversationID: "si_user-a_user-b",
			LatestMsg:      utils.StructToJsonString(sdk_struct.MsgStruct{Seq: 99}),
		},
	}
	listener := &stubRevokeListener{}
	c := &Conversation{}
	c.SetDataBase(db)
	c.SetAttachmentSecretStore(store)
	c.SetMsgListener(func() open_im_sdk_callback.OnAdvancedMsgListener { return listener })
	return c, db, listener
}

func TestRevokeMessageRemovesTheSecretsOfTheMessage(t *testing.T) {
	store := newMemoryAttachmentSecretStore()
	c, db, listener := newRevokeConversation(store)

	tips := &sdkws.RevokeMsgTips{ConversationID: "si_user-a_user-b", Seq: 5, RevokerUserID: "user-b"}
	if err := c.revokeMessage(context.Background(), tips); err != nil {
		t.Fatalf("revokeMessage: %v", err)
	}
	removed := store.allRemoved()
	if len(removed) != 1 {
		t.Fatalf("the secrets of the revoked message were not removed")
	}
	if removed[0].conversationID != "si_user-a_user-b" || removed[0].clientMsgID != "client-msg-1" {
		t.Fatalf("the secrets of the wrong message were removed: %+v", removed[0])
	}
	if db.updates != 1 {
		t.Fatalf("the message was rewritten %d times, want 1", db.updates)
	}
	if len(listener.revoked) != 1 {
		t.Fatalf("the revocation was announced %d times, want 1", len(listener.revoked))
	}
}

// A revocation that was applied and announced is not undone by a failure of
// the refresh of the quotes that follows it: a caller that is told the
// revocation failed would try again and announce it twice.
func TestRevokeMessageIgnoresAFailureOfTheQuoteRefresh(t *testing.T) {
	store := newMemoryAttachmentSecretStore()
	c, db, listener := newRevokeConversation(store)
	db.searchErr = errors.New("the local database is unavailable")

	tips := &sdkws.RevokeMsgTips{ConversationID: "si_user-a_user-b", Seq: 5, RevokerUserID: "user-b"}
	if err := c.revokeMessage(context.Background(), tips); err != nil {
		t.Fatalf("a failure after the revocation must not undo it: %v", err)
	}
	if db.updates != 1 {
		t.Fatalf("the message was rewritten %d times, want 1", db.updates)
	}
	if len(listener.revoked) != 1 {
		t.Fatalf("the revocation was announced %d times, want 1", len(listener.revoked))
	}
}

func TestRevokeMessageIgnoresABrokenQuote(t *testing.T) {
	store := newMemoryAttachmentSecretStore()
	c, db, listener := newRevokeConversation(store)
	// A quote of this conversation carries no content: it cannot be
	// refreshed, and that must not undo the revocation.
	db.quotes = []*model_struct.LocalChatLog{{ClientMsgID: "client-msg-9"}}

	tips := &sdkws.RevokeMsgTips{ConversationID: "si_user-a_user-b", Seq: 5, RevokerUserID: "user-b"}
	if err := c.revokeMessage(context.Background(), tips); err != nil {
		t.Fatalf("a broken quote must not undo the revocation: %v", err)
	}
	if len(listener.revoked) != 1 {
		t.Fatalf("the revocation was announced %d times, want 1", len(listener.revoked))
	}
}

func TestRevokeMessageKeepsTheMessageWhenTheSecretsCannotBeRemoved(t *testing.T) {
	store := newMemoryAttachmentSecretStore()
	store.failRemove = errors.New("the protected storage is unavailable")
	c, db, listener := newRevokeConversation(store)

	tips := &sdkws.RevokeMsgTips{ConversationID: "si_user-a_user-b", Seq: 5, RevokerUserID: "user-b"}
	if err := c.revokeMessage(context.Background(), tips); err == nil {
		t.Fatalf("a message was revoked while the secrets of its attachments stayed behind")
	}
	if db.updates != 0 {
		t.Fatalf("the message was rewritten although its secrets were not removed")
	}
	if len(listener.revoked) != 0 {
		t.Fatalf("the revocation was announced although it did not happen")
	}
}
