package conversation_msg

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/openimsdk/openim-sdk-core/v3/pkg/constant"
	"github.com/openimsdk/openim-sdk-core/v3/pkg/db/db_interface"
	"github.com/openimsdk/openim-sdk-core/v3/pkg/db/model_struct"
	"github.com/openimsdk/openim-sdk-core/v3/sdk_struct"
	"github.com/openimsdk/protocol/sdkws"
)

// The packets of a streaming message and end-to-end encryption.
//
// A streaming message is completed by the server: it answers GetStreamMsg
// with the packets that are still missing, and the answer is merged into the
// stored message. While end-to-end encryption is active the server holds no
// key, so those packets are text it wrote itself. Reading a history page must
// not merge them into a message this device opened.

// stubStreamSyncDB records the reads a stream sync makes of the store. Every
// method it does not implement is the embedded nil interface, so a call to one
// of them panics: a refused sync that touches the store fails loudly.
type stubStreamSyncDB struct {
	db_interface.DataBase
	touched chan string
}

func (s *stubStreamSyncDB) GetMessage(context.Context, string, string) (*model_struct.LocalChatLog, error) {
	s.touched <- "GetMessage"
	return nil, errors.New("stubStreamSyncDB: this device knows no message")
}

// unfinishedStreamMessage is a stored stream message whose packets are not
// complete.
func unfinishedStreamMessage() *sdk_struct.MsgStruct {
	return &sdk_struct.MsgStruct{
		ClientMsgID: "stream-1",
		SendID:      "user-a",
		RecvID:      "user-b",
		SessionType: constant.SingleChatType,
		ContentType: constant.Stream,
		StreamElem:  &sdk_struct.StreamElem{End: false},
	}
}

// TestAStreamTimeoutSyncIsRefusedWhileEncryptionIsActive pins the side door of
// the history: reading a history page must not ask the server to complete a
// stored stream message.
func TestAStreamTimeoutSyncIsRefusedWhileEncryptionIsActive(t *testing.T) {
	store := &stubStreamSyncDB{touched: make(chan string, 4)}
	c := newConversationWith(E2EEPolicy{Engine: &fakeEngine{}, Required: true})
	c.SetDataBase(store)
	c.streamHandler = newStreamHandler(c)

	c.handlerStreamTimeout(context.Background(), []*sdk_struct.MsgStruct{unfinishedStreamMessage()})

	select {
	case what := <-store.touched:
		t.Fatalf("a stream sync read the store while encryption is active: %s", what)
	case <-time.After(300 * time.Millisecond):
	}
}

// The pair of the refusal above: without encryption the sync still runs, so
// that the refusal cannot pass by accident.
func TestAStreamTimeoutSyncStillRunsWithoutEncryption(t *testing.T) {
	store := &stubStreamSyncDB{touched: make(chan string, 4)}
	c := newConversationWith(E2EEPolicy{})
	c.SetDataBase(store)
	c.streamHandler = newStreamHandler(c)

	c.handlerStreamTimeout(context.Background(), []*sdk_struct.MsgStruct{unfinishedStreamMessage()})

	select {
	case <-store.touched:
	case <-time.After(300 * time.Millisecond):
		t.Fatal("a session without encryption must still complete an unfinished stream message")
	}
}

// TestStreamPacketsFromTheServerAreRefusedWhileEncryptionIsActive pins the
// writer itself: whatever asked for them, the packets the server answers with
// never reach a stored message.
func TestStreamPacketsFromTheServerAreRefusedWhileEncryptionIsActive(t *testing.T) {
	store := &stubStreamSyncDB{touched: make(chan string, 4)}
	c := newConversationWith(E2EEPolicy{Engine: &fakeEngine{}, Required: true})
	c.SetDataBase(store)
	x := newStreamHandler(c)

	err := x.doTips(context.Background(), &sdkws.StreamMsgTips{
		ConversationID: "si_user-a_user-b",
		ClientMsgID:    "stream-1",
		Packets:        []string{"a body the server wrote"},
		End:            true,
	}, true)

	if !errors.Is(err, ErrE2EEServerRewriteRefused) {
		t.Fatalf("err = %v, want ErrE2EEServerRewriteRefused", err)
	}
	select {
	case what := <-store.touched:
		t.Fatalf("a refused stream tip reached the store: %s", what)
	default:
	}
}
