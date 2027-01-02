package conversation_msg

import (
	"context"
	"errors"
	"testing"

	"github.com/openimsdk/openim-sdk-core/v3/pkg/constant"
	"github.com/openimsdk/openim-sdk-core/v3/pkg/db/model_struct"
	"github.com/openimsdk/openim-sdk-core/v3/pkg/e2eesignal"
	pbe2ee "github.com/openimsdk/protocol/e2ee"
	"github.com/openimsdk/protocol/sdkws"
)

// A refusal is not one thing. A message this device could not open yet must
// come back once it can; a message that can never be delivered must not pin
// the conversation for ever. The inbound boundary therefore says which of the
// two it refused, and the sync cursor acts on it.

// TestAMessageThisDeviceCannotOpenYetIsRecoverable pins the refusal of a
// message that carries an envelope while no engine is installed: the engine
// may still be installed, so the message must not be lost.
func TestAMessageThisDeviceCannotOpenYetIsRecoverable(t *testing.T) {
	c := newConversationWith(E2EEPolicy{Required: true})
	c.loginUserID = "user-a"
	msg := inboundMessage()

	got := c.openInbound(context.Background(), "si_user-a_user-b", msg)

	if !got.Skip {
		t.Fatal("a message this device has no engine for was delivered")
	}
	if !errors.Is(got.Err, ErrE2EENotReady) {
		t.Fatalf("err = %v, want ErrE2EENotReady", got.Err)
	}
	if !got.Recoverable {
		t.Fatal("a message that only waits for an engine must stay recoverable")
	}
}

// TestAPlaintextMessageWhileEncryptionIsActiveIsNotRecoverable pins the other
// side: a body the server wrote is never deliverable, so nothing waits for it
// and the conversation must not be pinned on its account.
func TestAPlaintextMessageWhileEncryptionIsActiveIsNotRecoverable(t *testing.T) {
	c := newConversationWith(E2EEPolicy{Required: true})
	c.loginUserID = "user-a"
	msg := &sdkws.MsgData{
		ClientMsgID: "plaintext-1",
		SendID:      "user-b",
		RecvID:      "user-a",
		SessionType: constant.SingleChatType,
		ContentType: constant.Text,
		Content:     []byte(`{"text":"a body the server wrote"}`),
	}

	got := c.openInbound(context.Background(), "si_user-a_user-b", msg)

	if !got.Skip || got.Err == nil {
		t.Fatalf("a plaintext message was delivered while encryption is active: %+v", got)
	}
	if got.Recoverable {
		t.Fatal("a plaintext message can never be opened and must not be recoverable")
	}
}

// TestAMessageAddressedToAnotherDeviceIsNotRecoverable pins the envelope that
// names other devices of this account: nothing on this device will ever open
// it, and it is not a failure of this device either.
func TestAMessageAddressedToAnotherDeviceIsNotRecoverable(t *testing.T) {
	engine := &fakeEngine{open: func(*pbe2ee.EncryptedEnvelope) (*e2eesignal.Opened, error) {
		return nil, e2eesignal.ErrNotAddressedToThisDevice
	}}
	c := newConversationWith(E2EEPolicy{Engine: engine, Required: true})
	c.loginUserID = "user-a"
	msg := inboundMessage()

	got := c.openInbound(context.Background(), "si_user-a_user-b", msg)

	if !got.Skip || got.Err != nil {
		t.Fatalf("an envelope for another device was not skipped quietly: %+v", got)
	}
	if got.Recoverable {
		t.Fatal("an envelope for another device must not pin this conversation")
	}
}

// TestARecoverableRefusalIsReportedWithItsSequence pins what the sync cursor
// needs: the sequence of the message this device could not open yet.
func TestARecoverableRefusalIsReportedWithItsSequence(t *testing.T) {
	c := newConversationWith(E2EEPolicy{Required: true})
	c.loginUserID = "user-a"
	c.SetDataBase(&stubInboundBoundaryDB{})
	type report struct {
		conversationID string
		seq            int64
	}
	var reports []report
	c.SetInboundRefusalReporter(func(_ context.Context, conversationID string, seq int64) {
		reports = append(reports, report{conversationID: conversationID, seq: seq})
	})

	msg := inboundMessage()
	msg.Seq = 7
	pulled := &sdkws.PullMsgs{Msgs: []*sdkws.MsgData{msg}}
	var list []*model_struct.LocalChatLog

	c.pullMessageIntoTable(context.Background(), map[string]*sdkws.PullMsgs{"si_user-a_user-b": pulled}, &list)

	if len(reports) != 1 {
		t.Fatalf("the sync cursor was told about %d refusals, want 1", len(reports))
	}
	if reports[0].conversationID != "si_user-a_user-b" || reports[0].seq != 7 {
		t.Fatalf("the refusal was reported as %+v, want si_user-a_user-b seq 7", reports[0])
	}
}

// TestAnUnrecoverableRefusalIsNotReported pins that a message which can never
// be delivered does not hold the conversation back.
func TestAnUnrecoverableRefusalIsNotReported(t *testing.T) {
	c := newConversationWith(E2EEPolicy{Required: true})
	c.loginUserID = "user-a"
	c.SetDataBase(&stubInboundBoundaryDB{})
	reported := 0
	c.SetInboundRefusalReporter(func(context.Context, string, int64) { reported++ })

	msg := &sdkws.MsgData{
		ClientMsgID: "plaintext-2",
		SendID:      "user-b",
		RecvID:      "user-a",
		SessionType: constant.SingleChatType,
		ContentType: constant.Text,
		Seq:         9,
		Content:     []byte(`{"text":"a body the server wrote"}`),
	}
	pulled := &sdkws.PullMsgs{Msgs: []*sdkws.MsgData{msg}}
	var list []*model_struct.LocalChatLog

	c.pullMessageIntoTable(context.Background(), map[string]*sdkws.PullMsgs{"si_user-a_user-b": pulled}, &list)

	if reported != 0 {
		t.Fatalf("a refusal that can never be lifted was reported %d times", reported)
	}
}
