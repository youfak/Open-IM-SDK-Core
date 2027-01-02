package conversation_msg

import (
	"context"
	"errors"
	"testing"

	"github.com/openimsdk/openim-sdk-core/v3/sdk_struct"
	pbmsg "github.com/openimsdk/protocol/msg"
	"github.com/openimsdk/protocol/sdkws"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
)

// The push text of an outgoing message.
//
// The text an application hands to the SDK for a push notification is turned
// by the server into the notification it sends and is stored next to the
// message. Binding an envelope removes it; the last hop before the wire
// refuses a message that still carries it, so that no later change of the
// order of the two can put it back.

// callerPushInfo is the push information an application hands to the SDK.
func callerPushInfo() *sdkws.OfflinePushInfo {
	return &sdkws.OfflinePushInfo{
		Title:         "alice",
		Desc:          "the body of the message",
		Ex:            "an extension the application wrote",
		SignalInfo:    "a signal payload the application wrote",
		IOSPushSound:  "ding.caf",
		IOSBadgeCount: true,
	}
}

// sealedMessage is a message that carries an envelope.
func sealedMessage() *sdkws.MsgData {
	ws := outboundMessage()
	ws.Content = nil
	ws.E2EeEnvelope = validEnvelope("user-a", "device-a", "si_user-a_user-b")
	return ws
}

// sendMsgOutcome is what one call of sendMsg produced.
type sendMsgOutcome struct {
	err error
	// reached is true when the call got as far as the transport. A
	// conversation layer without a connection panics there.
	reached bool
}

// sendMsgOf calls sendMsg on a layer without a connection.
func sendMsgOf(c *Conversation, ws *sdkws.MsgData) (out sendMsgOutcome) {
	defer func() {
		if r := recover(); r != nil {
			out.reached = true
		}
	}()
	out.err = c.sendMsg(context.Background(), &sdk_struct.MsgStruct{ClientMsgID: ws.ClientMsgID}, ws, &pbmsg.SendMsgResp{})
	return out
}

// TestAMessageThatCarriesAnEnvelopeIsNotSentWithPushText pins the last hop
// before the wire.
func TestAMessageThatCarriesAnEnvelopeIsNotSentWithPushText(t *testing.T) {
	c := newConversationWith(E2EEPolicy{Engine: &fakeEngine{}, Required: true})
	ws := sealedMessage()
	ws.OfflinePushInfo = callerPushInfo()

	out := sendMsgOf(c, ws)

	if !errors.Is(out.err, ErrE2EEPushTextRefused) {
		t.Fatalf("err = %v, want ErrE2EEPushTextRefused", out.err)
	}
	if out.reached {
		t.Fatal("a message that carries push text reached the transport")
	}
}

// pushInfoWithAnUnknownField is push information that carries no text this
// build knows and one field this build does not know.
func pushInfoWithAnUnknownField(t *testing.T) *sdkws.OfflinePushInfo {
	t.Helper()
	raw, err := proto.Marshal(&sdkws.OfflinePushInfo{IOSPushSound: "ding.caf"})
	if err != nil {
		t.Fatalf("marshal the known fields: %v", err)
	}
	raw = protowire.AppendTag(raw, 99, protowire.BytesType)
	raw = protowire.AppendBytes(raw, []byte("a body a newer build wrote"))
	var info sdkws.OfflinePushInfo
	if err := proto.Unmarshal(raw, &info); err != nil {
		t.Fatalf("unmarshal the fixture: %v", err)
	}
	if len(info.ProtoReflect().GetUnknown()) == 0 {
		t.Fatal("the fixture carries no field this build does not know")
	}
	return &info
}

// TestAMessageThatCarriesAnEnvelopeIsNotSentWithUnknownPushFields pins the
// second half of the last hop: a field this build does not know may carry the
// body of a message, and protobuf writes such a field back out, so the
// message is refused instead of being sent. Forward compatibility does not
// outrank the protection of the body.
func TestAMessageThatCarriesAnEnvelopeIsNotSentWithUnknownPushFields(t *testing.T) {
	c := newConversationWith(E2EEPolicy{Engine: &fakeEngine{}, Required: true})
	ws := sealedMessage()
	ws.OfflinePushInfo = pushInfoWithAnUnknownField(t)

	out := sendMsgOf(c, ws)

	if !errors.Is(out.err, ErrE2EEPushTextRefused) {
		t.Fatalf("err = %v, want ErrE2EEPushTextRefused", out.err)
	}
	if out.reached {
		t.Fatal("a message that carries an unknown push field reached the transport")
	}
	if ws.GetE2EeEnvelope() == nil {
		t.Fatal("the refusal changed the message that was already sealed")
	}
	if len(ws.OfflinePushInfo.ProtoReflect().GetUnknown()) == 0 {
		t.Fatal("the refusal rewrote the push information it was given")
	}
}

// A second attempt is refused the same way: a refusal must not turn into a
// second acceptance.
func TestARefusedPushPayloadIsNotAcceptedOnASecondAttempt(t *testing.T) {
	c := newConversationWith(E2EEPolicy{Engine: &fakeEngine{}, Required: true})
	ws := sealedMessage()
	ws.OfflinePushInfo = pushInfoWithAnUnknownField(t)

	for attempt := 1; attempt <= 2; attempt++ {
		out := sendMsgOf(c, ws)
		if !errors.Is(out.err, ErrE2EEPushTextRefused) {
			t.Fatalf("attempt %d: err = %v, want ErrE2EEPushTextRefused", attempt, out.err)
		}
		if out.reached {
			t.Fatalf("attempt %d: the message reached the transport", attempt)
		}
	}
}

// Push options carry no text and must keep working on an encrypted message.
func TestAnEncryptedMessageWithOnlyPushOptionsIsStillSent(t *testing.T) {
	c := newConversationWith(E2EEPolicy{Engine: &fakeEngine{}, Required: true})
	ws := sealedMessage()
	ws.OfflinePushInfo = &sdkws.OfflinePushInfo{IOSPushSound: "ding.caf", IOSBadgeCount: true}

	out := sendMsgOf(c, ws)

	if errors.Is(out.err, ErrE2EEPushTextRefused) {
		t.Fatalf("push options carry no text and must not be refused: %v", out.err)
	}
	if !out.reached {
		t.Fatalf("the message was not handed to the transport: %v", out.err)
	}
}

// A message without an envelope keeps its push text: the guard must not
// answer for it.
func TestAMessageWithoutAnEnvelopeKeepsItsPushText(t *testing.T) {
	ws := outboundMessage()
	ws.OfflinePushInfo = callerPushInfo()

	if err := refusePushTextWhenSealed(ws); err != nil {
		t.Fatalf("a message without an envelope must keep its push text: %v", err)
	}
}

// A message without an envelope is not an encrypted message: the guard must
// not answer for its push information, whatever field it carries. The rule
// stays inside the encrypted boundary.
func TestAMessageWithoutAnEnvelopeKeepsItsUnknownPushFields(t *testing.T) {
	ws := outboundMessage()
	ws.OfflinePushInfo = pushInfoWithAnUnknownField(t)

	if err := refusePushTextWhenSealed(ws); err != nil {
		t.Fatalf("a message without an envelope must keep its push information: %v", err)
	}
}

// A control message travels on its own transport: it must answer the same
// guard.
func TestAControlMessageThatCarriesAnEnvelopeIsNotDeliveredWithPushText(t *testing.T) {
	c := newConversationWith(E2EEPolicy{})
	sent := 0
	c.controlSender = func(context.Context, *sdkws.MsgData) error {
		sent++
		return nil
	}
	ws := &sdkws.MsgData{
		ClientMsgID:     "control-1",
		E2EeEnvelope:    validEnvelope("user-a", "device-a", "g_group-1"),
		OfflinePushInfo: callerPushInfo(),
	}

	err := c.deliverControl(context.Background(), ws)

	if !errors.Is(err, ErrE2EEPushTextRefused) {
		t.Fatalf("err = %v, want ErrE2EEPushTextRefused", err)
	}
	if sent != 0 {
		t.Fatalf("a control message with push text reached the transport %d times", sent)
	}
}

func TestAControlMessageWithoutPushTextIsStillDelivered(t *testing.T) {
	c := newConversationWith(E2EEPolicy{})
	sent := 0
	c.controlSender = func(context.Context, *sdkws.MsgData) error {
		sent++
		return nil
	}
	ws := &sdkws.MsgData{
		ClientMsgID:  "control-1",
		E2EeEnvelope: validEnvelope("user-a", "device-a", "g_group-1"),
	}

	if err := c.deliverControl(context.Background(), ws); err != nil {
		t.Fatalf("deliverControl: %v", err)
	}
	if sent != 1 {
		t.Fatalf("the control message reached the transport %d times, want 1", sent)
	}
}
