package e2eepush

import (
	"bytes"
	"testing"

	"github.com/openimsdk/protocol/sdkws"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
)

// The push information of one message.
//
// An application hands the SDK the text a push notification carries. The
// server turns that text into the notification it sends through APNs, FCM,
// JPush and Getui and stores it next to the message, so on a message that
// carries an encrypted envelope the text must not leave this device.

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

func TestSanitizedRemovesTheTextAndKeepsTheOptions(t *testing.T) {
	got := Sanitized(callerPushInfo())

	if got == nil {
		t.Fatal("Sanitized must return push information, not nothing")
	}
	if got.Title != "" || got.Desc != "" || got.Ex != "" || got.SignalInfo != "" {
		t.Fatalf("the text an application provided survived: title=%q desc=%q ex=%q signalInfo=%q",
			got.Title, got.Desc, got.Ex, got.SignalInfo)
	}
	if got.IOSPushSound != "ding.caf" || !got.IOSBadgeCount {
		t.Fatalf("the push options were lost: sound=%q badge=%v", got.IOSPushSound, got.IOSBadgeCount)
	}
}

func TestSanitizedLeavesThePushInformationOfTheCallerUntouched(t *testing.T) {
	info := callerPushInfo()

	Sanitized(info)

	if info.Title != "alice" || info.Desc != "the body of the message" ||
		info.Ex != "an extension the application wrote" ||
		info.SignalInfo != "a signal payload the application wrote" {
		t.Fatalf("the push information of the caller was rewritten: %+v", info)
	}
}

func TestSanitizedOfNothingIsNothing(t *testing.T) {
	if got := Sanitized(nil); got != nil {
		t.Fatalf("Sanitized(nil) = %v, want nil", got)
	}
}

func TestHasTextReportsWhatAnApplicationWrote(t *testing.T) {
	if !HasText(callerPushInfo()) {
		t.Fatal("push information that carries text must be reported")
	}
	if HasText(nil) {
		t.Fatal("no push information carries no text")
	}
	if HasText(&sdkws.OfflinePushInfo{IOSPushSound: "ding.caf", IOSBadgeCount: true}) {
		t.Fatal("push options carry no text")
	}
	for name, mutate := range map[string]func(*sdkws.OfflinePushInfo){
		"title":      func(p *sdkws.OfflinePushInfo) { p.Title = "x" },
		"desc":       func(p *sdkws.OfflinePushInfo) { p.Desc = "x" },
		"ex":         func(p *sdkws.OfflinePushInfo) { p.Ex = "x" },
		"signalInfo": func(p *sdkws.OfflinePushInfo) { p.SignalInfo = "x" },
	} {
		p := &sdkws.OfflinePushInfo{IOSPushSound: "ding.caf"}
		mutate(p)
		if !HasText(p) {
			t.Fatalf("%s must be reported as text", name)
		}
	}
}

// TestSanitizedReturnsAValueOfItsOwn pins that the two sides share nothing:
// what is written into the result must not reach the push information of
// the caller, and what the caller writes afterwards must not reach the
// result.
func TestSanitizedReturnsAValueOfItsOwn(t *testing.T) {
	info := callerPushInfo()

	got := Sanitized(info)

	if got == info {
		t.Fatal("Sanitized handed back the push information of the caller")
	}
	got.IOSPushSound = "written into the result"
	if info.IOSPushSound != "ding.caf" || !info.IOSBadgeCount {
		t.Fatalf("writing the result changed the push information of the caller: %+v", info)
	}

	info.IOSPushSound = "written by the caller afterwards"
	info.IOSBadgeCount = false
	if got.IOSPushSound != "written into the result" || !got.IOSBadgeCount {
		t.Fatalf("the result still shares state with the caller: %+v", got)
	}
}

// TestSanitizedDropsTheFieldsThisBuildDoesNotKnow pins that a field a newer
// build added cannot carry the body of a message through this one:
// protobuf keeps a field it does not know and writes it back out, so the
// result must hold none of it.
func TestSanitizedDropsTheFieldsThisBuildDoesNotKnow(t *testing.T) {
	const body = "a body a newer build wrote"
	// Field 99 is not a field of OfflinePushInfo in this build.
	raw, err := proto.Marshal(&sdkws.OfflinePushInfo{IOSPushSound: "ding.caf"})
	if err != nil {
		t.Fatalf("marshal the known fields: %v", err)
	}
	raw = protowire.AppendTag(raw, 99, protowire.BytesType)
	raw = protowire.AppendBytes(raw, []byte(body))

	var info sdkws.OfflinePushInfo
	if err := proto.Unmarshal(raw, &info); err != nil {
		t.Fatalf("unmarshal the fixture: %v", err)
	}
	if len(info.ProtoReflect().GetUnknown()) == 0 {
		t.Fatal("the fixture carries no field this build does not know")
	}

	got := Sanitized(&info)

	if unknown := got.ProtoReflect().GetUnknown(); len(unknown) != 0 {
		t.Fatalf("a field this build does not know survived: %x", unknown)
	}
	wire, err := proto.Marshal(got)
	if err != nil {
		t.Fatalf("marshal the result: %v", err)
	}
	if bytes.Contains(wire, []byte(body)) {
		t.Fatalf("the result still carries %q on the wire: %x", body, wire)
	}
}

// TestHasUnknownFieldsReportsAFieldThisBuildDoesNotKnow pins the second half
// of the last hop: a payload can carry a field this build does not know and
// no text this build knows, so HasText alone cannot decide it.
func TestHasUnknownFieldsReportsAFieldThisBuildDoesNotKnow(t *testing.T) {
	if HasUnknownFields(nil) {
		t.Fatal("no push information carries no unknown field")
	}
	if HasUnknownFields(callerPushInfo()) {
		t.Fatal("push information this build knows carries no unknown field")
	}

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

	if !HasUnknownFields(&info) {
		t.Fatal("a field this build does not know must be reported")
	}
	if HasText(&info) {
		t.Fatal("the fixture carries no text this build knows")
	}
}
