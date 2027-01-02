package logguard

import (
	"strings"
	"testing"
)

func violationsOf(t *testing.T, source string) []string {
	t.Helper()
	got, err := ViolationsOfSource(source)
	if err != nil {
		t.Fatalf("parse the synthetic file: %v", err)
	}
	return got
}

// TestAGuardedKeyLoggedAsABareIdentifierIsRefused pins the first loophole of
// the guard: the name of a variable is not a type. A variable that happens to
// be called value can hold a message body, so a guarded key logged as a bare
// identifier of that name must be refused.
func TestAGuardedKeyLoggedAsABareIdentifierIsRefused(t *testing.T) {
	source := `package p

func f(ctx context.Context, value any) {
	log.ZWarn(ctx, "a log line", nil, "value", value)
}
`
	if got := violationsOf(t, source); len(got) == 0 {
		t.Fatal("a guarded key logged as a bare identifier must be refused")
	}
}

// The pair of the refusal above: a view is what makes a guarded key safe.
func TestAGuardedKeyLoggedThroughAViewIsAccepted(t *testing.T) {
	source := `package p

func f(ctx context.Context, value any) {
	log.ZWarn(ctx, "a log line", nil, "value", logValue(value))
}
`
	if got := violationsOf(t, source); len(got) != 0 {
		t.Fatalf("a guarded key logged through a view must be accepted: %v", got)
	}
}

// A sequence number is not a body, and the view that renders it takes an
// int64, so no body can be passed through it.
func TestASequenceViewIsAcceptedForAGuardedKey(t *testing.T) {
	source := `package p

func f(ctx context.Context, value int64) {
	log.ZWarn(ctx, "a log line", nil, "value", logSeq(value))
}
`
	if got := violationsOf(t, source); len(got) != 0 {
		t.Fatalf("a sequence view must be accepted for a guarded key: %v", got)
	}
}

// TestALogCallWithAKeyThatIsNotALiteralIsRefused pins the second loophole of
// the guard: a key the guard cannot read is a key it cannot check. A key that
// is not a string literal may guard a body, so the call is refused instead of
// being skipped.
func TestALogCallWithAKeyThatIsNotALiteralIsRefused(t *testing.T) {
	source := `package p

func f(ctx context.Context, key string, body any) {
	log.ZWarn(ctx, "a log line", nil, key, body)
}
`
	if got := violationsOf(t, source); len(got) == 0 {
		t.Fatal("a log call whose key is not a string literal must be refused")
	}
}

// TestAValueLoggedWithoutAKeyIsRefused pins the third loophole: a trailing
// argument that has no key is not dropped. The logger writes it under a key of
// its own, so a body passed that way still reaches the log file.
func TestAValueLoggedWithoutAKeyIsRefused(t *testing.T) {
	source := `package p

func f(ctx context.Context, body []byte) {
	log.ZError(ctx, "decode failed", err, body)
}
`
	got := violationsOf(t, source)
	if len(got) == 0 {
		t.Fatal("a value logged without a key must be refused")
	}
	if !strings.Contains(strings.Join(got, "\n"), "without a key") {
		t.Fatalf("the refusal must name the unpaired value: %v", got)
	}
}

// A pair of key and value is the shape the guard reads, so it is not refused
// for the reason above.
func TestAPairedKeyAndValueIsNotRefusedForHavingNoKey(t *testing.T) {
	source := `package p

func f(ctx context.Context) {
	log.ZError(ctx, "decode failed", err, "messageBytes", len(body))
}
`
	for _, v := range violationsOf(t, source) {
		if strings.Contains(v, "without a key") {
			t.Fatalf("a paired key and value must not be refused as unpaired: %v", v)
		}
	}
}

// TestAMethodOfAnotherReceiverIsNotAView pins the fourth loophole: the name of
// a method is not a proof of what it returns. Only the view package may
// satisfy a guarded key through a method call.
func TestAMethodOfAnotherReceiverIsNotAView(t *testing.T) {
	source := `package p

func f(ctx context.Context, value any, other *thing) {
	log.ZWarn(ctx, "a log line", nil, "value", other.Value(value))
}
`
	if got := violationsOf(t, source); len(got) == 0 {
		t.Fatal("a method of another receiver must not count as a view")
	}
}

// The pair of the refusal above: a method of the view package is a view.
func TestAMethodOfTheViewPackageIsAView(t *testing.T) {
	source := `package p

func f(ctx context.Context, value any) {
	log.ZWarn(ctx, "a log line", nil, "value", logview.Value(value))
}
`
	if got := violationsOf(t, source); len(got) != 0 {
		t.Fatalf("a method of the view package must be accepted: %v", got)
	}
}

// TestTheMarshalledPayloadOfAFrameIsRefused pins the fifth loophole: the
// payload of a websocket frame is the whole request or the whole response, so
// reading it is reading a body even under a key the guard does not list.
func TestTheMarshalledPayloadOfAFrameIsRefused(t *testing.T) {
	source := `package p

func f(ctx context.Context, wsResp GeneralWsResp) {
	log.ZDebug(ctx, "recv", "frame", wsResp.Data)
}
`
	if got := violationsOf(t, source); len(got) == 0 {
		t.Fatal("reading the payload of a frame must be refused")
	}
}

// The credential of a websocket request is not a body, and it is not allowed
// in a log either.
func TestTheCredentialOfARequestIsRefused(t *testing.T) {
	source := `package p

func f(ctx context.Context, wsReq GeneralWsReq) {
	log.ZDebug(ctx, "send", "frame", wsReq.Token)
}
`
	if got := violationsOf(t, source); len(got) == 0 {
		t.Fatal("reading the credential of a request must be refused")
	}
}

// A length is not a body: it is the shape the guard accepts for a value that
// is only interesting for its size.
func TestALengthOfAPayloadIsAccepted(t *testing.T) {
	source := `package p

func f(ctx context.Context, message []byte) {
	log.ZError(ctx, "decode failed", err, "message", logview.ByteLength(message))
}
`
	if got := violationsOf(t, source); len(got) != 0 {
		t.Fatalf("the length of a payload must be accepted: %v", got)
	}
}
