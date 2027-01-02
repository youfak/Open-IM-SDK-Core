// Copyright © 2023 OpenIM SDK. All rights reserved.
//
// Licensed under the GNU Affero General Public License, version 3.

//go:build capi_selftest

package main

import (
	"encoding/json"
	"testing"

	"github.com/openimsdk/openim-sdk-core/v3/open_im_sdk"
)

// The boundary itself: a handler a client registers is a C function, and the
// answers a client reads cross the boundary as buffers it owns.

func TestTheLibrarySpeaksTheVersionItsHeaderNames(t *testing.T) {
	if got := selftestABIVersion(); got != abiVersion {
		t.Fatalf("the library speaks version %d, this build speaks %d", got, abiVersion)
	}
}

func TestAnEventReachesTheRegisteredHandler(t *testing.T) {
	selftestReset()
	defer selftestReset()

	context := selftestNewContext()
	defer selftestFreeContext(context)

	selftestRegister(context)
	defer selftestDrop()

	emit(eventRecvNewMessage, `{"text":"hello"}`)

	if got := selftestCount(); got != 1 {
		t.Fatalf("the handler was called %d times, want 1", got)
	}
	if got := selftestEvent(); got != eventRecvNewMessage {
		t.Fatalf("the handler was told event %d, want %d", got, eventRecvNewMessage)
	}
	if got := selftestPayload(); got != `{"text":"hello"}` {
		t.Fatalf("the handler was told %q", got)
	}
	if got := selftestContext(); got != context {
		t.Fatalf("the handler was told another context")
	}
}

func TestTheHandlerIsToldAboutAModifiedMessage(t *testing.T) {
	selftestReset()
	defer selftestReset()

	selftestRegister(nil)
	defer selftestDrop()

	// A modified message is an event of this contract: a client that never
	// heard of it would keep showing what the sender replaced.
	eventSink{}.OnMessageModified(`{"clientMsgID":"m-1"}`)

	if got := selftestEvent(); got != eventMessageModified {
		t.Fatalf("the handler was told event %d, want %d", got, eventMessageModified)
	}
	if got := selftestPayload(); got != `{"clientMsgID":"m-1"}` {
		t.Fatalf("the handler was told %q", got)
	}
}

func TestTheSinkCarriesTheArgumentsOfAListener(t *testing.T) {
	selftestReset()
	defer selftestReset()

	selftestRegister(nil)
	defer selftestDrop()

	eventSink{}.OnConnectFailed(10001, "the server refused the connection")

	if got := selftestEvent(); got != eventConnectFailed {
		t.Fatalf("the handler was told event %d, want %d", got, eventConnectFailed)
	}
	want := `{"errCode":10001,"errMsg":"the server refused the connection"}`
	if got := selftestPayload(); got != want {
		t.Fatalf("the handler was told %q, want %q", got, want)
	}
}

func TestAnEventIsDroppedWithoutAHandler(t *testing.T) {
	selftestReset()
	defer selftestReset()

	selftestDrop()
	emit(eventRecvNewMessage, "{}")

	if got := selftestCount(); got != 0 {
		t.Fatalf("an event reached a client that registered no handler")
	}
}

func TestNoEventReachesAClientThatLetTheLibraryGo(t *testing.T) {
	selftestReset()
	defer selftestReset()

	selftestRegister(nil)
	defer selftestDrop()

	selftestUnInitAnswers()

	// Whatever the library answered, the handler is gone before it lets go.
	emit(eventRecvNewMessage, "{}")
	if got := selftestCount(); got != 0 {
		t.Fatalf("an event reached a client that let the library go")
	}
	if selftestHandlerIsRegistered() {
		t.Fatalf("the handler is still registered")
	}
}

func TestRegisteringAHandlerAnswersWithTheCodeOfSuccess(t *testing.T) {
	defer selftestDrop()
	if got := selftestRegisterAnswers(); got != codeOK {
		t.Fatalf("registering a handler answered %d, want %d", got, codeOK)
	}
}

func TestAStringAClientDidNotPassReadsAsEmpty(t *testing.T) {
	if got := selftestNilString(); got != "" {
		t.Fatalf("a string the client did not pass reads as %q", got)
	}
}

func TestAnAnswerCrossesTheBoundaryAsJSON(t *testing.T) {
	var carried struct {
		Code int32 `json:"code"`
	}
	if err := json.Unmarshal([]byte(selftestCapabilitiesAnswers()), &carried); err != nil {
		t.Fatalf("the answer is not readable: %v", err)
	}
	if carried.Code != codeOK {
		t.Fatalf("code = %d, want %d", carried.Code, codeOK)
	}
}

func TestACallWithoutAnInstallationIsRefusedAcrossTheBoundary(t *testing.T) {
	previous := open_im_sdk.IMUserContext
	open_im_sdk.IMUserContext = nil
	defer func() { open_im_sdk.IMUserContext = previous }()

	var carried struct {
		Code int32 `json:"code"`
	}
	if err := json.Unmarshal([]byte(selftestLoginAnswers("op", "user", "token", 1)), &carried); err != nil {
		t.Fatalf("the answer is not readable: %v", err)
	}
	if carried.Code != codeNotInitialized {
		t.Fatalf("code = %d, want %d", carried.Code, codeNotInitialized)
	}
}