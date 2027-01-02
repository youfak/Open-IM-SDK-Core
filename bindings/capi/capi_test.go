// Copyright © 2023 OpenIM SDK. All rights reserved.
//
// Licensed under the GNU Affero General Public License, version 3.

package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/openimsdk/openim-sdk-core/v3/open_im_sdk"
)

// The header a client is written against is maintained by hand, so nothing
// but a test keeps it the same contract the library speaks.
//
// The boundary itself needs cgo, and cgo cannot live in a test file: the
// calls that cross it are covered by the self test that is built with the
// capi_selftest tag.

var exportPattern = regexp.MustCompile(`(?m)^//export ([A-Za-z0-9_]+)$`)
var definePattern = regexp.MustCompile(`(?m)^#define (OPENIM_[A-Z0-9_]+) (\d+)$`)

func readHeader(t *testing.T) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("include", "openim_capi.h"))
	if err != nil {
		t.Fatalf("the header a client reads is missing: %v", err)
	}
	return string(raw)
}

// exportedNames lists every symbol this package exports to C.
func exportedNames(t *testing.T) []string {
	t.Helper()
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	var names []string
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		raw, err := os.ReadFile(name)
		if err != nil {
			t.Fatalf("ReadFile(%s): %v", name, err)
		}
		for _, match := range exportPattern.FindAllStringSubmatch(string(raw), -1) {
			names = append(names, match[1])
		}
	}
	if len(names) == 0 {
		t.Fatalf("no export was found")
	}
	return names
}

// withoutInstallation runs a test against a library that was never
// initialised.
func withoutInstallation(t *testing.T) {
	t.Helper()
	previous := open_im_sdk.IMUserContext
	open_im_sdk.IMUserContext = nil
	t.Cleanup(func() { open_im_sdk.IMUserContext = previous })
}

func TestTheHeaderDeclaresEveryExport(t *testing.T) {
	header := readHeader(t)
	for _, name := range exportedNames(t) {
		declared := regexp.MustCompile(`\b` + name + `\s*\(`)
		if !declared.MatchString(header) {
			t.Fatalf("the header does not declare %s", name)
		}
	}
}

func TestTheHeaderCarriesTheOrdinalsAndTheCodesOfThisBuild(t *testing.T) {
	header := readHeader(t)
	defined := map[string]int32{}
	for _, match := range definePattern.FindAllStringSubmatch(header, -1) {
		value, err := strconv.ParseInt(match[2], 10, 32)
		if err != nil {
			t.Fatalf("the header defines %s as %q", match[1], match[2])
		}
		defined[match[1]] = int32(value)
	}

	for name, want := range map[string]int32{
		"OPENIM_ABI_VERSION":                                 int32(abiVersion),
		"OPENIM_CODE_OK":                                     codeOK,
		"OPENIM_CODE_BAD_ARGUMENT":                           codeBadArgument,
		"OPENIM_CODE_NOT_INITIALIZED":                        codeNotInitialized,
		"OPENIM_CODE_TIMEOUT":                                codeTimeout,
		"OPENIM_CODE_INTERNAL":                               codeInternal,
		"OPENIM_CODE_REFUSED":                                codeRefused,
		"OPENIM_EVENT_CONNECTING":                            eventConnecting,
		"OPENIM_EVENT_CONNECT_SUCCESS":                       eventConnectSuccess,
		"OPENIM_EVENT_CONNECT_FAILED":                        eventConnectFailed,
		"OPENIM_EVENT_KICKED_OFFLINE":                        eventKickedOffline,
		"OPENIM_EVENT_USER_TOKEN_EXPIRED":                    eventUserTokenExpired,
		"OPENIM_EVENT_USER_TOKEN_INVALID":                    eventUserTokenInvalid,
		"OPENIM_EVENT_SYNC_SERVER_START":                     eventSyncServerStart,
		"OPENIM_EVENT_SYNC_SERVER_PROGRESS":                  eventSyncServerProgress,
		"OPENIM_EVENT_SYNC_SERVER_FINISH":                    eventSyncServerFinish,
		"OPENIM_EVENT_SYNC_SERVER_FAILED":                    eventSyncServerFailed,
		"OPENIM_EVENT_NEW_CONVERSATION":                      eventNewConversation,
		"OPENIM_EVENT_CONVERSATION_CHANGED":                  eventConversationChanged,
		"OPENIM_EVENT_TOTAL_UNREAD_MESSAGE_COUNT_CHANGED":    eventTotalUnreadMessageCountChanged,
		"OPENIM_EVENT_CONVERSATION_USER_INPUT_STATUS_CHANGED": eventConversationUserInputStatusChange,
		"OPENIM_EVENT_RECV_NEW_MESSAGE":                      eventRecvNewMessage,
		"OPENIM_EVENT_RECV_C2C_READ_RECEIPT":                 eventRecvC2CReadReceipt,
		"OPENIM_EVENT_NEW_RECV_MESSAGE_REVOKED":              eventNewRecvMessageRevoked,
		"OPENIM_EVENT_RECV_OFFLINE_NEW_MESSAGE":              eventRecvOfflineNewMessage,
		"OPENIM_EVENT_MSG_DELETED":                           eventMsgDeleted,
		"OPENIM_EVENT_MESSAGE_MODIFIED":                      eventMessageModified,
		"OPENIM_EVENT_RECV_ONLINE_ONLY_MESSAGE":              eventRecvOnlineOnlyMessage,
		"OPENIM_EVENT_SELF_INFO_UPDATED":                     eventSelfInfoUpdated,
		"OPENIM_EVENT_USER_STATUS_CHANGED":                   eventUserStatusChanged,
		"OPENIM_EVENT_JOINED_GROUP_ADDED":                    eventJoinedGroupAdded,
		"OPENIM_EVENT_JOINED_GROUP_DELETED":                  eventJoinedGroupDeleted,
		"OPENIM_EVENT_GROUP_MEMBER_ADDED":                    eventGroupMemberAdded,
		"OPENIM_EVENT_GROUP_MEMBER_DELETED":                  eventGroupMemberDeleted,
		"OPENIM_EVENT_GROUP_APPLICATION_ADDED":               eventGroupApplicationAdded,
		"OPENIM_EVENT_GROUP_APPLICATION_DELETED":             eventGroupApplicationDeleted,
		"OPENIM_EVENT_GROUP_INFO_CHANGED":                    eventGroupInfoChanged,
		"OPENIM_EVENT_GROUP_DISMISSED":                       eventGroupDismissed,
		"OPENIM_EVENT_GROUP_MEMBER_INFO_CHANGED":             eventGroupMemberInfoChanged,
		"OPENIM_EVENT_GROUP_APPLICATION_ACCEPTED":            eventGroupApplicationAccepted,
		"OPENIM_EVENT_GROUP_APPLICATION_REJECTED":            eventGroupApplicationRejected,
		"OPENIM_EVENT_FRIEND_APPLICATION_ADDED":              eventFriendApplicationAdded,
		"OPENIM_EVENT_FRIEND_APPLICATION_DELETED":            eventFriendApplicationDeleted,
		"OPENIM_EVENT_FRIEND_APPLICATION_ACCEPTED":           eventFriendApplicationAccepted,
		"OPENIM_EVENT_FRIEND_APPLICATION_REJECTED":           eventFriendApplicationRejected,
		"OPENIM_EVENT_FRIEND_ADDED":                          eventFriendAdded,
		"OPENIM_EVENT_FRIEND_DELETED":                        eventFriendDeleted,
		"OPENIM_EVENT_FRIEND_INFO_CHANGED":                   eventFriendInfoChanged,
		"OPENIM_EVENT_BLACK_ADDED":                           eventBlackAdded,
		"OPENIM_EVENT_BLACK_DELETED":                         eventBlackDeleted,
		"OPENIM_EVENT_RECV_CUSTOM_BUSINESS_MESSAGE":          eventRecvCustomBusinessMessage,
		"OPENIM_EVENT_MESSAGE_KV_INFO_CHANGED":               eventMessageKvInfoChanged,
		"OPENIM_EVENT_SECURITY_EVENT":                        eventSecurityEvent,
	} {
		got, ok := defined[name]
		if !ok {
			t.Fatalf("the header does not define %s", name)
		}
		if got != want {
			t.Fatalf("the header defines %s as %d, this build speaks %d", name, got, want)
		}
	}
}

func TestTheHeaderCarriesNoOrdinalItDoesNotSpeak(t *testing.T) {
	header := readHeader(t)
	known := map[string]bool{
		"OPENIM_EVENT_CONNECTING": true, "OPENIM_EVENT_CONNECT_SUCCESS": true,
		"OPENIM_EVENT_CONNECT_FAILED": true, "OPENIM_EVENT_KICKED_OFFLINE": true,
		"OPENIM_EVENT_USER_TOKEN_EXPIRED": true, "OPENIM_EVENT_USER_TOKEN_INVALID": true,
		"OPENIM_EVENT_SYNC_SERVER_START": true, "OPENIM_EVENT_SYNC_SERVER_PROGRESS": true,
		"OPENIM_EVENT_SYNC_SERVER_FINISH": true, "OPENIM_EVENT_SYNC_SERVER_FAILED": true,
		"OPENIM_EVENT_NEW_CONVERSATION": true, "OPENIM_EVENT_CONVERSATION_CHANGED": true,
		"OPENIM_EVENT_TOTAL_UNREAD_MESSAGE_COUNT_CHANGED": true,
		"OPENIM_EVENT_CONVERSATION_USER_INPUT_STATUS_CHANGED": true,
		"OPENIM_EVENT_RECV_NEW_MESSAGE":                 true,
		"OPENIM_EVENT_RECV_C2C_READ_RECEIPT":            true,
		"OPENIM_EVENT_NEW_RECV_MESSAGE_REVOKED":         true,
		"OPENIM_EVENT_RECV_OFFLINE_NEW_MESSAGE":         true,
		"OPENIM_EVENT_MSG_DELETED":                      true,
		"OPENIM_EVENT_MESSAGE_MODIFIED":                 true,
		"OPENIM_EVENT_RECV_ONLINE_ONLY_MESSAGE":         true,
		"OPENIM_EVENT_SELF_INFO_UPDATED":                true,
		"OPENIM_EVENT_USER_STATUS_CHANGED":              true,
		"OPENIM_EVENT_JOINED_GROUP_ADDED":               true,
		"OPENIM_EVENT_JOINED_GROUP_DELETED":             true,
		"OPENIM_EVENT_GROUP_MEMBER_ADDED":               true,
		"OPENIM_EVENT_GROUP_MEMBER_DELETED":             true,
		"OPENIM_EVENT_GROUP_APPLICATION_ADDED":          true,
		"OPENIM_EVENT_GROUP_APPLICATION_DELETED":        true,
		"OPENIM_EVENT_GROUP_INFO_CHANGED":               true,
		"OPENIM_EVENT_GROUP_DISMISSED":                  true,
		"OPENIM_EVENT_GROUP_MEMBER_INFO_CHANGED":        true,
		"OPENIM_EVENT_GROUP_APPLICATION_ACCEPTED":       true,
		"OPENIM_EVENT_GROUP_APPLICATION_REJECTED":       true,
		"OPENIM_EVENT_FRIEND_APPLICATION_ADDED":         true,
		"OPENIM_EVENT_FRIEND_APPLICATION_DELETED":       true,
		"OPENIM_EVENT_FRIEND_APPLICATION_ACCEPTED":      true,
		"OPENIM_EVENT_FRIEND_APPLICATION_REJECTED":      true,
		"OPENIM_EVENT_FRIEND_ADDED":                     true,
		"OPENIM_EVENT_FRIEND_DELETED":                   true,
		"OPENIM_EVENT_FRIEND_INFO_CHANGED":              true,
		"OPENIM_EVENT_BLACK_ADDED":                      true,
		"OPENIM_EVENT_BLACK_DELETED":                    true,
		"OPENIM_EVENT_RECV_CUSTOM_BUSINESS_MESSAGE":     true,
		"OPENIM_EVENT_MESSAGE_KV_INFO_CHANGED":          true,
		"OPENIM_EVENT_SECURITY_EVENT":                   true,
	}
	for _, match := range definePattern.FindAllStringSubmatch(header, -1) {
		if !strings.HasPrefix(match[1], "OPENIM_EVENT_") {
			continue
		}
		if !known[match[1]] {
			t.Fatalf("the header names %s, which this build does not speak", match[1])
		}
	}
}

func TestAnAnswerCarriesTheCodeTheMessageAndTheData(t *testing.T) {
	raw := encodeEnvelope(succeeded(map[string]string{"clientMsgID": "m-1"}))
	var carried struct {
		Code    int32           `json:"code"`
		Message string          `json:"message"`
		Data    json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal([]byte(raw), &carried); err != nil {
		t.Fatalf("the answer is not readable: %v", err)
	}
	if carried.Code != codeOK || carried.Message != "" {
		t.Fatalf("a successful answer carries %+v", carried)
	}
	if string(carried.Data) != `{"clientMsgID":"m-1"}` {
		t.Fatalf("the answer carries %s", carried.Data)
	}

	var refused struct {
		Code    int32           `json:"code"`
		Message string          `json:"message"`
		Data    json.RawMessage `json:"data"`
	}
	raw = encodeEnvelope(failed(codeTimeout, "the call did not complete in the time the caller allowed"))
	if err := json.Unmarshal([]byte(raw), &refused); err != nil {
		t.Fatalf("the answer is not readable: %v", err)
	}
	if refused.Code != codeTimeout || refused.Message == "" {
		t.Fatalf("a refused answer carries %+v", refused)
	}
	if refused.Data != nil {
		t.Fatalf("a refused answer carries data: %s", refused.Data)
	}
}

func TestAnSDKCodeIsPassedThroughAndAReservedOneIsNot(t *testing.T) {
	if got := sdkFailed(10002, "invalid arguments"); got.Code != 10002 {
		t.Fatalf("an SDK code became %d", got.Code)
	}
	got := sdkFailed(7, "a code the adapter owns")
	if got.Code != codeInternal {
		t.Fatalf("a reserved code became %d, want %d", got.Code, codeInternal)
	}
}

func TestAnAnswerWhoseDataIsAlreadyJSONKeepsIt(t *testing.T) {
	if got := succeededWithRaw(`{"messageList":[]}`); string(got.Data) != `{"messageList":[]}` {
		t.Fatalf("a document became %s", got.Data)
	}
	if got := succeededWithRaw("plain"); string(got.Data) != `"plain"` {
		t.Fatalf("a plain value became %s", got.Data)
	}
	if got := succeededWithRaw(""); got.Data != nil {
		t.Fatalf("an empty value became %s", got.Data)
	}
}

func TestAPayloadIsAlwaysAnObject(t *testing.T) {
	if got := payloadOf(""); got != "{}" {
		t.Fatalf("an empty payload is %q", got)
	}
	if got := payloadOf(`{"a":1}`); got != `{"a":1}` {
		t.Fatalf("a document payload is %q", got)
	}
	if got := payloadOf("not a document"); got != `{"value":"not a document"}` {
		t.Fatalf("a plain payload is %q", got)
	}
}

func TestAPanicNeverCrossesTheBoundary(t *testing.T) {
	raw := answerOf(func() envelope { panic("the library was doing something private") })

	var carried struct {
		Code    int32  `json:"code"`
		Message string `json:"message"`
	}
	if err := json.Unmarshal([]byte(raw), &carried); err != nil {
		t.Fatalf("the answer is not readable: %v", err)
	}
	if carried.Code != codeInternal {
		t.Fatalf("a panic became code %d, want %d", carried.Code, codeInternal)
	}
	if strings.Contains(carried.Message, "private") {
		t.Fatalf("the answer carries what the library was doing: %q", carried.Message)
	}
}

func TestACallThatCannotBeHonouredIsRefusedBeforeTheSDKIsTouched(t *testing.T) {
	withoutInstallation(t)

	for _, tc := range []struct {
		name string
		call func() envelope
		want int32
	}{
		{"a login without an operation id", func() envelope {
			return loginCall("", "user", "token", time.Second)
		}, codeBadArgument},
		{"a login without an account", func() envelope {
			return loginCall("op", "", "token", time.Second)
		}, codeBadArgument},
		{"a login without a token", func() envelope {
			return loginCall("op", "user", "", time.Second)
		}, codeBadArgument},
		{"a login without an initialised library", func() envelope {
			return loginCall("op", "user", "token", time.Second)
		}, codeNotInitialized},
		{"a logout without an operation id", func() envelope {
			return logoutCall("", time.Second)
		}, codeBadArgument},
		{"a logout without an initialised library", func() envelope {
			return logoutCall("op", time.Second)
		}, codeNotInitialized},
		{"a message without an operation id", func() envelope {
			return sendTextCall("", "user-b", "", "text", time.Second)
		}, codeBadArgument},
		{"a message without a receiver", func() envelope {
			return sendTextCall("op", "", "", "text", time.Second)
		}, codeBadArgument},
		{"a message without an initialised library", func() envelope {
			return sendTextCall("op", "user-b", "", "text", time.Second)
		}, codeNotInitialized},
		{"a history without a conversation", func() envelope {
			return historyCall("op", "", "", 10, time.Second)
		}, codeBadArgument},
		{"a history without a count", func() envelope {
			return historyCall("op", "si_a_b", "", 0, time.Second)
		}, codeBadArgument},
		{"a history without an initialised library", func() envelope {
			return historyCall("op", "si_a_b", "", 10, time.Second)
		}, codeNotInitialized},
		{"an engine without a cipher suite", func() envelope {
			return enableSignalCall("op", "")
		}, codeBadArgument},
		{"an engine without an initialised library", func() envelope {
			return enableSignalCall("op", "suite")
		}, codeNotInitialized},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.call().Code; got != tc.want {
				t.Fatalf("code = %d, want %d", got, tc.want)
			}
		})
	}
}

func TestTheEncryptionStatusAnswersWithoutAnInstallation(t *testing.T) {
	withoutInstallation(t)

	answer := e2eeStatusCall()
	if answer.Code != codeOK {
		t.Fatalf("code = %d, want %d", answer.Code, codeOK)
	}
	var carried struct {
		State string `json:"state"`
	}
	if err := json.Unmarshal(answer.Data, &carried); err != nil {
		t.Fatalf("the status is not readable: %v", err)
	}
	if carried.State == "" {
		t.Fatalf("the status names no state")
	}
}

func TestAnAnswerThatArrivesTwiceIsIgnoredAfterTheFirstOne(t *testing.T) {
	c := newCompletion()
	c.OnSuccess("the first answer")
	c.OnSuccess("the second answer")
	c.OnError(10002, "a later refusal")

	answer := c.answer(time.Second)
	if answer.Code != codeOK {
		t.Fatalf("code = %d, want %d", answer.Code, codeOK)
	}
	if string(answer.Data) != `"the first answer"` {
		t.Fatalf("the answer carries %s", answer.Data)
	}
}

func TestAnSDKRefusalIsCarriedWithItsCode(t *testing.T) {
	c := newCompletion()
	c.OnError(10002, "invalid arguments")

	answer := c.answer(time.Second)
	if answer.Code != 10002 || answer.Message != "invalid arguments" {
		t.Fatalf("the refusal became %+v", answer)
	}
}

func TestACallThatIsNeverAnsweredEndsInATimeout(t *testing.T) {
	c := newCompletion()
	answer := c.answer(20 * time.Millisecond)
	if answer.Code != codeTimeout {
		t.Fatalf("code = %d, want %d", answer.Code, codeTimeout)
	}
}

func TestACallWithoutATimeUsesTheDefault(t *testing.T) {
	if got := timeoutOf(0); got != defaultCallTimeout {
		t.Fatalf("a call without a time waits %v", got)
	}
	if got := timeoutOf(-1); got != defaultCallTimeout {
		t.Fatalf("a call with a negative time waits %v", got)
	}
	if got := timeoutOf(1500); got != 1500*time.Millisecond {
		t.Fatalf("a call of 1500 ms waits %v", got)
	}
}