// Copyright © 2023 OpenIM SDK. All rights reserved.
//
// Licensed under the GNU Affero General Public License, version 3.

// Package main is the C ABI adapter of this SDK.
//
// It is the one place a desktop client reaches the Go SDK Core and the Rust
// crypto core through, and it is versioned on its own: a client reads
// OpenIM_GetABIVersion and refuses a library it does not know.
//
// # Contract
//
//   - Every integer that crosses the boundary has a fixed width.
//   - Every string that crosses the boundary is UTF-8 and NUL terminated.
//   - Every buffer this library returns belongs to the caller, who releases
//     it with OpenIM_FreeBuffer. The library keeps no pointer it returned.
//   - Every call but OpenIM_GetABIVersion answers with one JSON object:
//     {"code":<int>,"message":<string>,"data":<any>}
//   - No panic crosses the boundary: a call that fails inside the library
//     answers with code 4.
//   - An event is delivered on a goroutine of the library. A handler must
//     not block, and it must not call back into a call that waits.
//   - After OpenIM_UnInitSDK no event is delivered: the handler a client
//     registered is dropped before the library lets go.
//
// The batch message listener of the historical C export layer is not part of
// this contract. The SDK this adapter wraps no longer delivers batch
// callbacks, and a symbol that silently never fires would make a client
// believe it is told about messages it never receives.
package main

// #include <stdint.h>
// #include <stdlib.h>
//
// typedef void (*OpenIM_EventHandler)(int32_t event, const char* payload, void* userData);
//
// void openim_deliver(OpenIM_EventHandler handler, int32_t event, const char* payload, void* userData);
import "C"

import (
	"encoding/json"
	"sync"
	"unsafe"

	"github.com/openimsdk/openim-sdk-core/v3/open_im_sdk"
)

// abiVersion is the version of the contract this library speaks. It grows
// when the contract grows in a way a client can detect, and a client that
// reads a version it does not know must refuse the library.
const abiVersion uint32 = 1

// The handler a client registered, and what it named as its own context.
//
// The library keeps them in Go memory: no Go pointer is ever stored in C
// memory, so a client is free to pass whatever it likes as its context.
var (
	handlerMu     sync.RWMutex
	eventHandler  C.OpenIM_EventHandler
	eventUserData unsafe.Pointer
)

// setEventHandler registers the handler a client is told through, or drops
// it when handler is nil.
func setEventHandler(handler C.OpenIM_EventHandler, userData unsafe.Pointer) {
	handlerMu.Lock()
	eventHandler, eventUserData = handler, userData
	handlerMu.Unlock()
}

// emit tells the registered handler about one event.
//
// The handler is called on a goroutine of the library, so a client must not
// block it. An event that arrives while no handler is registered is dropped:
// the library never queues an event for a client that is not listening.
func emit(event int32, payload string) {
	handlerMu.RLock()
	handler, userData := eventHandler, eventUserData
	handlerMu.RUnlock()
	if handler == nil {
		return
	}
	defer func() {
		// Nothing a listener does may cross the boundary as a panic.
		_ = recover()
	}()
	carried := C.CString(payload)
	defer C.free(unsafe.Pointer(carried))
	C.openim_deliver(handler, C.int32_t(event), carried, userData)
}

// goString reads a string a client passed. A client that passes nothing reads
// as an empty string rather than as a failure of the library.
func goString(value *C.char) string {
	if value == nil {
		return ""
	}
	return C.GoString(value)
}

// answerOf runs one call and carries its answer as the string a caller
// receives.
//
// A panic inside the library never crosses the boundary: the caller reads an
// answer that says the call failed, and the message names nothing of what
// the library was doing.
func answerOf(call func() envelope) (answer string) {
	defer func() {
		if recover() != nil {
			answer = encodeEnvelope(failed(codeInternal, "the call failed inside the library"))
		}
	}()
	return encodeEnvelope(call())
}

// guarded runs one call and carries its answer across the boundary.
func guarded(call func() envelope) *C.char {
	return C.CString(answerOf(call))
}

// capabilities is what a client may ask of this library.
type capabilities struct {
	ABIVersion     uint32          `json:"abiVersion"`
	SDKVersion     string          `json:"sdkVersion"`
	E2EEAttachment json.RawMessage `json:"e2eeAttachment,omitempty"`
}

//export OpenIM_GetABIVersion
func OpenIM_GetABIVersion() C.uint32_t {
	return C.uint32_t(abiVersion)
}

//export OpenIM_GetSDKVersion
func OpenIM_GetSDKVersion() *C.char {
	return guarded(func() envelope { return succeeded(open_im_sdk.GetSdkVersion()) })
}

//export OpenIM_GetCapabilities
func OpenIM_GetCapabilities() *C.char {
	return guarded(func() envelope {
		carried := capabilities{ABIVersion: abiVersion, SDKVersion: open_im_sdk.GetSdkVersion()}
		if raw := open_im_sdk.GetE2EEAttachmentCapability(); json.Valid([]byte(raw)) {
			carried.E2EEAttachment = json.RawMessage(raw)
		}
		return succeeded(carried)
	})
}

//export OpenIM_InitSDK
func OpenIM_InitSDK(operationID *C.char, configJSON *C.char) *C.char {
	return guarded(func() envelope {
		operation, config := goString(operationID), goString(configJSON)
		if operation == "" {
			return failed(codeBadArgument, "the operation id is required")
		}
		if config == "" {
			return failed(codeBadArgument, "the configuration is required")
		}
		if !open_im_sdk.InitSDK(eventSink{}, operation, config) {
			return failed(codeRefused, "the library refused the configuration")
		}
		// The listener of every kind is installed here, so a client that
		// registered its handler before it initialised the library is told
		// about everything from the first event on.
		open_im_sdk.SetConversationListener(eventSink{})
		open_im_sdk.SetAdvancedMsgListener(eventSink{})
		open_im_sdk.SetGroupListener(eventSink{})
		open_im_sdk.SetFriendListener(eventSink{})
		open_im_sdk.SetUserListener(eventSink{})
		open_im_sdk.SetCustomBusinessListener(eventSink{})
		open_im_sdk.SetMessageKvInfoListener(eventSink{})
		open_im_sdk.SetSecurityListener(eventSink{})
		return succeeded(nil)
	})
}

//export OpenIM_UnInitSDK
func OpenIM_UnInitSDK(operationID *C.char) *C.char {
	return guarded(func() envelope {
		// The handler goes first: no event may reach a client that is
		// letting the library go.
		setEventHandler(nil, nil)
		open_im_sdk.UnInitSDK(goString(operationID))
		return succeeded(nil)
	})
}

//export OpenIM_Login
func OpenIM_Login(operationID, userID, token *C.char, timeoutMs C.int32_t) *C.char {
	return guarded(func() envelope {
		return loginCall(goString(operationID), goString(userID), goString(token),
			timeoutOf(int32(timeoutMs)))
	})
}

//export OpenIM_Logout
func OpenIM_Logout(operationID *C.char, timeoutMs C.int32_t) *C.char {
	return guarded(func() envelope {
		return logoutCall(goString(operationID), timeoutOf(int32(timeoutMs)))
	})
}

//export OpenIM_GetLoginStatus
func OpenIM_GetLoginStatus(operationID *C.char) *C.char {
	return guarded(func() envelope {
		if !initialised() {
			return failed(codeNotInitialized, "the library is not initialised")
		}
		return succeeded(map[string]any{"status": open_im_sdk.GetLoginStatus(goString(operationID))})
	})
}

//export OpenIM_GetE2EEStatus
func OpenIM_GetE2EEStatus() *C.char {
	return guarded(e2eeStatusCall)
}

//export OpenIM_EnableSignalE2EE
func OpenIM_EnableSignalE2EE(operationID, cipherSuite *C.char) *C.char {
	return guarded(func() envelope {
		return enableSignalCall(goString(operationID), goString(cipherSuite))
	})
}

//export OpenIM_SendTextMessage
func OpenIM_SendTextMessage(operationID, recvID, groupID, text *C.char, timeoutMs C.int32_t) *C.char {
	return guarded(func() envelope {
		return sendTextCall(goString(operationID), goString(recvID), goString(groupID),
			goString(text), timeoutOf(int32(timeoutMs)))
	})
}

//export OpenIM_GetHistoryMessages
func OpenIM_GetHistoryMessages(operationID, conversationID, startClientMsgID *C.char, count, timeoutMs C.int32_t) *C.char {
	return guarded(func() envelope {
		return historyCall(goString(operationID), goString(conversationID),
			goString(startClientMsgID), int(count), timeoutOf(int32(timeoutMs)))
	})
}

//export OpenIM_SetEventHandler
func OpenIM_SetEventHandler(handler C.OpenIM_EventHandler, userData unsafe.Pointer) C.int32_t {
	setEventHandler(handler, userData)
	return C.int32_t(codeOK)
}

//export OpenIM_FreeBuffer
func OpenIM_FreeBuffer(buffer *C.char) {
	if buffer == nil {
		return
	}
	C.free(unsafe.Pointer(buffer))
}

func main() {}