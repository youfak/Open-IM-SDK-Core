// Copyright © 2023 OpenIM SDK. All rights reserved.
//
// Licensed under the GNU Affero General Public License, version 3.

//go:build capi_selftest

package main

// The self test of the boundary.
//
// A handler a client registers is a C function, and cgo cannot live in a test
// file, so the recorder a test registers is built here and the tests that
// cross the boundary are built with this file.

// #include <stdint.h>
// #include <stdlib.h>
// #include <string.h>
//
// typedef void (*OpenIM_EventHandler)(int32_t event, const char* payload, void* userData);
//
// static int32_t recorded_event = -1;
// static char recorded_payload[8192];
// static void* recorded_context = NULL;
// static int recorded_count = 0;
//
// static void record(int32_t event, const char* payload, void* userData) {
// 	recorded_event = event;
// 	recorded_context = userData;
// 	recorded_count++;
// 	if (payload == NULL) {
// 		recorded_payload[0] = '\0';
// 		return;
// 	}
// 	strncpy(recorded_payload, payload, sizeof(recorded_payload) - 1);
// 	recorded_payload[sizeof(recorded_payload) - 1] = '\0';
// }
//
// static OpenIM_EventHandler recorder(void) { return record; }
// static int32_t recordedEvent(void) { return recorded_event; }
// static const char* recordedPayload(void) { return recorded_payload; }
// static void* recordedContext(void) { return recorded_context; }
// static int recordedCount(void) { return recorded_count; }
// static void resetRecorder(void) {
// 	recorded_event = -1;
// 	recorded_context = NULL;
// 	recorded_count = 0;
// 	recorded_payload[0] = '\0';
// }
import "C"

import (
	"unsafe"
)

// selftestReset forgets what the recorder was told.
func selftestReset() { C.resetRecorder() }

// selftestRegister registers the recorder as the handler of a client.
func selftestRegister(context unsafe.Pointer) { setEventHandler(C.recorder(), context) }

// selftestDrop drops the registered handler.
func selftestDrop() { setEventHandler(nil, nil) }

// selftestCount is how often the recorder was called.
func selftestCount() int { return int(C.recordedCount()) }

// selftestEvent is the ordinal of the last event the recorder was told about.
func selftestEvent() int32 { return int32(C.recordedEvent()) }

// selftestPayload is the payload of the last event the recorder was told
// about.
func selftestPayload() string { return C.GoString(C.recordedPayload()) }

// selftestContext is the context of the last event the recorder was told
// about.
func selftestContext() unsafe.Pointer { return C.recordedContext() }

// selftestHandlerIsRegistered reports whether a handler is registered.
func selftestHandlerIsRegistered() bool { return eventHandler != nil }

// selftestNewContext is memory a client owns.
func selftestNewContext() unsafe.Pointer { return C.malloc(1) }

// selftestFreeContext releases memory a client owns.
func selftestFreeContext(context unsafe.Pointer) { C.free(context) }

// selftestRegisterAnswers carries the answer of registering a handler.
func selftestRegisterAnswers() int32 {
	return int32(OpenIM_SetEventHandler(C.recorder(), nil))
}

// selftestNilString reads a string a client did not pass.
func selftestNilString() string { return goString(nil) }

// selftestUnInitAnswers lets the library go and carries its answer.
func selftestUnInitAnswers() string {
	return selftestAnswer(func() *C.char { return OpenIM_UnInitSDK(nil) })
}

// selftestLoginAnswers carries the answer of a login.
func selftestLoginAnswers(operationID, userID, token string, timeoutMs int32) string {
	return selftestAnswer(func() *C.char {
		return OpenIM_Login(selftestString(operationID), selftestString(userID),
			selftestString(token), C.int32_t(timeoutMs))
	})
}

// selftestCapabilitiesAnswers carries the answer of the capability query.
func selftestCapabilitiesAnswers() string {
	return selftestAnswer(func() *C.char { return OpenIM_GetCapabilities() })
}

// selftestABIVersion is the version the loaded library speaks.
func selftestABIVersion() uint32 { return uint32(OpenIM_GetABIVersion()) }

// selftestString carries a string the way a client passes it.
func selftestString(value string) *C.char { return C.CString(value) }

// selftestAnswer reads the answer of a call and releases the buffer the
// library returned.
func selftestAnswer(call func() *C.char) string {
	answer := call()
	if answer == nil {
		return ""
	}
	raw := C.GoString(answer)
	OpenIM_FreeBuffer(answer)
	return raw
}