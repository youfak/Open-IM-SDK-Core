// Copyright © 2023 OpenIM SDK. All rights reserved.
//
// Licensed under the GNU Affero General Public License, version 3.

package main

import (
	"encoding/json"
)

// The answer of every call of this adapter is one JSON object, so a client
// reads one shape whatever it asked for:
//
//	{"code":0,"message":"","data":{...}}
//
// # Codes
//
//	0        the call succeeded
//	1        the arguments are unusable
//	2        the SDK is not initialised
//	3        the call did not complete within the time the caller allowed
//	4        the call failed inside the library
//	5        the SDK refused the call and named no code of its own
//	>=1000   the code of the SDK itself, passed through unchanged
//
// The adapter never produces a code between 6 and 999, and an SDK code that
// falls in the reserved range is reported as an internal failure, so a caller
// can always tell an adapter code from an SDK code.
const (
	codeOK             int32 = 0
	codeBadArgument    int32 = 1
	codeNotInitialized int32 = 2
	codeTimeout        int32 = 3
	codeInternal       int32 = 4
	codeRefused        int32 = 5
)

// lowestSDKCode is the lowest code this adapter passes through as an SDK
// code.
const lowestSDKCode int32 = 1000

// envelope is the answer of one call.
type envelope struct {
	Code    int32           `json:"code"`
	Message string          `json:"message"`
	Data    json.RawMessage `json:"data,omitempty"`
}

// succeeded builds the answer of a call that did what it was asked to do.
func succeeded(data any) envelope {
	if data == nil {
		return envelope{Code: codeOK}
	}
	raw, err := json.Marshal(data)
	if err != nil {
		return failed(codeInternal, "the answer of the library could not be encoded")
	}
	return envelope{Code: codeOK, Data: raw}
}

// succeededWithRaw builds the answer of a call whose data is already JSON.
func succeededWithRaw(raw string) envelope {
	if raw == "" {
		return envelope{Code: codeOK}
	}
	if json.Valid([]byte(raw)) {
		return envelope{Code: codeOK, Data: json.RawMessage(raw)}
	}
	return succeeded(raw)
}

// failed builds the answer of a call this adapter refused.
func failed(code int32, message string) envelope {
	return envelope{Code: code, Message: message}
}

// sdkFailed builds the answer of a call the SDK refused.
func sdkFailed(sdkCode int32, sdkMessage string) envelope {
	if sdkCode < lowestSDKCode {
		return failed(codeInternal, "the library reported a code it does not own")
	}
	return envelope{Code: sdkCode, Message: sdkMessage}
}

// encodeEnvelope carries an answer as the string a caller receives.
func encodeEnvelope(e envelope) string {
	raw, err := json.Marshal(e)
	if err != nil {
		return `{"code":4,"message":"the answer of the library could not be encoded"}`
	}
	return string(raw)
}