// Copyright © 2023 OpenIM SDK. All rights reserved.
//
// Licensed under the GNU Affero General Public License, version 3.

package main

import (
	"encoding/json"
	"sync"
	"time"

	"github.com/openimsdk/openim-sdk-core/v3/open_im_sdk"
	"github.com/openimsdk/openim-sdk-core/v3/pkg/sdk_params_callback"
)

// The calls a client makes through this adapter.
//
// The SDK answers most of its calls through a callback, and a callback is a
// poor fit for a C ABI: a client would have to match every answer to the call
// that asked for it. Every call here therefore waits for its own answer and
// returns it, and it gives up when the time the caller allowed has passed.
//
// # Rules
//
//   - A call that the SDK never answers ends in a timeout, never in a success.
//   - An answer that arrives twice is ignored after the first one.
//   - Nothing here keeps a pointer the client owns.

// defaultCallTimeout bounds a call whose caller named no time.
const defaultCallTimeout = 30 * time.Second

// outcome is what the SDK answered.
type outcome struct {
	code    int32
	message string
	data    string
}

// completion is the callback of one call.
type completion struct {
	once sync.Once
	done chan outcome
}

func newCompletion() *completion {
	return &completion{done: make(chan outcome, 1)}
}

func (c *completion) finish(o outcome) {
	c.once.Do(func() { c.done <- o })
}

// OnError is told that the call failed.
func (c *completion) OnError(errCode int32, errMsg string) {
	c.finish(outcome{code: errCode, message: errMsg})
}

// OnSuccess is told that the call succeeded, with the data it produced.
func (c *completion) OnSuccess(data string) {
	c.finish(outcome{data: data})
}

// OnProgress is told how far a message has travelled. The answer of the call
// itself is what a caller waits for, so progress is not carried further.
func (c *completion) OnProgress(int) {}

// answer waits for the answer of the call.
func (c *completion) answer(timeout time.Duration) envelope {
	if timeout <= 0 {
		timeout = defaultCallTimeout
	}
	select {
	case o := <-c.done:
		if o.code != 0 {
			return sdkFailed(o.code, o.message)
		}
		return succeededWithRaw(o.data)
	case <-time.After(timeout):
		return failed(codeTimeout, "the call did not complete in the time the caller allowed")
	}
}

// initialised reports whether this library was initialised.
func initialised() bool {
	return open_im_sdk.IMUserContext != nil
}

// timeoutOf reads the time a caller allowed. A caller that named none gets
// the default.
func timeoutOf(milliseconds int32) time.Duration {
	if milliseconds <= 0 {
		return defaultCallTimeout
	}
	return time.Duration(milliseconds) * time.Millisecond
}

// loginCall logs one account in.
func loginCall(operationID, userID, token string, timeout time.Duration) envelope {
	if operationID == "" || userID == "" || token == "" {
		return failed(codeBadArgument, "the operation id, the account and the token are required")
	}
	if !initialised() {
		return failed(codeNotInitialized, "the library is not initialised")
	}
	c := newCompletion()
	open_im_sdk.Login(c, operationID, userID, token)
	return c.answer(timeout)
}

// logoutCall logs the account of this library out.
func logoutCall(operationID string, timeout time.Duration) envelope {
	if operationID == "" {
		return failed(codeBadArgument, "the operation id is required")
	}
	if !initialised() {
		return failed(codeNotInitialized, "the library is not initialised")
	}
	c := newCompletion()
	open_im_sdk.Logout(c, operationID)
	return c.answer(timeout)
}

// sendTextCall sends one text message.
func sendTextCall(operationID, recvID, groupID, text string, timeout time.Duration) envelope {
	if operationID == "" {
		return failed(codeBadArgument, "the operation id is required")
	}
	if recvID == "" && groupID == "" {
		return failed(codeBadArgument, "a message needs a receiver or a group")
	}
	if !initialised() {
		return failed(codeNotInitialized, "the library is not initialised")
	}

	created := open_im_sdk.CreateTextMessage(operationID, text)
	if created == "" {
		return failed(codeInternal, "the message could not be created")
	}
	var message struct {
		ClientMsgID string `json:"clientMsgID"`
	}
	if err := json.Unmarshal([]byte(created), &message); err != nil || message.ClientMsgID == "" {
		return failed(codeInternal, "the created message carries no client message id")
	}

	c := newCompletion()
	open_im_sdk.SendMessage(c, operationID, created, recvID, groupID, "{}", false)
	if answer := c.answer(timeout); answer.Code != codeOK {
		return answer
	}
	return succeeded(map[string]string{"clientMsgID": message.ClientMsgID})
}

// historyCall reads the messages of one conversation.
func historyCall(operationID, conversationID, startClientMsgID string, count int, timeout time.Duration) envelope {
	if operationID == "" || conversationID == "" {
		return failed(codeBadArgument, "the operation id and the conversation are required")
	}
	if count <= 0 {
		return failed(codeBadArgument, "the number of messages must be positive")
	}
	if !initialised() {
		return failed(codeNotInitialized, "the library is not initialised")
	}

	options, err := json.Marshal(sdk_params_callback.GetAdvancedHistoryMessageListParams{
		ConversationID:   conversationID,
		StartClientMsgID: startClientMsgID,
		Count:            count,
	})
	if err != nil {
		return failed(codeInternal, "the request could not be encoded")
	}

	c := newCompletion()
	open_im_sdk.GetAdvancedHistoryMessageList(c, operationID, string(options))
	return c.answer(timeout)
}

// e2eeStatusCall reports what a caller may observe about end-to-end
// encryption. It answers before the library is initialised.
func e2eeStatusCall() envelope {
	status := open_im_sdk.GetE2EEStatus()
	reason := ""
	if status.Reason != nil {
		reason = status.Reason.Error()
	}
	return succeeded(map[string]any{
		"state":       string(status.State),
		"cipherSuite": status.CipherSuite,
		"reason":      reason,
		"mlsActive":   status.MLSActive,
	})
}

// enableSignalCall installs the single-chat engine of this account.
func enableSignalCall(operationID, cipherSuite string) envelope {
	if operationID == "" || cipherSuite == "" {
		return failed(codeBadArgument, "the operation id and the cipher suite are required")
	}
	if !initialised() {
		return failed(codeNotInitialized, "the library is not initialised")
	}
	if err := open_im_sdk.EnableSignalE2EE(operationID, cipherSuite); err != nil {
		return failed(codeRefused, err.Error())
	}
	return succeeded(nil)
}