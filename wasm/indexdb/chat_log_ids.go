// Copyright © 2023 OpenIM SDK. All rights reserved.
//
// Licensed under the GNU Affero General Public License, version 3.

//go:build js && wasm
// +build js,wasm

package indexdb

import (
	"context"
	"errors"
)

// GetConversationAllMessageClientMsgIDs is not available in the browser store.
//
// The browser store cannot name every message of a conversation, so a caller
// that needs it is refused instead of being told that the conversation holds
// nothing. A caller that keeps no attachment secret never asks for it.
func (i *LocalChatLogs) GetConversationAllMessageClientMsgIDs(_ context.Context, _ string) ([]string, error) {
	return nil, errors.New("indexdb: naming every message of a conversation is not implemented in the browser store")
}
