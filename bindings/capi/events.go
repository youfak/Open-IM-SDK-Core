// Copyright © 2023 OpenIM SDK. All rights reserved.
//
// Licensed under the GNU Affero General Public License, version 3.

package main

import (
	"encoding/json"

	"github.com/openimsdk/openim-sdk-core/v3/open_im_sdk_callback"
)

// The events a client is told about.
//
// Every event is one ordinal and one JSON payload. The ordinals are part of
// the ABI: a new event is appended at the end and an ordinal that was
// published never changes its meaning.
const (
	eventConnecting                        int32 = 0
	eventConnectSuccess                    int32 = 1
	eventConnectFailed                     int32 = 2
	eventKickedOffline                     int32 = 3
	eventUserTokenExpired                  int32 = 4
	eventUserTokenInvalid                  int32 = 5
	eventSyncServerStart                   int32 = 6
	eventSyncServerProgress                int32 = 7
	eventSyncServerFinish                  int32 = 8
	eventSyncServerFailed                  int32 = 9
	eventNewConversation                   int32 = 10
	eventConversationChanged               int32 = 11
	eventTotalUnreadMessageCountChanged    int32 = 12
	eventConversationUserInputStatusChange int32 = 13
	eventRecvNewMessage                    int32 = 14
	eventRecvC2CReadReceipt                int32 = 15
	eventNewRecvMessageRevoked             int32 = 16
	eventRecvOfflineNewMessage             int32 = 17
	eventMsgDeleted                        int32 = 18
	eventMessageModified                   int32 = 19
	eventRecvOnlineOnlyMessage             int32 = 20
	eventSelfInfoUpdated                   int32 = 21
	eventUserStatusChanged                 int32 = 22
	eventJoinedGroupAdded                  int32 = 23
	eventJoinedGroupDeleted                int32 = 24
	eventGroupMemberAdded                  int32 = 25
	eventGroupMemberDeleted                int32 = 26
	eventGroupApplicationAdded             int32 = 27
	eventGroupApplicationDeleted           int32 = 28
	eventGroupInfoChanged                  int32 = 29
	eventGroupDismissed                    int32 = 30
	eventGroupMemberInfoChanged            int32 = 31
	eventGroupApplicationAccepted          int32 = 32
	eventGroupApplicationRejected          int32 = 33
	eventFriendApplicationAdded            int32 = 34
	eventFriendApplicationDeleted          int32 = 35
	eventFriendApplicationAccepted         int32 = 36
	eventFriendApplicationRejected         int32 = 37
	eventFriendAdded                       int32 = 38
	eventFriendDeleted                     int32 = 39
	eventFriendInfoChanged                 int32 = 40
	eventBlackAdded                        int32 = 41
	eventBlackDeleted                      int32 = 42
	eventRecvCustomBusinessMessage         int32 = 43
	eventMessageKvInfoChanged              int32 = 44
	eventSecurityEvent                     int32 = 45
)

// payloadOf carries what a listener was told as the JSON payload of an
// event. The SDK hands a JSON document for everything that carries a model;
// anything else is carried as one field, so a client always reads an object.
func payloadOf(raw string) string {
	if raw == "" {
		return "{}"
	}
	if json.Valid([]byte(raw)) {
		return raw
	}
	return payloadOfFields(map[string]any{"value": raw})
}

// payloadOfFields carries the arguments of a listener as the JSON payload of
// an event.
func payloadOfFields(fields map[string]any) string {
	encoded, err := json.Marshal(fields)
	if err != nil {
		return "{}"
	}
	return string(encoded)
}

// eventSink is the one listener of every kind this adapter installs. It
// carries nothing: it forwards what it is told to the handler the client
// registered, and it drops everything when no handler is registered.
type eventSink struct{}

// The adapter installs one sink for every listener the SDK has. A listener
// this adapter does not forward yet still has to exist, or the SDK would
// refuse the sink.
var (
	_ open_im_sdk_callback.OnConnListener            = eventSink{}
	_ open_im_sdk_callback.OnConversationListener    = eventSink{}
	_ open_im_sdk_callback.OnAdvancedMsgListener     = eventSink{}
	_ open_im_sdk_callback.OnGroupListener           = eventSink{}
	_ open_im_sdk_callback.OnFriendshipListener      = eventSink{}
	_ open_im_sdk_callback.OnUserListener            = eventSink{}
	_ open_im_sdk_callback.OnCustomBusinessListener  = eventSink{}
	_ open_im_sdk_callback.OnMessageKvInfoListener   = eventSink{}
	_ open_im_sdk_callback.OnSecurityListener        = eventSink{}
)

func (eventSink) OnConnecting() { emit(eventConnecting, "{}") }

func (eventSink) OnConnectSuccess() { emit(eventConnectSuccess, "{}") }

func (eventSink) OnConnectFailed(errCode int32, errMsg string) {
	emit(eventConnectFailed, payloadOfFields(map[string]any{"errCode": errCode, "errMsg": errMsg}))
}

func (eventSink) OnKickedOffline() { emit(eventKickedOffline, "{}") }

func (eventSink) OnUserTokenExpired() { emit(eventUserTokenExpired, "{}") }

func (eventSink) OnUserTokenInvalid(errMsg string) {
	emit(eventUserTokenInvalid, payloadOfFields(map[string]any{"errMsg": errMsg}))
}

func (eventSink) OnSyncServerStart(reinstalled bool) {
	emit(eventSyncServerStart, payloadOfFields(map[string]any{"reinstalled": reinstalled}))
}

func (eventSink) OnSyncServerProgress(progress int) {
	emit(eventSyncServerProgress, payloadOfFields(map[string]any{"progress": progress}))
}

func (eventSink) OnSyncServerFinish(reinstalled bool) {
	emit(eventSyncServerFinish, payloadOfFields(map[string]any{"reinstalled": reinstalled}))
}

func (eventSink) OnSyncServerFailed(reinstalled bool) {
	emit(eventSyncServerFailed, payloadOfFields(map[string]any{"reinstalled": reinstalled}))
}

func (eventSink) OnNewConversation(conversationList string) {
	emit(eventNewConversation, payloadOf(conversationList))
}

func (eventSink) OnConversationChanged(conversationList string) {
	emit(eventConversationChanged, payloadOf(conversationList))
}

func (eventSink) OnTotalUnreadMessageCountChanged(totalUnreadCount int32) {
	emit(eventTotalUnreadMessageCountChanged,
		payloadOfFields(map[string]any{"totalUnreadCount": totalUnreadCount}))
}

func (eventSink) OnConversationUserInputStatusChanged(change string) {
	emit(eventConversationUserInputStatusChange, payloadOf(change))
}

func (eventSink) OnRecvNewMessage(message string) {
	emit(eventRecvNewMessage, payloadOf(message))
}

func (eventSink) OnRecvC2CReadReceipt(msgReceiptList string) {
	emit(eventRecvC2CReadReceipt, payloadOf(msgReceiptList))
}

func (eventSink) OnNewRecvMessageRevoked(messageRevoked string) {
	emit(eventNewRecvMessageRevoked, payloadOf(messageRevoked))
}

func (eventSink) OnRecvOfflineNewMessage(message string) {
	emit(eventRecvOfflineNewMessage, payloadOf(message))
}

func (eventSink) OnMsgDeleted(message string) { emit(eventMsgDeleted, payloadOf(message)) }

func (eventSink) OnMessageModified(message string) {
	emit(eventMessageModified, payloadOf(message))
}

func (eventSink) OnRecvOnlineOnlyMessage(message string) {
	emit(eventRecvOnlineOnlyMessage, payloadOf(message))
}

func (eventSink) OnSelfInfoUpdated(userInfo string) {
	emit(eventSelfInfoUpdated, payloadOf(userInfo))
}

func (eventSink) OnUserStatusChanged(userOnlineStatus string) {
	emit(eventUserStatusChanged, payloadOf(userOnlineStatus))
}

func (eventSink) OnJoinedGroupAdded(groupInfo string) {
	emit(eventJoinedGroupAdded, payloadOf(groupInfo))
}

func (eventSink) OnJoinedGroupDeleted(groupInfo string) {
	emit(eventJoinedGroupDeleted, payloadOf(groupInfo))
}

func (eventSink) OnGroupMemberAdded(groupMemberInfo string) {
	emit(eventGroupMemberAdded, payloadOf(groupMemberInfo))
}

func (eventSink) OnGroupMemberDeleted(groupMemberInfo string) {
	emit(eventGroupMemberDeleted, payloadOf(groupMemberInfo))
}

func (eventSink) OnGroupApplicationAdded(groupApplication string) {
	emit(eventGroupApplicationAdded, payloadOf(groupApplication))
}

func (eventSink) OnGroupApplicationDeleted(groupApplication string) {
	emit(eventGroupApplicationDeleted, payloadOf(groupApplication))
}

func (eventSink) OnGroupInfoChanged(groupInfo string) {
	emit(eventGroupInfoChanged, payloadOf(groupInfo))
}

func (eventSink) OnGroupDismissed(groupInfo string) {
	emit(eventGroupDismissed, payloadOf(groupInfo))
}

func (eventSink) OnGroupMemberInfoChanged(groupMemberInfo string) {
	emit(eventGroupMemberInfoChanged, payloadOf(groupMemberInfo))
}

func (eventSink) OnGroupApplicationAccepted(groupApplication string) {
	emit(eventGroupApplicationAccepted, payloadOf(groupApplication))
}

func (eventSink) OnGroupApplicationRejected(groupApplication string) {
	emit(eventGroupApplicationRejected, payloadOf(groupApplication))
}

func (eventSink) OnFriendApplicationAdded(friendApplication string) {
	emit(eventFriendApplicationAdded, payloadOf(friendApplication))
}

func (eventSink) OnFriendApplicationDeleted(friendApplication string) {
	emit(eventFriendApplicationDeleted, payloadOf(friendApplication))
}

func (eventSink) OnFriendApplicationAccepted(friendApplication string) {
	emit(eventFriendApplicationAccepted, payloadOf(friendApplication))
}

func (eventSink) OnFriendApplicationRejected(friendApplication string) {
	emit(eventFriendApplicationRejected, payloadOf(friendApplication))
}

func (eventSink) OnFriendAdded(friendInfo string) { emit(eventFriendAdded, payloadOf(friendInfo)) }

func (eventSink) OnFriendDeleted(friendInfo string) {
	emit(eventFriendDeleted, payloadOf(friendInfo))
}

func (eventSink) OnFriendInfoChanged(friendInfo string) {
	emit(eventFriendInfoChanged, payloadOf(friendInfo))
}

func (eventSink) OnBlackAdded(blackInfo string) { emit(eventBlackAdded, payloadOf(blackInfo)) }

func (eventSink) OnBlackDeleted(blackInfo string) { emit(eventBlackDeleted, payloadOf(blackInfo)) }

func (eventSink) OnRecvCustomBusinessMessage(businessMessage string) {
	emit(eventRecvCustomBusinessMessage, payloadOf(businessMessage))
}

func (eventSink) OnMessageKvInfoChanged(messageChangedList string) {
	emit(eventMessageKvInfoChanged, payloadOf(messageChangedList))
}

func (eventSink) OnSecurityEvent(securityEvent string) {
	emit(eventSecurityEvent, payloadOf(securityEvent))
}