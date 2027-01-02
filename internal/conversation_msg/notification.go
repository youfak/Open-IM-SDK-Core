// Copyright © 2023 OpenIM SDK. All rights reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package conversation_msg

import (
	"context"
	"encoding/json"
	"fmt"
	"reflect"
	"runtime"
	"sync"
	"time"

	"github.com/openimsdk/openim-sdk-core/v3/pkg/common"
	"github.com/openimsdk/openim-sdk-core/v3/pkg/constant"
	"github.com/openimsdk/openim-sdk-core/v3/pkg/db/model_struct"
	"github.com/openimsdk/openim-sdk-core/v3/pkg/utils"
	"github.com/openimsdk/openim-sdk-core/v3/sdk_struct"

	"github.com/openimsdk/protocol/sdkws"
	"github.com/openimsdk/tools/errs"
	"github.com/openimsdk/tools/log"
)

const (
	syncWait = iota
	asyncNoWait
	asyncWait
)

// InitSyncProgress is initialize Sync when reinstall.
const InitSyncProgress = 10

func (c *Conversation) Work(c2v common.Cmd2Value) {
	// The value of a command carries the messages themselves: the inbound
	// boundary opens them in place, so a value logged as it is would write a
	// body this device decrypted to the log.
	log.ZDebug(c2v.Ctx, "NotificationCmd start", "caller", c2v.Caller, "cmd", c2v.Cmd, "value", logValue(c2v.Value))
	defer log.ZDebug(c2v.Ctx, "NotificationCmd end", "caller", c2v.Caller, "cmd", c2v.Cmd, "value", logValue(c2v.Value))
	switch c2v.Cmd {
	case constant.CmdNewMsgCome:
		c.doMsgNew(c2v)
	case constant.CmdUpdateConversation:
		c.doUpdateConversation(c2v)
	case constant.CmdUpdateMessage:
		c.doUpdateMessage(c2v)
	case constant.CmdNotification:
		c.doNotificationManager(c2v)
	case constant.CmdSyncData:
		c.syncData(c2v)
	case constant.CmdSyncFlag:
		c.syncFlag(c2v)
	case constant.CmdMsgSyncInReinstall:
		c.doMsgSyncByReinstalled(c2v)
	}
}

func (c *Conversation) syncFlag(c2v common.Cmd2Value) {
	ctx := c2v.Ctx
	syncFlag := c2v.Value.(sdk_struct.CmdNewMsgComeToConversation).SyncFlag
	switch syncFlag {
	case constant.AppDataSyncStart:
		log.ZDebug(ctx, "AppDataSyncStart")
		c.startTime = time.Now()
		c.ConversationListener().OnSyncServerStart(true)
		c.ConversationListener().OnSyncServerProgress(1)
		asyncWaitFunctions := []func(c context.Context) error{
			c.group.SyncAllJoinedGroupsAndMembersWithLock,
			c.relation.IncrSyncFriends,
		}
		runSyncFunctions(ctx, asyncWaitFunctions, asyncWait)
		c.addInitProgress(InitSyncProgress * 4 / 10)              // add 40% of InitSyncProgress as progress
		c.ConversationListener().OnSyncServerProgress(c.progress) // notify server current Progress

		syncWaitFunctions := []func(c context.Context) error{
			c.IncrSyncConversations,
			c.SyncAllConversationHashReadSeqs,
		}
		runSyncFunctions(ctx, syncWaitFunctions, syncWait)
		log.ZWarn(ctx, "core data sync over", nil, "cost time", time.Since(c.startTime).Seconds())
		c.addInitProgress(InitSyncProgress * 6 / 10)              // add 60% of InitSyncProgress as progress
		c.ConversationListener().OnSyncServerProgress(c.progress) // notify server current Progress

		asyncNoWaitFunctions := []func(c context.Context) error{
			c.user.SyncLoginUserInfoWithoutNotice,
			c.relation.SyncAllBlackListWithoutNotice,
		}
		runSyncFunctions(ctx, asyncNoWaitFunctions, asyncNoWait)

	case constant.AppDataSyncFinish:
		log.ZDebug(ctx, "AppDataSyncFinish", "time", time.Since(c.startTime).Milliseconds())
		c.progress = 100
		c.ConversationListener().OnSyncServerProgress(c.progress)
		c.ConversationListener().OnSyncServerFinish(true)
	case constant.MsgSyncBegin:
		log.ZDebug(ctx, "MsgSyncBegin")
		c.ConversationListener().OnSyncServerStart(false)
		c.syncData(c2v)
	case constant.MsgSyncFailed:
		c.ConversationListener().OnSyncServerFailed(false)
	case constant.MsgSyncEnd:
		log.ZDebug(ctx, "MsgSyncEnd", "time", time.Since(c.startTime).Milliseconds())
		c.ConversationListener().OnSyncServerFinish(false)
	}
}

func (c *Conversation) doNotificationManager(c2v common.Cmd2Value) {
	ctx := c2v.Ctx
	allMsg := c2v.Value.(sdk_struct.CmdNewMsgComeToConversation).Msgs

	for conversationID, msgs := range allMsg {
		log.ZDebug(ctx, "notification handling", "conversationID", conversationID, "msgs", logValue(msgs))

		// A destruction that could not be applied keeps every notification
		// after it from being applied: the sequence of the notifications of a
		// conversation decides which ones are delivered again, so a later batch
		// must not carry the sequence over it.
		blockedSeq, blocked := c.notificationBarrier(conversationID)

		// First, process all the notifications. The sequence follows the last
		// notification that was applied.
		var lastApplied *sdkws.MsgData
		for _, msg := range msgs.Msgs {
			if blocked && msg.Seq > blockedSeq {
				log.ZWarn(ctx, "notification after a destruction that was not applied", nil, "conversationID", conversationID, "seq", msg.Seq, "blockedSeq", blockedSeq)
				break
			}
			if msg.ContentType > constant.FriendNotificationBegin && msg.ContentType < constant.FriendNotificationEnd {
				c.relation.DoNotification(ctx, msg)
			} else if msg.ContentType > constant.UserNotificationBegin && msg.ContentType < constant.UserNotificationEnd {
				c.user.DoNotification(ctx, msg)
			} else if msg.ContentType > constant.GroupNotificationBegin && msg.ContentType < constant.GroupNotificationEnd {
				c.group.DoNotification(ctx, msg)
			} else {
				if err := c.doNotification(ctx, msg); err != nil {
					log.ZWarn(ctx, "DoConversationNotification failed", err)
					if destroysLocalMessages(msg.ContentType) {
						// Every other device destroyed those messages. Skipping this
						// notification would keep them, and the secrets of their
						// attachments, on this device for good: the sequence stops
						// before it and no later batch may carry the sequence over it,
						// so it is delivered again.
						if msg.Seq != 0 {
							c.setNotificationBarrier(conversationID, msg.Seq)
						}
						break
					}
				}
			}
			lastApplied = msg
			if blocked && msg.Seq == blockedSeq {
				c.clearNotificationBarrier(conversationID)
				blocked = false
			}
		}

		// After all notifications are processed, update the sequence number
		if lastApplied != nil {
			log.ZDebug(ctx, "SetNotificationSeq", "conversationID", conversationID, "seq", lastApplied.Seq)
			if lastApplied.Seq != 0 {
				if err := c.db.SetNotificationSeq(ctx, conversationID, lastApplied.Seq); err != nil {
					// Log an error if setting the sequence number fails
					log.ZError(ctx, "SetNotificationSeq err", err, "conversationID", conversationID, "lastMsg", logWireMessage(lastApplied))
				}
			}
		}
	}

}

func (c *Conversation) DoNotification(ctx context.Context, msg *sdkws.MsgData) {
	if err := c.doNotification(ctx, msg); err != nil {
		log.ZWarn(ctx, "DoConversationNotification failed", err)
	}
}

func (c *Conversation) doNotification(ctx context.Context, msg *sdkws.MsgData) error {
	switch msg.ContentType {
	case constant.ConversationChangeNotification:
		return c.DoConversationChangedNotification(ctx, msg)
	case constant.ConversationPrivateChatNotification: // 1701
		return c.DoConversationIsPrivateChangedNotification(ctx, msg)
	case constant.BusinessNotification:
		return c.doBusinessNotification(ctx, msg)
	case constant.RevokeNotification: // 2101
		return c.doRevokeMsg(ctx, msg)
	case constant.ClearConversationNotification: // 1703
		return c.doClearConversations(ctx, msg)
	case constant.DeleteMsgsNotification:
		return c.doDeleteMsgs(ctx, msg)
	case constant.ModifyMessageNotification:
		return c.doModifyMessage(ctx, msg)
	case constant.StreamMsgNotification:
		return c.doStreamMsgNotification(ctx, msg)
	case constant.HasReadReceipt: // 2200
		return c.doReadDrawing(ctx, msg)
	case constant.DeviceRevocationNotification: // 1801
		return c.doDeviceRevocationNotification(ctx, msg)
	}
	return errs.New("unknown tips type", "contentType", msg.ContentType).Wrap()
}

// doDeviceRevocationNotification asks for a round of reconciliation of the
// groups of this device, and for an observation of the directory of the
// account the announcement names when it names another account.
//
// The announcement of the server is a trigger and nothing else, so its body is
// deliberately never read: the round is what reads the authoritative directory
// and verifies the revocation evidence, and the observation is what reads the
// directory of the peer and compares it with the last view this device
// recorded. A forged, stale or malformed body therefore changes nothing about
// what this device does, and no device is ever removed because this
// notification said so.
func (c *Conversation) doDeviceRevocationNotification(ctx context.Context, msg *sdkws.MsgData) error {
	if c.deviceRevocationTrigger == nil {
		// The gap must stay visible: the reconnect trigger and the periodic
		// round may still cover this device, but a missing wiring is not
		// something to swallow.
		return errs.New("a device revocation notification arrived but no reconciliation trigger is wired",
			"contentType", msg.ContentType).Wrap()
	}
	log.ZDebug(ctx, "the device directory of this account changed; asking for a round of reconciliation")
	c.deviceRevocationTrigger()

	peerUserID := c.peerAccountOfAnnouncement(msg)
	if peerUserID == "" {
		return nil
	}
	if c.peerDirectoryObserver == nil {
		// A change of a peer this device never looks at would stay invisible,
		// so the missing wiring is reported instead of being swallowed.
		return errs.New("a device revocation notification named another account but no peer directory observer is wired",
			"peerUserID", peerUserID).Wrap()
	}
	log.ZDebug(ctx, "the device directory of a peer changed; asking for an observation",
		"peerUserID", peerUserID)
	if err := c.peerDirectoryObserver(ctx, peerUserID); err != nil {
		// The cause is kept: a caller that wants to tell an unreadable
		// directory from a damaged record has to be able to inspect it.
		return fmt.Errorf("conversation_msg: the directory of peer %s could not be observed: %w",
			peerUserID, err)
	}
	return nil
}

// peerAccountOfAnnouncement returns the account to observe when the
// announcement names exactly one account other than this one, and an empty
// string otherwise.
//
// The account comes from the envelope and never from the body: the body of an
// announcement carries no authority. An envelope that names no account, names
// this account, or belongs to a group names no peer, and nothing is guessed:
// observing an account the server never named would report a change this
// device was never told about.
func (c *Conversation) peerAccountOfAnnouncement(msg *sdkws.MsgData) string {
	if msg == nil {
		return ""
	}
	if msg.GetGroupID() != "" {
		return ""
	}
	sendID := msg.GetSendID()
	if sendID == "" || sendID == c.loginUserID {
		return ""
	}
	return sendID
}

func (c *Conversation) getConversationLatestMsgClientID(latestMsg string) string {
	msg := &sdk_struct.MsgStruct{}
	if err := json.Unmarshal([]byte(latestMsg), msg); err != nil {
		log.ZError(context.Background(), "getConversationLatestMsgClientID", err, "latestMsgLength", len(latestMsg))
	}
	return msg.ClientMsgID
}

func (c *Conversation) doUpdateConversation(c2v common.Cmd2Value) {
	if c2v.Caller == "" {
		c2v.Caller = common.GetCaller(2)
	}
	ctx := c2v.Ctx
	node := c2v.Value.(common.UpdateConNode)
	log.ZInfo(ctx, "doUpdateConversation", "node", logUpdateConNode(node), "cmd", c2v.Cmd, "caller", c2v.Caller)
	switch node.Action {
	case constant.AddConOrUpLatMsg:
		var list []*model_struct.LocalConversation
		lc := node.Args.(model_struct.LocalConversation)
		oc, err := c.db.GetConversation(ctx, lc.ConversationID)
		if err == nil {
			if lc.LatestMsgSendTime >= oc.LatestMsgSendTime || c.getConversationLatestMsgClientID(lc.LatestMsg) == c.getConversationLatestMsgClientID(oc.LatestMsg) { // The session update of asynchronous messages is subject to the latest sending time
				err := c.db.UpdateColumnsConversation(ctx, node.ConID, map[string]interface{}{"latest_msg_send_time": lc.LatestMsgSendTime, "latest_msg": lc.LatestMsg})
				if err != nil {
					log.ZError(ctx, "updateConversationLatestMsgModel", err, "conversationID", node.ConID)
				} else {
					oc.LatestMsgSendTime = lc.LatestMsgSendTime
					oc.LatestMsg = lc.LatestMsg
					list = append(list, oc)
					data := utils.StructToJsonString(list)
					log.ZInfo(ctx, "OnConversationChanged", "dataLength", len(data))
					c.ConversationListener().OnConversationChanged(data)
				}
			}
		} else {
			log.ZDebug(ctx, "new conversation", "lc", logValue(lc))
			err4 := c.db.InsertConversation(ctx, &lc)
			if err4 != nil {
				log.ZWarn(ctx, "insert new conversation err", err4)
			} else {
				list = append(list, &lc)
				c.ConversationListener().OnNewConversation(utils.StructToJsonString(list))
			}
		}

	case constant.TotalUnreadMessageChanged:
		totalUnreadCount, err := c.db.GetTotalUnreadMsgCountDB(ctx)
		if err != nil {
			log.ZWarn(ctx, "GetTotalUnreadMsgCountDB err", err)
		} else {
			c.ConversationListener().OnTotalUnreadMessageCountChanged(totalUnreadCount)
		}
	case constant.UpdateConFaceUrlAndNickName:
		var lc model_struct.LocalConversation
		st := node.Args.(common.SourceIDAndSessionType)
		log.ZInfo(ctx, "UpdateConFaceUrlAndNickName", "sourceID", st.SourceID, "sessionType", st.SessionType)
		switch st.SessionType {
		case constant.SingleChatType:
			lc.UserID = st.SourceID
			lc.ConversationID = c.getConversationIDBySessionType(st.SourceID, constant.SingleChatType)
			lc.ConversationType = constant.SingleChatType
		case constant.ReadGroupChatType:
			conversationID, conversationType, err := c.getConversationTypeByGroupID(ctx, st.SourceID)
			if err != nil {
				return
			}
			lc.GroupID = st.SourceID
			lc.ConversationID = conversationID
			lc.ConversationType = conversationType
		case constant.NotificationChatType:
			lc.UserID = st.SourceID
			lc.ConversationID = c.getConversationIDBySessionType(st.SourceID, constant.NotificationChatType)
			lc.ConversationType = constant.NotificationChatType
		default:
			log.ZError(ctx, "not support sessionType", nil, "sessionType", st.SessionType)
			return
		}
		lc.ShowName = st.Nickname
		lc.FaceURL = st.FaceURL
		err := c.db.UpdateConversation(ctx, &lc)
		if err != nil {
			// log.Error("internal", "setConversationFaceUrlAndNickName database err:", err.Error())
			return
		}
		c.doUpdateConversation(common.Cmd2Value{Value: common.UpdateConNode{ConID: lc.ConversationID, Action: constant.ConChange, Args: []string{lc.ConversationID}}})

	case constant.UpdateLatestMessageReadState:
		conversationID := node.ConID
		var latestMsg sdk_struct.MsgStruct
		l, err := c.db.GetConversation(ctx, conversationID)
		if err != nil {
			log.ZError(ctx, "getConversationLatestMsgModel err", err, "conversationID", conversationID)
		} else {
			err := json.Unmarshal([]byte(l.LatestMsg), &latestMsg)
			if err != nil {
				log.ZError(ctx, "latestMsg,Unmarshal err", err)
			} else {
				latestMsg.IsRead = true
				newLatestMessage := utils.StructToJsonString(latestMsg)
				err = c.db.UpdateColumnsConversation(ctx, node.ConID, map[string]interface{}{"latest_msg_send_time": latestMsg.SendTime, "latest_msg": newLatestMessage})
				if err != nil {
					log.ZError(ctx, "updateConversationLatestMsgModel err", err)
				}
			}
		}
	case constant.UpdateLatestMessageFaceUrlAndNickName:
		args := node.Args.(common.UpdateMessageInfo)
		switch args.SessionType {
		case constant.ReadGroupChatType:
			conversationID := c.getConversationIDBySessionType(args.GroupID, constant.ReadGroupChatType)
			lc, err := c.db.GetConversation(ctx, conversationID)
			if err != nil {
				log.ZWarn(ctx, "getConversation err", err)
				return
			}
			var latestMsg sdk_struct.MsgStruct
			err = json.Unmarshal([]byte(lc.LatestMsg), &latestMsg)
			if err != nil {
				log.ZError(ctx, "latestMsg,Unmarshal err", err)
			} else {
				//If the sender of the latest message in the conversation
				//happens to be a member of the group whose status has changed,
				//then update the sender's avatar and nickname for the latest message.
				if latestMsg.SendID == args.UserID {
					latestMsg.SenderFaceURL = args.FaceURL
					latestMsg.SenderNickname = args.Nickname
					newLatestMessage := utils.StructToJsonString(latestMsg)
					lc.LatestMsg = newLatestMessage
					err = c.db.UpdateColumnsConversation(ctx, conversationID, map[string]interface{}{"latest_msg": newLatestMessage})
					if err != nil {
						log.ZError(ctx, "updateConversationLatestMsgModel err", err)
					} else {
						var cList []*model_struct.LocalConversation
						cList = append(cList, lc)
						data := utils.StructToJsonStringDefault(cList)
						c.ConversationListener().OnConversationChanged(data)
					}

				}
			}
		}

	case constant.ConChange:
		conversationIDs := node.Args.([]string)
		conversations, err := c.db.GetMultipleConversationDB(ctx, conversationIDs)
		if err != nil {
			log.ZError(ctx, "getMultipleConversationModel err", err)
		} else {
			var newCList []*model_struct.LocalConversation
			for _, v := range conversations {
				if v.LatestMsgSendTime != 0 {
					newCList = append(newCList, v)
				}
			}
			data := utils.StructToJsonStringDefault(newCList)
			log.ZInfo(ctx, "OnConversationChanged", "dataLength", len(data))
			c.ConversationListener().OnConversationChanged(data)
		}
	case constant.NewCon:
		cidList := node.Args.([]string)
		cLists, err := c.db.GetMultipleConversationDB(ctx, cidList)
		if err != nil {
			log.ZWarn(ctx, "getMultipleConversationModel err", err)
		} else {
			if cLists != nil {
				log.ZDebug(ctx, "getMultipleConversationModel success", "cLists", logValue(cLists))
				c.ConversationListener().OnNewConversation(utils.StructToJsonString(cLists))
			}
		}
	case constant.ConChangeDirect:
		cidList := node.Args.(string)
		log.ZInfo(ctx, "ConversationChanged", "cidList", cidList)
		c.ConversationListener().OnConversationChanged(cidList)

	case constant.NewConDirect:
		cidList := node.Args.(string)
		log.ZDebug(ctx, "NewConversation", "cidList", cidList)
		c.ConversationListener().OnNewConversation(cidList)

	}
}

func (c *Conversation) doUpdateMessage(c2v common.Cmd2Value) {
	node := c2v.Value.(common.UpdateMessageNode)
	ctx := c2v.Ctx
	switch node.Action {
	case constant.UpdateMsgFaceUrlAndNickName:
		args := node.Args.(common.UpdateMessageInfo)
		switch args.SessionType {
		case constant.SingleChatType:
			if args.UserID == c.loginUserID {
				conversationIDList, err := c.db.GetAllSingleConversationIDList(ctx)
				if err != nil {
					log.ZError(ctx, "GetAllSingleConversationIDList err", err)
					return
				} else {
					log.ZDebug(ctx, "get single conversationID list", "conversationIDList", conversationIDList)
					for _, conversationID := range conversationIDList {
						err := c.db.UpdateMsgSenderFaceURLAndSenderNickname(ctx, conversationID, args.UserID, args.FaceURL, args.Nickname)
						if err != nil {
							log.ZError(ctx, "UpdateMsgSenderFaceURLAndSenderNickname err", err)
							continue
						}
					}

				}
			} else {
				conversationID := c.getConversationIDBySessionType(args.UserID, constant.SingleChatType)
				err := c.db.UpdateMsgSenderFaceURLAndSenderNickname(ctx, conversationID, args.UserID, args.FaceURL, args.Nickname)
				if err != nil {
					log.ZError(ctx, "UpdateMsgSenderFaceURLAndSenderNickname err", err)
				}

			}
		case constant.ReadGroupChatType:
			conversationID := c.getConversationIDBySessionType(args.GroupID, constant.ReadGroupChatType)
			err := c.db.UpdateMsgSenderFaceURLAndSenderNickname(ctx, conversationID, args.UserID, args.FaceURL, args.Nickname)
			if err != nil {
				log.ZError(ctx, "UpdateMsgSenderFaceURLAndSenderNickname err", err)
			}
		case constant.NotificationChatType:
			conversationID := c.getConversationIDBySessionType(args.UserID, constant.NotificationChatType)
			err := c.db.UpdateMsgSenderFaceURLAndSenderNickname(ctx, conversationID, args.UserID, args.FaceURL, args.Nickname)
			if err != nil {
				log.ZError(ctx, "UpdateMsgSenderFaceURLAndSenderNickname err", err)
			}
		default:
			log.ZError(ctx, "not support sessionType", nil, "args", logValue(args))
			return
		}
	}

}

func (c *Conversation) syncData(c2v common.Cmd2Value) {
	c.conversationSyncMutex.Lock()
	defer c.conversationSyncMutex.Unlock()

	ctx := c2v.Ctx
	c.startTime = time.Now()

	// Synchronous sync functions
	syncFuncs := []func(c context.Context) error{
		c.SyncAllConversationHashReadSeqs,
	}

	runSyncFunctions(ctx, syncFuncs, syncWait)

	// Asynchronous sync functions
	asyncFuncs := []func(c context.Context) error{
		c.user.SyncLoginUserInfo,
		c.relation.SyncAllBlackList,
		c.group.SyncAllJoinedGroupsAndMembersWithLock,
		c.relation.IncrSyncFriendsWithLock,
		c.IncrSyncConversationsWithLock,
	}

	runSyncFunctions(ctx, asyncFuncs, asyncNoWait)
}

func runSyncFunctions(ctx context.Context, funcs []func(c context.Context) error, mode int) {
	var wg sync.WaitGroup

	for _, fn := range funcs {
		switch mode {
		case asyncWait:
			wg.Add(1)
			go executeSyncFunction(ctx, fn, &wg)
		case asyncNoWait:
			go executeSyncFunction(ctx, fn, nil)
		case syncWait:
			executeSyncFunction(ctx, fn, nil)
		}
	}

	if mode == asyncWait {
		wg.Wait()
	}
}

func executeSyncFunction(ctx context.Context, fn func(c context.Context) error, wg *sync.WaitGroup) {
	if wg != nil {
		defer wg.Done()
	}

	funcName := runtime.FuncForPC(reflect.ValueOf(fn).Pointer()).Name()
	startTime := time.Now()
	err := fn(ctx)
	duration := time.Since(startTime)
	if err != nil {
		log.ZWarn(ctx, fmt.Sprintf("%s sync error", funcName), err, "duration", duration.Seconds())
	} else {
		log.ZDebug(ctx, fmt.Sprintf("%s completed successfully", funcName), "duration", duration.Seconds())
	}
}

func (c *Conversation) DoConversationChangedNotification(ctx context.Context, msg *sdkws.MsgData) error {
	c.conversationSyncMutex.Lock()
	defer c.conversationSyncMutex.Unlock()

	//var notification sdkws.ConversationChangedNotification
	tips := &sdkws.ConversationUpdateTips{}
	if err := utils.UnmarshalNotificationElem(msg.Content, tips); err != nil {
		log.ZWarn(ctx, "UnmarshalNotificationElem err", err, "msg", logWireMessage(msg))
		return err
	}

	err := c.IncrSyncConversations(ctx)
	if err != nil {
		log.ZWarn(ctx, "IncrSyncConversations err", err)
		return err
	}
	return nil
}

func (c *Conversation) DoConversationIsPrivateChangedNotification(ctx context.Context, msg *sdkws.MsgData) error {
	c.conversationSyncMutex.Lock()
	defer c.conversationSyncMutex.Unlock()

	tips := &sdkws.ConversationSetPrivateTips{}
	if err := utils.UnmarshalNotificationElem(msg.Content, tips); err != nil {
		log.ZWarn(ctx, "UnmarshalNotificationElem err", err, "msg", logWireMessage(msg))
		return err
	}

	err := c.IncrSyncConversations(ctx)
	if err != nil {
		log.ZWarn(ctx, "IncrSyncConversations err", err)
		return err
	}
	return nil
}

func (c *Conversation) doBusinessNotification(ctx context.Context, msg *sdkws.MsgData) error {
	var n sdk_struct.NotificationElem
	err := utils.JsonStringToStruct(string(msg.Content), &n)
	if err != nil {
		log.ZError(ctx, "unmarshal failed", err, "msg", logWireMessage(msg))
		return err

	}
	c.businessListener().OnRecvCustomBusinessMessage(n.Detail)
	return nil
}

// destroysLocalMessages reports whether a notification removes or hides
// messages of this device.
//
// Such a notification must never be skipped: the messages it names are gone
// everywhere else, so a device that misses it keeps them, and keeps the
// secrets of their attachments, for good.
func destroysLocalMessages(contentType int32) bool {
	switch contentType {
	case constant.RevokeNotification, constant.ClearConversationNotification, constant.DeleteMsgsNotification:
		return true
	default:
		return false
	}
}
