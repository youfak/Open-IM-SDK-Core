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

package interaction

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"runtime/debug"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/openimsdk/openim-sdk-core/v3/pkg/common"
	"github.com/openimsdk/openim-sdk-core/v3/pkg/constant"
	"github.com/openimsdk/openim-sdk-core/v3/pkg/db/db_interface"
	"github.com/openimsdk/openim-sdk-core/v3/pkg/db/model_struct"
	"github.com/openimsdk/openim-sdk-core/v3/sdk_struct"
	"github.com/openimsdk/protocol/msg"
	"github.com/openimsdk/protocol/sdkws"
	"github.com/openimsdk/tools/errs"
	"github.com/openimsdk/tools/log"
)

const (
	connectPullNums       = 1
	defaultPullNums       = 10
	SplitPullMsgNum       = 100
	pullMsgGoroutineLimit = 10
	maxConversations      = 500
	synMaxConversations   = 100
)

// MsgSyncer is a central hub for message relay, responsible for sequential message gap pulling,
// handling network events, and managing app foreground and background events.
type MsgSyncer struct {
	loginUserID            string                // login user ID
	longConnMgr            *LongConnMgr          // long connection manager
	PushMsgAndMaxSeqCh     chan common.Cmd2Value // channel for receiving push messages and the maximum SEQ number
	conversationEventQueue chan common.Cmd2Value // storage and session triggering
	syncedMaxSeqs          map[string]int64      // map of the maximum synced SEQ numbers for all group IDs
	syncedMaxSeqsLock      sync.RWMutex          // syncedMaxSeqs map lock
	db                     db_interface.DataBase // data store
	reinstalled            bool                  //true if the app was uninstalled and reinstalled
	isSyncing              bool                  // indicates whether data is being synced
	isSyncingLock          sync.Mutex            // lock for syncing state

	// puller overrides the long-connection pull used by the sync loop. It stays
	// nil in production; tests set it to model the server's range semantics
	// without a websocket.
	puller seqRangePuller

	// refusalMu guards refusalSeqs and refusalStore.
	refusalMu    sync.Mutex
	refusalSeqs  map[string]map[int64]struct{}
	refusalStore refusalFloorStore
}

func (m *MsgSyncer) SetLoginUserID(loginUserID string) {
	m.loginUserID = loginUserID
}

func (m *MsgSyncer) SetDataBase(db db_interface.DataBase) {
	m.db = db
	if store, ok := db.(refusalFloorStore); ok {
		m.SetRefusalStore(store)
	}
}

// NewMsgSyncer creates a new instance of the message synchronizer.
func NewMsgSyncer(conversationEventQueue, PushMsgAndMaxSeqCh chan common.Cmd2Value,
	longConnMgr *LongConnMgr) *MsgSyncer {
	return &MsgSyncer{
		longConnMgr:            longConnMgr,
		PushMsgAndMaxSeqCh:     PushMsgAndMaxSeqCh,
		conversationEventQueue: conversationEventQueue,
		syncedMaxSeqs:          make(map[string]int64),
	}
}

// LoadSeq seq The db reads the data to the memory,set syncedMaxSeqs
func (m *MsgSyncer) LoadSeq(ctx context.Context) error {
	conversationIDList, err := m.db.GetAllConversationIDList(ctx)
	if err != nil {
		log.ZError(ctx, "get conversation id list failed", err)
		return err
	}

	if len(conversationIDList) == 0 {
		version, err := m.db.GetAppSDKVersion(ctx)
		if err != nil && !errors.Is(err, errs.ErrRecordNotFound) {
			return err
		}
		if version == nil || !version.Installed {
			m.reinstalled = true
		}
	}

	// TODO With a large number of sessions(10w), this could potentially cause blocking and needs optimization.

	type SyncedSeq struct {
		ConversationID string
		MaxSyncedSeq   int64
		Err            error
	}

	partSize := 20
	currency := (len(conversationIDList)-1)/partSize + 1
	if len(conversationIDList) == 0 {
		currency = 0
	}
	var wg sync.WaitGroup
	resultMaps := make([]map[string]SyncedSeq, currency)

	for i := 0; i < currency; i++ {
		wg.Add(1)
		start := i * partSize
		end := start + partSize
		if i == currency-1 {
			end = len(conversationIDList)
		}

		resultMaps[i] = make(map[string]SyncedSeq)

		go func(i, start, end int) {
			defer wg.Done()
			for _, v := range conversationIDList[start:end] {
				maxSyncedSeq, err := m.db.CheckConversationNormalMsgSeq(ctx, v)
				resultMaps[i][v] = SyncedSeq{
					ConversationID: v,
					MaxSyncedSeq:   maxSyncedSeq,
					Err:            err,
				}
			}
		}(i, start, end)
	}

	wg.Wait()

	// merge map
	for _, resultMap := range resultMaps {
		for k, v := range resultMap {
			if v.Err != nil {
				log.ZError(ctx, "get group normal seq failed", errs.Wrap(v.Err), "conversationID", k)
				continue
			}
			m.syncedMaxSeqs[k] = v.MaxSyncedSeq
		}
	}
	notificationSeqs, err := m.db.GetNotificationAllSeqs(ctx)
	if err != nil {
		log.ZError(ctx, "get notification seq failed", err)
		return err
	}
	for _, notificationSeq := range notificationSeqs {
		m.syncedMaxSeqs[notificationSeq.ConversationID] = notificationSeq.Seq
	}
	// The refusals are read after the cursors are rebuilt from the stored
	// messages, which lie past a message this device could not open yet.
	if err := m.LoadRefusalFloors(ctx); err != nil {
		logRefusalFloorLoadFailure(ctx, err)
	}
	log.ZDebug(ctx, "loadSeq", "syncedMaxSeqs", m.syncedMaxSeqs)
	return nil
}

// DoListener Listen to the message pipe of the message synchronizer
// and process received and pushed messages
func (m *MsgSyncer) DoListener(ctx context.Context) {
	defer func() {
		if r := recover(); r != nil {
			err := fmt.Sprintf("panic: %+v\n%s", r, debug.Stack())

			log.ZWarn(ctx, "DoListener panic", nil, "panic info", err)
		}
	}()
	for {
		select {
		case cmd := <-m.PushMsgAndMaxSeqCh:
			m.handlePushMsgAndEvent(cmd)
		case <-ctx.Done():
			log.ZInfo(ctx, "msg syncer done, sdk logout.....")
			return
		}
	}
}

// get seqs need sync interval
func (m *MsgSyncer) getSeqsNeedSync(syncedMaxSeq, maxSeq int64) []int64 {
	var seqs []int64
	for i := syncedMaxSeq + 1; i <= maxSeq; i++ {
		seqs = append(seqs, i)
	}
	return seqs
}

// recv msg from
func (m *MsgSyncer) handlePushMsgAndEvent(cmd common.Cmd2Value) {
	switch cmd.Cmd {
	case constant.CmdConnSuccesss:
		log.ZInfo(cmd.Ctx, "recv long conn mgr connected", "cmd", cmd.Cmd, "value", logValue(cmd.Value))
		if m.startSync() {
			m.doConnected(cmd.Ctx)
		} else {
			log.ZWarn(cmd.Ctx, "syncing, ignore connected event", nil, "cmd", cmd.Cmd, "value", logValue(cmd.Value))
		}
	case constant.CmdWakeUpDataSync:
		log.ZInfo(cmd.Ctx, "app wake up, start sync msgs", "cmd", cmd.Cmd, "value", logValue(cmd.Value))
		if m.startSync() {
			m.doWakeupDataSync(cmd.Ctx)
		} else {
			log.ZWarn(cmd.Ctx, "syncing, ignore wake up event", nil, "cmd", cmd.Cmd, "value", logValue(cmd.Value))
		}
	case constant.CmdIMMessageSync:
		if conversationIDs, ok := cmd.Value.([]string); ok {
			log.ZInfo(cmd.Ctx, "manual trigger IM message synchronization", "cmd", cmd.Cmd, "value", logValue(cmd.Value))
			m.doIMMessageSync(cmd.Ctx, conversationIDs)
		} else {
			log.ZWarn(cmd.Ctx, "invalid value type for IMMessageSync", nil, "cmd", cmd.Cmd, "value", logValue(cmd.Value))
		}

	case constant.CmdPushMsg:
		m.doPushMsg(cmd.Ctx, cmd.Value.(*sdkws.PushMessages))
	}
}

func (m *MsgSyncer) getNeedSyncConversations(ctx context.Context, maxSeqToSync map[string]int64) map[string][2]int64 {
	needSyncSeqMap := make(map[string][2]int64)
	//when app reinstalled do not pull notifications messages.
	if m.reinstalled {
		notificationsSeqMap := make(map[string]int64)
		messagesSeqMap := make(map[string]int64)
		for conversationID, seq := range maxSeqToSync {
			if IsNotification(conversationID) {
				if seq != 0 { // seq is 0, no need to sync
					notificationsSeqMap[conversationID] = seq
				}
			} else {
				messagesSeqMap[conversationID] = seq
			}
		}

		var notificationSeqs []*model_struct.NotificationSeqs

		for conversationID, seq := range notificationsSeqMap {
			notificationSeqs = append(notificationSeqs, &model_struct.NotificationSeqs{
				ConversationID: conversationID,
				Seq:            seq,
			})
			m.syncedMaxSeqs[conversationID] = seq
		}

		if len(notificationSeqs) > 0 {
			err := m.db.BatchInsertNotificationSeq(ctx, notificationSeqs)
			if err != nil {
				log.ZWarn(ctx, "BatchInsertNotificationSeq err", err)
			}
		}

		for conversationID, maxSeq := range messagesSeqMap {
			if syncedMaxSeq, ok := m.syncedMaxSeqs[conversationID]; ok {
				if maxSeq > syncedMaxSeq {
					needSyncSeqMap[conversationID] = [2]int64{syncedMaxSeq + 1, maxSeq}
				}
			} else {
				needSyncSeqMap[conversationID] = [2]int64{0, maxSeq}
			}
		}
		return needSyncSeqMap
	} else {
		for conversationID, maxSeq := range maxSeqToSync {
			if syncedMaxSeq, ok := m.syncedMaxSeqs[conversationID]; ok {
				if maxSeq > syncedMaxSeq {
					needSyncSeqMap[conversationID] = [2]int64{syncedMaxSeq + 1, maxSeq}
				}
			} else {
				if maxSeq != 0 { // seq is 0, no need to sync
					needSyncSeqMap[conversationID] = [2]int64{0, maxSeq}
				}
			}
		}
		return needSyncSeqMap
	}
}

func (m *MsgSyncer) compareSeqsAndBatchSync(ctx context.Context, maxSeqToSync map[string]int64, pullNums int64) {
	needSyncSeqMap := make(map[string][2]int64)
	//when app reinstalled do not pull notifications messages.
	if m.reinstalled {
		notificationsSeqMap := make(map[string]int64)
		messagesSeqMap := make(map[string]int64)
		for conversationID, seq := range maxSeqToSync {
			if IsNotification(conversationID) {
				if seq != 0 { // seq is 0, no need to sync
					notificationsSeqMap[conversationID] = seq
				}
			} else {
				messagesSeqMap[conversationID] = seq
			}
		}

		var notificationSeqs []*model_struct.NotificationSeqs

		for conversationID, seq := range notificationsSeqMap {
			notificationSeqs = append(notificationSeqs, &model_struct.NotificationSeqs{
				ConversationID: conversationID,
				Seq:            seq,
			})
			m.syncedMaxSeqs[conversationID] = seq
		}

		if len(notificationSeqs) > 0 {
			err := m.db.BatchInsertNotificationSeq(ctx, notificationSeqs)
			if err != nil {
				log.ZWarn(ctx, "BatchInsertNotificationSeq err", err)
			}
		}

		for conversationID, maxSeq := range messagesSeqMap {
			if syncedMaxSeq, ok := m.syncedMaxSeqs[conversationID]; ok {
				if maxSeq > syncedMaxSeq {
					needSyncSeqMap[conversationID] = [2]int64{syncedMaxSeq + 1, maxSeq}
				}
			} else {
				needSyncSeqMap[conversationID] = [2]int64{0, maxSeq}
			}
		}
		defer func() {
			if err := m.db.SetAppSDKVersion(ctx, &model_struct.LocalAppSDKVersion{
				Installed: true,
			}); err != nil {
				log.ZError(ctx, "SetAppSDKVersion err", err)
			}
			m.reinstalled = false
		}()
		_ = m.syncAndTriggerReinstallMsgs(ctx, needSyncSeqMap, pullNums)
	} else {
		for conversationID, maxSeq := range maxSeqToSync {
			if syncedMaxSeq, ok := m.syncedMaxSeqs[conversationID]; ok {
				if maxSeq > syncedMaxSeq {
					needSyncSeqMap[conversationID] = [2]int64{syncedMaxSeq + 1, maxSeq}
				}
			} else {
				if maxSeq != 0 { // seq is 0, no need to sync
					needSyncSeqMap[conversationID] = [2]int64{0, maxSeq}
				}
			}
		}
		_ = m.syncAndTriggerMsgs(ctx, needSyncSeqMap, pullNums)
	}
}

// startSync checks if the sync is already in progress.
// If syncing is in progress, it returns false. Otherwise, it starts syncing and returns true.
func (m *MsgSyncer) startSync() bool {
	m.isSyncingLock.Lock()
	defer m.isSyncingLock.Unlock()

	if m.isSyncing {
		// If already syncing, return false
		return false
	}

	// Set syncing to true and start the sync
	m.isSyncing = true

	// Create a goroutine that waits for 5 seconds and then sets isSyncing to false
	go func() {
		time.Sleep(5 * time.Second)
		m.isSyncingLock.Lock()
		m.isSyncing = false
		m.isSyncingLock.Unlock()
	}()

	return true
}

func (m *MsgSyncer) doPushMsg(ctx context.Context, push *sdkws.PushMessages) {
	log.ZDebug(ctx, "push msgs", "push", logValue(push), "syncedMaxSeqs", m.syncedMaxSeqs)
	m.pushTriggerAndSync(ctx, push.Msgs, m.triggerConversation)
	m.pushTriggerAndSync(ctx, push.NotificationMsgs, m.triggerNotification)
}

func (m *MsgSyncer) pushTriggerAndSync(ctx context.Context, pushMessages map[string]*sdkws.PullMsgs,
	triggerFunc func(ctx context.Context, msgs map[string]*sdkws.PullMsgs) error) {
	if len(pushMessages) == 0 {
		return
	}

	needSyncSeqMap := make(map[string][2]int64)
	res := make(map[string]*sdkws.PullMsgs)

	for conversationID, msgs := range pushMessages {
		var (
			lastSeq     int64
			storageMsgs []*sdkws.MsgData
		)

		for _, msg := range msgs.Msgs {
			if msg.Seq == 0 {
				_ = triggerFunc(ctx, map[string]*sdkws.PullMsgs{
					conversationID: {Msgs: []*sdkws.MsgData{msg}},
				})
				continue
			}
			lastSeq = msg.Seq
			storageMsgs = append(storageMsgs, msg)
		}

		if len(storageMsgs) == 0 {
			continue
		}

		expectedLast := m.syncedMaxSeqs[conversationID] + int64(len(storageMsgs))
		if lastSeq == expectedLast {
			log.ZDebug(ctx, "trigger msgs", "conversationID", conversationID, "msgs", logValue(storageMsgs))
			res[conversationID] = &sdkws.PullMsgs{Msgs: storageMsgs}
			m.syncedMaxSeqs[conversationID] = lastSeq
			m.clampCursor(conversationID)
		} else if lastSeq > m.syncedMaxSeqs[conversationID] {
			// must pull message when message type is notification
			needSyncSeqMap[conversationID] = [2]int64{
				m.syncedMaxSeqs[conversationID] + 1,
				lastSeq,
			}
		}
	}

	if len(res) > 0 {
		_ = triggerFunc(ctx, res)
	}
	m.syncAndTriggerMsgs(ctx, needSyncSeqMap, defaultPullNums)
}

// Called after successful reconnection to synchronize the latest message
func (m *MsgSyncer) doConnected(ctx context.Context) {
	reinstalled := m.reinstalled
	if reinstalled {
		common.DispatchSyncFlag(ctx, constant.AppDataSyncStart, m.conversationEventQueue)
	} else {
		common.DispatchSyncFlag(ctx, constant.MsgSyncBegin, m.conversationEventQueue)
	}
	var resp sdkws.GetMaxSeqResp
	maxRetries := 3                  // max number of retries
	retryInterval := 2 * time.Second // wait time between retries

	var err error
	for retry := range maxRetries {
		if retry > 0 {
			log.ZWarn(ctx, "retrying to get max seq", nil, "attempt", retry+1, "max", maxRetries)

			// Exponential Backoff Strategy
			time.Sleep(retryInterval)
			retryInterval *= 2
		}

		err = m.longConnMgr.SendReqWaitResp(ctx, &sdkws.GetMaxSeqReq{UserID: m.loginUserID}, constant.GetNewestSeq, &resp)
		if err == nil {
			log.ZDebug(ctx, "get max seq success", "resp", logValue(resp.MaxSeqs))
			break
		}

		log.ZWarn(ctx, "get max seq attempt failed", err, "attempt", retry+1, "max", maxRetries)
	}

	if err != nil {
		log.ZError(ctx, "get max seq error", err)
		common.DispatchSyncFlag(ctx, constant.MsgSyncFailed, m.conversationEventQueue)
		return
	}

	m.compareSeqsAndBatchSync(ctx, resp.MaxSeqs, connectPullNums)
	if reinstalled {
		common.DispatchSyncFlag(ctx, constant.AppDataSyncFinish, m.conversationEventQueue)
	} else {
		common.DispatchSyncFlag(ctx, constant.MsgSyncEnd, m.conversationEventQueue)
	}
}

func (m *MsgSyncer) doWakeupDataSync(ctx context.Context) {
	common.DispatchSyncData(ctx, m.conversationEventQueue)
	var resp sdkws.GetMaxSeqResp
	if err := m.longConnMgr.SendReqWaitResp(ctx, &sdkws.GetMaxSeqReq{UserID: m.loginUserID}, constant.GetNewestSeq, &resp); err != nil {
		log.ZError(ctx, "get max seq error", err)
		return
	} else {
		log.ZDebug(ctx, "get max seq success", "resp", logValue(resp.MaxSeqs))
	}
	m.compareSeqsAndBatchSync(ctx, resp.MaxSeqs, defaultPullNums)
}

func (m *MsgSyncer) doIMMessageSync(ctx context.Context, conversationIDs []string) {

	resp := msg.GetConversationsHasReadAndMaxSeqResp{}
	req := msg.GetConversationsHasReadAndMaxSeqReq{UserID: m.loginUserID, ConversationIDs: conversationIDs}
	err := m.longConnMgr.SendReqWaitResp(ctx, &req, constant.GetConvMaxReadSeq, &resp)
	if err != nil {
		log.ZWarn(ctx, "GetConvMaxReadSeq SendReqWaitResp err", err)
		return
	} else {
		log.ZDebug(ctx, "GetConvMaxReadSeq SendReqWaitResp success", "resp", logValue(resp.Seqs))
	}
	maxSeqMap := make(map[string]int64)
	for conversationID, seqs := range resp.Seqs {
		maxSeqMap[conversationID] = seqs.MaxSeq
	}
	m.compareSeqsAndBatchSync(ctx, maxSeqMap, defaultPullNums)
}

func IsNotification(conversationID string) bool {
	return strings.HasPrefix(conversationID, "n_")
}

func (m *MsgSyncer) syncAndTriggerMsgs(ctx context.Context, seqMap map[string][2]int64, syncMsgNum int64) error {
	if len(seqMap) == 0 {
		log.ZDebug(ctx, "nothing to sync", "syncMsgNum", syncMsgNum)
		return nil
	}
	if syncMsgNum <= 0 {
		syncMsgNum = 1
	}

	log.ZDebug(ctx, "current sync seqMap", "seqMap", seqMap)
	for _, batch := range planPullBatches(planPullChunks(seqMap, syncMsgNum)) {
		resp, err := m.pullMsgBySeqChunks(ctx, batch, syncMsgNum)
		if err != nil {
			log.ZError(ctx, "syncMsgFromServer error", err, "chunks", batch)
			return err
		}
		_ = m.triggerConversation(ctx, resp.Msgs)
		_ = m.triggerNotification(ctx, resp.NotificationMsgs)
		m.advanceSyncedSeqs(ctx, batch, resp)
	}

	return nil
}

// Fragment synchronization message, seq refresh after successful trigger
func (m *MsgSyncer) syncAndTriggerReinstallMsgs(ctx context.Context, seqMap map[string][2]int64, syncMsgNum int64) error {
	if len(seqMap) == 0 {
		log.ZDebug(ctx, "noting conversation to sync", "syncMsgNum", syncMsgNum)
		return nil
	}
	if syncMsgNum <= 0 {
		syncMsgNum = 1
	}

	log.ZDebug(ctx, "current sync seqMap", "seqMap", seqMap)
	total := len(seqMap)
	for _, batch := range planPullBatches(planPullChunks(seqMap, syncMsgNum)) {
		resp, err := m.pullMsgBySeqChunks(ctx, batch, syncMsgNum)
		if err != nil {
			log.ZError(ctx, "syncMsgFromServer err", err, "chunks", batch)
			return err
		}

		m.checkMessagesAndGetLastMessage(ctx, resp.Msgs)
		_ = m.triggerReinstallConversation(ctx, resp.Msgs, total)
		_ = m.triggerNotification(ctx, resp.NotificationMsgs)
		m.advanceSyncedSeqs(ctx, batch, resp)
	}

	return nil
}

func (m *MsgSyncer) checkMessagesAndGetLastMessage(ctx context.Context, messages map[string]*sdkws.PullMsgs) {
	var conversationIDs []string

	for conversationID, message := range messages {
		allInValid := true
		for _, data := range message.Msgs {
			if data.Status < constant.MsgStatusHasDeleted {
				allInValid = false
				break
			}
		}
		if allInValid {
			conversationIDs = append(conversationIDs, conversationID)
		}
	}
	if len(conversationIDs) > 0 {
		resp, err := m.fetchLatestValidMessages(ctx, conversationIDs)
		if err != nil {
			log.ZError(ctx, "fetchLatestValidMessages", err, "conversationIDs", conversationIDs)
			return
		}
		for conversationID, message := range resp.Msgs {
			messages[conversationID] = &sdkws.PullMsgs{Msgs: []*sdkws.MsgData{message}}
		}
	}

}

func (m *MsgSyncer) splitSeqs(split int, seqsNeedSync []int64) (splitSeqs [][]int64) {
	if len(seqsNeedSync) <= split {
		splitSeqs = append(splitSeqs, seqsNeedSync)
		return
	}
	for i := 0; i < len(seqsNeedSync); i += split {
		end := i + split
		if end > len(seqsNeedSync) {
			end = len(seqsNeedSync)
		}
		splitSeqs = append(splitSeqs, seqsNeedSync[i:end])
	}
	return
}

// pullChunk is one requested seq range. The server answers a range longer than
// Num with only its newest Num seqs and still reports IsEnd, so a client that
// asks for a longer range loses the earlier seqs for good. Every chunk is
// therefore at most Num seqs long; notification conversations are the
// exception, because the server ignores Num for them.
type pullChunk struct {
	conversationID string
	begin          int64
	end            int64
}

func (c pullChunk) size() int64 {
	return c.end - c.begin + 1
}

// MarshalJSON keeps the sync logs readable: the fields are unexported, so the
// default encoding would log an empty object. It exposes identifiers and seq
// numbers only, never message content.
func (c pullChunk) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct {
		ConversationID string `json:"conversationID"`
		Begin          int64  `json:"begin"`
		End            int64  `json:"end"`
	}{
		ConversationID: c.conversationID,
		Begin:          c.begin,
		End:            c.end,
	})
}

// planPullChunks splits every conversation range into chunks of at most num
// seqs, in a deterministic order.
func planPullChunks(seqMap map[string][2]int64, num int64) []pullChunk {
	if num <= 0 {
		num = 1
	}
	conversationIDs := make([]string, 0, len(seqMap))
	for conversationID := range seqMap {
		conversationIDs = append(conversationIDs, conversationID)
	}
	sort.Strings(conversationIDs)

	chunks := make([]pullChunk, 0, len(conversationIDs))
	for _, conversationID := range conversationIDs {
		seqs := seqMap[conversationID]
		if seqs[1] < seqs[0] {
			continue
		}
		if IsNotification(conversationID) {
			chunks = append(chunks, pullChunk{conversationID: conversationID, begin: seqs[0], end: seqs[1]})
			continue
		}
		for begin := seqs[0]; begin <= seqs[1]; begin += num {
			end := begin + num - 1
			if end > seqs[1] {
				end = seqs[1]
			}
			chunks = append(chunks, pullChunk{conversationID: conversationID, begin: begin, end: end})
		}
	}
	return chunks
}

// planPullBatches groups chunks into requests of at most SplitPullMsgNum seqs.
// A conversation appears at most once per request: the response keeps one entry
// per conversation, so two ranges of the same conversation in one request
// would overwrite each other.
func planPullBatches(chunks []pullChunk) [][]pullChunk {
	var batches [][]pullChunk
	var current []pullChunk
	var currentSeqs int64
	inCurrent := make(map[string]bool)
	flush := func() {
		if len(current) == 0 {
			return
		}
		batches = append(batches, current)
		current = nil
		currentSeqs = 0
		inCurrent = make(map[string]bool)
	}
	for _, chunk := range chunks {
		if inCurrent[chunk.conversationID] || (len(current) > 0 && currentSeqs+chunk.size() > SplitPullMsgNum) {
			flush()
		}
		current = append(current, chunk)
		currentSeqs += chunk.size()
		inCurrent[chunk.conversationID] = true
	}
	flush()
	return batches
}

func (m *MsgSyncer) pullMsgBySeqChunks(ctx context.Context, chunks []pullChunk, num int64) (resp *sdkws.PullMessageBySeqsResp, err error) {
	log.ZDebug(ctx, "pullMsgBySeqChunks", "chunks", chunks, "num", num)

	req := sdkws.PullMessageBySeqsReq{UserID: m.loginUserID}
	for _, chunk := range chunks {
		req.SeqRanges = append(req.SeqRanges, &sdkws.SeqRange{
			ConversationID: chunk.conversationID,
			Begin:          chunk.begin,
			End:            chunk.end,
			Num:            num,
		})
	}
	if m.puller != nil {
		return m.puller.pullMessageBySeqs(ctx, &req)
	}
	resp = &sdkws.PullMessageBySeqsResp{}
	if err := m.longConnMgr.SendReqWaitResp(ctx, &req, constant.PullMsgByRange, resp); err != nil {
		return nil, err
	}
	return resp, nil
}

// advanceSyncedSeqs moves the synced seq of every conversation in the batch to
// the end of the range that was just pulled. A conversation the server left out
// of the response (no visible message in the range) still advances, otherwise a
// deleted range would stall the conversation forever; the gap is logged with
// identifiers and seq numbers only.
func (m *MsgSyncer) advanceSyncedSeqs(ctx context.Context, chunks []pullChunk, resp *sdkws.PullMessageBySeqsResp) {
	for _, chunk := range chunks {
		_, inMsgs := resp.Msgs[chunk.conversationID]
		_, inNotifications := resp.NotificationMsgs[chunk.conversationID]
		if !inMsgs && !inNotifications {
			log.ZWarn(ctx, "pulled range returned no entry", nil, "conversationID", chunk.conversationID, "begin", chunk.begin, "end", chunk.end)
		}
		if chunk.end > m.syncedMaxSeqs[chunk.conversationID] {
			m.syncedMaxSeqs[chunk.conversationID] = chunk.end
		}
		m.clampCursor(chunk.conversationID)
	}
}

// seqRangePuller pulls messages by seq ranges. Production reaches the server
// through the long connection; tests implement it to model the server's range
// semantics without a websocket.
type seqRangePuller interface {
	pullMessageBySeqs(ctx context.Context, req *sdkws.PullMessageBySeqsReq) (*sdkws.PullMessageBySeqsResp, error)
}

func (c *LongConnMgr) pullMessageBySeqs(ctx context.Context, req *sdkws.PullMessageBySeqsReq) (*sdkws.PullMessageBySeqsResp, error) {
	resp := &sdkws.PullMessageBySeqsResp{}
	if err := c.SendReqWaitResp(ctx, req, constant.PullMsgByRange, resp); err != nil {
		return nil, err
	}
	return resp, nil
}

func (m *MsgSyncer) fetchLatestValidMessages(ctx context.Context, conversationID []string) (resp *msg.GetLastMessageResp, err error) {
	log.ZDebug(ctx, "fetchLatestValidMessages", "conversationID", conversationID)

	req := msg.GetLastMessageReq{
		UserID:          m.loginUserID,
		ConversationIDs: conversationID,
	}
	resp = &msg.GetLastMessageResp{}
	if err := m.longConnMgr.SendReqWaitResp(ctx, &req, constant.PullConvLastMessage, resp); err != nil {
		return nil, err
	}
	return resp, nil
}

// synchronizes messages by SEQs.
func (m *MsgSyncer) syncMsgBySeqs(ctx context.Context, conversationID string, seqsNeedSync []int64) (allMsgs []*sdkws.MsgData, err error) {
	pullMsgReq := sdkws.PullMessageBySeqsReq{}
	pullMsgReq.UserID = m.loginUserID
	split := constant.SplitPullMsgNum
	seqsList := m.splitSeqs(split, seqsNeedSync)
	for i := 0; i < len(seqsList); {
		var pullMsgResp sdkws.PullMessageBySeqsResp
		err := m.longConnMgr.SendReqWaitResp(ctx, &pullMsgReq, constant.PullMsgByRange, &pullMsgResp)
		if err != nil {
			log.ZError(ctx, "syncMsgFromServerSplit err", err, "pullMsgReq", &pullMsgReq)
			continue
		}
		i++
		allMsgs = append(allMsgs, pullMsgResp.Msgs[conversationID].Msgs...)
	}
	return allMsgs, nil
}

// triggers a conversation with a new message.
func (m *MsgSyncer) triggerConversation(ctx context.Context, msgs map[string]*sdkws.PullMsgs) error {
	if len(msgs) > 0 {
		err := common.DispatchNewMessage(ctx, sdk_struct.CmdNewMsgComeToConversation{Msgs: msgs}, m.conversationEventQueue)
		if err != nil {
			log.ZError(ctx, "triggerCmdNewMsgCome err", err, "msgs", logValue(msgs))
		}
		log.ZDebug(ctx, "triggerConversation", "msgs", logValue(msgs))
		return err
	} else {
		log.ZDebug(ctx, "triggerConversation is nil", "msgs", logValue(msgs))
	}
	return nil
}

// triggers a conversation with a new message.
func (m *MsgSyncer) triggerReinstallConversation(ctx context.Context, msgs map[string]*sdkws.PullMsgs, total int) (err error) {
	if len(msgs) > 0 {
		err = common.DispatchMsgSyncInReinstall(ctx, sdk_struct.CmdMsgSyncInReinstall{
			Msgs:  msgs,
			Total: total,
		}, m.conversationEventQueue)
		if err != nil {
			log.ZError(ctx, "DispatchMsgSyncInReinstall err", err, "msgs", logValue(msgs))
		}
		log.ZDebug(ctx, "triggerReinstallConversation", "length", len(msgs))
		return err
	} else {
		log.ZDebug(ctx, "triggerReinstallConversation is nil")
	}
	return nil
}

func (m *MsgSyncer) triggerNotification(ctx context.Context, msgs map[string]*sdkws.PullMsgs) error {
	if len(msgs) > 0 {
		common.DispatchNotification(ctx, sdk_struct.CmdNewMsgComeToConversation{Msgs: msgs}, m.conversationEventQueue)
	} else {
		log.ZDebug(ctx, "triggerNotification is nil", "notifications", logValue(msgs))
	}
	return nil

}
