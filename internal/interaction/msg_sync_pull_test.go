package interaction

import (
	"context"
	"errors"
	"sort"
	"testing"

	"github.com/openimsdk/openim-sdk-core/v3/pkg/common"
	"github.com/openimsdk/openim-sdk-core/v3/sdk_struct"
	"github.com/openimsdk/protocol/sdkws"
)

// rangeServer models open-im-server's PullMessageBySeqs as it actually behaves:
//
//   - a non-notification range longer than Num is truncated to its newest Num
//     seqs (pkg/common/storage/controller/msg.go GetMsgBySeqsRange);
//   - IsEnd is derived from the conversation max seq, not from what was really
//     returned (internal/rpc/msg/sync_msg.go), so IsEnd never reveals the
//     truncation;
//   - notification conversations ignore Num;
//   - a conversation without any visible message is left out of the response.
type rangeServer struct {
	convs    map[string]map[int64]*sdkws.MsgData
	requests [][]*sdkws.SeqRange
	failAt   int // 1-based request index that must fail, 0 means never
}

func newRangeServer() *rangeServer {
	return &rangeServer{convs: make(map[string]map[int64]*sdkws.MsgData)}
}

func (s *rangeServer) add(conversationID string, seqs ...int64) {
	if s.convs[conversationID] == nil {
		s.convs[conversationID] = make(map[int64]*sdkws.MsgData)
	}
	for _, seq := range seqs {
		s.convs[conversationID][seq] = &sdkws.MsgData{Seq: seq}
	}
}

func (s *rangeServer) maxSeq(conversationID string) int64 {
	var max int64
	for seq := range s.convs[conversationID] {
		if seq > max {
			max = seq
		}
	}
	return max
}

func (s *rangeServer) pullMessageBySeqs(_ context.Context, req *sdkws.PullMessageBySeqsReq) (*sdkws.PullMessageBySeqsResp, error) {
	s.requests = append(s.requests, req.SeqRanges)
	if s.failAt != 0 && len(s.requests) == s.failAt {
		return nil, errors.New("pull failed")
	}
	resp := &sdkws.PullMessageBySeqsResp{
		Msgs:             make(map[string]*sdkws.PullMsgs),
		NotificationMsgs: make(map[string]*sdkws.PullMsgs),
	}
	for _, r := range req.SeqRanges {
		begin, end := r.Begin, r.End
		maxSeq := s.maxSeq(r.ConversationID)
		if end > maxSeq {
			end = maxSeq
		}
		if end < begin {
			continue
		}
		var seqs []int64
		switch {
		case IsNotification(r.ConversationID), end-begin+1 <= r.Num:
			for i := begin; i <= end; i++ {
				seqs = append(seqs, i)
			}
		default:
			for i := end - r.Num + 1; i <= end; i++ {
				seqs = append(seqs, i)
			}
		}
		var msgs []*sdkws.MsgData
		for _, seq := range seqs {
			if msg, ok := s.convs[r.ConversationID][seq]; ok {
				msgs = append(msgs, msg)
			}
		}
		if len(msgs) == 0 {
			continue
		}
		pull := &sdkws.PullMsgs{Msgs: msgs, IsEnd: maxSeq <= r.End}
		if IsNotification(r.ConversationID) {
			resp.NotificationMsgs[r.ConversationID] = pull
		} else {
			resp.Msgs[r.ConversationID] = pull
		}
	}
	return resp, nil
}

func newTestSyncer(server *rangeServer) (*MsgSyncer, chan common.Cmd2Value) {
	queue := make(chan common.Cmd2Value, 512)
	m := NewMsgSyncer(queue, make(chan common.Cmd2Value, 8), nil)
	m.puller = server
	return m, queue
}

func drainDelivered(queue chan common.Cmd2Value) map[string][]int64 {
	delivered := make(map[string][]int64)
	for {
		select {
		case v := <-queue:
			switch payload := v.Value.(type) {
			case sdk_struct.CmdNewMsgComeToConversation:
				for conversationID, pull := range payload.Msgs {
					for _, msg := range pull.Msgs {
						delivered[conversationID] = append(delivered[conversationID], msg.Seq)
					}
				}
			case sdk_struct.CmdMsgSyncInReinstall:
				for conversationID, pull := range payload.Msgs {
					for _, msg := range pull.Msgs {
						delivered[conversationID] = append(delivered[conversationID], msg.Seq)
					}
				}
			}
		default:
			for conversationID := range delivered {
				sort.Slice(delivered[conversationID], func(i, j int) bool {
					return delivered[conversationID][i] < delivered[conversationID][j]
				})
			}
			return delivered
		}
	}
}

func equalSeqs(got, want []int64) bool {
	if len(got) != len(want) {
		return false
	}
	for i := range got {
		if got[i] != want[i] {
			return false
		}
	}
	return true
}

// The offline-compensation defect: with Num=1 the server answers a [12,15]
// range with seq 15 only, and the client used to move its synced seq straight
// to 15, so 12/13/14 were never pulled again.
func TestSyncPullsEverySeqWhenServerTruncatesRange(t *testing.T) {
	server := newRangeServer()
	server.add("c1", 12, 13, 14, 15)
	m, queue := newTestSyncer(server)
	m.syncedMaxSeqs["c1"] = 11

	if err := m.syncAndTriggerMsgs(context.Background(), map[string][2]int64{"c1": {12, 15}}, 1); err != nil {
		t.Fatalf("sync returned error: %v", err)
	}

	delivered := drainDelivered(queue)
	if want := []int64{12, 13, 14, 15}; !equalSeqs(delivered["c1"], want) {
		t.Fatalf("delivered seqs = %v, want %v", delivered["c1"], want)
	}
	if m.syncedMaxSeqs["c1"] != 15 {
		t.Fatalf("syncedMaxSeq = %d, want 15", m.syncedMaxSeqs["c1"])
	}
}

func TestSyncNeverRequestsRangeLongerThanNum(t *testing.T) {
	server := newRangeServer()
	server.add("c1", 1, 2, 3, 4, 5, 6, 7)
	server.add("c2", 1, 2, 3)
	m, queue := newTestSyncer(server)

	seqMap := map[string][2]int64{"c1": {1, 7}, "c2": {1, 3}}
	if err := m.syncAndTriggerMsgs(context.Background(), seqMap, 2); err != nil {
		t.Fatalf("sync returned error: %v", err)
	}

	if len(server.requests) == 0 {
		t.Fatal("no pull request was sent")
	}
	requested := make(map[string][]int64)
	for _, ranges := range server.requests {
		seen := make(map[string]bool)
		for _, r := range ranges {
			if seen[r.ConversationID] {
				t.Fatalf("conversation %s appears twice in one request", r.ConversationID)
			}
			seen[r.ConversationID] = true
			if !IsNotification(r.ConversationID) && r.End-r.Begin+1 > r.Num {
				t.Fatalf("requested range [%d,%d] is longer than Num=%d for %s", r.Begin, r.End, r.Num, r.ConversationID)
			}
			for seq := r.Begin; seq <= r.End; seq++ {
				requested[r.ConversationID] = append(requested[r.ConversationID], seq)
			}
		}
	}
	for conversationID, seqs := range seqMap {
		var want []int64
		for seq := seqs[0]; seq <= seqs[1]; seq++ {
			want = append(want, seq)
		}
		sort.Slice(requested[conversationID], func(i, j int) bool {
			return requested[conversationID][i] < requested[conversationID][j]
		})
		if !equalSeqs(requested[conversationID], want) {
			t.Fatalf("requested seqs for %s = %v, want %v", conversationID, requested[conversationID], want)
		}
	}

	delivered := drainDelivered(queue)
	if want := []int64{1, 2, 3, 4, 5, 6, 7}; !equalSeqs(delivered["c1"], want) {
		t.Fatalf("delivered c1 = %v, want %v", delivered["c1"], want)
	}
	if want := []int64{1, 2, 3}; !equalSeqs(delivered["c2"], want) {
		t.Fatalf("delivered c2 = %v, want %v", delivered["c2"], want)
	}
}

func TestSyncKeepsNotificationRangeWhole(t *testing.T) {
	server := newRangeServer()
	server.add("n_c1", 1, 2, 3, 4, 5)
	m, queue := newTestSyncer(server)

	if err := m.syncAndTriggerMsgs(context.Background(), map[string][2]int64{"n_c1": {1, 5}}, 1); err != nil {
		t.Fatalf("sync returned error: %v", err)
	}

	if len(server.requests) != 1 {
		t.Fatalf("requests = %d, want 1", len(server.requests))
	}
	r := server.requests[0][0]
	if r.Begin != 1 || r.End != 5 {
		t.Fatalf("notification range = [%d,%d], want [1,5]", r.Begin, r.End)
	}
	delivered := drainDelivered(queue)
	if want := []int64{1, 2, 3, 4, 5}; !equalSeqs(delivered["n_c1"], want) {
		t.Fatalf("delivered n_c1 = %v, want %v", delivered["n_c1"], want)
	}
}

func TestSyncKeepsProgressWhenPullFails(t *testing.T) {
	server := newRangeServer()
	server.add("c1", 12, 13, 14, 15)
	server.failAt = 2
	m, queue := newTestSyncer(server)
	m.syncedMaxSeqs["c1"] = 11

	err := m.syncAndTriggerMsgs(context.Background(), map[string][2]int64{"c1": {12, 15}}, 2)
	if err == nil {
		t.Fatal("sync must report the pull failure")
	}
	if m.syncedMaxSeqs["c1"] != 13 {
		t.Fatalf("syncedMaxSeq = %d, want 13 (only the confirmed range may advance)", m.syncedMaxSeqs["c1"])
	}
	delivered := drainDelivered(queue)
	if want := []int64{12, 13}; !equalSeqs(delivered["c1"], want) {
		t.Fatalf("delivered seqs = %v, want %v", delivered["c1"], want)
	}
}

func TestSyncAdvancesOverRangeWithoutVisibleMessages(t *testing.T) {
	server := newRangeServer()
	server.add("c1", 15)
	m, queue := newTestSyncer(server)
	m.syncedMaxSeqs["c1"] = 11

	if err := m.syncAndTriggerMsgs(context.Background(), map[string][2]int64{"c1": {12, 15}}, 2); err != nil {
		t.Fatalf("sync returned error: %v", err)
	}
	if m.syncedMaxSeqs["c1"] != 15 {
		t.Fatalf("syncedMaxSeq = %d, want 15 (an empty range must not stall the conversation)", m.syncedMaxSeqs["c1"])
	}
	delivered := drainDelivered(queue)
	if want := []int64{15}; !equalSeqs(delivered["c1"], want) {
		t.Fatalf("delivered seqs = %v, want %v", delivered["c1"], want)
	}
}

func TestSyncBatchesConversationsAndDeliversEachSeqOnce(t *testing.T) {
	server := newRangeServer()
	var wantC1 []int64
	for seq := int64(1); seq <= 40; seq++ {
		server.add("c1", seq)
		server.add("c2", seq)
		wantC1 = append(wantC1, seq)
	}
	m, queue := newTestSyncer(server)

	seqMap := map[string][2]int64{"c1": {1, 40}, "c2": {1, 40}}
	if err := m.syncAndTriggerMsgs(context.Background(), seqMap, 10); err != nil {
		t.Fatalf("sync returned error: %v", err)
	}

	if len(server.requests) < 2 {
		t.Fatalf("requests = %d, want the pulls to be split into batches", len(server.requests))
	}
	for i, ranges := range server.requests {
		var total int64
		for _, r := range ranges {
			total += r.End - r.Begin + 1
		}
		if total > SplitPullMsgNum+10 {
			t.Fatalf("request %d asks for %d seqs, want at most %d", i, total, SplitPullMsgNum+10)
		}
	}

	delivered := drainDelivered(queue)
	for _, conversationID := range []string{"c1", "c2"} {
		if !equalSeqs(delivered[conversationID], wantC1) {
			t.Fatalf("delivered %s = %v, want %v", conversationID, delivered[conversationID], wantC1)
		}
	}
}

func TestReinstallSyncPullsEverySeqWhenServerTruncatesRange(t *testing.T) {
	server := newRangeServer()
	server.add("c1", 1, 2, 3, 4)
	m, queue := newTestSyncer(server)

	if err := m.syncAndTriggerReinstallMsgs(context.Background(), map[string][2]int64{"c1": {1, 4}}, 1); err != nil {
		t.Fatalf("reinstall sync returned error: %v", err)
	}

	delivered := drainDelivered(queue)
	if want := []int64{1, 2, 3, 4}; !equalSeqs(delivered["c1"], want) {
		t.Fatalf("delivered seqs = %v, want %v", delivered["c1"], want)
	}
	if m.syncedMaxSeqs["c1"] != 4 {
		t.Fatalf("syncedMaxSeq = %d, want 4", m.syncedMaxSeqs["c1"])
	}
}
