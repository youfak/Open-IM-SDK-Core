// Copyright © 2023 OpenIM SDK. All rights reserved.
// Licensed under the GNU Affero General Public License, version 3.

package open_im_sdk

import (
	"context"
	"fmt"
	"reflect"
	"strconv"
	"strings"
	"testing"

	conv "github.com/openimsdk/openim-sdk-core/v3/internal/conversation_msg"
	localdb "github.com/openimsdk/openim-sdk-core/v3/pkg/db"
	"github.com/openimsdk/openim-sdk-core/v3/pkg/db/db_interface"
	pblifecycle "github.com/openimsdk/protocol/lifecycle"
)

type tombstoneSyncListCall struct {
	conversationID string
	since          int64
	limit          int32
	pageToken      string
}

type tombstoneSyncApplyCall struct {
	conversationID string
	tombstones     []*pblifecycle.MessageTombstone
	ranges         []*pblifecycle.TombstoneRange
}

type tombstoneSyncCursorCall struct {
	conversationID string
	deleteVersion  int64
}

type tombstoneSyncFixture struct {
	conversations []string
	cursors       map[string]int64
	cursorReadErr map[string]error

	resume         string
	resumeReadErr  error
	resumeWriteErr error
	resumeSets     []string

	listFn    func(ctx context.Context, req *pblifecycle.ListTombstonesReq) (*pblifecycle.ListTombstonesResp, error)
	listCalls []tombstoneSyncListCall

	applyFn func(ctx context.Context, conversationID string, tombstones []*pblifecycle.MessageTombstone, ranges []*pblifecycle.TombstoneRange) error
	applied []tombstoneSyncApplyCall

	resetFn    func(ctx context.Context, conversationID string) error
	resetCalls []string

	setErr   error
	setCalls []tombstoneSyncCursorCall

	events []SecurityEvent
	order  []string

	pageLimit                int32
	maxPagesPerConversation  int
	maxConversationsPerRound int
	maxPagesPerRound         int
}

func newTombstoneSyncFixture(conversations ...string) *tombstoneSyncFixture {
	return &tombstoneSyncFixture{
		conversations: conversations,
		cursors:       map[string]int64{},
		cursorReadErr: map[string]error{},
		listFn: func(context.Context, *pblifecycle.ListTombstonesReq) (*pblifecycle.ListTombstonesResp, error) {
			return &pblifecycle.ListTombstonesResp{}, nil
		},
	}
}

func (f *tombstoneSyncFixture) deps() tombstoneSyncDeps {
	return tombstoneSyncDeps{
		listConversations: func(context.Context) ([]string, error) {
			return append([]string(nil), f.conversations...), nil
		},
		getCursor: func(_ context.Context, conversationID string) (int64, error) {
			if err := f.cursorReadErr[conversationID]; err != nil {
				return 0, err
			}
			return f.cursors[conversationID], nil
		},
		setCursor: func(_ context.Context, conversationID string, deleteVersion int64) error {
			f.setCalls = append(f.setCalls, tombstoneSyncCursorCall{conversationID: conversationID, deleteVersion: deleteVersion})
			if f.setErr != nil {
				return f.setErr
			}
			f.cursors[conversationID] = deleteVersion
			f.order = append(f.order, fmt.Sprintf("cursor:%s:%d", conversationID, deleteVersion))
			return nil
		},
		getResume: func(context.Context) (string, error) {
			if f.resumeReadErr != nil {
				return "", f.resumeReadErr
			}
			return f.resume, nil
		},
		setResume: func(_ context.Context, conversationID string) error {
			f.resumeSets = append(f.resumeSets, conversationID)
			if f.resumeWriteErr != nil {
				return f.resumeWriteErr
			}
			f.resume = conversationID
			return nil
		},
		list: func(ctx context.Context, req *pblifecycle.ListTombstonesReq) (*pblifecycle.ListTombstonesResp, error) {
			f.listCalls = append(f.listCalls, tombstoneSyncListCall{
				conversationID: req.ConversationID,
				since:          req.SinceDeleteVersion,
				limit:          req.Limit,
				pageToken:      req.PageToken,
			})
			return f.listFn(ctx, req)
		},
		apply: func(ctx context.Context, conversationID string, tombstones []*pblifecycle.MessageTombstone, ranges []*pblifecycle.TombstoneRange) error {
			f.applied = append(f.applied, tombstoneSyncApplyCall{
				conversationID: conversationID,
				tombstones:     append([]*pblifecycle.MessageTombstone(nil), tombstones...),
				ranges:         append([]*pblifecycle.TombstoneRange(nil), ranges...),
			})
			f.order = append(f.order, "apply:"+conversationID)
			if f.applyFn != nil {
				return f.applyFn(ctx, conversationID, tombstones, ranges)
			}
			return nil
		},
		reset: func(ctx context.Context, conversationID string) error {
			f.resetCalls = append(f.resetCalls, conversationID)
			f.order = append(f.order, "reset:"+conversationID)
			if f.resetFn != nil {
				if err := f.resetFn(ctx, conversationID); err != nil {
					return err
				}
			}
			delete(f.cursors, conversationID)
			return nil
		},
		emit: func(_ context.Context, event SecurityEvent) {
			f.events = append(f.events, event)
		},
		pageLimit:                f.pageLimit,
		maxPagesPerConversation:  f.maxPagesPerConversation,
		maxConversationsPerRound: f.maxConversationsPerRound,
		maxPagesPerRound:         f.maxPagesPerRound,
	}
}

func TestTombstoneSyncAppliesPagesAndAdvancesCursorAfterEachAppliedPage(t *testing.T) {
	const conversationID = "si_tombstone_pages"
	f := newTombstoneSyncFixture(conversationID)
	f.cursors[conversationID] = 4
	pages := []*pblifecycle.ListTombstonesResp{
		{
			Tombstones:    []*pblifecycle.MessageTombstone{{ConversationID: conversationID, Seq: 2, DeleteVersion: 5}},
			Ranges:        []*pblifecycle.TombstoneRange{{ConversationID: conversationID, FromSeq: 3, ThroughSeq: 4, DeleteVersion: 5}},
			DeleteVersion: 5,
			HasMore:       true,
			NextPageToken: "5",
		},
		{
			Tombstones:    []*pblifecycle.MessageTombstone{{ConversationID: conversationID, Seq: 6, DeleteVersion: 6}},
			DeleteVersion: 6,
		},
	}
	f.listFn = func(context.Context, *pblifecycle.ListTombstonesReq) (*pblifecycle.ListTombstonesResp, error) {
		if len(pages) == 0 {
			return nil, fmt.Errorf("unexpected extra list call")
		}
		page := pages[0]
		pages = pages[1:]
		return page, nil
	}

	runTombstoneSync(context.Background(), f.deps())

	if len(f.listCalls) != 2 {
		t.Fatalf("list calls = %d, want 2", len(f.listCalls))
	}
	first := f.listCalls[0]
	if first.conversationID != conversationID || first.since != 4 || first.pageToken != "" || first.limit != tombstoneSyncPageLimit {
		t.Fatalf("first request = %+v, want since=4, no page token, limit=%d", first, tombstoneSyncPageLimit)
	}
	second := f.listCalls[1]
	if second.conversationID != conversationID || second.since != 0 || second.pageToken != "5" || second.limit != tombstoneSyncPageLimit {
		t.Fatalf("second request = %+v, want pageToken=5, no since cursor, limit=%d", second, tombstoneSyncPageLimit)
	}
	if len(f.applied) != 2 {
		t.Fatalf("applied pages = %d, want 2", len(f.applied))
	}
	if len(f.applied[0].tombstones) != 1 || len(f.applied[0].ranges) != 1 || len(f.applied[1].tombstones) != 1 {
		t.Fatalf("applied pages = %+v, want the tombstones and ranges of both pages", f.applied)
	}
	if len(f.setCalls) != 2 || f.setCalls[0].deleteVersion != 5 || f.setCalls[1].deleteVersion != 6 {
		t.Fatalf("cursor updates = %+v, want 5 then 6", f.setCalls)
	}
	if f.cursors[conversationID] != 6 {
		t.Fatalf("persisted cursor = %d, want 6", f.cursors[conversationID])
	}
	wantOrder := []string{"apply:" + conversationID, "cursor:" + conversationID + ":5", "apply:" + conversationID, "cursor:" + conversationID + ":6"}
	if !reflect.DeepEqual(f.order, wantOrder) {
		t.Fatalf("order = %v, want %v", f.order, wantOrder)
	}
	if len(f.events) != 0 {
		t.Fatalf("a successful sync emitted events: %+v", f.events)
	}
}

func TestTombstoneSyncEmptyPageChangesNothing(t *testing.T) {
	const conversationID = "si_tombstone_empty"
	f := newTombstoneSyncFixture(conversationID)
	f.cursors[conversationID] = 3
	f.listFn = func(context.Context, *pblifecycle.ListTombstonesReq) (*pblifecycle.ListTombstonesResp, error) {
		return &pblifecycle.ListTombstonesResp{DeleteVersion: 9}, nil
	}

	runTombstoneSync(context.Background(), f.deps())

	if len(f.listCalls) != 1 {
		t.Fatalf("list calls = %d, want 1", len(f.listCalls))
	}
	if len(f.applied) != 0 || len(f.setCalls) != 0 || len(f.resetCalls) != 0 {
		t.Fatalf("an empty page changed state: applied=%d set=%d reset=%d", len(f.applied), len(f.setCalls), len(f.resetCalls))
	}
	if f.cursors[conversationID] != 3 {
		t.Fatalf("cursor = %d, want 3 unchanged", f.cursors[conversationID])
	}
	if len(f.events) != 0 {
		t.Fatalf("an empty page emitted events: %+v", f.events)
	}
}

func TestTombstoneSyncStopsConversationAndKeepsCursorWhenApplyFails(t *testing.T) {
	const bad, good = "si_tombstone_bad", "si_tombstone_good"
	f := newTombstoneSyncFixture(bad, good)
	f.cursors[bad] = 2
	applyErr := fmt.Errorf("the tombstones were refused")
	f.applyFn = func(_ context.Context, conversationID string, _ []*pblifecycle.MessageTombstone, _ []*pblifecycle.TombstoneRange) error {
		if conversationID == bad {
			return applyErr
		}
		return nil
	}
	f.listFn = func(_ context.Context, req *pblifecycle.ListTombstonesReq) (*pblifecycle.ListTombstonesResp, error) {
		if req.ConversationID == bad {
			return &pblifecycle.ListTombstonesResp{
				Tombstones:    []*pblifecycle.MessageTombstone{{ConversationID: bad, Seq: 3, DeleteVersion: 3}},
				DeleteVersion: 3,
				HasMore:       true,
				NextPageToken: "3",
			}, nil
		}
		return &pblifecycle.ListTombstonesResp{}, nil
	}

	runTombstoneSync(context.Background(), f.deps())

	badCalls := 0
	goodCalls := 0
	for _, call := range f.listCalls {
		if call.conversationID == bad {
			badCalls++
		} else if call.conversationID == good {
			goodCalls++
		}
	}
	if badCalls != 1 {
		t.Fatalf("failed conversation was listed %d times, want 1 (must stop at the failure)", badCalls)
	}
	if goodCalls != 1 {
		t.Fatalf("next conversation was listed %d times, want 1", goodCalls)
	}
	for _, call := range f.setCalls {
		if call.conversationID == bad {
			t.Fatalf("the cursor of the failed conversation was advanced to %d", call.deleteVersion)
		}
	}
	if f.cursors[bad] != 2 {
		t.Fatalf("cursor of the failed conversation = %d, want 2", f.cursors[bad])
	}
	if len(f.events) != 1 {
		t.Fatalf("events = %+v, want exactly one", f.events)
	}
	event := f.events[0]
	if event.Type != SecurityEventTombstoneSyncFailed || event.ConversationID != bad || !strings.Contains(event.Reason, "the tombstones were refused") {
		t.Fatalf("event = %+v, want a %s event for %s", event, SecurityEventTombstoneSyncFailed, bad)
	}
}

func TestTombstoneSyncKeepsCursorWhenPullFails(t *testing.T) {
	const conversationID = "si_tombstone_pull_fail"
	f := newTombstoneSyncFixture(conversationID)
	f.cursors[conversationID] = 2
	f.listFn = func(context.Context, *pblifecycle.ListTombstonesReq) (*pblifecycle.ListTombstonesResp, error) {
		return nil, fmt.Errorf("the server refused the pull")
	}

	runTombstoneSync(context.Background(), f.deps())

	if len(f.listCalls) != 1 || len(f.applied) != 0 || len(f.setCalls) != 0 {
		t.Fatalf("a failed pull changed state: list=%d applied=%d set=%d", len(f.listCalls), len(f.applied), len(f.setCalls))
	}
	if f.cursors[conversationID] != 2 {
		t.Fatalf("cursor = %d, want 2", f.cursors[conversationID])
	}
	if len(f.events) != 1 || f.events[0].Type != SecurityEventTombstoneSyncFailed ||
		f.events[0].ConversationID != conversationID || !strings.Contains(f.events[0].Reason, "the server refused the pull") {
		t.Fatalf("events = %+v, want one failed pull event", f.events)
	}
}

func TestTombstoneSyncStopsWhenCursorCannotBeAdvanced(t *testing.T) {
	const conversationID = "si_tombstone_cursor_fail"
	f := newTombstoneSyncFixture(conversationID)
	f.cursors[conversationID] = 1
	f.setErr = fmt.Errorf("the local store is full")
	f.listFn = func(context.Context, *pblifecycle.ListTombstonesReq) (*pblifecycle.ListTombstonesResp, error) {
		return &pblifecycle.ListTombstonesResp{
			Tombstones:    []*pblifecycle.MessageTombstone{{ConversationID: conversationID, Seq: 2, DeleteVersion: 2}},
			DeleteVersion: 2,
			HasMore:       true,
			NextPageToken: "2",
		}, nil
	}

	runTombstoneSync(context.Background(), f.deps())

	if len(f.applied) != 1 || len(f.setCalls) != 1 || len(f.listCalls) != 1 {
		t.Fatalf("state after a cursor failure: applied=%d set=%d list=%d", len(f.applied), len(f.setCalls), len(f.listCalls))
	}
	if f.cursors[conversationID] != 1 {
		t.Fatalf("cursor = %d, want 1 unchanged", f.cursors[conversationID])
	}
	if len(f.events) != 1 || f.events[0].Type != SecurityEventTombstoneSyncFailed {
		t.Fatalf("events = %+v, want one failed sync event", f.events)
	}
}

func TestTombstoneSyncNeedsFullSnapshotResetsWithoutApplyingThePage(t *testing.T) {
	const conversationID = "si_tombstone_snapshot"
	f := newTombstoneSyncFixture(conversationID)
	f.cursors[conversationID] = 1
	f.listFn = func(context.Context, *pblifecycle.ListTombstonesReq) (*pblifecycle.ListTombstonesResp, error) {
		return &pblifecycle.ListTombstonesResp{
			Tombstones:        []*pblifecycle.MessageTombstone{{ConversationID: conversationID, Seq: 2, DeleteVersion: 2}},
			Ranges:            []*pblifecycle.TombstoneRange{{ConversationID: conversationID, FromSeq: 2, ThroughSeq: 3, DeleteVersion: 2}},
			DeleteVersion:     2,
			HasMore:           true,
			NextPageToken:     "2",
			NeedsFullSnapshot: true,
		}, nil
	}

	runTombstoneSync(context.Background(), f.deps())

	if !reflect.DeepEqual(f.resetCalls, []string{conversationID}) {
		t.Fatalf("reset calls = %v, want [%s]", f.resetCalls, conversationID)
	}
	if len(f.applied) != 0 {
		t.Fatalf("the stale page was applied incrementally: %+v", f.applied)
	}
	if len(f.setCalls) != 0 {
		t.Fatalf("the cursor of a stale page was advanced: %+v", f.setCalls)
	}
	if len(f.listCalls) != 1 {
		t.Fatalf("list calls = %d, want 1 (must not continue with the old cursor)", len(f.listCalls))
	}
	if _, ok := f.cursors[conversationID]; ok {
		t.Fatalf("the cursor of the reset conversation was not cleared")
	}
	if len(f.events) != 0 {
		t.Fatalf("a full snapshot reset emitted events: %+v", f.events)
	}
}

func TestTombstoneSyncReportsFullSnapshotResetFailure(t *testing.T) {
	const conversationID = "si_tombstone_snapshot_fail"
	f := newTombstoneSyncFixture(conversationID)
	f.cursors[conversationID] = 1
	f.resetFn = func(context.Context, string) error {
		return fmt.Errorf("the local store could not be reset")
	}
	f.listFn = func(context.Context, *pblifecycle.ListTombstonesReq) (*pblifecycle.ListTombstonesResp, error) {
		return &pblifecycle.ListTombstonesResp{
			Tombstones:        []*pblifecycle.MessageTombstone{{ConversationID: conversationID, Seq: 2, DeleteVersion: 2}},
			DeleteVersion:     2,
			NeedsFullSnapshot: true,
		}, nil
	}

	runTombstoneSync(context.Background(), f.deps())

	if len(f.applied) != 0 || len(f.setCalls) != 0 {
		t.Fatalf("a failed snapshot reset still changed state: applied=%d set=%d", len(f.applied), len(f.setCalls))
	}
	if len(f.events) != 1 || f.events[0].Type != SecurityEventTombstoneSyncFailed ||
		f.events[0].ConversationID != conversationID || !strings.Contains(f.events[0].Reason, "could not be reset") {
		t.Fatalf("events = %+v, want one failed snapshot reset event", f.events)
	}
}

func TestTombstoneSyncBoundsPagesPerConversation(t *testing.T) {
	const conversationID = "si_tombstone_bounded"
	f := newTombstoneSyncFixture(conversationID)
	f.maxPagesPerConversation = 2
	page := 0
	f.listFn = func(_ context.Context, req *pblifecycle.ListTombstonesReq) (*pblifecycle.ListTombstonesResp, error) {
		page++
		return &pblifecycle.ListTombstonesResp{
			Tombstones:    []*pblifecycle.MessageTombstone{{ConversationID: req.ConversationID, Seq: int64(100 + page), DeleteVersion: int64(page)}},
			DeleteVersion: int64(page),
			HasMore:       true,
			NextPageToken: strconv.Itoa(page),
		}, nil
	}

	runTombstoneSync(context.Background(), f.deps())

	if len(f.listCalls) != 2 {
		t.Fatalf("list calls = %d, want 2 (page bound)", len(f.listCalls))
	}
	if len(f.setCalls) != 2 || f.setCalls[0].deleteVersion != 1 || f.setCalls[1].deleteVersion != 2 {
		t.Fatalf("cursor updates = %+v, want 1 then 2", f.setCalls)
	}
	if f.cursors[conversationID] != 2 {
		t.Fatalf("persisted cursor = %d, want 2", f.cursors[conversationID])
	}
	if len(f.events) != 0 {
		t.Fatalf("hitting the page bound is not an error event: %+v", f.events)
	}

	// The next round resumes from the persisted cursor.
	nextSince := int64(-1)
	f.listFn = func(_ context.Context, req *pblifecycle.ListTombstonesReq) (*pblifecycle.ListTombstonesResp, error) {
		nextSince = req.SinceDeleteVersion
		return &pblifecycle.ListTombstonesResp{}, nil
	}
	runTombstoneSync(context.Background(), f.deps())
	if nextSince != 2 {
		t.Fatalf("next round started from since=%d, want 2", nextSince)
	}
}

func TestTombstoneSyncBoundsTotalPagesPerRound(t *testing.T) {
	const first, second = "si_tombstone_one", "si_tombstone_two"
	f := newTombstoneSyncFixture(first, second)
	f.maxPagesPerRound = 2
	pages := map[string]int{}
	f.listFn = func(_ context.Context, req *pblifecycle.ListTombstonesReq) (*pblifecycle.ListTombstonesResp, error) {
		pages[req.ConversationID]++
		version := int64(pages[req.ConversationID])
		return &pblifecycle.ListTombstonesResp{
			Tombstones:    []*pblifecycle.MessageTombstone{{ConversationID: req.ConversationID, Seq: 100 + version, DeleteVersion: version}},
			DeleteVersion: version,
			HasMore:       true,
			NextPageToken: strconv.FormatInt(version, 10),
		}, nil
	}

	runTombstoneSync(context.Background(), f.deps())

	if len(f.listCalls) != 2 {
		t.Fatalf("list calls = %d, want 2 (round page bound)", len(f.listCalls))
	}
	for _, call := range f.listCalls {
		if call.conversationID != first {
			t.Fatalf("the second conversation was listed after the round bound: %+v", f.listCalls)
		}
	}
	if f.cursors[first] != 2 {
		t.Fatalf("persisted cursor of the first conversation = %d, want 2", f.cursors[first])
	}
	if len(f.events) != 0 {
		t.Fatalf("hitting the round bound is not an error event: %+v", f.events)
	}
}

func TestTombstoneSyncBoundsConversationsPerRound(t *testing.T) {
	const first, second = "si_tombstone_one", "si_tombstone_two"
	f := newTombstoneSyncFixture(first, second)
	f.maxConversationsPerRound = 1

	runTombstoneSync(context.Background(), f.deps())

	if len(f.listCalls) != 1 || f.listCalls[0].conversationID != first {
		t.Fatalf("list calls = %+v, want only the first conversation", f.listCalls)
	}
}

func TestTombstoneCursorRoundTripsThroughVersionSync(t *testing.T) {
	ctx := context.Background()
	store, err := localdb.NewDataBase(ctx, "openim-tombstone-cursor-user", t.TempDir(), 6)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := store.Close(ctx); err != nil {
			t.Error(err)
		}
	})
	const conversationID = "si_tombstone_cursor"

	cursor, err := readTombstoneCursor(ctx, store, conversationID)
	if err != nil || cursor != 0 {
		t.Fatalf("initial cursor = %d, err = %v; want 0, nil", cursor, err)
	}
	if err := writeTombstoneCursor(ctx, store, conversationID, 7); err != nil {
		t.Fatalf("writeTombstoneCursor(7): %v", err)
	}
	if err := writeTombstoneCursor(ctx, store, conversationID, 9); err != nil {
		t.Fatalf("writeTombstoneCursor(9): %v", err)
	}
	cursor, err = readTombstoneCursor(ctx, store, conversationID)
	if err != nil || cursor != 9 {
		t.Fatalf("cursor = %d, err = %v; want 9, nil", cursor, err)
	}
	if err := store.DeleteVersionSync(ctx, db_interface.LifecycleTombstoneVersionTable, conversationID); err != nil {
		t.Fatalf("DeleteVersionSync: %v", err)
	}
	cursor, err = readTombstoneCursor(ctx, store, conversationID)
	if err != nil || cursor != 0 {
		t.Fatalf("cursor after reset = %d, err = %v; want 0, nil", cursor, err)
	}
}

type panicConversationDB struct {
	db_interface.DataBase
}

func (*panicConversationDB) GetAllConversationIDList(context.Context) ([]string, error) {
	panic("the conversation list reader panicked")
}

func TestSyncTombstonesSafelyContainsAPanic(t *testing.T) {
	u := &UserContext{
		db:           &panicConversationDB{},
		conversation: &conv.Conversation{},
	}
	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("syncTombstonesSafely let a panic escape: %v", r)
		}
	}()
	u.syncTombstonesSafely(context.Background())
}

func TestSyncTombstonesSafelyWithoutAStoreDoesNothing(t *testing.T) {
	u := &UserContext{}
	u.syncTombstonesSafely(context.Background())
}

func TestTombstoneSyncResumesAtTheConversationWhereTheRoundStopped(t *testing.T) {
	const first, second, third = "si_tombstone_a", "si_tombstone_b", "si_tombstone_c"
	f := newTombstoneSyncFixture(first, second, third)
	f.maxPagesPerRound = 1
	f.listFn = func(context.Context, *pblifecycle.ListTombstonesReq) (*pblifecycle.ListTombstonesResp, error) {
		return &pblifecycle.ListTombstonesResp{}, nil
	}

	runTombstoneSync(context.Background(), f.deps())

	if len(f.listCalls) != 1 || f.listCalls[0].conversationID != first {
		t.Fatalf("first round listed %+v, want only %s", f.listCalls, first)
	}
	if len(f.resumeSets) != 1 || f.resumeSets[0] != second {
		t.Fatalf("resume position = %v, want [%s]", f.resumeSets, second)
	}

	f.listCalls = nil
	f.resumeSets = nil
	runTombstoneSync(context.Background(), f.deps())

	if len(f.listCalls) != 1 || f.listCalls[0].conversationID != second {
		t.Fatalf("second round listed %+v, want only %s", f.listCalls, second)
	}
}

func TestTombstoneSyncClearsTheResumePositionAfterAFullCircle(t *testing.T) {
	const first, second = "si_tombstone_a", "si_tombstone_b"
	f := newTombstoneSyncFixture(first, second)
	f.resume = second
	f.listFn = func(context.Context, *pblifecycle.ListTombstonesReq) (*pblifecycle.ListTombstonesResp, error) {
		return &pblifecycle.ListTombstonesResp{}, nil
	}

	runTombstoneSync(context.Background(), f.deps())

	if len(f.listCalls) != 2 {
		t.Fatalf("a full circle listed %+v, want both conversations", f.listCalls)
	}
	if len(f.resumeSets) != 1 || f.resumeSets[0] != "" {
		t.Fatalf("resume position = %v, want one clear", f.resumeSets)
	}
}

func TestTombstoneSyncSkipsNotificationConversations(t *testing.T) {
	const single, notification, serverNotification = "si_tombstone_a", "n_group", "sn_alice_bob"
	f := newTombstoneSyncFixture(notification, single, serverNotification)
	f.listFn = func(context.Context, *pblifecycle.ListTombstonesReq) (*pblifecycle.ListTombstonesResp, error) {
		return &pblifecycle.ListTombstonesResp{}, nil
	}

	runTombstoneSync(context.Background(), f.deps())

	if len(f.listCalls) != 1 || f.listCalls[0].conversationID != single {
		t.Fatalf("listed %+v, want only %s", f.listCalls, single)
	}
	if len(f.events) != 0 {
		t.Fatalf("a skipped notification conversation emitted events: %+v", f.events)
	}
}

func TestTombstoneResumeRoundTripsThroughVersionSync(t *testing.T) {
	ctx := context.Background()
	store, err := localdb.NewDataBase(ctx, "openim-tombstone-resume-user", t.TempDir(), 6)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := store.Close(ctx); err != nil {
			t.Error(err)
		}
	})

	resume, err := readTombstoneResume(ctx, store)
	if err != nil || resume != "" {
		t.Fatalf("initial resume = %q, err = %v; want empty, nil", resume, err)
	}
	if err := writeTombstoneResume(ctx, store, "si_tombstone_a"); err != nil {
		t.Fatalf("writeTombstoneResume: %v", err)
	}
	resume, err = readTombstoneResume(ctx, store)
	if err != nil || resume != "si_tombstone_a" {
		t.Fatalf("resume = %q, err = %v; want si_tombstone_a, nil", resume, err)
	}
	if err := writeTombstoneResume(ctx, store, "si_tombstone_b"); err != nil {
		t.Fatalf("writeTombstoneResume overwrite: %v", err)
	}
	resume, err = readTombstoneResume(ctx, store)
	if err != nil || resume != "si_tombstone_b" {
		t.Fatalf("resume after overwrite = %q, err = %v; want si_tombstone_b, nil", resume, err)
	}
	if err := writeTombstoneResume(ctx, store, ""); err != nil {
		t.Fatalf("writeTombstoneResume clear: %v", err)
	}
	resume, err = readTombstoneResume(ctx, store)
	if err != nil || resume != "" {
		t.Fatalf("resume after clear = %q, err = %v; want empty, nil", resume, err)
	}
}

