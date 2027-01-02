// Copyright © 2023 OpenIM SDK. All rights reserved.
// Licensed under the GNU Affero General Public License, version 3.

package open_im_sdk

import (
	"context"
	cryptorand "crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"sort"
	"strings"
	"time"

	"github.com/openimsdk/openim-sdk-core/v3/pkg/api"
	"github.com/openimsdk/openim-sdk-core/v3/pkg/ccontext"
	"github.com/openimsdk/openim-sdk-core/v3/pkg/db/db_interface"
	"github.com/openimsdk/openim-sdk-core/v3/pkg/db/model_struct"
	pblifecycle "github.com/openimsdk/protocol/lifecycle"
	"github.com/openimsdk/tools/errs"
	"github.com/openimsdk/tools/log"
)

// The types of the security events the tombstone sync produces. They are part
// of what a platform binding reads, so a type is never renamed and never reused
// for another meaning.
const (
	// SecurityEventTombstoneSyncFailed reports that the deletions of a
	// conversation could not be pulled or applied, so the local state of that
	// conversation is not up to date.
	SecurityEventTombstoneSyncFailed = "tombstoneSyncFailed"
)

// Bounds of one run of the tombstone sync. A run stops at the bounds and the
// next connection continues from the persisted cursor instead of turning one
// reconnect into unbounded work.
const (
	tombstoneSyncPageLimit                = 100
	tombstoneSyncMaxPagesPerConversation  = 10
	tombstoneSyncMaxConversationsPerRound = 100
	tombstoneSyncMaxPagesPerRound         = 50
)

// tombstoneSyncDeps is what one run of the tombstone sync needs from the
// session. Every dependency is a function so that a run can be exercised
// without a network or a database.
type tombstoneSyncDeps struct {
	listConversations func(ctx context.Context) ([]string, error)
	getCursor         func(ctx context.Context, conversationID string) (int64, error)
	setCursor         func(ctx context.Context, conversationID string, deleteVersion int64) error
	getResume         func(ctx context.Context) (string, error)
	setResume         func(ctx context.Context, conversationID string) error
	list              func(ctx context.Context, req *pblifecycle.ListTombstonesReq) (*pblifecycle.ListTombstonesResp, error)
	apply             func(ctx context.Context, conversationID string, tombstones []*pblifecycle.MessageTombstone, ranges []*pblifecycle.TombstoneRange) error
	reset             func(ctx context.Context, conversationID string) error
	emit              func(ctx context.Context, event SecurityEvent)

	// noteFailure and noteIncomplete let a caller observe what one round did
	// without changing what the round does.
	noteFailure    func(reason string)
	noteIncomplete func()

	pageLimit                int32
	maxPagesPerConversation  int
	maxConversationsPerRound int
	maxPagesPerRound         int
}

// runTombstoneSync pulls and applies the deletions of every local conversation.
//
// A round is bounded, so it may stop before it reaches the end of the
// conversation list. The conversation it stopped at is persisted and the next
// round continues there: an account with more conversations than one round
// covers still gets every conversation synced over consecutive rounds.
//
// The cursor of a conversation only advances after the page it belongs to was
// applied in full. Any pull, apply or cursor error stops that conversation with
// its cursor unchanged and is reported as a typed event; it is never treated as
// "nothing was deleted". A page that reports needsFullSnapshot resets the
// conversation to a full trusted snapshot instead of applying the stale page.
func runTombstoneSync(ctx context.Context, deps tombstoneSyncDeps) {
	if deps.listConversations == nil || deps.getCursor == nil || deps.setCursor == nil ||
		deps.getResume == nil || deps.setResume == nil ||
		deps.list == nil || deps.apply == nil || deps.reset == nil {
		return
	}
	pageLimit := deps.pageLimit
	if pageLimit <= 0 {
		pageLimit = tombstoneSyncPageLimit
	}
	maxPagesPerConversation := deps.maxPagesPerConversation
	if maxPagesPerConversation <= 0 {
		maxPagesPerConversation = tombstoneSyncMaxPagesPerConversation
	}
	maxConversations := deps.maxConversationsPerRound
	if maxConversations <= 0 {
		maxConversations = tombstoneSyncMaxConversationsPerRound
	}
	maxPagesPerRound := deps.maxPagesPerRound
	if maxPagesPerRound <= 0 {
		maxPagesPerRound = tombstoneSyncMaxPagesPerRound
	}

	conversations, err := deps.listConversations(ctx)
	if err != nil {
		reportTombstoneSyncFailure(ctx, deps, SecurityEvent{
			Type:   SecurityEventTombstoneSyncFailed,
			Reason: err.Error(),
		})
		return
	}
	// The store returns the conversation identifiers in no particular order, so
	// they are sorted here: a resume position only means something against an
	// order that does not change between two rounds.
	sort.Strings(conversations)

	resumeID, err := deps.getResume(ctx)
	if err != nil {
		reportTombstoneSyncFailure(ctx, deps, SecurityEvent{
			Type:   SecurityEventTombstoneSyncFailed,
			Reason: err.Error(),
		})
		return
	}
	start := 0
	if resumeID != "" {
		for i, conversationID := range conversations {
			if conversationID == resumeID {
				start = i
				break
			}
		}
	}

	pagesUsed := 0
	processed := 0
	stoppedAt := -1
	for i := 0; i < len(conversations); i++ {
		index := (start + i) % len(conversations)
		conversationID := conversations[index]
		if conversationID == "" || isNotificationConversation(conversationID) {
			continue
		}
		if processed >= maxConversations || pagesUsed >= maxPagesPerRound {
			// The round ran out of budget here. The position is kept so that the
			// next round continues with this conversation: starting again from the
			// first one would leave every conversation behind it unsynced for
			// good, without a single event saying so.
			stoppedAt = index
			break
		}
		processed++
		used, err := syncConversationTombstones(ctx, deps, conversationID, pageLimit,
			maxPagesPerConversation, maxPagesPerRound-pagesUsed)
		pagesUsed += used
		if err != nil {
			reportTombstoneSyncFailure(ctx, deps, SecurityEvent{
				Type:           SecurityEventTombstoneSyncFailed,
				ConversationID: conversationID,
				Reason:         err.Error(),
			})
		}
	}

	if stoppedAt >= 0 {
		if deps.noteIncomplete != nil {
			deps.noteIncomplete()
		}
		if err := deps.setResume(ctx, conversations[stoppedAt]); err != nil {
			reportTombstoneSyncFailure(ctx, deps, SecurityEvent{
				Type:           SecurityEventTombstoneSyncFailed,
				ConversationID: conversations[stoppedAt],
				Reason:         err.Error(),
			})
		}
		return
	}
	if resumeID != "" {
		// A full circle was completed, so nothing is left to resume from.
		if err := deps.setResume(ctx, ""); err != nil {
			reportTombstoneSyncFailure(ctx, deps, SecurityEvent{
				Type:   SecurityEventTombstoneSyncFailed,
				Reason: err.Error(),
			})
		}
	}
}

func reportTombstoneSyncFailure(ctx context.Context, deps tombstoneSyncDeps, event SecurityEvent) {
	if deps.emit != nil {
		deps.emit(ctx, event)
	}
	if deps.noteFailure != nil {
		deps.noteFailure(event.Reason)
	}
}

func syncConversationTombstones(ctx context.Context, deps tombstoneSyncDeps, conversationID string,
	pageLimit int32, maxPagesPerConversation, remainingPages int) (int, error) {
	if remainingPages <= 0 {
		return 0, nil
	}
	cursor, err := deps.getCursor(ctx, conversationID)
	if err != nil {
		return 0, fmt.Errorf("read tombstone cursor: %w", err)
	}
	if cursor < 0 {
		return 0, fmt.Errorf("tombstone cursor is negative: %d", cursor)
	}
	pages := 0
	pageToken := ""
	for pageIndex := 0; pageIndex < maxPagesPerConversation && pageIndex < remainingPages; pageIndex++ {
		req := &pblifecycle.ListTombstonesReq{
			ConversationID: conversationID,
			Limit:          pageLimit,
		}
		if pageToken == "" {
			req.SinceDeleteVersion = cursor
		} else {
			req.PageToken = pageToken
		}
		resp, err := deps.list(ctx, req)
		if err != nil {
			return pages, fmt.Errorf("list tombstones: %w", err)
		}
		pages++
		if resp == nil {
			return pages, errors.New("list tombstones returned no response")
		}
		if resp.ErrorCode != pblifecycle.LifecycleErrorCode_LIFECYCLE_ERROR_CODE_UNSPECIFIED {
			return pages, fmt.Errorf("list tombstones refused with code %d", resp.ErrorCode)
		}
		if resp.NeedsFullSnapshot {
			// The cursor fell behind the retention window: the stale page must not
			// be applied incrementally. The messages, the local tombstones and the
			// cursor are cleared and the normal pull fetches the conversation.
			if err := deps.reset(ctx, conversationID); err != nil {
				return pages, fmt.Errorf("reset for full snapshot: %w", err)
			}
			return pages, nil
		}
		if len(resp.Tombstones) == 0 && len(resp.Ranges) == 0 {
			// An empty page changes nothing, not even its delete version.
			return pages, nil
		}
		if err := deps.apply(ctx, conversationID, resp.Tombstones, resp.Ranges); err != nil {
			return pages, fmt.Errorf("apply tombstones: %w", err)
		}
		if resp.DeleteVersion <= cursor {
			return pages, fmt.Errorf("apply tombstones: delete version %d did not advance past cursor %d", resp.DeleteVersion, cursor)
		}
		if err := deps.setCursor(ctx, conversationID, resp.DeleteVersion); err != nil {
			return pages, fmt.Errorf("advance tombstone cursor: %w", err)
		}
		cursor = resp.DeleteVersion
		if !resp.HasMore {
			return pages, nil
		}
		if resp.NextPageToken == "" {
			return pages, errors.New("list tombstones reported hasMore without a next page token")
		}
		pageToken = resp.NextPageToken
	}
	return pages, nil
}

// isNotificationConversation reports whether an identifier names a
// notification conversation.
//
// Such a conversation carries no user message and the server refuses its
// deletion stream by design, so it is not asked for one: a refusal that is
// certain would be reported as a failure that is not one. Every other
// identifier is still asked for, so a conversation the server refuses stays
// visible as a failure instead of being skipped quietly.
func isNotificationConversation(conversationID string) bool {
	return strings.HasPrefix(conversationID, "n_") || strings.HasPrefix(conversationID, "sn_")
}

// lifecycleTombstoneRoundEntity is the entity the resume position of a round is
// stored under.
const lifecycleTombstoneRoundEntity = "round"

// readTombstoneResume returns the conversation a previous round stopped at, or
// an empty identifier when there is none.
func readTombstoneResume(ctx context.Context, db db_interface.VersionSyncModel) (string, error) {
	version, err := db.GetVersionSync(ctx, db_interface.LifecycleTombstoneRoundTable, lifecycleTombstoneRoundEntity)
	if err != nil {
		if isVersionNotFound(err) {
			return "", nil
		}
		return "", err
	}
	if version == nil {
		return "", nil
	}
	return version.VersionID, nil
}

// writeTombstoneResume records the conversation the next round must continue
// with. An empty identifier clears the position.
func writeTombstoneResume(ctx context.Context, db db_interface.VersionSyncModel, conversationID string) error {
	if conversationID == "" {
		return db.DeleteVersionSync(ctx, db_interface.LifecycleTombstoneRoundTable, lifecycleTombstoneRoundEntity)
	}
	return db.SetVersionSync(ctx, &model_struct.LocalVersionSync{
		Table:      db_interface.LifecycleTombstoneRoundTable,
		EntityID:   lifecycleTombstoneRoundEntity,
		VersionID:  conversationID,
		Version:    1,
		CreateTime: time.Now().UnixMilli(),
	})
}

func isVersionNotFound(err error) bool {
	return errs.ErrRecordNotFound.Is(err) || errors.Is(err, errs.ErrRecordNotFound) ||
		errors.Is(errs.Unwrap(err), errs.ErrRecordNotFound)
}

func readTombstoneCursor(ctx context.Context, db db_interface.VersionSyncModel, conversationID string) (int64, error) {
	version, err := db.GetVersionSync(ctx, db_interface.LifecycleTombstoneVersionTable, conversationID)
	if err != nil {
		if isVersionNotFound(err) {
			return 0, nil
		}
		return 0, err
	}
	if version == nil {
		return 0, nil
	}
	if version.Version > math.MaxInt64 {
		return 0, fmt.Errorf("tombstone cursor overflows int64: %d", version.Version)
	}
	return int64(version.Version), nil
}

func writeTombstoneCursor(ctx context.Context, db db_interface.VersionSyncModel, conversationID string, deleteVersion int64) error {
	if deleteVersion < 0 {
		return fmt.Errorf("tombstone delete version must not be negative: %d", deleteVersion)
	}
	return db.SetVersionSync(ctx, &model_struct.LocalVersionSync{
		Table:      db_interface.LifecycleTombstoneVersionTable,
		EntityID:   conversationID,
		Version:    uint64(deleteVersion),
		CreateTime: time.Now().UnixMilli(),
	})
}

// tombstoneSyncOperationContext returns a context that carries an operation
// identifier of its own: the server binds an operation identifier to exactly
// one request, so two pages must never share one.
func tombstoneSyncOperationContext(ctx context.Context) (context.Context, bool) {
	buf := make([]byte, 8)
	if _, err := cryptorand.Read(buf); err != nil {
		return nil, false
	}
	return ccontext.WithOperationID(ctx, "e2ee-tombstone-sync-"+hex.EncodeToString(buf)), true
}

// tombstoneSyncDeps wires one run of the tombstone sync to this session.
func (u *UserContext) tombstoneSyncDeps() tombstoneSyncDeps {
	return tombstoneSyncDeps{
		listConversations: func(ctx context.Context) ([]string, error) {
			return u.db.GetAllConversationIDList(ctx)
		},
		getCursor: func(ctx context.Context, conversationID string) (int64, error) {
			return readTombstoneCursor(ctx, u.db, conversationID)
		},
		setCursor: func(ctx context.Context, conversationID string, deleteVersion int64) error {
			return writeTombstoneCursor(ctx, u.db, conversationID, deleteVersion)
		},
		getResume: func(ctx context.Context) (string, error) {
			return readTombstoneResume(ctx, u.db)
		},
		setResume: func(ctx context.Context, conversationID string) error {
			return writeTombstoneResume(ctx, u.db, conversationID)
		},
		list: func(ctx context.Context, req *pblifecycle.ListTombstonesReq) (*pblifecycle.ListTombstonesResp, error) {
			reqCtx, ok := tombstoneSyncOperationContext(ctx)
			if !ok {
				return nil, errors.New("no operation identifier could be generated for the tombstone pull")
			}
			return api.LifecycleListTombstones.Invoke(reqCtx, req)
		},
		apply: func(ctx context.Context, conversationID string, tombstones []*pblifecycle.MessageTombstone, ranges []*pblifecycle.TombstoneRange) error {
			return u.conversation.ApplyServerTombstones(ctx, conversationID, tombstones, ranges)
		},
		reset: func(ctx context.Context, conversationID string) error {
			return u.conversation.ResetConversationForFullSnapshot(ctx, conversationID)
		},
		emit: func(ctx context.Context, event SecurityEvent) {
			event.UserID = u.loginUserID
			u.emitSecurityEvent(ctx, event)
		},
	}
}

// syncTombstonesSafely pulls and applies the deletions this device missed while
// it was away. It runs on a goroutine of its own from the connection hook and
// contains a panic inside it so that a failure can never take the application
// down. It never logs message bodies, keys or ciphertext.
// tombstoneSyncOutcome is what one round of the tombstone sync did.
type tombstoneSyncOutcome struct {
	// Failed counts the conversations whose deletions could not be pulled or
	// applied.
	Failed int
	// Incomplete is true when the round stopped at one of its bounds and a
	// later round continues from the position it persisted.
	Incomplete bool
	// Reason is why the first failure happened, empty when there was none.
	Reason string
}

func (u *UserContext) syncTombstonesSafely(ctx context.Context) (outcome tombstoneSyncOutcome) {
	defer func() {
		if p := recover(); p != nil {
			log.ZWarn(ctx, "the tombstone sync panicked", nil, "panic", fmt.Sprint(p))
			outcome = tombstoneSyncOutcome{Failed: 1, Reason: fmt.Sprintf("the tombstone sync panicked: %v", p)}
		}
	}()
	if u == nil || u.db == nil || u.conversation == nil {
		return outcome
	}
	if ctx == nil {
		ctx = u.Context()
	}
	if ctx == nil {
		ctx = context.Background()
	}
	deps := u.tombstoneSyncDeps()
	deps.noteFailure = func(reason string) {
		outcome.Failed++
		if outcome.Reason == "" {
			outcome.Reason = reason
		}
	}
	deps.noteIncomplete = func() { outcome.Incomplete = true }
	runTombstoneSync(ctx, deps)
	return outcome
}
