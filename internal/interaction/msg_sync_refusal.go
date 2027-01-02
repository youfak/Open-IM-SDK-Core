// Copyright © 2023 OpenIM SDK. All rights reserved.
// Licensed under the GNU Affero General Public License, version 3.

package interaction

import (
	"context"
	"encoding/json"
	"errors"
	"sort"
	"time"

	"github.com/openimsdk/openim-sdk-core/v3/pkg/db/db_interface"
	"github.com/openimsdk/openim-sdk-core/v3/pkg/db/model_struct"
	"github.com/openimsdk/tools/errs"
	"github.com/openimsdk/tools/log"
)

// A message the inbound boundary could not open yet must not be lost.
//
// The sync cursor is what asks the server for a sequence again, so a cursor
// that walks over a message this device could not open drops it for good even
// though the engine that opens it may still be installed. The cursor
// therefore stops below the lowest sequence that is refused as recoverable,
// and the refusal is remembered across a restart because the cursor is
// rebuilt from the stored messages, which lie past it.
//
// Only a refusal that can still be lifted is recorded here. A message that can
// never be delivered - a body the server wrote, an envelope for another device,
// an envelope that does not authenticate - is not recorded and never holds a
// conversation back.

const (
	// refusalEntityID is the single row the refusals of every conversation live
	// in. VersionSyncModel reads one entity at a time, so the refusals of the
	// account share one record.
	refusalEntityID = "all"
	// maxRefusedSeqsPerConversation bounds what one conversation may remember.
	// The cursor only cares about the lowest refusal, so the lowest ones are
	// the ones that are kept.
	maxRefusedSeqsPerConversation = 512
)

// refusalFloorStore is the narrow part of the database the refusals need.
type refusalFloorStore interface {
	GetVersionSync(ctx context.Context, tableName, entityID string) (*model_struct.LocalVersionSync, error)
	SetVersionSync(ctx context.Context, version *model_struct.LocalVersionSync) error
	DeleteVersionSync(ctx context.Context, tableName, entityID string) error
}

// SetRefusalStore installs the store that remembers the refusals across a
// restart. A syncer without one keeps them in memory only.
func (m *MsgSyncer) SetRefusalStore(store refusalFloorStore) {
	m.refusalMu.Lock()
	m.refusalStore = store
	m.refusalMu.Unlock()
}

// LoadRefusalFloors reads the refusals this device remembers and stops the
// cursor of every conversation below the lowest one.
//
// A record this device cannot read is reported and the refusals are dropped:
// the alternative is a client that cannot sync at all, and the refusals only
// decide what is pulled again, never what is delivered.
func (m *MsgSyncer) LoadRefusalFloors(ctx context.Context) error {
	m.refusalMu.Lock()
	defer m.refusalMu.Unlock()
	m.refusalSeqs = make(map[string]map[int64]struct{})
	store := m.refusalStore
	if store == nil {
		return nil
	}
	rec, err := store.GetVersionSync(ctx, db_interface.RecoverableRefusalTable, refusalEntityID)
	if err != nil {
		if isRefusalRecordNotFound(err) {
			return nil
		}
		return err
	}
	if rec == nil || rec.VersionID == "" {
		return nil
	}
	var raw map[string][]int64
	if err := json.Unmarshal([]byte(rec.VersionID), &raw); err != nil {
		return errs.Wrap(err)
	}
	for conversationID, seqs := range raw {
		if conversationID == "" || len(seqs) == 0 {
			continue
		}
		set := make(map[int64]struct{}, len(seqs))
		for _, seq := range seqs {
			if seq > 0 {
				set[seq] = struct{}{}
			}
		}
		if len(set) > 0 {
			m.refusalSeqs[conversationID] = set
		}
	}
	m.clampAllCursorsLocked()
	return nil
}

// ReportRecoverableRefusal records that this device could not open a message
// yet and stops the cursor of the conversation below it, so that the next
// round asks for the message again.
func (m *MsgSyncer) ReportRecoverableRefusal(ctx context.Context, conversationID string, seq int64) error {
	if conversationID == "" || seq <= 0 {
		return nil
	}
	m.refusalMu.Lock()
	defer m.refusalMu.Unlock()
	if m.refusalSeqs == nil {
		m.refusalSeqs = make(map[string]map[int64]struct{})
	}
	set := m.refusalSeqs[conversationID]
	if set == nil {
		set = make(map[int64]struct{})
		m.refusalSeqs[conversationID] = set
	}
	if _, known := set[seq]; !known {
		set[seq] = struct{}{}
		m.trimRefusalsLocked(conversationID)
	}
	m.clampCursorLocked(conversationID)
	return m.persistRefusalsLocked(ctx)
}

// ReportOpenedMessage records that this device opened a message, so that a
// refusal of that sequence no longer holds the conversation back.
//
// It only ever lifts the refusal of the sequence it names: a message that was
// opened never lifts a refusal of another sequence.
func (m *MsgSyncer) ReportOpenedMessage(ctx context.Context, conversationID string, seq int64) error {
	if conversationID == "" || seq <= 0 {
		return nil
	}
	m.refusalMu.Lock()
	defer m.refusalMu.Unlock()
	set := m.refusalSeqs[conversationID]
	if set == nil {
		return nil
	}
	if _, refused := set[seq]; !refused {
		return nil
	}
	delete(set, seq)
	if len(set) == 0 {
		delete(m.refusalSeqs, conversationID)
	}
	return m.persistRefusalsLocked(ctx)
}

// clampCursor stops the cursor of one conversation below its lowest refusal.
// A conversation the cursor does not know yet is left alone: an unknown
// conversation is pulled from its first sequence anyway.
func (m *MsgSyncer) clampCursor(conversationID string) {
	m.refusalMu.Lock()
	defer m.refusalMu.Unlock()
	m.clampCursorLocked(conversationID)
}

func (m *MsgSyncer) clampCursorLocked(conversationID string) {
	floor, ok := m.lowestRefusalLocked(conversationID)
	if !ok {
		return
	}
	current, known := m.syncedMaxSeqs[conversationID]
	if !known || current < floor {
		return
	}
	m.syncedMaxSeqs[conversationID] = floor - 1
}

func (m *MsgSyncer) clampAllCursorsLocked() {
	for conversationID := range m.syncedMaxSeqs {
		m.clampCursorLocked(conversationID)
	}
}

func (m *MsgSyncer) lowestRefusalLocked(conversationID string) (int64, bool) {
	set := m.refusalSeqs[conversationID]
	if len(set) == 0 {
		return 0, false
	}
	var lowest int64
	first := true
	for seq := range set {
		if first || seq < lowest {
			lowest, first = seq, false
		}
	}
	return lowest, !first
}

func (m *MsgSyncer) trimRefusalsLocked(conversationID string) {
	set := m.refusalSeqs[conversationID]
	if len(set) <= maxRefusedSeqsPerConversation {
		return
	}
	seqs := make([]int64, 0, len(set))
	for seq := range set {
		seqs = append(seqs, seq)
	}
	sort.Slice(seqs, func(i, j int) bool { return seqs[i] < seqs[j] })
	for _, seq := range seqs[maxRefusedSeqsPerConversation:] {
		delete(set, seq)
	}
}

func (m *MsgSyncer) persistRefusalsLocked(ctx context.Context) error {
	store := m.refusalStore
	if store == nil {
		return nil
	}
	if len(m.refusalSeqs) == 0 {
		return store.DeleteVersionSync(ctx, db_interface.RecoverableRefusalTable, refusalEntityID)
	}
	raw := make(map[string][]int64, len(m.refusalSeqs))
	for conversationID, set := range m.refusalSeqs {
		seqs := make([]int64, 0, len(set))
		for seq := range set {
			seqs = append(seqs, seq)
		}
		sort.Slice(seqs, func(i, j int) bool { return seqs[i] < seqs[j] })
		raw[conversationID] = seqs
	}
	encoded, err := json.Marshal(raw)
	if err != nil {
		return errs.Wrap(err)
	}
	return store.SetVersionSync(ctx, &model_struct.LocalVersionSync{
		Table:      db_interface.RecoverableRefusalTable,
		EntityID:   refusalEntityID,
		VersionID:  string(encoded),
		Version:    1,
		CreateTime: time.Now().UnixMilli(),
	})
}

func isRefusalRecordNotFound(err error) bool {
	return errs.ErrRecordNotFound.Is(err) || errors.Is(err, errs.ErrRecordNotFound) ||
		errors.Is(errs.Unwrap(err), errs.ErrRecordNotFound)
}

// logRefusalFloorLoadFailure keeps a record this device cannot read visible
// without failing the sync it belongs to.
func logRefusalFloorLoadFailure(ctx context.Context, err error) {
	log.ZWarn(ctx, "the recoverable refusals of this device could not be read", err)
}
