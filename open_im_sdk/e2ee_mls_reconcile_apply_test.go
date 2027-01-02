// Copyright © 2023 OpenIM SDK. All rights reserved.
// Licensed under the GNU Affero General Public License, version 3.

package open_im_sdk

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	conv "github.com/openimsdk/openim-sdk-core/v3/internal/conversation_msg"
)

// Applying a plan of reconciliation.
//
// A plan names the devices that must leave the group of a conversation and
// the devices that must join it. Applying it performs one change at a time
// through the surface that records and delivers a change, so a group never
// holds two changes at once.

const applyConversation = "g_group-1"

// fakeGroupChangeSurface records what one round asked of the conversation
// layer and answers the way a test asks it to.
type fakeGroupChangeSurface struct {
	pending    []conv.GroupChangeRecord
	pendingErr error
	removeErr  func(userID, deviceID string) error
	addErr     func(userID, deviceID string) error
	calls      []string
}

func (f *fakeGroupChangeSurface) PendingGroupChanges(context.Context) ([]conv.GroupChangeRecord, error) {
	if f.pendingErr != nil {
		return nil, f.pendingErr
	}
	return f.pending, nil
}

func (f *fakeGroupChangeSurface) RemoveGroupMember(_ context.Context, conversationID, groupID, userID, deviceID, clientMsgID string) error {
	f.calls = append(f.calls, fmt.Sprintf("remove %s %s %s %s %s",
		conversationID, groupID, userID, deviceID, clientMsgID))
	if f.removeErr != nil {
		return f.removeErr(userID, deviceID)
	}
	return nil
}

func (f *fakeGroupChangeSurface) AddGroupMember(_ context.Context, conversationID, groupID, userID, deviceID, commitMsgID, welcomeMsgID string) error {
	f.calls = append(f.calls, fmt.Sprintf("add %s %s %s %s %s %s",
		conversationID, groupID, userID, deviceID, commitMsgID, welcomeMsgID))
	if f.addErr != nil {
		return f.addErr(userID, deviceID)
	}
	return nil
}

// idSequence hands out one identifier per call, so a test can tell how many
// identifiers a round consumed and can make one call fail.
type idSequence struct {
	ids    []string
	failAt int
}

func (s *idSequence) next() (string, error) {
	if s.failAt > 0 && len(s.ids)+1 >= s.failAt {
		return "", errors.New("test: no identifier is available")
	}
	id := fmt.Sprintf("id-%d", len(s.ids)+1)
	s.ids = append(s.ids, id)
	return id, nil
}

// A device that still holds the secrets of a group leaves it before another
// device joins it, and every control message of the round carries an
// identifier of its own.
func TestApplyMLSReconcilePlanRemovesBeforeItAdds(t *testing.T) {
	surface := &fakeGroupChangeSurface{}
	ids := &idSequence{}
	applier := mlsReconcileApplier{surface: surface, newID: ids.next}

	plan := MLSReconcilePlan{
		Remove: []MLSGroupMember{{UserID: "user-2", DeviceID: "device-2"}},
		Add:    []MLSGroupMember{{UserID: "user-3", DeviceID: "device-3"}},
	}
	result, err := applier.apply(context.Background(), applyConversation, "group-1", plan)
	if err != nil {
		t.Fatalf("apply: %v", err)
	}
	if result.Skipped {
		t.Fatal("a group without an undelivered change must not be skipped")
	}
	if result.ConversationID != applyConversation {
		t.Fatalf("result conversation = %q, want %q", result.ConversationID, applyConversation)
	}
	if len(surface.calls) != 2 {
		t.Fatalf("calls = %v, want one removal and one addition", surface.calls)
	}
	if !strings.HasPrefix(surface.calls[0], "remove ") {
		t.Fatalf("first call = %q, want the removal", surface.calls[0])
	}
	if !strings.HasPrefix(surface.calls[1], "add ") {
		t.Fatalf("second call = %q, want the addition", surface.calls[1])
	}
	if len(ids.ids) != 3 {
		t.Fatalf("identifiers = %v, want one per control message", ids.ids)
	}
	seen := make(map[string]bool, len(ids.ids))
	for _, id := range ids.ids {
		if id == "" || seen[id] {
			t.Fatalf("identifiers = %v, want distinct non-empty identifiers", ids.ids)
		}
		seen[id] = true
	}
	if len(result.Removed) != 1 || result.Removed[0].Member.UserID != "user-2" ||
		result.Removed[0].Member.DeviceID != "device-2" || result.Removed[0].Err != nil {
		t.Fatalf("result.Removed = %+v, want the delivered removal of user-2 on device-2", result.Removed)
	}
	if len(result.Added) != 1 || result.Added[0].Member.UserID != "user-3" ||
		result.Added[0].Member.DeviceID != "device-3" || result.Added[0].Err != nil {
		t.Fatalf("result.Added = %+v, want the delivered addition of user-3 on device-3", result.Added)
	}
}

// A group that holds a change this device still has to deliver is left alone:
// a second change would replace a record this device must still deliver.
func TestApplyMLSReconcilePlanSkipsAGroupThatHoldsAnUndeliveredChange(t *testing.T) {
	surface := &fakeGroupChangeSurface{pending: []conv.GroupChangeRecord{{
		ConversationID: applyConversation,
		GroupID:        "group-1",
	}}}
	ids := &idSequence{}
	applier := mlsReconcileApplier{surface: surface, newID: ids.next}

	plan := MLSReconcilePlan{
		Remove: []MLSGroupMember{{UserID: "user-2", DeviceID: "device-2"}},
		Add:    []MLSGroupMember{{UserID: "user-3", DeviceID: "device-3"}},
	}
	result, err := applier.apply(context.Background(), applyConversation, "group-1", plan)
	if err != nil {
		t.Fatalf("a skipped round is not a failure: %v", err)
	}
	if !result.Skipped {
		t.Fatal("a group with an undelivered change must be reported as skipped")
	}
	if len(surface.calls) != 0 {
		t.Fatalf("calls = %v, want none", surface.calls)
	}
	if len(ids.ids) != 0 {
		t.Fatalf("identifiers = %v, want none", ids.ids)
	}
	if len(result.Removed) != 0 || len(result.Added) != 0 {
		t.Fatalf("result = %+v, want no change", result)
	}
}

// A change the engine refuses changed nothing, so the round reports it and
// goes on: a plan may name a device whose account is still a member of the
// group, and that must not stop the other changes.
func TestApplyMLSReconcilePlanRecordsARefusedChangeAndGoesOn(t *testing.T) {
	surface := &fakeGroupChangeSurface{
		removeErr: func(userID, deviceID string) error {
			if userID == "user-2" {
				return errors.New("test: the device may not be removed")
			}
			return nil
		},
	}
	applier := mlsReconcileApplier{surface: surface, newID: (&idSequence{}).next}

	plan := MLSReconcilePlan{
		Remove: []MLSGroupMember{
			{UserID: "user-2", DeviceID: "device-2"},
			{UserID: "user-3", DeviceID: "device-3"},
		},
	}
	result, err := applier.apply(context.Background(), applyConversation, "group-1", plan)
	if err != nil {
		t.Fatalf("a refused change must not fail the round: %v", err)
	}
	if len(surface.calls) != 2 {
		t.Fatalf("calls = %v, want both removals", surface.calls)
	}
	if len(result.Removed) != 2 {
		t.Fatalf("result.Removed = %+v, want both removals", result.Removed)
	}
	if result.Removed[0].Err == nil {
		t.Fatal("the refused removal must carry its reason")
	}
	if result.Removed[1].Err != nil {
		t.Fatalf("the second removal must be delivered: %v", result.Removed[1].Err)
	}
}

// A change that was performed and could not be delivered leaves the group
// blocked, so the round stops: nothing may replace a change this device still
// has to deliver.
func TestApplyMLSReconcilePlanStopsWhenAChangeWasNotDelivered(t *testing.T) {
	surface := &fakeGroupChangeSurface{
		removeErr: func(string, string) error {
			return fmt.Errorf("test: %w", conv.ErrGroupChangeNotDelivered)
		},
	}
	applier := mlsReconcileApplier{surface: surface, newID: (&idSequence{}).next}

	plan := MLSReconcilePlan{
		Remove: []MLSGroupMember{
			{UserID: "user-2", DeviceID: "device-2"},
			{UserID: "user-3", DeviceID: "device-3"},
		},
		Add: []MLSGroupMember{{UserID: "user-4", DeviceID: "device-4"}},
	}
	result, err := applier.apply(context.Background(), applyConversation, "group-1", plan)
	if !errors.Is(err, conv.ErrGroupChangeNotDelivered) {
		t.Fatalf("err = %v, want conv.ErrGroupChangeNotDelivered", err)
	}
	if len(surface.calls) != 1 {
		t.Fatalf("calls = %v, want the round to stop after the undelivered change", surface.calls)
	}
	if len(result.Removed) != 1 {
		t.Fatalf("result.Removed = %+v, want the change that was attempted", result.Removed)
	}
	if len(result.Added) != 0 {
		t.Fatalf("result.Added = %+v, want none", result.Added)
	}
}

// A change of another round that is still pending also stops this round.
func TestApplyMLSReconcilePlanStopsWhenAnotherChangeIsPending(t *testing.T) {
	surface := &fakeGroupChangeSurface{
		addErr: func(string, string) error {
			return fmt.Errorf("test: %w", conv.ErrGroupChangePending)
		},
	}
	applier := mlsReconcileApplier{surface: surface, newID: (&idSequence{}).next}

	plan := MLSReconcilePlan{
		Add: []MLSGroupMember{
			{UserID: "user-2", DeviceID: "device-2"},
			{UserID: "user-3", DeviceID: "device-3"},
		},
	}
	result, err := applier.apply(context.Background(), applyConversation, "group-1", plan)
	if !errors.Is(err, conv.ErrGroupChangePending) {
		t.Fatalf("err = %v, want conv.ErrGroupChangePending", err)
	}
	if len(surface.calls) != 1 {
		t.Fatalf("calls = %v, want the round to stop at the pending change", surface.calls)
	}
	if len(result.Added) != 1 {
		t.Fatalf("result.Added = %+v, want the change that was attempted", result.Added)
	}
}

// A plan that names no device performs nothing and consumes no identifier.
func TestApplyMLSReconcilePlanPerformsNothingForAnEmptyPlan(t *testing.T) {
	surface := &fakeGroupChangeSurface{}
	ids := &idSequence{}
	applier := mlsReconcileApplier{surface: surface, newID: ids.next}

	result, err := applier.apply(context.Background(), applyConversation, "group-1", MLSReconcilePlan{})
	if err != nil {
		t.Fatalf("apply: %v", err)
	}
	if result.Skipped {
		t.Fatal("an empty plan must not be reported as skipped")
	}
	if result.ConversationID != applyConversation {
		t.Fatalf("result conversation = %q, want %q", result.ConversationID, applyConversation)
	}
	if len(surface.calls) != 0 {
		t.Fatalf("calls = %v, want none", surface.calls)
	}
	if len(ids.ids) != 0 {
		t.Fatalf("identifiers = %v, want none", ids.ids)
	}
}

// An incomplete plan is refused before the group is touched.
func TestApplyMLSReconcilePlanRefusesAnIncompletePlan(t *testing.T) {
	cases := map[string]MLSReconcilePlan{
		"no user":   {Remove: []MLSGroupMember{{DeviceID: "device-2"}}},
		"no device": {Add: []MLSGroupMember{{UserID: "user-2"}}},
	}
	for name, plan := range cases {
		surface := &fakeGroupChangeSurface{}
		ids := &idSequence{}
		applier := mlsReconcileApplier{surface: surface, newID: ids.next}

		if _, err := applier.apply(context.Background(), applyConversation, "group-1", plan); err == nil {
			t.Fatalf("%s: an incomplete plan must be refused", name)
		}
		if len(surface.calls) != 0 {
			t.Fatalf("%s: calls = %v, want none", name, surface.calls)
		}
		if len(ids.ids) != 0 {
			t.Fatalf("%s: identifiers = %v, want none", name, ids.ids)
		}
	}
}

// A record that cannot be read is never read as "nothing is undelivered".
func TestApplyMLSReconcilePlanRefusesWhenThePendingRecordCannotBeRead(t *testing.T) {
	surface := &fakeGroupChangeSurface{pendingErr: errors.New("test: the record is unavailable")}
	applier := mlsReconcileApplier{surface: surface, newID: (&idSequence{}).next}

	plan := MLSReconcilePlan{Remove: []MLSGroupMember{{UserID: "user-2", DeviceID: "device-2"}}}
	if _, err := applier.apply(context.Background(), applyConversation, "group-1", plan); err == nil {
		t.Fatal("a record that cannot be read must be reported")
	}
	if len(surface.calls) != 0 {
		t.Fatalf("calls = %v, want none", surface.calls)
	}
}

// A control message without an identifier of its own is never sent: the round
// stops instead of reusing the identifier of another message.
func TestApplyMLSReconcilePlanStopsWhenAnIdentifierCannotBeProduced(t *testing.T) {
	surface := &fakeGroupChangeSurface{}
	ids := &idSequence{failAt: 2}
	applier := mlsReconcileApplier{surface: surface, newID: ids.next}

	plan := MLSReconcilePlan{
		Remove: []MLSGroupMember{
			{UserID: "user-2", DeviceID: "device-2"},
			{UserID: "user-3", DeviceID: "device-3"},
		},
	}
	result, err := applier.apply(context.Background(), applyConversation, "group-1", plan)
	if err == nil {
		t.Fatal("a round that cannot produce an identifier must be reported")
	}
	if len(surface.calls) != 1 {
		t.Fatalf("calls = %v, want only the change whose identifier was produced", surface.calls)
	}
	if len(result.Removed) != 1 {
		t.Fatalf("result.Removed = %+v, want the change that was attempted", result.Removed)
	}
}

// The gates of the surface hold on every build: an incomplete request and a
// request that names no group are refused before the engine is consulted.
func TestApplyMLSReconcilePlanRefusesAnIncompleteRequest(t *testing.T) {
	u := newE2EEContext()
	plan := MLSReconcilePlan{Remove: []MLSGroupMember{{UserID: "user-2", DeviceID: "device-2"}}}

	cases := map[string]func() error{
		"no conversation": func() error {
			_, err := u.ApplyMLSReconcilePlan(e2eeContext(), "", plan)
			return err
		},
		"not a group conversation": func() error {
			_, err := u.ApplyMLSReconcilePlan(e2eeContext(), "c_user-2", plan)
			return err
		},
		"incomplete plan": func() error {
			_, err := u.ApplyMLSReconcilePlan(e2eeContext(), applyConversation,
				MLSReconcilePlan{Add: []MLSGroupMember{{UserID: "user-2"}}})
			return err
		},
	}
	for name, run := range cases {
		err := run()
		if err == nil {
			t.Fatalf("%s: the request must be refused", name)
		}
		if errors.Is(err, errNoMLSEngine) {
			t.Fatalf("%s: the request gate must run before the engine gate: %v", name, err)
		}
	}
	if u.conversation.GroupSendBlocked(applyConversation) {
		t.Fatal("a refused request must not block the group")
	}
}

func TestApplyMLSReconcilePlanRequiresAnInstalledEngine(t *testing.T) {
	u := newE2EEContext()
	plan := MLSReconcilePlan{Remove: []MLSGroupMember{{UserID: "user-2", DeviceID: "device-2"}}}

	if _, err := u.ApplyMLSReconcilePlan(e2eeContext(), applyConversation, plan); !errors.Is(err, errNoMLSEngine) {
		t.Fatalf("err = %v, want errNoMLSEngine", err)
	}
	if _, err := u.ReconcileMLSGroupToServer(e2eeContext(), applyConversation); !errors.Is(err, errNoMLSEngine) {
		t.Fatalf("err = %v, want errNoMLSEngine", err)
	}
}

func TestApplyMLSReconcilePlanRefusesWithoutAnOperationID(t *testing.T) {
	u := newE2EEContext()
	plan := MLSReconcilePlan{Remove: []MLSGroupMember{{UserID: "user-2", DeviceID: "device-2"}}}

	if _, err := u.ApplyMLSReconcilePlan(context.Background(), applyConversation, plan); err == nil {
		t.Fatal("a call without an operation identifier must be refused")
	}
	if _, err := u.ReconcileMLSGroupToServer(context.Background(), applyConversation); err == nil {
		t.Fatal("a call without an operation identifier must be refused")
	}
}

func TestApplyMLSReconcilePlanRefusesWhenTheSDKIsNotInitialised(t *testing.T) {
	previous := IMUserContext
	IMUserContext = nil
	defer func() { IMUserContext = previous }()

	plan := MLSReconcilePlan{Remove: []MLSGroupMember{{UserID: "user-2", DeviceID: "device-2"}}}
	if _, err := ApplyMLSReconcilePlan("op-1", applyConversation, plan); err == nil {
		t.Fatal("a call before InitSDK must be refused")
	}
	if _, err := ReconcileMLSGroupToServer("op-1", applyConversation); err == nil {
		t.Fatal("a call before InitSDK must be refused")
	}
}

func TestApplyMLSReconcilePlanRefusesAnEmptyOperationIDAtThePackageLevel(t *testing.T) {
	previous := IMUserContext
	IMUserContext = newE2EEContext()
	defer func() { IMUserContext = previous }()

	plan := MLSReconcilePlan{Remove: []MLSGroupMember{{UserID: "user-2", DeviceID: "device-2"}}}
	if _, err := ApplyMLSReconcilePlan("", applyConversation, plan); err == nil {
		t.Fatal("a call without an operation identifier must be refused")
	}
	if _, err := ReconcileMLSGroupToServer("", applyConversation); err == nil {
		t.Fatal("a call without an operation identifier must be refused")
	}
}
