// Copyright © 2023 OpenIM SDK. All rights reserved.
// Licensed under the GNU Affero General Public License, version 3.

package open_im_sdk

import (
	"context"
	"errors"
	"fmt"

	conv "github.com/openimsdk/openim-sdk-core/v3/internal/conversation_msg"
	"github.com/openimsdk/openim-sdk-core/v3/pkg/ccontext"
	"github.com/openimsdk/openim-sdk-core/v3/pkg/deviceenroll"
	"github.com/openimsdk/openim-sdk-core/v3/pkg/identity"
	"github.com/openimsdk/openim-sdk-core/v3/pkg/sdkerrs"
	pbe2ee "github.com/openimsdk/protocol/e2ee"
)

// The changes of the members of a group that this device performed and could
// not deliver.
//
// A change of the members of a group is performed by the engine before its
// control messages reach the server, so a run that ends in between leaves a
// group this device already changed and that nobody else knows. The record of
// that change lives in the protected storage of this account and this device,
// and the conversation layer reads it through the adapter below.
//
// # Rules
//
//   - A record that does not exist is the only state that means "this device
//     holds no undelivered change".
//   - A record that cannot be read is never an empty list: the session keeps
//     no group engine and refuses to send.
//   - A control message this build does not know is never recorded.
//   - An application learns which groups it must not send to, and nothing
//     about the group secrets: the listed changes carry no control message.

// PendingMLSGroupChange names one group whose change of members this device
// performed and did not deliver yet. It carries no control message.
type PendingMLSGroupChange struct {
	ConversationID string
	GroupID        string
	Messages       int
}

// pendingGroupChangeStore adapts the protected record of the undelivered
// changes to the store the conversation layer needs.
type pendingGroupChangeStore struct {
	store    *identity.MLSPendingChangeStore
	account  string
	deviceID string
}

var _ conv.GroupChangeStore = (*pendingGroupChangeStore)(nil)

func newPendingGroupChangeStore(store *identity.MLSPendingChangeStore, account, deviceID string) *pendingGroupChangeStore {
	return &pendingGroupChangeStore{store: store, account: account, deviceID: deviceID}
}

// pendingKindOf returns the recorded name of one control message of a group.
func pendingKindOf(kind pbe2ee.MLSMessageKind) (string, error) {
	switch kind {
	case pbe2ee.MLSMessageKind_MLS_MESSAGE_KIND_COMMIT:
		return identity.MLSPendingKindCommit, nil
	case pbe2ee.MLSMessageKind_MLS_MESSAGE_KIND_WELCOME:
		return identity.MLSPendingKindWelcome, nil
	default:
		return "", fmt.Errorf("open_im_sdk: %v is not a control message of a group", kind)
	}
}

// mlsKindOf returns the kind of one recorded control message of a group.
func mlsKindOf(kind string) (pbe2ee.MLSMessageKind, error) {
	switch kind {
	case identity.MLSPendingKindCommit:
		return pbe2ee.MLSMessageKind_MLS_MESSAGE_KIND_COMMIT, nil
	case identity.MLSPendingKindWelcome:
		return pbe2ee.MLSMessageKind_MLS_MESSAGE_KIND_WELCOME, nil
	default:
		return 0, fmt.Errorf("open_im_sdk: %q is not a control message of a group", kind)
	}
}

// LoadGroupChanges returns every undelivered change of this account and this
// device.
//
// A record that does not exist is an empty list. Every other outcome that is
// not a list of changes is an error: a session that cannot tell what it
// already changed must not send into a group.
func (s *pendingGroupChangeStore) LoadGroupChanges(ctx context.Context) ([]conv.GroupChangeRecord, error) {
	if s == nil || s.store == nil {
		return nil, conv.ErrNoGroupChangeStore
	}
	changes, err := s.store.Load(ctx, s.account, s.deviceID)
	switch {
	case errors.Is(err, identity.ErrNotFound):
		return nil, nil
	case err != nil:
		return nil, fmt.Errorf("open_im_sdk: the undelivered changes were not read: %w", err)
	}
	records := make([]conv.GroupChangeRecord, 0, len(changes))
	for _, change := range changes {
		messages := make([]conv.GroupControlMessage, 0, len(change.Messages))
		for _, message := range change.Messages {
			kind, err := mlsKindOf(message.Kind)
			if err != nil {
				return nil, err
			}
			messages = append(messages, conv.GroupControlMessage{
				ClientMsgID: message.ClientMsgID,
				Kind:        kind,
				Message:     message.Message,
			})
		}
		records = append(records, conv.GroupChangeRecord{
			ConversationID: change.ConversationID,
			GroupID:        change.GroupID,
			Messages:       messages,
		})
	}
	return records, nil
}

// SaveGroupChange records one undelivered change of a conversation.
//
// Every control message is translated before anything is written: a change
// this build could not deliver later is never recorded.
func (s *pendingGroupChangeStore) SaveGroupChange(ctx context.Context, record conv.GroupChangeRecord) error {
	if s == nil || s.store == nil {
		return conv.ErrNoGroupChangeStore
	}
	messages := make([]identity.MLSPendingControlMessage, 0, len(record.Messages))
	for _, message := range record.Messages {
		kind, err := pendingKindOf(message.Kind)
		if err != nil {
			return err
		}
		messages = append(messages, identity.MLSPendingControlMessage{
			ClientMsgID: message.ClientMsgID,
			Kind:        kind,
			Message:     message.Message,
		})
	}
	if err := s.store.Save(ctx, s.account, s.deviceID, identity.MLSPendingChange{
		ConversationID: record.ConversationID,
		GroupID:        record.GroupID,
		Messages:       messages,
	}); err != nil {
		return fmt.Errorf("open_im_sdk: the change was not recorded: %w", err)
	}
	return nil
}

// ClearGroupChange removes the record of one conversation.
func (s *pendingGroupChangeStore) ClearGroupChange(ctx context.Context, conversationID string) error {
	if s == nil || s.store == nil {
		return conv.ErrNoGroupChangeStore
	}
	err := s.store.Clear(ctx, s.account, s.deviceID, conversationID)
	switch {
	case errors.Is(err, identity.ErrNotFound):
		return fmt.Errorf("%w: %s", conv.ErrNoPendingGroupChange, conversationID)
	case err != nil:
		return fmt.Errorf("open_im_sdk: the record of the change was not cleared: %w", err)
	}
	return nil
}

// installGroupChangeStore installs the store that keeps the undelivered
// changes of the members of a group and blocks every group whose change was
// not delivered yet.
//
// It runs before a group engine serves the message path: an engine that serves
// a group this device may already have changed would send messages the other
// members refuse.
func (u *UserContext) installGroupChangeStore(reqCtx context.Context, session *deviceenroll.Session) error {
	if u == nil || u.conversation == nil {
		return sdkerrs.ErrSDKNotInit.WrapMsg("installGroupChangeStore")
	}
	if session == nil {
		return errNoDeviceSession
	}
	store := session.MLSPendingChangeStore()
	if store == nil {
		return errors.New("open_im_sdk: no store keeps the undelivered changes of a group")
	}
	u.conversation.SetGroupChangeStore(newPendingGroupChangeStore(store, u.info.UserID, session.DeviceID()))
	if err := u.conversation.RestorePendingGroupChanges(reqCtx); err != nil {
		return fmt.Errorf("open_im_sdk: the undelivered changes of a group cannot be read: %w", err)
	}
	return nil
}

// RedeliverPendingMLSGroupChange delivers the recorded change of a group.
func RedeliverPendingMLSGroupChange(operationID, conversationID string) error {
	if IMUserContext == nil {
		return sdkerrs.ErrSDKNotInit.WrapMsg("RedeliverPendingMLSGroupChange")
	}
	if operationID == "" {
		return sdkerrs.ErrArgs.WrapMsg("RedeliverPendingMLSGroupChange operationID is empty")
	}
	return IMUserContext.RedeliverPendingMLSGroupChange(
		ccontext.WithOperationID(context.Background(), operationID), conversationID)
}

// RedeliverPendingMLSGroupChange delivers the recorded change of a group.
//
// It never changes the group again: the recorded control messages are the ones
// the engine already produced. A change that was not delivered in full stays
// recorded and its group stays blocked.
func (u *UserContext) RedeliverPendingMLSGroupChange(ctx context.Context, conversationID string) error {
	if conversationID == "" {
		return sdkerrs.ErrArgs.WrapMsg("RedeliverPendingMLSGroupChange needs a conversation")
	}
	reqCtx, err := u.deviceRequestContext(ctx, "RedeliverPendingMLSGroupChange")
	if err != nil {
		return err
	}
	if u.mlsEngineOrNil() == nil {
		return errNoMLSEngine
	}
	if u.conversation == nil {
		return sdkerrs.ErrSDKNotInit.WrapMsg("RedeliverPendingMLSGroupChange")
	}
	return u.conversation.RedeliverPendingGroupChange(reqCtx, conversationID)
}

// PendingMLSGroupChanges returns the groups whose change of members this
// device performed and did not deliver yet.
func PendingMLSGroupChanges(operationID string) ([]PendingMLSGroupChange, error) {
	if IMUserContext == nil {
		return nil, sdkerrs.ErrSDKNotInit.WrapMsg("PendingMLSGroupChanges")
	}
	if operationID == "" {
		return nil, sdkerrs.ErrArgs.WrapMsg("PendingMLSGroupChanges operationID is empty")
	}
	return IMUserContext.PendingMLSGroupChanges(
		ccontext.WithOperationID(context.Background(), operationID))
}

// PendingMLSGroupChanges returns the groups whose change of members this
// device performed and did not deliver yet.
//
// A record that cannot be read is an error and never an empty list.
func (u *UserContext) PendingMLSGroupChanges(ctx context.Context) ([]PendingMLSGroupChange, error) {
	reqCtx, err := u.deviceRequestContext(ctx, "PendingMLSGroupChanges")
	if err != nil {
		return nil, err
	}
	if u.conversation == nil {
		return nil, sdkerrs.ErrSDKNotInit.WrapMsg("PendingMLSGroupChanges")
	}
	records, err := u.conversation.PendingGroupChanges(reqCtx)
	if err != nil {
		return nil, err
	}
	changes := make([]PendingMLSGroupChange, 0, len(records))
	for _, record := range records {
		changes = append(changes, PendingMLSGroupChange{
			ConversationID: record.ConversationID,
			GroupID:        record.GroupID,
			Messages:       len(record.Messages),
		})
	}
	return changes, nil
}