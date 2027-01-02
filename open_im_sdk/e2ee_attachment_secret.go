// Copyright © 2023 OpenIM SDK. All rights reserved.
//
// Licensed under the GNU Affero General Public License, version 3.

package open_im_sdk

import (
	"context"
	"errors"
	"fmt"

	conv "github.com/openimsdk/openim-sdk-core/v3/internal/conversation_msg"
	"github.com/openimsdk/openim-sdk-core/v3/pkg/attachmentsecret"
	"github.com/openimsdk/openim-sdk-core/v3/pkg/deviceenroll"
	"github.com/openimsdk/openim-sdk-core/v3/pkg/e2eebody"
	"github.com/openimsdk/openim-sdk-core/v3/pkg/sdkerrs"
)

// The secrets of the encrypted attachments of this device.
//
// A message that carries an attachment carries the only material this device
// can open that attachment with inside its encrypted body, so the secret lives
// in the protected storage of this account and this device, and the
// conversation layer keeps it through the adapter below.
//
// # Rules
//
//   - A secret that cannot be kept is an error: the conversation layer refuses
//     the message that carries it, in both directions.
//   - A session without a device identity installs no store, and a message
//     that carries attachment secrets is refused.

// attachmentSecretStore adapts the protected record of the attachment secrets
// to the store the conversation layer needs.
type attachmentSecretStore struct {
	store *attachmentsecret.Store
}

var _ conv.AttachmentSecretStore = (*attachmentSecretStore)(nil)

func newAttachmentSecretStore(store *attachmentsecret.Store) *attachmentSecretStore {
	return &attachmentSecretStore{store: store}
}

// SaveAttachmentSecret records the secret of one attachment of one message.
func (s *attachmentSecretStore) SaveAttachmentSecret(ctx context.Context, conversationID, clientMsgID string, a e2eebody.Attachment) error {
	if s == nil || s.store == nil {
		return conv.ErrNoAttachmentSecretStore
	}
	if err := s.store.Save(ctx, conversationID, clientMsgID, a); err != nil {
		return fmt.Errorf("open_im_sdk: an attachment secret was not kept: %w", err)
	}
	return nil
}

// IndexMessageAttachmentSecrets records the object references of the secrets
// of one message, the position each of them holds in it, and the sender device
// the message was sealed by.
func (s *attachmentSecretStore) IndexMessageAttachmentSecrets(ctx context.Context, conversationID, clientMsgID string,
	binding conv.AttachmentBinding, objects []conv.AttachmentObjectRef) error {
	if s == nil || s.store == nil {
		return conv.ErrNoAttachmentSecretStore
	}
	refs := make([]attachmentsecret.ObjectRef, 0, len(objects))
	for _, object := range objects {
		refs = append(refs, attachmentsecret.ObjectRef{ObjectID: object.ObjectID, Index: object.Index})
	}
	err := s.store.IndexMessage(ctx, conversationID, clientMsgID,
		attachmentsecret.Binding{SenderUserID: binding.SenderUserID, SenderDeviceID: binding.SenderDeviceID}, refs)
	if err != nil {
		return fmt.Errorf("open_im_sdk: the objects of the attachment secrets were not recorded: %w", err)
	}
	return nil
}

// DeleteMessageAttachmentSecrets removes every secret of one message.
func (s *attachmentSecretStore) DeleteMessageAttachmentSecrets(ctx context.Context, conversationID, clientMsgID string) error {
	if s == nil || s.store == nil {
		return conv.ErrNoAttachmentSecretStore
	}
	if err := s.store.DeleteMessage(ctx, conversationID, clientMsgID); err != nil {
		return fmt.Errorf("open_im_sdk: the attachment secrets of a message were not removed: %w", err)
	}
	return nil
}

// installAttachmentSecretStore installs the store that keeps the attachment
// secrets of this device.
//
// It runs before an engine serves the message path: a session that cannot keep
// the secrets of the attachments it announces must refuse those messages
// instead of losing the only material that opens them.
func (u *UserContext) installAttachmentSecretStore(session *deviceenroll.Session) error {
	if u == nil || u.conversation == nil {
		return sdkerrs.ErrSDKNotInit.WrapMsg("installAttachmentSecretStore")
	}
	if session == nil {
		return errNoDeviceSession
	}
	store := session.AttachmentSecretStore()
	if store == nil {
		return errors.New("open_im_sdk: no store keeps the attachment secrets")
	}
	u.conversation.SetAttachmentSecretStore(newAttachmentSecretStore(store))
	return nil
}
