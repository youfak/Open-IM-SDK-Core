// Copyright © 2023 OpenIM SDK. All rights reserved.
//
// Licensed under the GNU Affero General Public License, version 3.

package conversation_msg

import (
	"context"
	"errors"
	"fmt"

	"github.com/openimsdk/openim-sdk-core/v3/pkg/e2eebody"
)

// The secrets of an encrypted attachment.
//
// A message that carries an attachment carries the only material this device
// can open that attachment with inside its encrypted body: the key, the real
// file name, the original MIME type and the plaintext checksum. None of it
// reaches the wire message, so it has to be written to the protected storage
// of this device before the message is delivered, and before the sender lets
// the message leave.
//
// # Rules
//
//   - A message that carries attachment secrets and no store keeps them is
//     refused, in both directions: a sender must not lose the key of an
//     attachment it announces, and a receiver must not deliver a message whose
//     attachment it can never open again.
//   - A secret that cannot be kept is never delivered in part: either every
//     secret of the message is kept, or the message is refused.
//   - A message without attachments needs no store.

// ErrNoAttachmentSecretStore means no store keeps the attachment secrets of
// this session.
var ErrNoAttachmentSecretStore = errors.New("conversation_msg: no store keeps the attachment secrets of this session")

// AttachmentSecretStore is where the secret of one attachment survives a
// logout, a new login, an application restart and an application upgrade.
type AttachmentSecretStore interface {
	// SaveAttachmentSecret records the secret of one attachment of one
	// message. An error means the secret was not kept.
	SaveAttachmentSecret(ctx context.Context, conversationID, clientMsgID string, a e2eebody.Attachment) error
	// IndexMessageAttachmentSecrets records the object references of the
	// secrets of one message. It runs before the secrets are written, so a
	// secret is never left behind a record that does not name it.
	IndexMessageAttachmentSecrets(ctx context.Context, conversationID, clientMsgID string, objectIDs []string) error
	// DeleteMessageAttachmentSecrets removes every secret of one message. A
	// message that holds no secret needs no removal and is not an error.
	DeleteMessageAttachmentSecrets(ctx context.Context, conversationID, clientMsgID string) error
}

// SetAttachmentSecretStore installs the store that keeps the attachment
// secrets.
func (c *Conversation) SetAttachmentSecretStore(store AttachmentSecretStore) {
	c.attachmentSecretMu.Lock()
	c.attachmentSecretStore = store
	c.attachmentSecretMu.Unlock()
}

// attachmentSecrets returns the installed store, or nil when none is
// installed.
func (c *Conversation) attachmentSecrets() AttachmentSecretStore {
	c.attachmentSecretMu.RLock()
	defer c.attachmentSecretMu.RUnlock()
	return c.attachmentSecretStore
}

// persistAttachmentSecrets keeps every secret of one message.
//
// It returns nil only when every secret was kept. A message without
// attachments needs no store.
func (c *Conversation) persistAttachmentSecrets(ctx context.Context, conversationID, clientMsgID string, attachments []e2eebody.Attachment) error {
	if len(attachments) == 0 {
		return nil
	}
	store := c.attachmentSecrets()
	if store == nil {
		return ErrNoAttachmentSecretStore
	}
	objectIDs := make([]string, 0, len(attachments))
	for _, a := range attachments {
		objectIDs = append(objectIDs, a.ObjectID)
	}
	// The objects are recorded before the secrets are written: a secret must
	// never be left behind a record that does not name it, or the deletion of
	// the message could not remove it.
	if err := store.IndexMessageAttachmentSecrets(ctx, conversationID, clientMsgID, objectIDs); err != nil {
		return fmt.Errorf("%w: the objects of the attachment secrets were not recorded: %w", ErrE2EERejected, err)
	}
	for _, a := range attachments {
		if err := store.SaveAttachmentSecret(ctx, conversationID, clientMsgID, a); err != nil {
			// The error of a store never carries a secret, and this one adds
			// none either.
			return fmt.Errorf("%w: an attachment secret was not kept: %w", ErrE2EERejected, err)
		}
	}
	return nil
}

// removeAttachmentSecrets removes every attachment secret of one message.
//
// A session that keeps no secret needs no removal. A removal that did not
// happen is an error: a message must not be deleted while the material that
// opens its attachments stays behind.
func (c *Conversation) removeAttachmentSecrets(ctx context.Context, conversationID, clientMsgID string) error {
	store := c.attachmentSecrets()
	if store == nil {
		return nil
	}
	if err := store.DeleteMessageAttachmentSecrets(ctx, conversationID, clientMsgID); err != nil {
		return fmt.Errorf("conversation_msg: the attachment secrets of a message were not removed: %w", err)
	}
	return nil
}

// removeConversationAttachmentSecrets removes the attachment secrets of every
// message of one conversation.
//
// A session that keeps no secret needs no removal and does not read the
// messages of the conversation. A message whose secrets cannot be removed
// stops the clearing of the conversation: its messages stay, so the removal
// can be repeated.
func (c *Conversation) removeConversationAttachmentSecrets(ctx context.Context, conversationID string) error {
	if c.attachmentSecrets() == nil {
		return nil
	}
	clientMsgIDs, err := c.db.GetConversationAllMessageClientMsgIDs(ctx, conversationID)
	if err != nil {
		return err
	}
	for _, clientMsgID := range clientMsgIDs {
		if err := c.removeAttachmentSecrets(ctx, conversationID, clientMsgID); err != nil {
			return err
		}
	}
	return nil
}
