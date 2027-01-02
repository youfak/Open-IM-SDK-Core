// Copyright © 2023 OpenIM SDK. All rights reserved.
//
// Licensed under the GNU Affero General Public License, version 3.

package open_im_sdk

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/openimsdk/openim-sdk-core/v3/open_im_sdk_callback"
	"github.com/openimsdk/openim-sdk-core/v3/pkg/ccontext"
	"github.com/openimsdk/openim-sdk-core/v3/pkg/constant"
	"github.com/openimsdk/openim-sdk-core/v3/pkg/e2eeattachment"
	"github.com/openimsdk/openim-sdk-core/v3/pkg/e2eebody"
	"github.com/openimsdk/openim-sdk-core/v3/pkg/identity"
	"github.com/openimsdk/openim-sdk-core/v3/pkg/sdkerrs"
	pbattachment "github.com/openimsdk/protocol/attachment"
)

// Encrypted attachments of the message path.
//
// An attachment never travels in the clear. The plaintext is sealed into a
// container under a fresh random key, the container is uploaded as an opaque
// object, and the key travels only inside the encrypted body of the message
// that carries the attachment. The server binds the object to that message
// and grants a download credential only to a participant that still holds a
// reference.
//
// # Rules
//
//   - Nothing here works without an installed engine: an attachment is never
//     uploaded and never sent in the clear.
//   - The upload path and the download path are switched on explicitly, as
//     docs/protocol/attachment-aad-v1.md is a draft pending maintainer review.
//   - A download writes into a destination the caller chose and that it must
//     discard when the call fails: no partial object is ever published.

var errNoAttachmentEngine = errors.New("open_im_sdk: no end-to-end encryption engine is installed")

// E2EEAttachmentSource is one plaintext that is sent as an encrypted
// attachment.
type E2EEAttachmentSource struct {
	// FileName and MIMEType stay inside the encrypted body. They never reach
	// the wire message, the object storage or a URL.
	FileName string
	MIMEType string
	// Plaintext is read exactly PlaintextLength times.
	Plaintext       io.Reader
	PlaintextLength int64
	// ChunkSize is the plaintext bytes per non-final container chunk. Zero
	// means the default of the crypto core.
	ChunkSize uint32
}

// E2EEAttachment is one encrypted attachment of a message this device holds
// the secret of.
//
// It carries no key: the key stays in the protected storage of this device.
type E2EEAttachment struct {
	ObjectID         string `json:"objectID"`
	FileName         string `json:"fileName"`
	MIMEType         string `json:"mimeType"`
	Index            uint64 `json:"index"`
	ContainerVersion uint32 `json:"containerVersion"`
	ChunkSize        uint32 `json:"chunkSize"`
	CiphertextLength uint64 `json:"ciphertextLength"`
	PlaintextLength  uint64 `json:"plaintextLength"`
}

// SendE2EEAttachment seals and uploads every source and then sends one
// message that carries them.
//
// The upload is synchronous: when this call returns an error, nothing was
// sent. The message itself travels through the ordinary send path, so cb
// reports its progress and its outcome exactly as it does for any other
// message.
//
// It returns the client message id of the message that was handed to the send
// path.
func SendE2EEAttachment(
	cb open_im_sdk_callback.SendMsgCallBack,
	operationID, peerUserID, groupID, text string,
	sources []E2EEAttachmentSource,
) (string, error) {
	if IMUserContext == nil {
		return "", sdkerrs.ErrSDKNotInit.WrapMsg("SendE2EEAttachment")
	}
	if operationID == "" {
		return "", sdkerrs.ErrArgs.WrapMsg("SendE2EEAttachment operationID is empty")
	}
	if len(sources) == 0 {
		return "", sdkerrs.ErrArgs.WrapMsg("SendE2EEAttachment needs at least one attachment")
	}
	if peerUserID == "" && groupID == "" {
		return "", sdkerrs.ErrArgs.WrapMsg("SendE2EEAttachment needs a peer or a group")
	}
	return IMUserContext.sendE2EEAttachment(
		ccontext.WithOperationID(context.Background(), operationID),
		cb, operationID, peerUserID, groupID, text, sources)
}

func (u *UserContext) sendE2EEAttachment(
	ctx context.Context,
	cb open_im_sdk_callback.SendMsgCallBack,
	operationID, peerUserID, groupID, text string,
	sources []E2EEAttachmentSource,
) (string, error) {
	if err := CheckResourceLoad(u, "SendE2EEAttachment"); err != nil {
		return "", err
	}
	reqCtx, err := u.deviceRequestContext(ctx, "SendE2EEAttachment")
	if err != nil {
		return "", err
	}
	session, err := u.deviceSessionOrError()
	if err != nil {
		return "", err
	}
	// An attachment is never uploaded for a client that cannot encrypt the
	// message that carries its key.
	if u.signalEngineOrNil() == nil && u.mlsEngineOrNil() == nil {
		return "", errNoAttachmentEngine
	}

	sessionType := constant.SingleChatType
	sourceID := peerUserID
	if groupID != "" {
		sessionType = constant.ReadGroupChatType
		sourceID = groupID
	}
	conversationID := u.conversation.GetConversationIDBySessionType(reqCtx, sourceID, sessionType)
	if conversationID == "" {
		return "", sdkerrs.ErrArgs.WrapMsg("SendE2EEAttachment could not name the conversation")
	}

	uploader, err := u.attachmentUploader()
	if err != nil {
		return "", err
	}

	attachments := make([]e2eebody.Attachment, 0, len(sources))
	for i, source := range sources {
		result, err := uploader.Upload(reqCtx, e2eeattachment.Request{
			Source:          source.Plaintext,
			PlaintextLength: source.PlaintextLength,

			ConversationID:  conversationID,
			SenderUserID:    u.info.UserID,
			SenderDeviceID:  session.DeviceID(),
			AttachmentIndex: uint64(i),

			ChunkSize: source.ChunkSize,

			StoragePolicy:              pbattachment.AttachmentStoragePolicy_ATTACHMENT_STORAGE_POLICY_DEFAULT,
			RequestedStorageTTLSeconds: 0,
		})
		if err != nil {
			return "", fmt.Errorf("open_im_sdk: an encrypted attachment was not uploaded: %w", err)
		}
		attachments = append(attachments, e2eebody.Attachment{
			ObjectID:         result.ObjectID,
			Role:             uint32(pbattachment.AttachmentRole_ATTACHMENT_ROLE_ORIGINAL),
			ContainerVersion: result.ContainerVersion,
			ChunkSize:        result.ChunkSize,
			CiphertextLength: result.CiphertextLength,
			Key:              result.Key,
			FileName:         source.FileName,
			MIMEType:         source.MIMEType,
			PlaintextSHA256:  result.PlaintextSHA256,
			PlaintextLength:  result.PlaintextLength,
		})
	}

	message, err := u.conversation.CreateTextMessage(reqCtx, text)
	if err != nil {
		return "", fmt.Errorf("open_im_sdk: the message that carries the attachments was not created: %w", err)
	}
	if message == nil || message.ClientMsgID == "" {
		return "", errors.New("open_im_sdk: the created message carries no client message id")
	}
	// The descriptions are registered before the message is handed to the send
	// path: sealOutbound moves them into the encrypted body and writes the
	// server-visible reference of each of them.
	if err := u.conversation.SetOutboundAttachmentSecrets(message.ClientMsgID, attachments); err != nil {
		return "", fmt.Errorf("open_im_sdk: the attachment secrets were not registered: %w", err)
	}

	raw, err := json.Marshal(message)
	if err != nil {
		return "", fmt.Errorf("open_im_sdk: the created message is not readable: %w", err)
	}
	messageCall(cb, operationID, u.conversation.SendMessage, string(raw), peerUserID, groupID, "{}", false)
	return message.ClientMsgID, nil
}

// attachmentUploader builds the uploader of this installation.
//
// The scratch storage holds the sealed container of an upload that is still in
// flight. It holds ciphertext only and lives inside the data directory of this
// installation.
func (u *UserContext) attachmentUploader() (*e2eeattachment.Uploader, error) {
	dir, err := u.attachmentScratchDir()
	if err != nil {
		return nil, err
	}
	scratch, err := e2eeattachment.NewFileScratch(dir)
	if err != nil {
		return nil, fmt.Errorf("open_im_sdk: the attachment scratch storage is unavailable: %w", err)
	}
	uploader, err := e2eeattachment.NewUploader(e2eeattachment.Options{
		EnableUpload: true,
		Transport:    e2eeattachment.HTTPTransport{},
		Transfer:     e2eeattachment.HTTPPartTransfer{},
		Scratch:      scratch,
	})
	if err != nil {
		return nil, fmt.Errorf("open_im_sdk: the attachment upload path is unavailable: %w", err)
	}
	return uploader, nil
}

// attachmentScratchDir returns the directory that holds the sealed containers
// of the uploads in flight.
func (u *UserContext) attachmentScratchDir() (string, error) {
	if u == nil || u.info == nil || u.info.IMConfig == nil || u.info.IMConfig.DataDir == "" {
		return "", sdkerrs.ErrSDKNotInit.WrapMsg("attachmentScratchDir")
	}
	dir := filepath.Join(u.info.IMConfig.DataDir, "e2ee-attachment")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", fmt.Errorf("open_im_sdk: the attachment scratch directory is unavailable: %w", err)
	}
	return dir, nil
}

// ListE2EEAttachments returns every encrypted attachment of one message this
// device holds the secret of.
//
// A message without an attachment, and a message this device never received,
// both yield an empty list.
func ListE2EEAttachments(operationID, conversationID, clientMsgID string) ([]E2EEAttachment, error) {
	if IMUserContext == nil {
		return nil, sdkerrs.ErrSDKNotInit.WrapMsg("ListE2EEAttachments")
	}
	if operationID == "" {
		return nil, sdkerrs.ErrArgs.WrapMsg("ListE2EEAttachments operationID is empty")
	}
	ctx := ccontext.WithOperationID(context.Background(), operationID)
	reqCtx, err := IMUserContext.deviceRequestContext(ctx, "ListE2EEAttachments")
	if err != nil {
		return nil, err
	}
	session, err := IMUserContext.deviceSessionOrError()
	if err != nil {
		return nil, err
	}
	store := session.AttachmentSecretStore()
	if store == nil {
		return nil, errors.New("open_im_sdk: no store keeps the attachment secrets")
	}

	_, objects, err := store.MessageObjects(reqCtx, conversationID, clientMsgID)
	if err != nil {
		if isAttachmentAbsent(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("open_im_sdk: the attachments of the message were not read: %w", err)
	}

	out := make([]E2EEAttachment, 0, len(objects))
	for _, object := range objects {
		secret, err := store.Load(reqCtx, conversationID, clientMsgID, object.ObjectID)
		if err != nil {
			if isAttachmentAbsent(err) {
				continue
			}
			return nil, fmt.Errorf("open_im_sdk: an attachment secret was not read: %w", err)
		}
		out = append(out, E2EEAttachment{
			ObjectID:         secret.ObjectID,
			FileName:         secret.FileName,
			MIMEType:         secret.MIMEType,
			Index:            object.Index,
			ContainerVersion: secret.ContainerVersion,
			ChunkSize:        secret.ChunkSize,
			CiphertextLength: secret.CiphertextLength,
			PlaintextLength:  secret.PlaintextLength,
		})
	}
	return out, nil
}

// DownloadE2EEAttachment downloads one encrypted attachment of one message and
// opens it into dst.
//
// dst is a TEMPORARY destination. When this call returns an error it may hold
// plaintext that was already decrypted, and the caller must discard what was
// written: no partial object is ever published.
//
// It returns the length of the plaintext.
func DownloadE2EEAttachment(operationID, conversationID, clientMsgID, objectID string, dst io.Writer) (uint64, error) {
	if IMUserContext == nil {
		return 0, sdkerrs.ErrSDKNotInit.WrapMsg("DownloadE2EEAttachment")
	}
	if operationID == "" {
		return 0, sdkerrs.ErrArgs.WrapMsg("DownloadE2EEAttachment operationID is empty")
	}
	if dst == nil {
		return 0, sdkerrs.ErrArgs.WrapMsg("DownloadE2EEAttachment needs a destination")
	}
	ctx := ccontext.WithOperationID(context.Background(), operationID)
	reqCtx, err := IMUserContext.deviceRequestContext(ctx, "DownloadE2EEAttachment")
	if err != nil {
		return 0, err
	}
	session, err := IMUserContext.deviceSessionOrError()
	if err != nil {
		return 0, err
	}
	store := session.AttachmentSecretStore()
	if store == nil {
		return 0, errors.New("open_im_sdk: no store keeps the attachment secrets")
	}

	binding, objects, err := store.MessageObjects(reqCtx, conversationID, clientMsgID)
	if err != nil {
		return 0, fmt.Errorf("open_im_sdk: the attachments of the message were not read: %w", err)
	}
	index, found := uint64(0), false
	for _, object := range objects {
		if object.ObjectID == objectID {
			index, found = object.Index, true
			break
		}
	}
	if !found {
		return 0, errors.New("open_im_sdk: this device holds no such attachment of that message")
	}
	secret, err := store.Load(reqCtx, conversationID, clientMsgID, objectID)
	if err != nil {
		return 0, fmt.Errorf("open_im_sdk: the secret of the attachment was not read: %w", err)
	}

	downloader, err := e2eeattachment.NewDownloader(e2eeattachment.DownloadOptions{
		EnableDownload: true,
		Transport:      e2eeattachment.HTTPTransport{},
		Source:         e2eeattachment.HTTPObjectSource{},
	})
	if err != nil {
		return 0, fmt.Errorf("open_im_sdk: the attachment download path is unavailable: %w", err)
	}

	result, err := downloader.Download(reqCtx, e2eeattachment.DownloadRequest{
		ObjectID:         secret.ObjectID,
		Key:              secret.Key,
		ContainerVersion: secret.ContainerVersion,
		ChunkSize:        secret.ChunkSize,
		CiphertextLength: secret.CiphertextLength,

		ConversationID:  conversationID,
		SenderUserID:    binding.SenderUserID,
		SenderDeviceID:  binding.SenderDeviceID,
		AttachmentIndex: index,

		PlaintextSHA256: secret.PlaintextSHA256,
		PlaintextLength: secret.PlaintextLength,

		Destination: dst,
	})
	if err != nil {
		return 0, fmt.Errorf("open_im_sdk: the encrypted attachment was not downloaded: %w", err)
	}
	return result.PlaintextLength, nil
}

// isAttachmentAbsent reports whether an error means "this device holds
// nothing for that message or that object".
func isAttachmentAbsent(err error) bool {
	return errors.Is(err, identity.ErrNotFound)
}
