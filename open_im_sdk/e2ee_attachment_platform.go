// Copyright © 2023 OpenIM SDK. All rights reserved.
//
// Licensed under the GNU Affero General Public License, version 3.

package open_im_sdk

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"mime"
	"os"
	"path/filepath"

	"github.com/openimsdk/openim-sdk-core/v3/open_im_sdk_callback"
	"github.com/openimsdk/openim-sdk-core/v3/pkg/ccontext"
	"github.com/openimsdk/openim-sdk-core/v3/pkg/sdkerrs"
	pbattachment "github.com/openimsdk/protocol/attachment"
)

// Encrypted attachments through a platform binding.
//
// A binding cannot carry an io.Reader or an io.Writer: gomobile, a C ABI and
// the WebAssembly bridge all speak in strings and numbers. The entry points
// here are the ones a platform calls. They differ from the Go entry points in
// three ways only:
//
//   - a plaintext is named by a path this process can read, never by a reader;
//   - a list travels as JSON, never as a Go slice;
//   - a download publishes its destination only after the whole object was
//     opened and verified, so a platform never has to discard a partial file.
//
// # Rules
//
//   - A request is refused before anything is uploaded when this build cannot
//     read it: an attachment is never uploaded for a message that cannot be
//     sent.
//   - A destination that already exists is never overwritten. The caller
//     names a path it owns.
//   - A failed download leaves nothing behind: the plaintext is written next
//     to the destination and published only when it is complete.

// MaxE2EEAttachmentsPerMessage is the number of objects one message carries.
// It mirrors the number the server binds to one message, so a request that
// the server would refuse is refused before anything is uploaded.
const MaxE2EEAttachmentsPerMessage = 32

// E2EEAttachmentFile names one plaintext file that is sent as an encrypted
// attachment.
//
// FileName and MIMEType stay inside the encrypted body. When they are empty
// they are derived from the path.
type E2EEAttachmentFile struct {
	Path      string `json:"path"`
	FileName  string `json:"fileName"`
	MIMEType  string `json:"mimeType"`
	ChunkSize uint32 `json:"chunkSize"`
}

// E2EEAttachmentCapability is what this build can do with an encrypted
// attachment. A platform reads it to decide what it may offer.
type E2EEAttachmentCapability struct {
	// Supported is true when this build carries the upload and the download
	// path at all.
	Supported bool `json:"supported"`
	// EngineInstalled is true when this installation can encrypt the message
	// that carries the key of an attachment.
	EngineInstalled bool `json:"engineInstalled"`
	// MaxAttachmentsPerMessage is the number of objects one message carries.
	MaxAttachmentsPerMessage int `json:"maxAttachmentsPerMessage"`
	// ContainerVersion is the version of the container this build seals.
	ContainerVersion uint32 `json:"containerVersion"`
}

// GetE2EEAttachmentCapability reports what this build can do with an
// encrypted attachment, as JSON.
//
// It answers without an installation: a platform may ask before it logs in.
func GetE2EEAttachmentCapability() string {
	capability := E2EEAttachmentCapability{
		Supported:                true,
		MaxAttachmentsPerMessage: MaxE2EEAttachmentsPerMessage,
		ContainerVersion: uint32(
			pbattachment.AttachmentContainerVersion_ATTACHMENT_CONTAINER_VERSION_E2AT_V1),
	}
	if IMUserContext != nil {
		capability.EngineInstalled = IMUserContext.signalEngineOrNil() != nil ||
			IMUserContext.mlsEngineOrNil() != nil
	}
	raw, err := json.Marshal(capability)
	if err != nil {
		// The shape above cannot fail to marshal. A build that cannot state
		// what it supports states that it supports nothing.
		return `{"supported":false}`
	}
	return string(raw)
}

// SendE2EEAttachmentFromFiles seals and uploads every named file and then
// sends one message that carries them.
//
// The upload is synchronous: when this call returns an error, nothing was
// sent. The message itself travels through the ordinary send path, so cb
// reports its progress and its outcome exactly as it does for any other
// message.
//
// It returns the client message id of the message that was handed to the send
// path.
func SendE2EEAttachmentFromFiles(
	cb open_im_sdk_callback.SendMsgCallBack,
	operationID, peerUserID, groupID, text, filesJSON string,
) (string, error) {
	if operationID == "" {
		return "", sdkerrs.ErrArgs.WrapMsg("SendE2EEAttachmentFromFiles operationID is empty")
	}
	if peerUserID == "" && groupID == "" {
		return "", sdkerrs.ErrArgs.WrapMsg("SendE2EEAttachmentFromFiles needs a peer or a group")
	}
	files, err := parseE2EEAttachmentFiles(filesJSON)
	if err != nil {
		return "", err
	}
	// A request this build cannot honour is refused before the installation
	// is touched: nothing is uploaded for a message that cannot be sent.
	sources, closers, err := openE2EEAttachmentFiles(files)
	defer func() {
		for _, closer := range closers {
			_ = closer.Close()
		}
	}()
	if err != nil {
		return "", err
	}
	if IMUserContext == nil {
		return "", sdkerrs.ErrSDKNotInit.WrapMsg("SendE2EEAttachmentFromFiles")
	}
	return IMUserContext.sendE2EEAttachment(
		ccontext.WithOperationID(context.Background(), operationID),
		cb, operationID, peerUserID, groupID, text, sources)
}

// parseE2EEAttachmentFiles reads the description of the files of one message.
func parseE2EEAttachmentFiles(filesJSON string) ([]E2EEAttachmentFile, error) {
	if filesJSON == "" {
		return nil, sdkerrs.ErrArgs.WrapMsg("SendE2EEAttachmentFromFiles needs at least one file")
	}
	dec := json.NewDecoder(bytes.NewReader([]byte(filesJSON)))
	dec.DisallowUnknownFields()
	var files []E2EEAttachmentFile
	if err := dec.Decode(&files); err != nil {
		return nil, sdkerrs.ErrArgs.WrapMsg("SendE2EEAttachmentFromFiles: the file list is not readable")
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, sdkerrs.ErrArgs.WrapMsg("SendE2EEAttachmentFromFiles: the file list carries trailing bytes")
	}
	if len(files) == 0 {
		return nil, sdkerrs.ErrArgs.WrapMsg("SendE2EEAttachmentFromFiles needs at least one file")
	}
	if len(files) > MaxE2EEAttachmentsPerMessage {
		return nil, sdkerrs.ErrArgs.WrapMsg("SendE2EEAttachmentFromFiles: one message carries at most 32 files")
	}
	for _, file := range files {
		if file.Path == "" {
			return nil, sdkerrs.ErrArgs.WrapMsg("SendE2EEAttachmentFromFiles: a file carries no path")
		}
	}
	return files, nil
}

// openE2EEAttachmentFiles opens every named file.
//
// It returns the closers of the files it opened even when it fails, so the
// caller releases what was opened before the failure.
func openE2EEAttachmentFiles(files []E2EEAttachmentFile) ([]E2EEAttachmentSource, []io.Closer, error) {
	sources := make([]E2EEAttachmentSource, 0, len(files))
	closers := make([]io.Closer, 0, len(files))
	for _, file := range files {
		info, err := os.Stat(file.Path)
		if err != nil {
			return nil, closers, fmt.Errorf("open_im_sdk: an attachment file cannot be read: %w", err)
		}
		if !info.Mode().IsRegular() {
			return nil, closers, errors.New("open_im_sdk: an attachment is not a regular file")
		}
		handle, err := os.Open(file.Path)
		if err != nil {
			return nil, closers, fmt.Errorf("open_im_sdk: an attachment file cannot be opened: %w", err)
		}
		closers = append(closers, handle)

		name := file.FileName
		if name == "" {
			name = filepath.Base(file.Path)
		}
		mimeType := file.MIMEType
		if mimeType == "" {
			mimeType = mime.TypeByExtension(filepath.Ext(file.Path))
		}
		sources = append(sources, E2EEAttachmentSource{
			FileName:        name,
			MIMEType:        mimeType,
			Plaintext:       handle,
			PlaintextLength: info.Size(),
			ChunkSize:       file.ChunkSize,
		})
	}
	return sources, closers, nil
}

// ListE2EEAttachmentsJSON returns every encrypted attachment of one message
// this device holds the secret of, as a JSON list.
//
// A message without an attachment, and a message this device never received,
// both yield an empty list.
func ListE2EEAttachmentsJSON(operationID, conversationID, clientMsgID string) (string, error) {
	attachments, err := ListE2EEAttachments(operationID, conversationID, clientMsgID)
	if err != nil {
		return "", err
	}
	return encodeE2EEAttachments(attachments)
}

// encodeE2EEAttachments carries a list of attachments as JSON.
//
// A message without an attachment yields an empty list and never a null: a
// platform reads one shape.
func encodeE2EEAttachments(attachments []E2EEAttachment) (string, error) {
	if attachments == nil {
		attachments = []E2EEAttachment{}
	}
	raw, err := json.Marshal(attachments)
	if err != nil {
		return "", fmt.Errorf("open_im_sdk: the attachments of the message are not readable: %w", err)
	}
	return string(raw), nil
}

// DownloadE2EEAttachmentToFile downloads one encrypted attachment of one
// message and publishes the plaintext under destinationPath.
//
// The destination appears only when the whole object was opened and its
// plaintext matches the checksum the sender sealed. A destination that already
// exists is never overwritten.
//
// It returns the length of the plaintext.
func DownloadE2EEAttachmentToFile(operationID, conversationID, clientMsgID, objectID, destinationPath string) (uint64, error) {
	if operationID == "" {
		return 0, sdkerrs.ErrArgs.WrapMsg("DownloadE2EEAttachmentToFile operationID is empty")
	}
	if destinationPath == "" {
		return 0, sdkerrs.ErrArgs.WrapMsg("DownloadE2EEAttachmentToFile needs a destination")
	}
	if err := checkE2EEAttachmentDestination(destinationPath); err != nil {
		return 0, err
	}
	if IMUserContext == nil {
		return 0, sdkerrs.ErrSDKNotInit.WrapMsg("DownloadE2EEAttachmentToFile")
	}
	return publishAtomically(destinationPath, func(dst io.Writer) (uint64, error) {
		return DownloadE2EEAttachment(operationID, conversationID, clientMsgID, objectID, dst)
	})
}

// checkE2EEAttachmentDestination refuses a destination this build must not
// publish.
func checkE2EEAttachmentDestination(destinationPath string) error {
	if _, err := os.Lstat(destinationPath); err == nil {
		return sdkerrs.ErrArgs.WrapMsg("DownloadE2EEAttachmentToFile: the destination exists")
	} else if !errors.Is(err, fs.ErrNotExist) {
		return sdkerrs.ErrArgs.WrapMsg("DownloadE2EEAttachmentToFile: the destination cannot be inspected")
	}
	info, err := os.Stat(filepath.Dir(destinationPath))
	if err != nil || !info.IsDir() {
		return sdkerrs.ErrArgs.WrapMsg("DownloadE2EEAttachmentToFile: the directory of the destination does not exist")
	}
	return nil
}

// publishAtomically runs a download into a file next to destinationPath and
// publishes it under that name only when the download completed.
//
// A download that fails leaves nothing behind: no destination and no
// temporary file.
func publishAtomically(destinationPath string, download func(io.Writer) (uint64, error)) (uint64, error) {
	if err := checkE2EEAttachmentDestination(destinationPath); err != nil {
		return 0, err
	}
	temporary, err := os.CreateTemp(filepath.Dir(destinationPath), ".e2ee-attachment-*")
	if err != nil {
		return 0, fmt.Errorf("open_im_sdk: the temporary destination is unavailable: %w", err)
	}
	temporaryName := temporary.Name()
	published := false
	defer func() {
		if published {
			return
		}
		_ = temporary.Close()
		_ = os.Remove(temporaryName)
	}()

	length, err := download(temporary)
	if err != nil {
		return 0, err
	}
	if err := temporary.Sync(); err != nil {
		return 0, fmt.Errorf("open_im_sdk: the downloaded plaintext was not written: %w", err)
	}
	if err := temporary.Close(); err != nil {
		return 0, fmt.Errorf("open_im_sdk: the downloaded plaintext was not closed: %w", err)
	}
	if err := os.Rename(temporaryName, destinationPath); err != nil {
		return 0, fmt.Errorf("open_im_sdk: the downloaded plaintext was not published: %w", err)
	}
	published = true
	return length, nil
}
