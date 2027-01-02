// Copyright © 2023 OpenIM SDK. All rights reserved.
//
// Licensed under the GNU Affero General Public License, version 3.

package conversation_msg

import (
	"fmt"
	"math"

	"github.com/openimsdk/openim-sdk-core/v3/pkg/e2eebody"
	pbattachment "github.com/openimsdk/protocol/attachment"
)

// The server-visible attachment reference of a message and the attachment
// description inside its authenticated body describe the same object, and a
// recipient must verify that the two agree.
//
// The reference is what the server binds and what a recipient asks a download
// credential for. The description is what carries the key a recipient opens
// the object with, and it never leaves the encrypted body. A message whose
// two sides disagree, or that carries only one of them, is refused: its
// attachment could never be downloaded, or would be downloaded under a
// binding that is not the one of this message.

// outboundDescriptors returns the server-visible reference of every
// description that travels inside the encrypted body.
//
// Only the fields the server needs are copied. The key, the real file name,
// the original MIME type and the plaintext checksum stay inside the body and
// never reach the wire message.
//
// The lifetime fields are deliberately left unset: they are server
// authoritative, and the server assigns them.
func outboundDescriptors(attachments []e2eebody.Attachment) ([]*pbattachment.AttachmentDescriptor, error) {
	if len(attachments) == 0 {
		return nil, nil
	}
	out := make([]*pbattachment.AttachmentDescriptor, 0, len(attachments))
	for _, a := range attachments {
		if a.CiphertextLength > math.MaxInt64 {
			return nil, fmt.Errorf("%w: the ciphertext length of an attachment does not fit the wire message", ErrE2EERejected)
		}
		out = append(out, &pbattachment.AttachmentDescriptor{
			ObjectID:            a.ObjectID,
			ContainerVersion:    pbattachment.AttachmentContainerVersion(a.ContainerVersion),
			CiphertextLength:    int64(a.CiphertextLength),
			ChunkSize:           a.ChunkSize,
			Role:                pbattachment.AttachmentRole(a.Role),
			DerivedFromObjectID: a.DerivedFromObjectID,
		})
	}
	return out, nil
}

// verifyDescriptors reports whether the server-visible references of a message
// agree with the descriptions that travelled inside its authenticated body.
//
// The two must name the same objects in the same order: the position of an
// attachment inside the message is part of the authenticated binding of its
// container, so a reordered pair is a different message.
//
// The lifetime fields of a reference (storageExpiresAt, attachmentDestroyAt,
// remoteAvailability) are server authoritative hints that change over time.
// They are deliberately not compared: they are never part of the
// authenticated binding, and a recipient must never read them as permission
// to skip a verification.
//
// It fails closed in both directions: a body that carries an attachment the
// wire message does not reference, and a wire message that references an
// attachment no body describes, are both refused.
func verifyDescriptors(wire []*pbattachment.AttachmentDescriptor, body []e2eebody.Attachment) error {
	if len(wire) != len(body) {
		return fmt.Errorf("%w: the message carries %d attachment descriptions and %d attachment references",
			ErrE2EERejected, len(body), len(wire))
	}
	for i := range body {
		d := wire[i]
		if d == nil {
			return fmt.Errorf("%w: an attachment reference is missing", ErrE2EERejected)
		}
		a := body[i]
		switch {
		case d.GetObjectID() != a.ObjectID:
		case uint32(d.GetContainerVersion()) != a.ContainerVersion:
		case d.GetChunkSize() != a.ChunkSize:
		case d.GetCiphertextLength() != int64(a.CiphertextLength):
		case uint32(d.GetRole()) != a.Role:
		case d.GetDerivedFromObjectID() != a.DerivedFromObjectID:
		default:
			continue
		}
		return fmt.Errorf("%w: the attachment reference at position %d does not describe the attachment of the message",
			ErrE2EERejected, i)
	}
	return nil
}
