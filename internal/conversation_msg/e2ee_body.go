// Copyright © 2023 OpenIM SDK. All rights reserved.
//
// Licensed under the GNU Affero General Public License, version 3.

package conversation_msg

import (
	"fmt"
	"sync"

	"github.com/openimsdk/openim-sdk-core/v3/pkg/e2eebody"
)

// outboundAttachmentSecrets holds the attachment secrets of the outgoing
// messages that have not been sealed yet, keyed by client message id.
//
// The secrets never reach the wire message: sealOutbound moves them into the
// encrypted body. An entry survives a refused send, so the caller may seal the
// same message again; it is dropped once the message was sealed.
type outboundAttachmentSecrets struct {
	mu        sync.Mutex
	byMessage map[string][]e2eebody.Attachment
}

func (s *outboundAttachmentSecrets) set(clientMsgID string, attachments []e2eebody.Attachment) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.byMessage == nil {
		s.byMessage = make(map[string][]e2eebody.Attachment)
	}
	s.byMessage[clientMsgID] = cloneAttachments(attachments)
}

func (s *outboundAttachmentSecrets) peek(clientMsgID string) ([]e2eebody.Attachment, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	attachments, ok := s.byMessage[clientMsgID]
	if !ok {
		return nil, false
	}
	return cloneAttachments(attachments), true
}

func (s *outboundAttachmentSecrets) drop(clientMsgID string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.byMessage, clientMsgID)
}

// cloneAttachments copies the descriptions, so that a caller cannot change a
// registered key after it was handed over.
func cloneAttachments(attachments []e2eebody.Attachment) []e2eebody.Attachment {
	if attachments == nil {
		return nil
	}
	out := make([]e2eebody.Attachment, len(attachments))
	for i, a := range attachments {
		out[i] = a
		out[i].Key = append([]byte(nil), a.Key...)
		out[i].PlaintextSHA256 = append([]byte(nil), a.PlaintextSHA256...)
	}
	return out
}

// SetOutboundAttachmentSecrets registers the attachment secrets that must
// travel inside the encrypted body of one outgoing message.
//
// The registration is per client message id. It is consumed by the next
// successful seal of that message; a refused send keeps it, so the caller may
// try again.
func (c *Conversation) SetOutboundAttachmentSecrets(clientMsgID string, attachments []e2eebody.Attachment) error {
	if clientMsgID == "" {
		return fmt.Errorf("%w: the message is required", ErrE2EERejected)
	}
	if len(attachments) == 0 {
		return fmt.Errorf("%w: no attachment secret was given", ErrE2EERejected)
	}
	c.outboundAttachments.set(clientMsgID, attachments)
	return nil
}

// openBody splits an opened body into the message content and the attachment
// secrets that travelled with it.
//
// A body this build cannot read is refused; it is never delivered as a legacy
// body, and a body whose content is empty is refused as before.
func openBody(plaintext []byte) ([]byte, []e2eebody.Attachment, error) {
	content, attachments, _, err := e2eebody.Decode(plaintext)
	if err != nil {
		return nil, nil, err
	}
	if len(content) == 0 {
		return nil, nil, fmt.Errorf("%w: the opened message carries no body", ErrE2EERejected)
	}
	return content, attachments, nil
}