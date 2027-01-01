// Copyright © 2023 OpenIM SDK. All rights reserved.
//
// Licensed under the GNU Affero General Public License, version 3.

package deviceenroll

import (
	"github.com/openimsdk/openim-sdk-core/v3/pkg/attachmentsecret"
)

// AttachmentSecretStore returns the protected storage of the secrets of the
// encrypted attachments of this device. It never returns nil for a session
// built by Open.
//
// A caller that cannot keep a secret must refuse the message that carries it:
// a message whose attachment this device can never open again is neither
// delivered nor sent.
func (s *Session) AttachmentSecretStore() *attachmentsecret.Store {
	return s.attachmentSecret
}
