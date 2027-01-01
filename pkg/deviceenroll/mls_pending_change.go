// Copyright © 2023 OpenIM SDK. All rights reserved.
// Licensed under the GNU Affero General Public License, version 3.

package deviceenroll

import (
	"github.com/openimsdk/openim-sdk-core/v3/pkg/identity"
)

// MLSPendingChangeStore returns the protected storage of the changes of the
// members of a group that this device performed and could not deliver yet. It
// never returns nil for a session built by Open.
//
// A caller that finds a record must keep the send of that group blocked until
// every control message of the record was accepted by the server, and a caller
// that cannot read the record must refuse to send into a group at all: it
// cannot tell whether this device holds a group the other members do not have.
func (s *Session) MLSPendingChangeStore() *identity.MLSPendingChangeStore {
	return s.pendingChange
}
