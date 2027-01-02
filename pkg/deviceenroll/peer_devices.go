// Copyright © 2023 OpenIM SDK. All rights reserved.
// Licensed under the GNU Affero General Public License, version 3.

package deviceenroll

import (
	"github.com/openimsdk/openim-sdk-core/v3/pkg/identity"
)

// PeerDeviceStore returns the protected storage of what this device last saw
// an account publish. It never returns nil for a session built by Open.
//
// A caller that cannot read the record of an account must refuse to compare
// against it: reporting a damaged record as "never observed" would let this
// device build a fresh baseline over a change it already knew about.
func (s *Session) PeerDeviceStore() *identity.PeerDeviceStore {
	return s.peerDevices
}
