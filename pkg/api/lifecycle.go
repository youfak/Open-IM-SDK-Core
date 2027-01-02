// Copyright © 2023 OpenIM SDK. All rights reserved.
// Licensed under the GNU Affero General Public License, version 3.

package api

import "github.com/openimsdk/protocol/lifecycle"

// The deletion tombstone stream a device pulls after a reconnect. The caller
// identity is resolved from the authenticated request context, never from the
// request.
var (
	LifecycleListTombstones = newApi[lifecycle.ListTombstonesReq, lifecycle.ListTombstonesResp]("/lifecycle/list_tombstones")
)
