// Copyright © 2023 OpenIM SDK. All rights reserved.
// Licensed under the GNU Affero General Public License, version 3.
// Licensed under the Apache License, Version 2.0.

package interaction

import (
	"fmt"

	"github.com/openimsdk/tools/log"
)

// SetConnectedHook registers a function that runs every time the long
// connection was established, right after the listener of the application was
// told about it.
//
// The hook runs on the goroutine of the connection and must return at once: it
// may only hand work to a goroutine of its own. A hook that panics is
// contained, so it can never take the connection down.
func (c *LongConnMgr) SetConnectedHook(hook func()) {
	c.hookMu.Lock()
	c.connectedHook = hook
	c.hookMu.Unlock()
}

// notifyConnected runs the registered hook, if there is one.
func (c *LongConnMgr) notifyConnected() {
	c.hookMu.Lock()
	hook := c.connectedHook
	c.hookMu.Unlock()
	if hook == nil {
		return
	}
	defer func() {
		if p := recover(); p != nil {
			log.ZWarn(c.ctx, "the connected hook panicked", fmt.Errorf("panic: %v", p))
		}
	}()
	hook()
}
