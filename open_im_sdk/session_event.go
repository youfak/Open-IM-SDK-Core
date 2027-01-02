// Copyright © 2023 OpenIM SDK. All rights reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package open_im_sdk

import (
	"context"
	"encoding/json"
	"fmt"
	"sync"

	"github.com/openimsdk/tools/log"
)

// The types of the events that describe the state of this session. They are
// part of what a platform binding reads, so a type is never renamed and never
// reused for another meaning.
const (
	// SessionEventRecoveryCompleted reports that the pass which follows a
	// connection was established has finished. It names the steps that
	// completed and the steps that did not, so an application never has to
	// guess whether this device is usable again.
	SessionEventRecoveryCompleted = "sessionRecoveryCompleted"
	// SessionEventAppBackgroundStatusChanged reports the foreground or
	// background state this session has applied.
	SessionEventAppBackgroundStatusChanged = "appBackgroundStatusChanged"
)

// The steps one recovery pass performs. They are named in the event, so a
// name is never renamed and never reused for another step.
const (
	// SessionRecoveryStepDeviceEligibility is the check that asks the account
	// whether it still publishes this device.
	SessionRecoveryStepDeviceEligibility = "deviceEligibility"
	// SessionRecoveryStepTombstones is the pull and the application of the
	// deletions this device missed while it was away.
	SessionRecoveryStepTombstones = "tombstones"
)

// SessionEvent is what the application is told about the state of this
// session.
//
// It carries no key material, no fingerprint and no message content: it names
// steps and says why one did not complete, and nothing else.
type SessionEvent struct {
	// Type is one of the SessionEvent constants of this file.
	Type string `json:"type"`
	// UserID is the account this session belongs to.
	UserID string `json:"userID"`
	// Completed names the recovery steps that finished.
	Completed []string `json:"completed,omitempty"`
	// Failed names the recovery steps that reported an error.
	Failed []string `json:"failed,omitempty"`
	// Incomplete is true when a step stopped at one of its bounds and a later
	// pass continues from the position it persisted.
	Incomplete bool `json:"incomplete,omitempty"`
	// Reason says why the first failed step did not complete.
	Reason string `json:"reason,omitempty"`
	// IsBackground is the state an appBackgroundStatusChanged event reports. It
	// is always present, so an absent field never has to be read as a state.
	IsBackground bool `json:"isBackground"`
}

// appBackgroundStatusEvent is the event a change of the foreground or
// background state produces.
func appBackgroundStatusEvent(userID string, isBackground bool) SessionEvent {
	return SessionEvent{
		Type:         SessionEventAppBackgroundStatusChanged,
		UserID:       userID,
		IsBackground: isBackground,
	}
}

// sessionRecoveryDeps is what one recovery pass needs. Every dependency is a
// function so that a pass can be exercised without a network or a database.
type sessionRecoveryDeps struct {
	userID           string
	checkEligibility func(ctx context.Context) error
	syncTombstones   func(ctx context.Context) tombstoneSyncOutcome
	emit             func(ctx context.Context, event SessionEvent)
}

// runSessionRecovery runs every step of a recovery pass and reports what
// happened.
//
// The steps run at the same time, as they did before this pass reported
// anything, and no step is skipped because another one failed or panicked: a
// device that could not read its directory still has to learn about the
// deletions it missed. A step that panicked is a failed step, never a step
// that never ran.
//
// The order of the names in the event is fixed, so two passes that did the
// same thing produce the same event.
func runSessionRecovery(ctx context.Context, deps sessionRecoveryDeps) SessionEvent {
	event := SessionEvent{Type: SessionEventRecoveryCompleted, UserID: deps.userID}

	var wg sync.WaitGroup
	var eligibilityErr error
	var outcome tombstoneSyncOutcome

	if deps.checkEligibility != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() {
				if p := recover(); p != nil {
					eligibilityErr = fmt.Errorf("the step panicked: %v", p)
				}
			}()
			eligibilityErr = deps.checkEligibility(ctx)
		}()
	}
	if deps.syncTombstones != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() {
				if p := recover(); p != nil {
					outcome = tombstoneSyncOutcome{
						Failed: 1,
						Reason: fmt.Sprintf("the step panicked: %v", p),
					}
				}
			}()
			outcome = deps.syncTombstones(ctx)
		}()
	}
	wg.Wait()

	if deps.checkEligibility != nil {
		if eligibilityErr != nil {
			event.Failed = append(event.Failed, SessionRecoveryStepDeviceEligibility)
			if event.Reason == "" {
				event.Reason = eligibilityErr.Error()
			}
		} else {
			event.Completed = append(event.Completed, SessionRecoveryStepDeviceEligibility)
		}
	}
	if deps.syncTombstones != nil {
		if outcome.Failed > 0 {
			event.Failed = append(event.Failed, SessionRecoveryStepTombstones)
			if event.Reason == "" {
				event.Reason = outcome.Reason
			}
		} else {
			event.Completed = append(event.Completed, SessionRecoveryStepTombstones)
		}
		if outcome.Incomplete {
			event.Incomplete = true
		}
	}

	if deps.emit != nil {
		deps.emit(ctx, event)
	}
	return event
}

// recoverSessionSafely runs one recovery pass after the long connection was
// established and contains a panic inside it, so a failure can never take the
// application down.
func (u *UserContext) recoverSessionSafely(ctx context.Context) {
	if u == nil {
		return
	}
	if ctx == nil {
		ctx = u.Context()
	}
	if ctx == nil {
		ctx = context.Background()
	}
	defer func() {
		if p := recover(); p != nil {
			log.ZWarn(ctx, "the session recovery panicked", nil, "panic", fmt.Sprint(p))
		}
	}()
	runSessionRecovery(ctx, sessionRecoveryDeps{
		userID:           u.loginUserID,
		checkEligibility: u.checkOwnDeviceEligibilitySafely,
		syncTombstones:   u.syncTombstonesSafely,
		emit:             u.emitSessionEvent,
	})
}

// emitSessionEvent hands one event to the application.
//
// An application that set no listener does not stop a session from producing
// events: the gap is logged and the event is dropped, because there is nobody
// to hand it to.
func (u *UserContext) emitSessionEvent(ctx context.Context, event SessionEvent) {
	listener := u.SessionListener()
	if listener == nil {
		log.ZWarn(ctx, "a session event was produced but no session listener is set", nil,
			"type", event.Type)
		return
	}
	data, err := json.Marshal(event)
	if err != nil {
		log.ZWarn(ctx, "a session event could not be encoded", err, "type", event.Type)
		return
	}
	listener.OnSessionEvent(string(data))
}
