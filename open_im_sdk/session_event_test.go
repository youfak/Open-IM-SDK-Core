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
	"errors"
	"strings"
	"testing"
)

// recordingSessionListener keeps what the application was told about.
type recordingSessionListener struct {
	raw    []string
	events []SessionEvent
}

func (l *recordingSessionListener) OnSessionEvent(sessionEvent string) {
	l.raw = append(l.raw, sessionEvent)
	var event SessionEvent
	if err := json.Unmarshal([]byte(sessionEvent), &event); err == nil {
		l.events = append(l.events, event)
	}
}

func contains(list []string, want string) bool {
	for _, item := range list {
		if item == want {
			return true
		}
	}
	return false
}

func TestSessionRecoveryNamesEveryCompletedStep(t *testing.T) {
	event := runSessionRecovery(context.Background(), sessionRecoveryDeps{
		checkEligibility: func(context.Context) error { return nil },
		syncTombstones: func(context.Context) tombstoneSyncOutcome {
			return tombstoneSyncOutcome{}
		},
	})

	if event.Type != SessionEventRecoveryCompleted {
		t.Fatalf("type = %q, want %q", event.Type, SessionEventRecoveryCompleted)
	}
	if !contains(event.Completed, SessionRecoveryStepDeviceEligibility) {
		t.Fatalf("completed = %v, want the eligibility step", event.Completed)
	}
	if !contains(event.Completed, SessionRecoveryStepTombstones) {
		t.Fatalf("completed = %v, want the tombstone step", event.Completed)
	}
	if len(event.Failed) != 0 {
		t.Fatalf("failed = %v, want none", event.Failed)
	}
	if event.Incomplete {
		t.Fatal("a round that reached every conversation was reported as incomplete")
	}
	if event.Reason != "" {
		t.Fatalf("reason = %q, want none", event.Reason)
	}
}

func TestSessionRecoveryNamesTheStepThatFailed(t *testing.T) {
	want := errors.New("the directory could not be read")
	tombstonesRan := false
	event := runSessionRecovery(context.Background(), sessionRecoveryDeps{
		checkEligibility: func(context.Context) error { return want },
		syncTombstones: func(context.Context) tombstoneSyncOutcome {
			tombstonesRan = true
			return tombstoneSyncOutcome{}
		},
	})

	if !tombstonesRan {
		t.Fatal("a step that failed stopped the step after it")
	}
	if !contains(event.Failed, SessionRecoveryStepDeviceEligibility) {
		t.Fatalf("failed = %v, want the eligibility step", event.Failed)
	}
	if contains(event.Completed, SessionRecoveryStepDeviceEligibility) {
		t.Fatalf("completed = %v, a step that failed must not be reported as completed", event.Completed)
	}
	if !contains(event.Completed, SessionRecoveryStepTombstones) {
		t.Fatalf("completed = %v, want the tombstone step", event.Completed)
	}
	if event.Reason != want.Error() {
		t.Fatalf("reason = %q, want %q", event.Reason, want.Error())
	}
}

func TestSessionRecoveryNamesEveryFailedStep(t *testing.T) {
	event := runSessionRecovery(context.Background(), sessionRecoveryDeps{
		checkEligibility: func(context.Context) error { return errors.New("eligibility") },
		syncTombstones: func(context.Context) tombstoneSyncOutcome {
			return tombstoneSyncOutcome{Failed: 2, Reason: "tombstones"}
		},
	})

	if len(event.Failed) != 2 {
		t.Fatalf("failed = %v, want both steps", event.Failed)
	}
	if len(event.Completed) != 0 {
		t.Fatalf("completed = %v, want none", event.Completed)
	}
}

func TestSessionRecoveryReportsARoundThatStoppedAtItsBound(t *testing.T) {
	event := runSessionRecovery(context.Background(), sessionRecoveryDeps{
		checkEligibility: func(context.Context) error { return nil },
		syncTombstones: func(context.Context) tombstoneSyncOutcome {
			return tombstoneSyncOutcome{Incomplete: true}
		},
	})

	if !event.Incomplete {
		t.Fatal("a round that stopped at its bound was reported as complete")
	}
	if !contains(event.Completed, SessionRecoveryStepTombstones) {
		t.Fatalf("completed = %v, a round without a failure is not a failed step", event.Completed)
	}
	if len(event.Failed) != 0 {
		t.Fatalf("failed = %v, want none", event.Failed)
	}
}

func TestSessionRecoveryRunsEveryStepWhenOnePanics(t *testing.T) {
	tombstonesRan := false
	event := runSessionRecovery(context.Background(), sessionRecoveryDeps{
		checkEligibility: func(context.Context) error { panic("the check exploded") },
		syncTombstones: func(context.Context) tombstoneSyncOutcome {
			tombstonesRan = true
			return tombstoneSyncOutcome{}
		},
	})

	if !tombstonesRan {
		t.Fatal("a panic in one step stopped the step after it")
	}
	if !contains(event.Failed, SessionRecoveryStepDeviceEligibility) {
		t.Fatalf("failed = %v, want the step that panicked", event.Failed)
	}
	if event.Reason == "" {
		t.Fatal("a step that panicked was reported without a reason")
	}
	if !contains(event.Completed, SessionRecoveryStepTombstones) {
		t.Fatalf("completed = %v, want the tombstone step", event.Completed)
	}
}

func TestSessionRecoveryReportsEvenWhenEveryStepPanics(t *testing.T) {
	event := runSessionRecovery(context.Background(), sessionRecoveryDeps{
		checkEligibility: func(context.Context) error { panic("first") },
		syncTombstones:   func(context.Context) tombstoneSyncOutcome { panic("second") },
	})

	if event.Type != SessionEventRecoveryCompleted {
		t.Fatalf("type = %q, want %q", event.Type, SessionEventRecoveryCompleted)
	}
	if len(event.Failed) != 2 {
		t.Fatalf("failed = %v, want both steps", event.Failed)
	}
}

func TestSessionRecoveryWithoutAnyStepStillReports(t *testing.T) {
	event := runSessionRecovery(context.Background(), sessionRecoveryDeps{})
	if event.Type != SessionEventRecoveryCompleted {
		t.Fatalf("type = %q, want %q", event.Type, SessionEventRecoveryCompleted)
	}
	if len(event.Completed) != 0 || len(event.Failed) != 0 {
		t.Fatalf("completed = %v, failed = %v, want neither", event.Completed, event.Failed)
	}
}

func TestAppBackgroundStatusEventCarriesTheState(t *testing.T) {
	back := appBackgroundStatusEvent("u1", true)
	if back.Type != SessionEventAppBackgroundStatusChanged {
		t.Fatalf("type = %q, want %q", back.Type, SessionEventAppBackgroundStatusChanged)
	}
	if !back.IsBackground {
		t.Fatal("a move to the background was reported as foreground")
	}
	if back.UserID != "u1" {
		t.Fatalf("userID = %q, want u1", back.UserID)
	}

	front := appBackgroundStatusEvent("u1", false)
	if front.IsBackground {
		t.Fatal("a move to the foreground was reported as background")
	}
}

func TestEmitSessionEventHandsTheEventToTheListener(t *testing.T) {
	listener := &recordingSessionListener{}
	u := &UserContext{loginUserID: "u1"}
	u.SetSessionListener(listener)

	u.emitSessionEvent(context.Background(), appBackgroundStatusEvent("u1", true))

	if len(listener.events) != 1 {
		t.Fatalf("the listener was told about %d events, want 1", len(listener.events))
	}
	if listener.events[0].Type != SessionEventAppBackgroundStatusChanged {
		t.Fatalf("type = %q, want %q", listener.events[0].Type, SessionEventAppBackgroundStatusChanged)
	}
}

func TestEmitSessionEventWithoutAListenerDoesNotStopTheSession(t *testing.T) {
	u := &UserContext{loginUserID: "u1"}
	// A session that nobody listens to still produces events; it must not panic.
	u.emitSessionEvent(context.Background(), appBackgroundStatusEvent("u1", false))
}

func TestSessionEventCarriesNoSecretMaterial(t *testing.T) {
	event := runSessionRecovery(context.Background(), sessionRecoveryDeps{
		checkEligibility: func(context.Context) error { return nil },
		syncTombstones:   func(context.Context) tombstoneSyncOutcome { return tombstoneSyncOutcome{} },
	})
	data, err := json.Marshal(event)
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	encoded := string(data)
	for _, forbidden := range []string{"key", "secret", "cipher", "body", "content", "fingerprint"} {
		if strings.Contains(strings.ToLower(encoded), forbidden) {
			t.Fatalf("the encoded event %s carries a field named like %q", encoded, forbidden)
		}
	}
}
