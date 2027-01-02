// Copyright © 2023 OpenIM SDK. All rights reserved.
// Licensed under the GNU Affero General Public License, version 3.

package open_im_sdk

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
)

// TestAnEligibleDeviceProducesNoEvent pins that a device its account still
// publishes is not an event: the check runs on every reconnection and must
// stay silent while nothing is wrong.
func TestAnEligibleDeviceProducesNoEvent(t *testing.T) {
	var events []SecurityEvent
	err := checkOwnDeviceEligibility(context.Background(),
		func(context.Context) (int64, bool, error) { return 42, true, nil },
		"alice",
		func(_ context.Context, event SecurityEvent) { events = append(events, event) })
	if err != nil {
		t.Fatalf("an eligible device must not fail the check: %v", err)
	}
	if len(events) != 0 {
		t.Fatalf("an eligible device must produce no event, got %v", events)
	}
}

// TestADeviceTheAccountNoLongerPublishesIsReported pins that a device its own
// account stopped publishing is told to the application. The engine already
// refuses to send from such a device; without this event the application
// would only learn about it from a failed send.
func TestADeviceTheAccountNoLongerPublishesIsReported(t *testing.T) {
	var events []SecurityEvent
	err := checkOwnDeviceEligibility(context.Background(),
		func(context.Context) (int64, bool, error) { return 0, false, nil },
		"alice",
		func(_ context.Context, event SecurityEvent) { events = append(events, event) })
	if err != nil {
		t.Fatalf("an ineligible device is a fact, not a failure of the check: %v", err)
	}
	if len(events) != 1 {
		t.Fatalf("events = %d, want exactly one", len(events))
	}
	if events[0].Type != SecurityEventDeviceNoLongerEligible {
		t.Fatalf("type = %q, want %q", events[0].Type, SecurityEventDeviceNoLongerEligible)
	}
	if events[0].UserID != "alice" {
		t.Fatalf("userID = %q, want alice", events[0].UserID)
	}
}

// TestAnUnreadableDirectoryIsAFailedCheckAndNotAnIneligibleDevice pins that a
// directory that could not be read is never mistaken for a device the account
// stopped publishing: an unknown eligibility is reported as unknown.
func TestAnUnreadableDirectoryIsAFailedCheckAndNotAnIneligibleDevice(t *testing.T) {
	readErr := errors.New("the directory could not be read")
	var events []SecurityEvent
	err := checkOwnDeviceEligibility(context.Background(),
		func(context.Context) (int64, bool, error) { return 0, false, readErr },
		"alice",
		func(_ context.Context, event SecurityEvent) { events = append(events, event) })
	if !errors.Is(err, readErr) {
		t.Fatalf("the caller must learn why the check failed, got %v", err)
	}
	if len(events) != 1 {
		t.Fatalf("events = %d, want exactly one", len(events))
	}
	if events[0].Type != SecurityEventDeviceEligibilityCheckFailed {
		t.Fatalf("type = %q, want %q", events[0].Type, SecurityEventDeviceEligibilityCheckFailed)
	}
	if events[0].Reason == "" {
		t.Fatal("a failed check must say why")
	}
}

// TestACheckWithoutAnEngineIsNotAnEvent pins that a session without a Signal
// engine has no device identity to check, so it produces neither an event nor
// an error.
func TestACheckWithoutAnEngineIsNotAnEvent(t *testing.T) {
	var events []SecurityEvent
	err := checkOwnDeviceEligibility(context.Background(),
		func(context.Context) (int64, bool, error) { return 0, false, errNoSignalEngine },
		"alice",
		func(_ context.Context, event SecurityEvent) { events = append(events, event) })
	if err != nil {
		t.Fatalf("a session without an engine must not fail the check: %v", err)
	}
	if len(events) != 0 {
		t.Fatalf("a session without an engine must produce no event, got %v", events)
	}
}

// TestAnEligibilityEventCarriesNoKeyMaterial pins what the application is
// told: the type, the account and why a check failed, and nothing else.
func TestAnEligibilityEventCarriesNoKeyMaterial(t *testing.T) {
	var events []SecurityEvent
	_ = checkOwnDeviceEligibility(context.Background(),
		func(context.Context) (int64, bool, error) { return 0, false, errors.New("read refused") },
		"alice",
		func(_ context.Context, event SecurityEvent) { events = append(events, event) })

	data, err := json.Marshal(events[0])
	if err != nil {
		t.Fatalf("the event must be serialisable: %v", err)
	}
	var decoded map[string]any
	if err := json.Unmarshal(data, &decoded); err != nil {
		t.Fatalf("the event must be readable by a platform binding: %v", err)
	}
	for key := range decoded {
		switch key {
		case "type", "userID", "reason":
		default:
			t.Fatalf("the event carries an unexpected field %q", key)
		}
	}
}
