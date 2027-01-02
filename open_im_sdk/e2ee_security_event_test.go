// Copyright © 2023 OpenIM SDK. All rights reserved.
// Licensed under the GNU Affero General Public License, version 3.

package open_im_sdk

import (
	"context"
	"encoding/json"
	"errors"
	"testing"

	"github.com/openimsdk/openim-sdk-core/v3/pkg/e2eesignal"
)

// recordingSecurityListener keeps the events the application was told about.
type recordingSecurityListener struct {
	events []string
}

func (l *recordingSecurityListener) OnSecurityEvent(securityEvent string) {
	l.events = append(l.events, securityEvent)
}

// TestAnObservationThatReportsNoChangeProducesNoEvent pins that a baseline and
// an unchanged directory are not events: a device that looks at an account for
// the first time, or that finds nothing new, must not warn the application.
func TestAnObservationThatReportsNoChangeProducesNoEvent(t *testing.T) {
	for name, change := range map[string]*e2eesignal.PeerDirectoryChange{
		"no observation": nil,
		"a baseline":     {UserID: "bob", Baseline: true},
		"no change":      {UserID: "bob"},
	} {
		t.Run(name, func(t *testing.T) {
			if _, ok := peerDirectoryEvent(change); ok {
				t.Fatalf("%s must produce no event", name)
			}
		})
	}
}

// TestAChangedPeerDirectoryProducesATypedEvent pins what the application is
// told about a peer whose published devices changed.
func TestAChangedPeerDirectoryProducesATypedEvent(t *testing.T) {
	change := &e2eesignal.PeerDirectoryChange{
		UserID:  "bob",
		Added:   []string{"bob-2"},
		Removed: []string{"bob-3"},
		Rotated: []string{"bob-1"},
	}

	event, ok := peerDirectoryEvent(change)
	if !ok {
		t.Fatal("a changed directory must produce an event")
	}
	if event.Type != SecurityEventPeerDirectoryChanged {
		t.Fatalf("type = %q, want %q", event.Type, SecurityEventPeerDirectoryChanged)
	}
	if event.UserID != "bob" {
		t.Fatalf("userID = %q, want bob", event.UserID)
	}

	data, err := json.Marshal(event)
	if err != nil {
		t.Fatalf("the event must be serialisable: %v", err)
	}
	var decoded map[string]any
	if err := json.Unmarshal(data, &decoded); err != nil {
		t.Fatalf("the event must be readable by a platform binding: %v", err)
	}
	for _, key := range []string{"type", "userID", "added", "removed", "rotated"} {
		if _, present := decoded[key]; !present {
			t.Fatalf("the event must carry %q, got %v", key, decoded)
		}
	}
	// The event names devices and nothing else: no identity key, no fingerprint
	// and no message content may reach the application through it.
	for key := range decoded {
		switch key {
		case "type", "userID", "added", "removed", "rotated":
		default:
			t.Fatalf("the event carries an unexpected field %q", key)
		}
	}
}

// TestAnEventDoesNotShareTheSlicesOfTheObservation pins that the event owns
// its lists: an observation that keeps filling its report must not change an
// event that was already handed to the application.
func TestAnEventDoesNotShareTheSlicesOfTheObservation(t *testing.T) {
	change := &e2eesignal.PeerDirectoryChange{
		UserID: "bob",
		Added:  []string{"bob-2"},
	}

	event, ok := peerDirectoryEvent(change)
	if !ok {
		t.Fatal("a changed directory must produce an event")
	}
	change.Added[0] = "bob-9"

	if len(event.Added) != 1 || event.Added[0] != "bob-2" {
		t.Fatalf("the event must own its list, got %v", event.Added)
	}
}

// TestAnObservationWithoutAnEngineIsReportedAsAFailedEvent pins that a device
// that cannot observe a peer says so, both to the caller and to the
// application: a change nobody looked for would otherwise stay invisible.
func TestAnObservationWithoutAnEngineIsReportedAsAFailedEvent(t *testing.T) {
	u := &UserContext{}
	listener := &recordingSecurityListener{}
	u.SetSecurityListener(listener)

	err := u.observePeerDirectory(context.Background(), "bob")
	if err == nil {
		t.Fatal("an observation without an installed engine must be reported")
	}
	if !errors.Is(err, errNoSignalEngine) {
		t.Fatalf("the caller must learn why the observation failed, got %v", err)
	}
	if len(listener.events) != 1 {
		t.Fatalf("events = %d, want exactly one", len(listener.events))
	}

	var event SecurityEvent
	if err := json.Unmarshal([]byte(listener.events[0]), &event); err != nil {
		t.Fatalf("the event must be readable: %v", err)
	}
	if event.Type != SecurityEventPeerDirectoryObservationFailed {
		t.Fatalf("type = %q, want %q", event.Type, SecurityEventPeerDirectoryObservationFailed)
	}
	if event.UserID != "bob" {
		t.Fatalf("userID = %q, want bob", event.UserID)
	}
	if event.Reason == "" {
		t.Fatal("a failed observation must say why")
	}
}

// TestAnEventWithoutAListenerIsNotLost pins that an application that set no
// security listener does not stop a session from producing events.
func TestAnEventWithoutAListenerIsNotLost(t *testing.T) {
	u := &UserContext{}

	// It must not panic and must not report anything.
	u.emitSecurityEvent(context.Background(), SecurityEvent{Type: SecurityEventPeerDirectoryChanged, UserID: "bob"})
}
