// Copyright © 2023 OpenIM SDK. All rights reserved.
// Licensed under the GNU Affero General Public License, version 3.

package open_im_sdk

import (
	"context"
	"encoding/json"

	"github.com/openimsdk/openim-sdk-core/v3/pkg/e2eesignal"
	"github.com/openimsdk/tools/log"
)

// The types of the security events this session produces. They are part of
// what a platform binding reads, so a type is never renamed and never reused
// for another meaning.
const (
	// SecurityEventPeerDirectoryChanged reports that an account this device
	// talks to publishes a different set of devices than the one this device
	// recorded the last time it looked.
	SecurityEventPeerDirectoryChanged = "peerDirectoryChanged"
	// SecurityEventPeerDirectoryObservationFailed reports that this device
	// could not look at the directory of an account it talks to, so what it
	// recorded about that account is not up to date.
	SecurityEventPeerDirectoryObservationFailed = "peerDirectoryObservationFailed"
)

// SecurityEvent is what the application is told about something that concerns
// the security of this session.
//
// It carries no key material, no fingerprint and no message content: it names
// devices and says why it was produced, and nothing else.
type SecurityEvent struct {
	// Type is one of the SecurityEvent constants of this file.
	Type string `json:"type"`
	// UserID is the account the event is about.
	UserID string `json:"userID"`
	// Added, Removed and Rotated name the devices of that account that
	// appeared, that disappeared, and that kept their identifier while
	// publishing another identity key.
	Added   []string `json:"added,omitempty"`
	Removed []string `json:"removed,omitempty"`
	Rotated []string `json:"rotated,omitempty"`
	// ConversationID names the conversation a deletion event is about. It is
	// empty for an event that is not about one conversation.
	ConversationID string `json:"conversationID,omitempty"`
	// Reason says why an observation could not be carried out.
	Reason string `json:"reason,omitempty"`
}

// peerDirectoryEvent returns the event an observation of the directory of a
// peer produces, and whether there is one at all.
//
// A baseline and an unchanged directory produce none: a device that looks at
// an account for the first time, or that finds nothing new, must not warn the
// application about it.
func peerDirectoryEvent(change *e2eesignal.PeerDirectoryChange) (SecurityEvent, bool) {
	if change == nil || !change.Changed() {
		return SecurityEvent{}, false
	}
	// The event owns its lists: an observation that keeps filling its report
	// must not change an event that was already handed over.
	event := SecurityEvent{
		Type:   SecurityEventPeerDirectoryChanged,
		UserID: change.UserID,
	}
	event.Added = append(event.Added, change.Added...)
	event.Removed = append(event.Removed, change.Removed...)
	event.Rotated = append(event.Rotated, change.Rotated...)
	return event, true
}

// observePeerDirectory looks at the directory of one account this device talks
// to and tells the application when it differs from the last view this device
// recorded.
//
// It only reports. A device that disappeared from a directory is not an
// authoritative revocation, so nothing here removes a device, drops a session
// or stops a delivery.
//
// An observation that could not be carried out is reported twice: to the
// caller, which asked for it, and to the application, whose view of the
// account is then out of date.
func (u *UserContext) observePeerDirectory(ctx context.Context, peerUserID string) error {
	engine := u.signalEngineOrNil()
	if engine == nil {
		return u.reportFailedObservation(ctx, peerUserID, errNoSignalEngine)
	}
	change, err := engine.ObservePeerDirectory(ctx, peerUserID)
	if err != nil {
		return u.reportFailedObservation(ctx, peerUserID, err)
	}
	if event, ok := peerDirectoryEvent(change); ok {
		u.emitSecurityEvent(ctx, event)
	}
	return nil
}

// reportFailedObservation tells the application that an observation could not
// be carried out and returns the error unchanged, so the caller can still
// inspect the cause.
func (u *UserContext) reportFailedObservation(ctx context.Context, peerUserID string, err error) error {
	u.emitSecurityEvent(ctx, SecurityEvent{
		Type:   SecurityEventPeerDirectoryObservationFailed,
		UserID: peerUserID,
		Reason: err.Error(),
	})
	return err
}

// emitSecurityEvent hands one event to the application.
//
// An application that set no listener does not stop a session from producing
// events: the gap is logged and the event is dropped, because there is nobody
// to hand it to.
func (u *UserContext) emitSecurityEvent(ctx context.Context, event SecurityEvent) {
	listener := u.SecurityListener()
	if listener == nil {
		log.ZWarn(ctx, "a security event was produced but no security listener is set", nil,
			"type", event.Type, "userID", event.UserID)
		return
	}
	data, err := json.Marshal(event)
	if err != nil {
		log.ZWarn(ctx, "a security event could not be encoded", err,
			"type", event.Type, "userID", event.UserID)
		return
	}
	listener.OnSecurityEvent(string(data))
}
