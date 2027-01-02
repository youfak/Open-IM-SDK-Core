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

package conversation_msg

import (
	"context"
	"errors"
	"testing"

	"github.com/openimsdk/openim-sdk-core/v3/pkg/constant"
	"github.com/openimsdk/protocol/sdkws"
)

// peerAnnouncement builds the announcement the server sends to an account
// when the device directory of another account changed.
func peerAnnouncement(sendID string, content []byte) *sdkws.MsgData {
	return &sdkws.MsgData{
		ContentType: constant.DeviceRevocationNotification,
		SendID:      sendID,
		RecvID:      "user-a",
		Seq:         9,
		Content:     content,
	}
}

// newAnnouncingConversation returns a conversation of user-a whose
// reconciliation trigger and peer directory observer record what they were
// asked for.
func newAnnouncingConversation() (*Conversation, *int, *[]string) {
	c := &Conversation{}
	c.SetLoginUserID("user-a")
	rounds := 0
	observed := make([]string, 0, 1)
	c.SetDeviceRevocationTrigger(func() { rounds++ })
	c.SetPeerDirectoryObserver(func(_ context.Context, peerUserID string) error {
		observed = append(observed, peerUserID)
		return nil
	})
	return c, &rounds, &observed
}

// TestAnAnnouncementOfAnotherAccountAsksForAnObservationOfThatAccount pins
// that an announcement which names another account asks this device to look
// at the directory of that account, and that it is answered as handled.
func TestAnAnnouncementOfAnotherAccountAsksForAnObservationOfThatAccount(t *testing.T) {
	c, rounds, observed := newAnnouncingConversation()

	if err := c.doNotification(context.Background(), peerAnnouncement("bob", nil)); err != nil {
		t.Fatalf("an announcement of another account must be handled: %v", err)
	}
	if *rounds != 1 {
		t.Fatalf("rounds = %d, want exactly one", *rounds)
	}
	if len(*observed) != 1 || (*observed)[0] != "bob" {
		t.Fatalf("observed = %v, want [bob]", *observed)
	}
}

// TestAnAnnouncementOfThisAccountObservesNoPeer pins that the announcement an
// account sends to itself asks for no observation of a peer: the devices of
// this account are reconciled, not observed.
func TestAnAnnouncementOfThisAccountObservesNoPeer(t *testing.T) {
	c, rounds, observed := newAnnouncingConversation()

	if err := c.doNotification(context.Background(), peerAnnouncement("user-a", nil)); err != nil {
		t.Fatalf("an announcement of this account must be handled: %v", err)
	}
	if *rounds != 1 {
		t.Fatalf("rounds = %d, want exactly one", *rounds)
	}
	if len(*observed) != 0 {
		t.Fatalf("an announcement of this account must observe no peer, got %v", *observed)
	}
}

// TestAnAnnouncementThatNamesNoSinglePeerObservesNoPeer pins that an
// announcement this device cannot tie to exactly one other account asks for no
// observation: a group envelope and an envelope without a sender name no peer,
// and guessing one would make this device observe an account the server never
// named.
func TestAnAnnouncementThatNamesNoSinglePeerObservesNoPeer(t *testing.T) {
	for name, msg := range map[string]*sdkws.MsgData{
		"a group envelope": {
			ContentType: constant.DeviceRevocationNotification,
			SendID:      "bob",
			RecvID:      "user-a",
			GroupID:     "group-1",
			Seq:         9,
		},
		"no sender": {
			ContentType: constant.DeviceRevocationNotification,
			RecvID:      "user-a",
			Seq:         9,
		},
	} {
		t.Run(name, func(t *testing.T) {
			c, rounds, observed := newAnnouncingConversation()

			if err := c.doNotification(context.Background(), msg); err != nil {
				t.Fatalf("the announcement must be handled: %v", err)
			}
			if *rounds != 1 {
				t.Fatalf("rounds = %d, want exactly one", *rounds)
			}
			if len(*observed) != 0 {
				t.Fatalf("no peer must be observed, got %v", *observed)
			}
		})
	}
}

// TestAnAnnouncementOfAnotherAccountWithoutAnObserverIsReported pins that a
// device whose peer observation is not wired reports the gap instead of
// swallowing the announcement: a change of a peer it never looks at would
// otherwise stay invisible.
func TestAnAnnouncementOfAnotherAccountWithoutAnObserverIsReported(t *testing.T) {
	c := &Conversation{}
	c.SetLoginUserID("user-a")
	rounds := 0
	c.SetDeviceRevocationTrigger(func() { rounds++ })

	if err := c.doNotification(context.Background(), peerAnnouncement("bob", nil)); err == nil {
		t.Fatal("an announcement of another account without a wired observer must be reported")
	}
	if rounds != 1 {
		t.Fatalf("the round of reconciliation must still be asked for, got %d", rounds)
	}
}

// TestAFailedObservationIsReported pins that an observation which could not
// be carried out is reported instead of being answered as handled: the
// recorded view of the peer is then incomplete, and the next announcement must
// not be taken as proof that nothing changed.
func TestAFailedObservationIsReported(t *testing.T) {
	sentinel := errors.New("directory unavailable")
	c := &Conversation{}
	c.SetLoginUserID("user-a")
	rounds := 0
	c.SetDeviceRevocationTrigger(func() { rounds++ })
	c.SetPeerDirectoryObserver(func(context.Context, string) error {
		return sentinel
	})

	err := c.doNotification(context.Background(), peerAnnouncement("bob", nil))
	if err == nil {
		t.Fatal("a failed observation must be reported")
	}
	// The reason must survive the report: a caller that cannot tell why the
	// observation failed cannot decide whether to retry it.
	if !errors.Is(err, sentinel) {
		t.Fatalf("err = %v, want the reason of the failed observation", err)
	}
	if rounds != 1 {
		t.Fatalf("rounds = %d, want exactly one", rounds)
	}
}

// TestTheBodyOfAnAnnouncementOfAnotherAccountIsNeverRead pins that the account
// to observe comes from the envelope and never from the body: a body that names
// another account changes nothing about which directory this device reads.
func TestTheBodyOfAnAnnouncementOfAnotherAccountIsNeverRead(t *testing.T) {
	c, _, observed := newAnnouncingConversation()

	body := []byte(`{"detail":{"userID":"carol","deviceID":"carol-1","revokesTrust":true}}`)
	if err := c.doNotification(context.Background(), peerAnnouncement("bob", body)); err != nil {
		t.Fatalf("the body of the announcement must not be read: %v", err)
	}
	if len(*observed) != 1 || (*observed)[0] != "bob" {
		t.Fatalf("observed = %v, want [bob]", *observed)
	}
}
