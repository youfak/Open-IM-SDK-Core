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
	"testing"

	"github.com/openimsdk/openim-sdk-core/v3/pkg/constant"
	"github.com/openimsdk/protocol/sdkws"
)

// deviceRevocationNotification builds the notification the server sends to the
// account when its device directory changed.
func deviceRevocationNotification(content []byte) *sdkws.MsgData {
	return &sdkws.MsgData{
		ContentType: constant.DeviceRevocationNotification,
		SendID:      "user-a",
		RecvID:      "user-a",
		Seq:         7,
		Content:     content,
	}
}

// TestADeviceRevocationNotificationAsksForARoundOfReconciliation pins that the
// announcement of the server asks this device to reconcile, and that it is
// answered as handled.
func TestADeviceRevocationNotificationAsksForARoundOfReconciliation(t *testing.T) {
	c := &Conversation{}
	c.SetLoginUserID("user-a")
	var rounds int
	c.SetDeviceRevocationTrigger(func() { rounds++ })

	if err := c.doNotification(context.Background(), deviceRevocationNotification(nil)); err != nil {
		t.Fatalf("a device revocation notification must be handled: %v", err)
	}
	if rounds != 1 {
		t.Fatalf("rounds = %d, want exactly one", rounds)
	}
}

// TestADeviceRevocationNotificationCarriesNoAuthority pins that the body of the
// announcement is never read: a body that claims anything at all, or that is
// not even a notification element, changes nothing about what this device does.
// The conversation of this test has no database, so a handler that tried to
// act on the body would fail here instead of passing silently.
func TestADeviceRevocationNotificationCarriesNoAuthority(t *testing.T) {
	for name, content := range map[string][]byte{
		"a forged claim":   []byte(`{"detail":{"userID":"user-a","deviceID":"device-2","revokesTrust":true}}`),
		"a malformed body": []byte{0x00, 0xff, 0x10},
	} {
		t.Run(name, func(t *testing.T) {
			c := &Conversation{}
			c.SetLoginUserID("user-a")
			var rounds int
			c.SetDeviceRevocationTrigger(func() { rounds++ })

			if err := c.doNotification(context.Background(), deviceRevocationNotification(content)); err != nil {
				t.Fatalf("the body of the announcement must not be read: %v", err)
			}
			if rounds != 1 {
				t.Fatalf("rounds = %d, want exactly one", rounds)
			}
		})
	}
}

// TestADeviceRevocationNotificationWithoutATriggerIsReported pins that a device
// whose reconciliation is not wired reports the gap instead of swallowing the
// announcement: the reconnect trigger and the periodic round may still cover
// it, but the missing wiring must be visible.
func TestADeviceRevocationNotificationWithoutATriggerIsReported(t *testing.T) {
	c := &Conversation{}
	c.SetLoginUserID("user-a")

	if err := c.doNotification(context.Background(), deviceRevocationNotification(nil)); err == nil {
		t.Fatal("a device revocation notification without a wired trigger must be reported")
	}
}

// TestAnUnknownNotificationIsStillRefused pins that handling the device
// revocation announcement did not turn this dispatcher into a catch-all: an
// unknown content type is still refused.
func TestAnUnknownNotificationIsStillRefused(t *testing.T) {
	c := &Conversation{}
	c.SetLoginUserID("user-a")
	var rounds int
	c.SetDeviceRevocationTrigger(func() { rounds++ })

	unknown := &sdkws.MsgData{ContentType: 4999, SendID: "user-a", RecvID: "user-a", Seq: 8}
	if err := c.doNotification(context.Background(), unknown); err == nil {
		t.Fatal("an unknown content type must stay refused")
	}
	if rounds != 0 {
		t.Fatalf("an unknown content type must not ask for a round, got %d", rounds)
	}
}
