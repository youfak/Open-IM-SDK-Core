// Copyright © 2023 OpenIM SDK. All rights reserved.
// Licensed under the GNU Affero General Public License, version 3.

package open_im_sdk

import (
	"context"
	"errors"
	"testing"

	conv "github.com/openimsdk/openim-sdk-core/v3/internal/conversation_msg"
	"github.com/openimsdk/openim-sdk-core/v3/pkg/ccontext"
	"github.com/openimsdk/openim-sdk-core/v3/sdk_struct"
)

// newE2EEContext returns a user context that carries a configuration and a
// message path, without starting the connection machinery.
func newE2EEContext() *UserContext {
	u := &UserContext{
		conversation: &conv.Conversation{},
		info: &ccontext.GlobalConfig{
			UserID: "user-1",
			IMConfig: &sdk_struct.IMConfig{
				TenantID:   "tenant-1",
				ApiAddr:    "http://127.0.0.1:1",
				PlatformID: 1,
			},
		},
		ctx: context.Background(),
	}
	u.setLoginStatus(Logged)
	return u
}

func e2eeContext() context.Context {
	return ccontext.WithOperationID(context.Background(), "op-e2ee-1")
}

func TestEnableSignalE2EERefusesPlaintextWhenNoDeviceIdentityExists(t *testing.T) {
	u := newE2EEContext()

	err := u.EnableSignalE2EE(e2eeContext(), "signal/pqxdh-triple-ratchet/v1")
	if !errors.Is(err, errNoDeviceSession) {
		t.Fatalf("err = %v, want errNoDeviceSession", err)
	}
	policy := u.conversation.E2EEPolicy()
	if policy.Engine != nil {
		t.Fatal("no engine may be installed when the enable failed")
	}
	if !policy.Required {
		t.Fatal("the message path must refuse plaintext after a failed enable")
	}
}

func TestEnableSignalE2EERefusesWithoutAnOperationID(t *testing.T) {
	u := newE2EEContext()

	if err := u.EnableSignalE2EE(context.Background(), "signal/pqxdh-triple-ratchet/v1"); err == nil {
		t.Fatal("a call without an operation identifier must be refused")
	}
	if !u.conversation.E2EEPolicy().Required {
		t.Fatal("the message path must refuse plaintext after a failed enable")
	}
}

func TestEnableSignalE2EERefusesWhenTheSDKIsNotInitialised(t *testing.T) {
	u := newE2EEContext()
	u.info = &ccontext.GlobalConfig{}

	if err := u.EnableSignalE2EE(e2eeContext(), "signal/pqxdh-triple-ratchet/v1"); err == nil {
		t.Fatal("a call before InitSDK must be refused")
	}
	if !u.conversation.E2EEPolicy().Required {
		t.Fatal("the message path must refuse plaintext after a failed enable")
	}
}

func TestEnableSignalE2EERefusesAnEmptyCipherSuite(t *testing.T) {
	u := newE2EEContext()

	if err := u.EnableSignalE2EE(e2eeContext(), ""); err == nil {
		t.Fatal("an empty cipher suite must be refused")
	}
	if !u.conversation.E2EEPolicy().Required {
		t.Fatal("the message path must refuse plaintext after a failed enable")
	}
}

func TestPublishSignalKeyPackagesRequiresAnInstalledEngine(t *testing.T) {
	u := newE2EEContext()

	if err := u.PublishSignalKeyPackages(e2eeContext(), 10); !errors.Is(err, errNoSignalEngine) {
		t.Fatalf("err = %v, want errNoSignalEngine", err)
	}
}

// The identity a peer binds a session to is the Signal identity of this
// device, so registration and the directory entry must both publish it.
func TestRegisterSignalDeviceRequiresAnInstalledEngine(t *testing.T) {
	u := newE2EEContext()

	if err := u.RegisterSignalDevice(e2eeContext(), 1, "device"); !errors.Is(err, errNoSignalEngine) {
		t.Fatalf("err = %v, want errNoSignalEngine", err)
	}
}

func TestPublishSignalDirectoryEntryRequiresAnInstalledEngine(t *testing.T) {
	u := newE2EEContext()

	if err := u.PublishSignalDirectoryEntry(e2eeContext()); !errors.Is(err, errNoSignalEngine) {
		t.Fatalf("err = %v, want errNoSignalEngine", err)
	}
}

func TestPublishSignalKeyPackagesRefusesANonPositiveCount(t *testing.T) {
	u := newE2EEContext()

	if err := u.PublishSignalKeyPackages(e2eeContext(), 0); err == nil {
		t.Fatal("a non-positive count must be refused")
	}
}
