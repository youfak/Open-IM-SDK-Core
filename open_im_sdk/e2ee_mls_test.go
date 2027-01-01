// Copyright © 2023 OpenIM SDK. All rights reserved.
// Licensed under the GNU Affero General Public License, version 3.

package open_im_sdk

import (
	"context"
	"errors"
	"testing"

	"github.com/openimsdk/openim-sdk-core/v3/pkg/ccontext"
)

// Every path that asks for group encryption starts by refusing plaintext, so a
// call that fails later still leaves a client that refuses to send in the
// clear.

func TestEnableMLSE2EERefusesPlaintextWhenNoDeviceIdentityExists(t *testing.T) {
	u := newE2EEContext()

	err := u.EnableMLSE2EE(e2eeContext())
	if !errors.Is(err, errNoDeviceSession) {
		t.Fatalf("err = %v, want errNoDeviceSession", err)
	}
	policy := u.conversation.E2EEPolicy()
	if policy.MLSEngine != nil {
		t.Fatal("no group engine may be installed when the enable failed")
	}
	if !policy.Required {
		t.Fatal("the message path must refuse plaintext after a failed enable")
	}
}

func TestEnableMLSE2EERefusesWithoutAnOperationID(t *testing.T) {
	u := newE2EEContext()

	if err := u.EnableMLSE2EE(context.Background()); err == nil {
		t.Fatal("a call without an operation identifier must be refused")
	}
	if !u.conversation.E2EEPolicy().Required {
		t.Fatal("the message path must refuse plaintext after a failed enable")
	}
}

func TestEnableMLSE2EERefusesWhenTheSDKIsNotInitialised(t *testing.T) {
	u := newE2EEContext()
	u.info = &ccontext.GlobalConfig{}

	if err := u.EnableMLSE2EE(e2eeContext()); err == nil {
		t.Fatal("a call before InitSDK must be refused")
	}
	if !u.conversation.E2EEPolicy().Required {
		t.Fatal("the message path must refuse plaintext after a failed enable")
	}
}

func TestPublishMLSKeyPackagesRequiresAnInstalledEngine(t *testing.T) {
	u := newE2EEContext()

	if err := u.PublishMLSKeyPackages(e2eeContext(), 10); !errors.Is(err, errNoMLSEngine) {
		t.Fatalf("err = %v, want errNoMLSEngine", err)
	}
}

func TestPublishMLSKeyPackagesRefusesANonPositiveCount(t *testing.T) {
	u := newE2EEContext()

	if err := u.PublishMLSKeyPackages(e2eeContext(), 0); err == nil {
		t.Fatal("a non-positive count must be refused")
	}
}

func TestPublishMLSDirectoryEntryRequiresAnInstalledEngine(t *testing.T) {
	u := newE2EEContext()

	if err := u.PublishMLSDirectoryEntry(e2eeContext()); !errors.Is(err, errNoMLSEngine) {
		t.Fatalf("err = %v, want errNoMLSEngine", err)
	}
}
