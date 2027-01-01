// Copyright © 2023 OpenIM SDK. All rights reserved.
// Licensed under the GNU Affero General Public License, version 3.

package open_im_sdk

import (
	"context"
	"errors"
	"testing"
)

// The gates of the control message surface hold on every build.
//
// The order is fixed: an incomplete request and a missing operation
// identifier are refused before the engine is consulted, so a caller learns
// what it got wrong instead of being told that no engine is installed.

func TestSendMLSCommitRefusesAnIncompleteRequest(t *testing.T) {
	u := newE2EEContext()

	cases := map[string]func() error{
		"no conversation": func() error {
			return u.SendMLSCommit(e2eeContext(), "", "group-1", "c1", []byte("commit"))
		},
		"no group": func() error {
			return u.SendMLSCommit(e2eeContext(), "g_group-1", "", "c1", []byte("commit"))
		},
		"no message id": func() error {
			return u.SendMLSCommit(e2eeContext(), "g_group-1", "group-1", "", []byte("commit"))
		},
		"no commit": func() error {
			return u.SendMLSCommit(e2eeContext(), "g_group-1", "group-1", "c1", nil)
		},
	}
	for name, run := range cases {
		err := run()
		if err == nil {
			t.Fatalf("%s: an incomplete request must be refused", name)
		}
		if errors.Is(err, errNoMLSEngine) {
			t.Fatalf("%s: the request gate must run before the engine gate: %v", name, err)
		}
	}
}

func TestSendMLSCommitRequiresAnInstalledEngine(t *testing.T) {
	u := newE2EEContext()

	if err := u.SendMLSCommit(e2eeContext(), "g_group-1", "group-1", "c1", []byte("commit")); !errors.Is(err, errNoMLSEngine) {
		t.Fatalf("err = %v, want errNoMLSEngine", err)
	}
}

func TestSendMLSWelcomeRequiresAnInstalledEngine(t *testing.T) {
	u := newE2EEContext()

	if err := u.SendMLSWelcome(e2eeContext(), "g_group-1", "group-1", "c1", []byte("welcome")); !errors.Is(err, errNoMLSEngine) {
		t.Fatalf("err = %v, want errNoMLSEngine", err)
	}
}

func TestSendMLSControlRefusesWithoutAnOperationID(t *testing.T) {
	u := newE2EEContext()

	err := u.SendMLSCommit(context.Background(), "g_group-1", "group-1", "c1", []byte("commit"))
	if err == nil {
		t.Fatal("a call without an operation identifier must be refused")
	}
	if errors.Is(err, errNoMLSEngine) {
		t.Fatalf("the operation identifier gate must run before the engine gate: %v", err)
	}
}

func TestSendMLSControlRefusesWhenTheSDKIsNotInitialised(t *testing.T) {
	previous := IMUserContext
	IMUserContext = nil
	defer func() { IMUserContext = previous }()

	if err := SendMLSCommit("op-1", "g_group-1", "group-1", "c1", []byte("commit")); err == nil {
		t.Fatal("a call before InitSDK must be refused")
	}
	if err := SendMLSWelcome("op-1", "g_group-1", "group-1", "c1", []byte("welcome")); err == nil {
		t.Fatal("a call before InitSDK must be refused")
	}
}