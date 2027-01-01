// Copyright © 2023 OpenIM SDK. All rights reserved.
// Licensed under the GNU Affero General Public License, version 3.

package open_im_sdk

import (
	"context"
	"errors"
	"testing"
)

// The gates of the group creation surface hold on every build.
//
// The order is fixed: an incomplete request and a missing operation
// identifier are refused before the engine is consulted.

const createConversation = "g_group-1"

func TestCreateMLSGroupRefusesAnIncompleteRequest(t *testing.T) {
	u := newE2EEContext()

	err := u.CreateMLSGroup(e2eeContext(), "")
	if err == nil {
		t.Fatal("a request without a conversation must be refused")
	}
	if errors.Is(err, errNoMLSEngine) {
		t.Fatalf("the request gate must run before the engine gate: %v", err)
	}
}

func TestCreateMLSGroupRequiresAnInstalledEngine(t *testing.T) {
	u := newE2EEContext()

	err := u.CreateMLSGroup(e2eeContext(), createConversation)
	if !errors.Is(err, errNoMLSEngine) {
		t.Fatalf("err = %v, want errNoMLSEngine", err)
	}
}

func TestCreateMLSGroupRefusesWithoutAnOperationID(t *testing.T) {
	u := newE2EEContext()

	err := u.CreateMLSGroup(context.Background(), createConversation)
	if err == nil {
		t.Fatal("a call without an operation identifier must be refused")
	}
	if errors.Is(err, errNoMLSEngine) {
		t.Fatalf("the operation identifier gate must run before the engine gate: %v", err)
	}
}

func TestCreateMLSGroupRefusesWhenTheSDKIsNotInitialised(t *testing.T) {
	previous := IMUserContext
	IMUserContext = nil
	defer func() { IMUserContext = previous }()

	if err := CreateMLSGroup("op-1", createConversation); err == nil {
		t.Fatal("a call before InitSDK must be refused")
	}
}

func TestCreateMLSGroupRefusesAnEmptyOperationIDAtThePackageLevel(t *testing.T) {
	previous := IMUserContext
	IMUserContext = newE2EEContext()
	defer func() { IMUserContext = previous }()

	if err := CreateMLSGroup("", createConversation); err == nil {
		t.Fatal("a call without an operation identifier must be refused")
	}
}
