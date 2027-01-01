// Copyright © 2023 OpenIM SDK. All rights reserved.
// Licensed under the GNU Affero General Public License, version 3.

package open_im_sdk

import (
	"testing"
)

// There is no policy to confirm before an account is enrolled, so a fresh user
// context refuses to send in the clear from its very first moment.
func TestAFreshUserContextRefusesPlaintext(t *testing.T) {
	u := NewLoginMgr()
	u.initResources()

	if !u.conversation.E2EEPolicy().Required {
		t.Fatal("a fresh user context must refuse plaintext")
	}
	if u.conversation.E2EEPolicy().Engine != nil {
		t.Fatal("a fresh user context must not carry an engine")
	}
	status := u.E2EEStatus()
	if status.State != E2EEStateRecovery {
		t.Fatalf("state = %q, want %q", status.State, E2EEStateRecovery)
	}
	if status.Reason == nil {
		t.Fatal("a recovery state must carry its reason")
	}
}

// The global user context of this process reports the same state.
func TestGetE2EEStatusReportsTheGlobalUserContext(t *testing.T) {
	status := GetE2EEStatus()
	if status.State != E2EEStateRecovery {
		t.Fatalf("state = %q, want %q", status.State, E2EEStateRecovery)
	}
	if status.Reason == nil {
		t.Fatal("a recovery state must carry its reason")
	}
}

// A device without a device identity cannot confirm the policy of this
// account, and a policy that cannot be confirmed refuses to send.
func TestRestoreE2EEPolicyRefusesPlaintextWithoutADeviceIdentity(t *testing.T) {
	u := newE2EEContext()

	u.restoreE2EEPolicy(e2eeContext())

	if !u.conversation.E2EEPolicy().Required {
		t.Fatal("the message path must refuse plaintext when the policy cannot be confirmed")
	}
	if u.conversation.E2EEPolicy().Engine != nil {
		t.Fatal("no engine may be installed without a device identity")
	}
	status := u.E2EEStatus()
	if status.State != E2EEStateRecovery {
		t.Fatalf("state = %q, want %q", status.State, E2EEStateRecovery)
	}
	if status.Reason == nil {
		t.Fatal("a recovery state must carry its reason")
	}
}
