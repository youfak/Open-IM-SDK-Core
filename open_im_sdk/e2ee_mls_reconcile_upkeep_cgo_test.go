// Copyright © 2023 OpenIM SDK. All rights reserved.
// Licensed under the GNU Affero General Public License, version 3.

//go:build e2ee_cgo

package open_im_sdk

import (
	"testing"
)

// A device that holds no group has nothing to reconcile, and a round of it
// performs nothing.
func TestReconcileMLSGroupsDoesNothingForADeviceWithoutGroups(t *testing.T) {
	u, _ := groupContext(t, &stubKeyPackageServer{})

	if err := u.reconcileMLSGroups(e2eeContext()); err != nil {
		t.Fatalf("a device without a group has nothing to reconcile: %v", err)
	}
}

// The upkeep belongs to the group engine: it runs while the engine serves the
// message path and it ends when the engine is closed.
func TestMLSE2EEStartsAndStopsTheReconciliation(t *testing.T) {
	session := openPolicySession(t, newMemoryDeviceStorage(), &stubKeyPackageServer{})
	defer func() { _ = session.Close() }()

	u := policyContextFor(session)
	if u.mlsReconciliationRunning() {
		t.Fatal("no upkeep may run before the group engine is installed")
	}
	if err := u.EnableMLSE2EE(e2eeContext()); err != nil {
		t.Fatalf("EnableMLSE2EE: %v", err)
	}
	if !u.mlsReconciliationRunning() {
		t.Fatal("installing the group engine must start the upkeep")
	}

	u.closeMLSEngine(e2eeContext())
	if u.mlsReconciliationRunning() {
		t.Fatal("closing the group engine must end the upkeep")
	}
}
