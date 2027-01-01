// Copyright © 2023 OpenIM SDK. All rights reserved.
// Licensed under the GNU Affero General Public License, version 3.

//go:build e2ee_cgo

package open_im_sdk

import (
	"context"
	"errors"
	"testing"

	"github.com/openimsdk/openim-sdk-core/v3/pkg/crypto"
	"github.com/openimsdk/openim-sdk-core/v3/pkg/deviceapi"
	"github.com/openimsdk/openim-sdk-core/v3/pkg/deviceenroll"
	"github.com/openimsdk/openim-sdk-core/v3/pkg/e2eemls"
)

const membersConversation = "g_members"

// failingDirectoryServer refuses every directory read and answers everything
// else the way stubKeyPackageServer does.
type failingDirectoryServer struct {
	*stubKeyPackageServer
}

func (s *failingDirectoryServer) post(ctx context.Context, api string, req, resp any) error {
	if api == deviceapi.RouteGetDirectoryEntries {
		return errors.New("test: the directory is unavailable")
	}
	return s.stubKeyPackageServer.post(ctx, api, req, resp)
}

func openSessionWithPost(t *testing.T, post func(context.Context, string, any, any) error) *deviceenroll.Session {
	t.Helper()
	session, err := deviceenroll.Open(context.Background(), deviceenroll.Config{
		AccountID: "user-1",
		TenantID:  "tenant-1",
		Storage:   newMemoryDeviceStorage(),
		Post:      post,
	})
	if err != nil {
		t.Fatalf("deviceenroll.Open: %v", err)
	}
	return session
}

// groupContext returns a session whose group engine is installed.
func groupContext(t *testing.T, server *stubKeyPackageServer) (*UserContext, *deviceenroll.Session) {
	t.Helper()
	session := openPolicySession(t, newMemoryDeviceStorage(), server)
	u := policyContextFor(session)
	if err := u.EnableMLSE2EE(e2eeContext()); err != nil {
		t.Fatalf("EnableMLSE2EE: %v", err)
	}
	t.Cleanup(func() {
		u.closeMLSEngine(context.Background())
		_ = session.Close()
	})
	return u, session
}

func TestGetMLSGroupMembersReportsTheDevicesOfTheGroup(t *testing.T) {
	u, session := groupContext(t, &stubKeyPackageServer{})

	if err := u.mlsEngineOrNil().CreateGroup(e2eeContext(), membersConversation); err != nil {
		t.Fatalf("CreateGroup: %v", err)
	}
	members, err := u.GetMLSGroupMembers(e2eeContext(), membersConversation)
	if err != nil {
		t.Fatalf("GetMLSGroupMembers: %v", err)
	}
	if len(members) != 1 {
		t.Fatalf("members = %v, want this device only", members)
	}
	if members[0].UserID != "user-1" || members[0].DeviceID != session.DeviceID() {
		t.Fatalf("member = %+v, want user-1 on %s", members[0], session.DeviceID())
	}
}

func TestGetMLSGroupMembersRefusesAConversationWithoutAGroup(t *testing.T) {
	u, _ := groupContext(t, &stubKeyPackageServer{})

	if _, err := u.GetMLSGroupMembers(e2eeContext(), "g_unknown"); !errors.Is(err, crypto.ErrMLSGroupNotFound) {
		t.Fatalf("err = %v, want crypto.ErrMLSGroupNotFound", err)
	}
}

// A session in recovery holds no group device, so it answers nothing about
// membership.
func TestGetMLSGroupMembersIsRefusedInRecovery(t *testing.T) {
	u, _ := groupContext(t, &stubKeyPackageServer{})
	if err := u.mlsEngineOrNil().CreateGroup(e2eeContext(), membersConversation); err != nil {
		t.Fatalf("CreateGroup: %v", err)
	}

	u.refuseE2EE(errors.New("refused for this test"))

	if _, err := u.GetMLSGroupMembers(e2eeContext(), membersConversation); !errors.Is(err, errNoMLSEngine) {
		t.Fatalf("err = %v, want errNoMLSEngine", err)
	}
	if _, err := u.ReconcileMLSGroup(e2eeContext(), membersConversation, []string{"user-1"}); !errors.Is(err, errNoMLSEngine) {
		t.Fatalf("err = %v, want errNoMLSEngine", err)
	}
}

// A group that already holds exactly the eligible devices of the accounts
// needs no change, and asking for a plan changes nothing.
func TestReconcileMLSGroupPlansNothingForAGroupThatHoldsTheEligibleDevices(t *testing.T) {
	server := &stubKeyPackageServer{}
	u, _ := groupContext(t, server)

	if err := u.EnableSignalE2EE(e2eeContext(), policySuite); err != nil {
		t.Fatalf("EnableSignalE2EE: %v", err)
	}
	defer u.closeSignalEngine(context.Background())
	if err := u.mlsEngineOrNil().CreateGroup(e2eeContext(), membersConversation); err != nil {
		t.Fatalf("CreateGroup: %v", err)
	}
	if err := u.PublishMLSDirectoryEntry(e2eeContext()); err != nil {
		t.Fatalf("PublishMLSDirectoryEntry: %v", err)
	}

	plan, err := u.ReconcileMLSGroup(e2eeContext(), membersConversation, []string{"user-1"})
	if err != nil {
		t.Fatalf("ReconcileMLSGroup: %v", err)
	}
	if len(plan.Add) != 0 || len(plan.Remove) != 0 {
		t.Fatalf("plan = %+v, want no change", plan)
	}

	members, err := u.GetMLSGroupMembers(e2eeContext(), membersConversation)
	if err != nil {
		t.Fatalf("GetMLSGroupMembers: %v", err)
	}
	if len(members) != 1 {
		t.Fatalf("members = %v, want this device only", members)
	}
}

// An account that publishes no device contributes no eligible device and is
// not an error.
func TestReconcileMLSGroupAcceptsAnAccountWithoutADevice(t *testing.T) {
	u, _ := groupContext(t, &stubKeyPackageServer{})
	if err := u.mlsEngineOrNil().CreateGroup(e2eeContext(), membersConversation); err != nil {
		t.Fatalf("CreateGroup: %v", err)
	}

	plan, err := u.ReconcileMLSGroup(e2eeContext(), membersConversation, []string{"user-1", "user-2"})
	if err != nil {
		t.Fatalf("ReconcileMLSGroup: %v", err)
	}
	if len(plan.Add) != 0 {
		t.Fatalf("plan.Add = %v, want none", plan.Add)
	}
	if len(plan.Remove) != 1 || plan.Remove[0].UserID != "user-1" {
		t.Fatalf("plan.Remove = %v, want this device: its account publishes no eligible entry", plan.Remove)
	}
}

// A device whose account is not listed still holds the group secrets, so the
// plan lists it for removal.
func TestReconcileMLSGroupListsAMemberWhoseAccountIsNotGiven(t *testing.T) {
	u, session := groupContext(t, &stubKeyPackageServer{})
	if err := u.mlsEngineOrNil().CreateGroup(e2eeContext(), membersConversation); err != nil {
		t.Fatalf("CreateGroup: %v", err)
	}

	plan, err := u.ReconcileMLSGroup(e2eeContext(), membersConversation, []string{"user-2"})
	if err != nil {
		t.Fatalf("ReconcileMLSGroup: %v", err)
	}
	if len(plan.Add) != 0 {
		t.Fatalf("plan.Add = %v, want none", plan.Add)
	}
	if len(plan.Remove) != 1 {
		t.Fatalf("plan.Remove = %v, want exactly this device", plan.Remove)
	}
	if plan.Remove[0].UserID != "user-1" || plan.Remove[0].DeviceID != session.DeviceID() {
		t.Fatalf("plan.Remove[0] = %+v, want user-1 on %s", plan.Remove[0], session.DeviceID())
	}
}

// A directory that cannot be read refuses the whole plan: a plan built from a
// directory that could not be read could remove a device that is still
// authorized.
func TestReconcileMLSGroupRefusesWhenTheDirectoryCannotBeRead(t *testing.T) {
	server := &failingDirectoryServer{&stubKeyPackageServer{}}
	session := openSessionWithPost(t, server.post)
	defer func() { _ = session.Close() }()

	u := policyContextFor(session)
	if err := u.EnableMLSE2EE(e2eeContext()); err != nil {
		t.Fatalf("EnableMLSE2EE: %v", err)
	}
	defer u.closeMLSEngine(context.Background())
	if err := u.mlsEngineOrNil().CreateGroup(e2eeContext(), membersConversation); err != nil {
		t.Fatalf("CreateGroup: %v", err)
	}

	plan, err := u.ReconcileMLSGroup(e2eeContext(), membersConversation, []string{"user-1"})
	if !errors.Is(err, e2eemls.ErrDeviceNotReady) {
		t.Fatalf("err = %v, want e2eemls.ErrDeviceNotReady", err)
	}
	if len(plan.Add) != 0 || len(plan.Remove) != 0 {
		t.Fatalf("plan = %+v, want no change", plan)
	}
}

func TestReconcileMLSGroupRefusesAConversationWithoutAGroup(t *testing.T) {
	u, _ := groupContext(t, &stubKeyPackageServer{})

	if _, err := u.ReconcileMLSGroup(e2eeContext(), "g_unknown", []string{"user-1"}); !errors.Is(err, crypto.ErrMLSGroupNotFound) {
		t.Fatalf("err = %v, want crypto.ErrMLSGroupNotFound", err)
	}
}
