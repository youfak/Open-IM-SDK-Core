// Copyright © 2023 OpenIM SDK. All rights reserved.
// Licensed under the GNU Affero General Public License, version 3.

//go:build e2ee_cgo

package open_im_sdk

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/openimsdk/openim-sdk-core/v3/pkg/e2eemls"
	"github.com/openimsdk/openim-sdk-core/v3/pkg/identity"
)

// groupPolicyFailingStorage refuses to store a group policy record, and stores
// everything else.
type groupPolicyFailingStorage struct {
	*memoryDeviceStorage
}

func (g *groupPolicyFailingStorage) Put(ctx context.Context, key string, value []byte) error {
	if strings.HasPrefix(key, "e2ee.policy.group.v1.") {
		return identity.ErrStorageFailure
	}
	return g.memoryDeviceStorage.Put(ctx, key, value)
}

// overwriteGroupPolicyRecord replaces every stored group policy record with
// raw.
func (m *memoryDeviceStorage) overwriteGroupPolicyRecord(raw []byte) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for k := range m.values {
		if strings.HasPrefix(k, "e2ee.policy.group.v1.") {
			m.values[k] = append([]byte(nil), raw...)
		}
	}
}

// deleteGroupPolicyRecord removes every stored group policy record, the way a
// build that installed the group engine without recording it leaves it.
func (m *memoryDeviceStorage) deleteGroupPolicyRecord() {
	m.mu.Lock()
	defer m.mu.Unlock()
	for k := range m.values {
		if strings.HasPrefix(k, "e2ee.policy.group.v1.") {
			delete(m.values, k)
		}
	}
}

// damageMLSState replaces every stored MLS protocol state with raw.
func (m *memoryDeviceStorage) damageMLSState(raw []byte) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for k := range m.values {
		if strings.HasPrefix(k, "e2ee.mls.v1.") {
			m.values[k] = append([]byte(nil), raw...)
		}
	}
}

// Enabling group encryption records the group policy of this account and this
// device, so that a later run restores it without being asked again.
func TestEnableMLSE2EERecordsTheGroupPolicy(t *testing.T) {
	server := &stubKeyPackageServer{}
	session := openPolicySession(t, newMemoryDeviceStorage(), server)
	defer func() { _ = session.Close() }()

	u := policyContextFor(session)
	if err := u.EnableMLSE2EE(e2eeContext()); err != nil {
		t.Fatalf("EnableMLSE2EE: %v", err)
	}
	defer u.closeMLSEngine(context.Background())

	rec, err := session.E2EEPolicyStore().LoadGroup(context.Background(), "user-1", session.DeviceID())
	if err != nil {
		t.Fatalf("the group policy must be recorded: %v", err)
	}
	if rec.CipherSuite != e2eemls.CipherSuite {
		t.Fatalf("recorded group cipher suite = %q, want %q", rec.CipherSuite, e2eemls.CipherSuite)
	}
}

// A device whose group policy cannot be recorded never receives a group
// engine: an engine whose policy is lost on the next run would serve a group
// the client cannot account for. The single chat engine stays as it is.
func TestEnableMLSE2EERefusesWhenTheGroupPolicyCannotBeRecorded(t *testing.T) {
	server := &stubKeyPackageServer{}
	session := openPolicySession(t, &groupPolicyFailingStorage{memoryDeviceStorage: newMemoryDeviceStorage()}, server)
	defer func() { _ = session.Close() }()

	u := policyContextFor(session)
	if err := u.EnableSignalE2EE(e2eeContext(), policySuite); err != nil {
		t.Fatalf("EnableSignalE2EE: %v", err)
	}
	defer u.closeSignalEngine(context.Background())

	err := u.EnableMLSE2EE(e2eeContext())
	if err == nil {
		t.Fatal("an enable that cannot record its group policy must be refused")
	}
	if u.conversation.E2EEPolicy().MLSEngine != nil {
		t.Fatal("no group engine may be installed when the group policy was not recorded")
	}
	if u.mlsEngineOrNil() != nil {
		t.Fatal("no group engine may be held when the group policy was not recorded")
	}
	if u.conversation.E2EEPolicy().Engine == nil {
		t.Fatal("the single chat engine must stay installed")
	}
	if !u.conversation.E2EEPolicy().Required {
		t.Fatal("the message path must keep refusing plaintext")
	}
}

// An engine an earlier build installed without recording it is recorded by
// the next enable, so a later restart can restore it.
func TestEnableMLSE2EERecordsTheGroupPolicyOfAnInstalledEngine(t *testing.T) {
	storage := newMemoryDeviceStorage()
	server := &stubKeyPackageServer{}
	session := openPolicySession(t, storage, server)
	defer func() { _ = session.Close() }()

	u := policyContextFor(session)
	if err := u.EnableMLSE2EE(e2eeContext()); err != nil {
		t.Fatalf("first EnableMLSE2EE: %v", err)
	}
	defer u.closeMLSEngine(context.Background())
	storage.deleteGroupPolicyRecord()

	if err := u.EnableMLSE2EE(e2eeContext()); err != nil {
		t.Fatalf("second EnableMLSE2EE: %v", err)
	}
	if _, err := session.E2EEPolicyStore().LoadGroup(context.Background(), "user-1", session.DeviceID()); err != nil {
		t.Fatalf("the group policy of an installed engine must be recorded: %v", err)
	}
}

// Enabling the single chat protocol must not take the group protocol out of
// the message path.
func TestEnableSignalE2EEKeepsTheInstalledGroupEngine(t *testing.T) {
	server := &stubKeyPackageServer{}
	session := openPolicySession(t, newMemoryDeviceStorage(), server)
	defer func() { _ = session.Close() }()

	u := policyContextFor(session)
	if err := u.EnableMLSE2EE(e2eeContext()); err != nil {
		t.Fatalf("EnableMLSE2EE: %v", err)
	}
	defer u.closeMLSEngine(context.Background())
	if err := u.EnableSignalE2EE(e2eeContext(), policySuite); err != nil {
		t.Fatalf("EnableSignalE2EE: %v", err)
	}
	defer u.closeSignalEngine(context.Background())

	policy := u.conversation.E2EEPolicy()
	if policy.Engine == nil {
		t.Fatal("the single chat engine must be installed")
	}
	if policy.MLSEngine == nil {
		t.Fatal("the group engine must stay in the message path")
	}
	if !policy.Required {
		t.Fatal("the message path must refuse plaintext")
	}
}

// A closed group device must leave the message path, so that nothing can
// reach a device that is being closed.
func TestCloseMLSEngineRemovesTheGroupEngineFromTheMessagePath(t *testing.T) {
	server := &stubKeyPackageServer{}
	session := openPolicySession(t, newMemoryDeviceStorage(), server)
	defer func() { _ = session.Close() }()

	u := policyContextFor(session)
	if err := u.EnableMLSE2EE(e2eeContext()); err != nil {
		t.Fatalf("EnableMLSE2EE: %v", err)
	}
	u.closeMLSEngine(context.Background())

	policy := u.conversation.E2EEPolicy()
	if policy.MLSEngine != nil {
		t.Fatal("the message path must hold no group engine after it was closed")
	}
	if !policy.Required {
		t.Fatal("the message path must keep refusing plaintext")
	}
}

// A second run over the same protected storage restores group encryption
// without the application asking for it again, and keeps the group identity
// the first run published.
func TestRestoreE2EEPolicyReinstallsTheGroupEngine(t *testing.T) {
	storage := newMemoryDeviceStorage()
	server := &stubKeyPackageServer{}
	ctx := context.Background()

	first := openPolicySession(t, storage, server)
	u1 := policyContextFor(first)
	if err := u1.EnableSignalE2EE(e2eeContext(), policySuite); err != nil {
		t.Fatalf("first EnableSignalE2EE: %v", err)
	}
	if err := u1.EnableMLSE2EE(e2eeContext()); err != nil {
		t.Fatalf("first EnableMLSE2EE: %v", err)
	}
	firstKey, err := u1.mlsDevice.SignaturePublicKey()
	if err != nil {
		t.Fatalf("first SignaturePublicKey: %v", err)
	}

	// The application shuts down.
	u1.closeMLSEngine(ctx)
	u1.closeSignalEngine(ctx)
	if err := first.Close(); err != nil {
		t.Fatalf("first session Close: %v", err)
	}

	second := openPolicySession(t, storage, server)
	defer func() { _ = second.Close() }()
	u2 := policyContextFor(second)
	defer u2.closeSignalEngine(ctx)
	defer u2.closeMLSEngine(ctx)

	// The application never calls EnableMLSE2EE again.
	u2.restoreE2EEPolicy(e2eeContext())

	policy := u2.conversation.E2EEPolicy()
	if policy.Engine == nil {
		t.Fatalf("the recorded policy must reinstall the single chat engine: %v", u2.E2EEStatus().Reason)
	}
	if policy.MLSEngine == nil {
		t.Fatalf("the recorded group policy must reinstall the group engine: %v", u2.E2EEStatus().Reason)
	}
	if !policy.Required {
		t.Fatal("the message path must keep refusing plaintext")
	}
	status := u2.E2EEStatus()
	if status.State != E2EEStateActive {
		t.Fatalf("state = %q, want %q (%v)", status.State, E2EEStateActive, status.Reason)
	}
	if !status.MLSActive {
		t.Fatal("the status must report that the group engine is installed")
	}
	secondKey, err := u2.mlsDevice.SignaturePublicKey()
	if err != nil {
		t.Fatalf("second SignaturePublicKey: %v", err)
	}
	if string(firstKey) != string(secondKey) {
		t.Fatal("the restored engine changed the mls identity the first run published")
	}
}

// Without a group record this account and device never enabled group
// encryption: the session serves single chats and keeps refusing every group
// message.
func TestRestoreE2EEPolicyLeavesTheGroupEngineOutWithoutAGroupRecord(t *testing.T) {
	storage := newMemoryDeviceStorage()
	server := &stubKeyPackageServer{}
	ctx := context.Background()

	first := openPolicySession(t, storage, server)
	u1 := policyContextFor(first)
	if err := u1.EnableSignalE2EE(e2eeContext(), policySuite); err != nil {
		t.Fatalf("first EnableSignalE2EE: %v", err)
	}
	u1.closeSignalEngine(ctx)
	if err := first.Close(); err != nil {
		t.Fatalf("first session Close: %v", err)
	}

	second := openPolicySession(t, storage, server)
	defer func() { _ = second.Close() }()
	u2 := policyContextFor(second)
	defer u2.closeSignalEngine(ctx)

	u2.restoreE2EEPolicy(e2eeContext())

	policy := u2.conversation.E2EEPolicy()
	if policy.Engine == nil {
		t.Fatalf("the recorded policy must reinstall the single chat engine: %v", u2.E2EEStatus().Reason)
	}
	if policy.MLSEngine != nil {
		t.Fatal("no group engine may be installed without a recorded group policy")
	}
	status := u2.E2EEStatus()
	if status.State != E2EEStateActive {
		t.Fatalf("state = %q, want %q (%v)", status.State, E2EEStateActive, status.Reason)
	}
	if status.MLSActive {
		t.Fatal("the status must not report a group engine")
	}
}

// A group record that exists but cannot be read keeps refusing to send, and is
// never treated as if group encryption had never been enabled.
func TestRestoreE2EEPolicyRefusesWhenTheGroupRecordIsDamaged(t *testing.T) {
	storage := newMemoryDeviceStorage()
	server := &stubKeyPackageServer{}
	ctx := context.Background()

	first := openPolicySession(t, storage, server)
	u1 := policyContextFor(first)
	if err := u1.EnableSignalE2EE(e2eeContext(), policySuite); err != nil {
		t.Fatalf("first EnableSignalE2EE: %v", err)
	}
	if err := u1.EnableMLSE2EE(e2eeContext()); err != nil {
		t.Fatalf("first EnableMLSE2EE: %v", err)
	}
	u1.closeMLSEngine(ctx)
	u1.closeSignalEngine(ctx)
	if err := first.Close(); err != nil {
		t.Fatalf("first session Close: %v", err)
	}
	storage.overwriteGroupPolicyRecord([]byte("not-json"))

	second := openPolicySession(t, storage, server)
	defer func() { _ = second.Close() }()
	u2 := policyContextFor(second)

	u2.restoreE2EEPolicy(e2eeContext())

	policy := u2.conversation.E2EEPolicy()
	if policy.Engine != nil || policy.MLSEngine != nil {
		t.Fatal("no engine may be installed when the group policy cannot be confirmed")
	}
	if !policy.Required {
		t.Fatal("the message path must refuse plaintext when the group record is damaged")
	}
	status := u2.E2EEStatus()
	if status.State != E2EEStateRecovery {
		t.Fatalf("state = %q, want %q", status.State, E2EEStateRecovery)
	}
	if status.Reason == nil {
		t.Fatal("a recovery state must carry its reason")
	}
	if u2.mlsEngineOrNil() != nil {
		t.Fatal("a session in recovery must hold no group engine")
	}
}

// A group record that names another cipher suite is not honoured: this build
// speaks one suite and never downgrades to another.
func TestRestoreE2EEPolicyRefusesAnotherGroupCipherSuite(t *testing.T) {
	storage := newMemoryDeviceStorage()
	server := &stubKeyPackageServer{}
	ctx := context.Background()

	first := openPolicySession(t, storage, server)
	u1 := policyContextFor(first)
	if err := u1.EnableSignalE2EE(e2eeContext(), policySuite); err != nil {
		t.Fatalf("first EnableSignalE2EE: %v", err)
	}
	if err := first.E2EEPolicyStore().EnableGroup(ctx, "user-1", first.DeviceID(),
		"MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519", time.Now().UnixMilli()); err != nil {
		t.Fatalf("EnableGroup: %v", err)
	}
	u1.closeSignalEngine(ctx)
	if err := first.Close(); err != nil {
		t.Fatalf("first session Close: %v", err)
	}

	second := openPolicySession(t, storage, server)
	defer func() { _ = second.Close() }()
	u2 := policyContextFor(second)

	u2.restoreE2EEPolicy(e2eeContext())

	policy := u2.conversation.E2EEPolicy()
	if policy.Engine != nil || policy.MLSEngine != nil {
		t.Fatal("no engine may be installed for a group cipher suite this build does not speak")
	}
	if !policy.Required {
		t.Fatal("the message path must refuse plaintext for a group cipher suite this build does not speak")
	}
	status := u2.E2EEStatus()
	if status.State != E2EEStateRecovery {
		t.Fatalf("state = %q, want %q", status.State, E2EEStateRecovery)
	}
	if status.Reason == nil {
		t.Fatal("a recovery state must carry its reason")
	}
}

// A recorded group policy whose device cannot be opened keeps refusing to
// send: a fresh device would change the identity a peer already bound and
// would orphan every KeyPackage already published.
func TestRestoreE2EEPolicyRefusesWhenTheGroupDeviceCannotBeOpened(t *testing.T) {
	storage := newMemoryDeviceStorage()
	server := &stubKeyPackageServer{}
	ctx := context.Background()

	first := openPolicySession(t, storage, server)
	u1 := policyContextFor(first)
	if err := u1.EnableSignalE2EE(e2eeContext(), policySuite); err != nil {
		t.Fatalf("first EnableSignalE2EE: %v", err)
	}
	if err := u1.EnableMLSE2EE(e2eeContext()); err != nil {
		t.Fatalf("first EnableMLSE2EE: %v", err)
	}
	u1.closeMLSEngine(ctx)
	u1.closeSignalEngine(ctx)
	if err := first.Close(); err != nil {
		t.Fatalf("first session Close: %v", err)
	}
	storage.damageMLSState([]byte("damaged"))

	second := openPolicySession(t, storage, server)
	defer func() { _ = second.Close() }()
	u2 := policyContextFor(second)

	u2.restoreE2EEPolicy(e2eeContext())

	policy := u2.conversation.E2EEPolicy()
	if policy.Engine != nil || policy.MLSEngine != nil {
		t.Fatal("no engine may be installed when the group device cannot be opened")
	}
	if !policy.Required {
		t.Fatal("the message path must refuse plaintext when the group device cannot be opened")
	}
	status := u2.E2EEStatus()
	if status.State != E2EEStateRecovery {
		t.Fatalf("state = %q, want %q", status.State, E2EEStateRecovery)
	}
	if status.Reason == nil {
		t.Fatal("a recovery state must carry its reason")
	}
	if u2.mlsEngineOrNil() != nil {
		t.Fatal("a session in recovery must hold no group engine")
	}
}
