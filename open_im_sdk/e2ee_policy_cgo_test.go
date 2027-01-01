// Copyright © 2023 OpenIM SDK. All rights reserved.
// Licensed under the GNU Affero General Public License, version 3.

//go:build e2ee_cgo

package open_im_sdk

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/openimsdk/openim-sdk-core/v3/pkg/ccontext"
	"github.com/openimsdk/openim-sdk-core/v3/pkg/deviceenroll"
	"github.com/openimsdk/openim-sdk-core/v3/pkg/identity"
)

const policySuite = "signal/pqxdh-triple-ratchet/v1"

// overwritePolicyRecord replaces every stored policy record with raw.
func (m *memoryDeviceStorage) overwritePolicyRecord(raw []byte) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for k := range m.values {
		if strings.HasPrefix(k, "e2ee.policy.v1.") {
			m.values[k] = append([]byte(nil), raw...)
		}
	}
}

// policyFailingStorage refuses to store a policy record, and stores
// everything else.
type policyFailingStorage struct {
	*memoryDeviceStorage
}

func (p *policyFailingStorage) Put(ctx context.Context, key string, value []byte) error {
	if strings.HasPrefix(key, "e2ee.policy.v1.") {
		return identity.ErrStorageFailure
	}
	return p.memoryDeviceStorage.Put(ctx, key, value)
}

func openPolicySession(t *testing.T, storage identity.SecureStorage, server *stubKeyPackageServer) *deviceenroll.Session {
	t.Helper()
	session, err := deviceenroll.Open(context.Background(), deviceenroll.Config{
		AccountID: "user-1",
		TenantID:  "tenant-1",
		Storage:   storage,
		Post:      server.post,
	})
	if err != nil {
		t.Fatalf("deviceenroll.Open: %v", err)
	}
	return session
}

func policyContextFor(session *deviceenroll.Session) *UserContext {
	u := newE2EEContext()
	u.ctx = ccontext.WithInfo(context.Background(), u.info)
	u.deviceSession = session
	return u
}

// Enabling encryption records the policy of this account and this device, so
// that a later run restores it without being asked again.
func TestEnableSignalE2EERecordsThePolicyOfThisAccountAndDevice(t *testing.T) {
	server := &stubKeyPackageServer{}
	session := openPolicySession(t, newMemoryDeviceStorage(), server)
	defer func() { _ = session.Close() }()

	u := policyContextFor(session)
	if err := u.EnableSignalE2EE(e2eeContext(), policySuite); err != nil {
		t.Fatalf("EnableSignalE2EE: %v", err)
	}
	defer u.closeSignalEngine(context.Background())

	rec, err := session.E2EEPolicyStore().Load(context.Background(), "user-1", session.DeviceID())
	if err != nil {
		t.Fatalf("the policy must be recorded: %v", err)
	}
	if rec.CipherSuite != policySuite {
		t.Fatalf("recorded cipher suite = %q, want %q", rec.CipherSuite, policySuite)
	}
	if status := u.E2EEStatus(); status.State != E2EEStateActive {
		t.Fatalf("state = %q, want %q", status.State, E2EEStateActive)
	}
}

// A device whose policy cannot be recorded never receives an engine: an engine
// whose policy is lost on the next run would send messages the client cannot
// account for.
func TestEnableSignalE2EERefusesWhenThePolicyCannotBeRecorded(t *testing.T) {
	server := &stubKeyPackageServer{}
	session := openPolicySession(t, &policyFailingStorage{memoryDeviceStorage: newMemoryDeviceStorage()}, server)
	defer func() { _ = session.Close() }()

	u := policyContextFor(session)
	err := u.EnableSignalE2EE(e2eeContext(), policySuite)
	if err == nil {
		t.Fatal("an enable that cannot record its policy must be refused")
	}
	if u.conversation.E2EEPolicy().Engine != nil {
		t.Fatal("no engine may be installed when the policy was not recorded")
	}
	if u.signalEngineOrNil() != nil {
		t.Fatal("no engine may be held when the policy was not recorded")
	}
	if !u.conversation.E2EEPolicy().Required {
		t.Fatal("the message path must keep refusing plaintext")
	}
	if status := u.E2EEStatus(); status.State != E2EEStateRecovery {
		t.Fatalf("state = %q, want %q", status.State, E2EEStateRecovery)
	}
}

// A second run over the same protected storage restores encryption without the
// application asking for it again, and keeps the identity the first run
// published.
func TestRestoreE2EEPolicyReinstallsTheEngineOfAPreviousRun(t *testing.T) {
	storage := newMemoryDeviceStorage()
	server := &stubKeyPackageServer{}
	ctx := context.Background()

	first := openPolicySession(t, storage, server)
	u1 := policyContextFor(first)
	if err := u1.EnableSignalE2EE(e2eeContext(), policySuite); err != nil {
		t.Fatalf("first EnableSignalE2EE: %v", err)
	}
	firstIdentity, err := u1.signalProvider.IdentityPublicKey()
	if err != nil {
		t.Fatalf("first IdentityPublicKey: %v", err)
	}
	if err := u1.PublishSignalKeyPackages(e2eeContext(), 2); err != nil {
		t.Fatalf("first PublishSignalKeyPackages: %v", err)
	}

	// The application shuts down.
	u1.closeSignalEngine(ctx)
	if err := first.Close(); err != nil {
		t.Fatalf("first session Close: %v", err)
	}

	second := openPolicySession(t, storage, server)
	defer func() { _ = second.Close() }()
	u2 := policyContextFor(second)
	defer u2.closeSignalEngine(ctx)

	// The application never calls EnableSignalE2EE again.
	u2.restoreE2EEPolicy(e2eeContext())

	policy := u2.conversation.E2EEPolicy()
	if policy.Engine == nil {
		t.Fatal("the recorded policy must reinstall the engine")
	}
	if !policy.Required {
		t.Fatal("the message path must keep refusing plaintext")
	}
	status := u2.E2EEStatus()
	if status.State != E2EEStateActive {
		t.Fatalf("state = %q, want %q", status.State, E2EEStateActive)
	}
	if status.CipherSuite != policySuite {
		t.Fatalf("cipher suite = %q, want %q", status.CipherSuite, policySuite)
	}
	secondIdentity, err := u2.signalProvider.IdentityPublicKey()
	if err != nil {
		t.Fatalf("second IdentityPublicKey: %v", err)
	}
	if !bytes.Equal(firstIdentity, secondIdentity) {
		t.Fatal("the restored engine changed the signal identity the first run published")
	}
}

// The session path restores the recorded policy: a later run over the same
// protected storage never asks the application to enable encryption again, and
// it keeps the device and the identity the first run published. This test uses
// the platform protected store of this build, not a test double.
func TestPrepareDeviceSessionRestoresTheRecordedPolicy(t *testing.T) {
	u := newE2EEContext()
	u.info.IMConfig.DataDir = t.TempDir()
	ctx := context.Background()

	u.prepareDeviceSession(e2eeContext(), "user-1")
	session := u.DeviceSession()
	if session == nil {
		t.Fatalf("the device identity must be enrolled: %v", u.DeviceEnrollmentError())
	}
	firstDevice := session.DeviceID()
	if err := u.EnableSignalE2EE(e2eeContext(), policySuite); err != nil {
		t.Fatalf("EnableSignalE2EE: %v", err)
	}
	firstIdentity, err := u.signalProvider.IdentityPublicKey()
	if err != nil {
		t.Fatalf("IdentityPublicKey: %v", err)
	}

	// The application shuts down.
	u.closeSignalEngine(ctx)
	u.closeDeviceSession(ctx)

	// A later run logs in again over the same protected storage.
	u.prepareDeviceSession(e2eeContext(), "user-1")
	defer u.closeSignalEngine(ctx)
	defer u.closeDeviceSession(ctx)

	second := u.DeviceSession()
	if second == nil {
		t.Fatalf("the device identity must be restored: %v", u.DeviceEnrollmentError())
	}
	if second.DeviceID() != firstDevice {
		t.Fatalf("device = %q, want %q", second.DeviceID(), firstDevice)
	}
	policy := u.conversation.E2EEPolicy()
	if policy.Engine == nil {
		t.Fatalf("the recorded policy must reinstall the engine: %v", u.E2EEStatus().Reason)
	}
	if !policy.Required {
		t.Fatal("the message path must keep refusing plaintext")
	}
	status := u.E2EEStatus()
	if status.State != E2EEStateActive {
		t.Fatalf("state = %q, want %q (%v)", status.State, E2EEStateActive, status.Reason)
	}
	secondIdentity, err := u.signalProvider.IdentityPublicKey()
	if err != nil {
		t.Fatalf("second IdentityPublicKey: %v", err)
	}
	if !bytes.Equal(firstIdentity, secondIdentity) {
		t.Fatal("the restored engine changed the signal identity the first run published")
	}
}

// A missing record is not a licence to send in the clear.
func TestRestoreE2EEPolicyRefusesPlaintextWhenNoRecordExists(t *testing.T) {
	server := &stubKeyPackageServer{}
	session := openPolicySession(t, newMemoryDeviceStorage(), server)
	defer func() { _ = session.Close() }()

	u := policyContextFor(session)
	u.restoreE2EEPolicy(e2eeContext())

	if u.conversation.E2EEPolicy().Engine != nil {
		t.Fatal("no engine may be installed without a recorded policy")
	}
	if !u.conversation.E2EEPolicy().Required {
		t.Fatal("the message path must refuse plaintext without a recorded policy")
	}
	status := u.E2EEStatus()
	if status.State != E2EEStateRecovery {
		t.Fatalf("state = %q, want %q", status.State, E2EEStateRecovery)
	}
	if status.Reason == nil {
		t.Fatal("a recovery state must carry its reason")
	}
}

// A record that exists but cannot be read refuses to send, and is never
// treated as if encryption had never been enabled.
func TestRestoreE2EEPolicyRefusesPlaintextWhenTheRecordIsDamaged(t *testing.T) {
	storage := newMemoryDeviceStorage()
	server := &stubKeyPackageServer{}

	first := openPolicySession(t, storage, server)
	u1 := policyContextFor(first)
	if err := u1.EnableSignalE2EE(e2eeContext(), policySuite); err != nil {
		t.Fatalf("EnableSignalE2EE: %v", err)
	}
	u1.closeSignalEngine(context.Background())
	if err := first.Close(); err != nil {
		t.Fatalf("session Close: %v", err)
	}
	storage.overwritePolicyRecord([]byte("{\"formatVersion\":1,\"cipherSuite\":\"\",\"enabledAtMs\":1}"))

	second := openPolicySession(t, storage, server)
	defer func() { _ = second.Close() }()
	u2 := policyContextFor(second)

	u2.restoreE2EEPolicy(e2eeContext())

	if u2.conversation.E2EEPolicy().Engine != nil {
		t.Fatal("no engine may be installed from a damaged record")
	}
	if !u2.conversation.E2EEPolicy().Required {
		t.Fatal("the message path must refuse plaintext when the record is damaged")
	}
	status := u2.E2EEStatus()
	if status.State != E2EEStateRecovery {
		t.Fatalf("state = %q, want %q", status.State, E2EEStateRecovery)
	}
	if status.Reason == nil {
		t.Fatal("a recovery state must carry its reason")
	}
}
