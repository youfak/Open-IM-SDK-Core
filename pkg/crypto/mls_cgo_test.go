//go:build e2ee_cgo && !js

package crypto

import (
	"bytes"
	"errors"
	"testing"
)

var mlsGroupID = []byte("group-1")

func mlsNewDevice(t *testing.T, identity string) MLSDevice {
	t.Helper()
	device, err := NewMLSDevice([]byte(identity))
	if err != nil {
		t.Fatalf("new mls device %s: %v", identity, err)
	}
	t.Cleanup(func() { _ = device.Close() })
	return device
}

func mlsKeyPackage(t *testing.T, device MLSDevice) []byte {
	t.Helper()
	keyPackage, err := device.KeyPackageGenerate()
	if err != nil {
		t.Fatalf("key package generate: %v", err)
	}
	if len(keyPackage) == 0 {
		t.Fatal("key package generate returned no bytes")
	}
	return keyPackage
}

// mlsPair creates a group with Alice, adds Bob, and has Bob join from the
// Welcome. Both devices end at epoch 1.
func mlsPair(t *testing.T) (MLSDevice, MLSDevice) {
	t.Helper()
	alice := mlsNewDevice(t, "alice")
	bob := mlsNewDevice(t, "bob")
	bobKeyPackage := mlsKeyPackage(t, bob)

	if err := alice.GroupCreate(mlsGroupID); err != nil {
		t.Fatalf("group create: %v", err)
	}
	_, welcome, err := alice.AddMember(mlsGroupID, bobKeyPackage)
	if err != nil {
		t.Fatalf("add member: %v", err)
	}
	groupID, err := bob.GroupJoin(welcome)
	if err != nil {
		t.Fatalf("group join: %v", err)
	}
	if !bytes.Equal(groupID, mlsGroupID) {
		t.Fatalf("joined group id = %q, want %q", groupID, mlsGroupID)
	}
	return alice, bob
}

func TestMLSLimitsAreReported(t *testing.T) {
	limits, err := NativeMLSLimits()
	if err != nil {
		t.Fatalf("limits: %v", err)
	}
	if limits.MaxPlaintextLen <= 0 || limits.MaxControlLen <= 0 ||
		limits.MaxGroupIDLen <= 0 || limits.MaxIdentityLen <= 0 {
		t.Fatalf("limits must all be positive, got %+v", limits)
	}
	if limits.MaxControlLen < limits.MaxPlaintextLen {
		t.Fatalf("control capacity %d is below the plaintext limit %d",
			limits.MaxControlLen, limits.MaxPlaintextLen)
	}
}

func TestMLSDeviceRejectsEmptyIdentity(t *testing.T) {
	if _, err := NewMLSDevice(nil); !errors.Is(err, ErrMLSProtocol) {
		t.Fatalf("empty identity error = %v, want ErrMLSProtocol", err)
	}
}

func TestMLSTwoDevicesCompleteGroupHandshake(t *testing.T) {
	alice, bob := mlsPair(t)

	for name, device := range map[string]MLSDevice{"alice": alice, "bob": bob} {
		epoch, err := device.Epoch(mlsGroupID)
		if err != nil {
			t.Fatalf("%s epoch: %v", name, err)
		}
		if epoch != 1 {
			t.Fatalf("%s epoch = %d, want 1", name, epoch)
		}
		count, err := device.MemberCount(mlsGroupID)
		if err != nil {
			t.Fatalf("%s member count: %v", name, err)
		}
		if count != 2 {
			t.Fatalf("%s member count = %d, want 2", name, count)
		}
	}

	plaintext := []byte("hello over the go binding")
	ciphertext, err := alice.Seal(mlsGroupID, plaintext)
	if err != nil {
		t.Fatalf("seal: %v", err)
	}
	received, err := bob.Receive(mlsGroupID, ciphertext)
	if err != nil {
		t.Fatalf("receive: %v", err)
	}
	if received.Kind != MLSMessageKindApplication {
		t.Fatalf("kind = %d, want application", received.Kind)
	}
	if !bytes.Equal(received.Plaintext, plaintext) {
		t.Fatalf("plaintext = %q, want %q", received.Plaintext, plaintext)
	}
}

func TestMLSACommitIsReportedWithTheNewEpoch(t *testing.T) {
	alice, bob := mlsPair(t)
	charlie := mlsNewDevice(t, "charlie")

	commit, _, err := alice.AddMember(mlsGroupID, mlsKeyPackage(t, charlie))
	if err != nil {
		t.Fatalf("add charlie: %v", err)
	}
	received, err := bob.Receive(mlsGroupID, commit)
	if err != nil {
		t.Fatalf("receive commit: %v", err)
	}
	if received.Kind != MLSMessageKindCommit {
		t.Fatalf("kind = %d, want commit", received.Kind)
	}
	if received.Epoch != 2 {
		t.Fatalf("epoch = %d, want 2", received.Epoch)
	}
	if len(received.Plaintext) != 0 {
		t.Fatal("a commit must not carry plaintext")
	}
}

func TestMLSReceiveRejectsTamperedCiphertext(t *testing.T) {
	alice, bob := mlsPair(t)
	ciphertext, err := alice.Seal(mlsGroupID, []byte("integrity protected"))
	if err != nil {
		t.Fatalf("seal: %v", err)
	}
	ciphertext[len(ciphertext)-1] ^= 0x01

	received, err := bob.Receive(mlsGroupID, ciphertext)
	if !errors.Is(err, ErrMLSMessageRejected) {
		t.Fatalf("tampered ciphertext error = %v, want ErrMLSMessageRejected", err)
	}
	if len(received.Plaintext) != 0 {
		t.Fatal("a rejected message must not yield plaintext")
	}
}

func TestMLSRemovedMemberCannotDecryptANewEpochMessage(t *testing.T) {
	alice, bob := mlsPair(t)
	if _, err := alice.RemoveMember(mlsGroupID, []byte("bob")); err != nil {
		t.Fatalf("remove bob: %v", err)
	}
	ciphertext, err := alice.Seal(mlsGroupID, []byte("epoch two secret"))
	if err != nil {
		t.Fatalf("seal: %v", err)
	}
	if _, err := bob.Receive(mlsGroupID, ciphertext); !errors.Is(err, ErrMLSMessageRejected) {
		t.Fatalf("removed member error = %v, want ErrMLSMessageRejected", err)
	}
}

func TestMLSKeyPackageIdentityMatchesTheGeneratingDevice(t *testing.T) {
	bob := mlsNewDevice(t, "bob")
	keyPackage := mlsKeyPackage(t, bob)

	identity, signatureKey, err := MLSKeyPackageIdentity(keyPackage)
	if err != nil {
		t.Fatalf("key package identity: %v", err)
	}
	if !bytes.Equal(identity, []byte("bob")) {
		t.Fatalf("identity = %q, want bob", identity)
	}
	deviceKey, err := bob.SignaturePublicKey()
	if err != nil {
		t.Fatalf("signature public key: %v", err)
	}
	if !bytes.Equal(signatureKey, deviceKey) {
		t.Fatal("the KeyPackage must carry the device signature key")
	}

	if _, _, err := MLSKeyPackageIdentity([]byte("not a key package")); !errors.Is(err, ErrMLSProtocol) {
		t.Fatalf("garbage key package error = %v, want ErrMLSProtocol", err)
	}
}

func TestMLSStateExportRestoresAWorkingDevice(t *testing.T) {
	alice, bob := mlsPair(t)

	state, err := bob.ExportState()
	if err != nil {
		t.Fatalf("export state: %v", err)
	}
	if len(state) == 0 {
		t.Fatal("export state returned no bytes")
	}
	again, err := bob.ExportState()
	if err != nil {
		t.Fatalf("second export: %v", err)
	}
	if !bytes.Equal(state, again) {
		t.Fatal("exporting must be a pure read")
	}

	restored, err := NewMLSDeviceFromState(state)
	if err != nil {
		t.Fatalf("restore: %v", err)
	}
	t.Cleanup(func() { _ = restored.Close() })

	epoch, err := restored.Epoch(mlsGroupID)
	if err != nil {
		t.Fatalf("restored epoch: %v", err)
	}
	if epoch != 1 {
		t.Fatalf("restored epoch = %d, want 1", epoch)
	}

	plaintext := []byte("after the restart")
	ciphertext, err := alice.Seal(mlsGroupID, plaintext)
	if err != nil {
		t.Fatalf("seal: %v", err)
	}
	received, err := restored.Receive(mlsGroupID, ciphertext)
	if err != nil {
		t.Fatalf("restored receive: %v", err)
	}
	if !bytes.Equal(received.Plaintext, plaintext) {
		t.Fatalf("restored plaintext = %q, want %q", received.Plaintext, plaintext)
	}

	if _, err := NewMLSDeviceFromState([]byte("not a state blob")); !errors.Is(err, ErrMLSState) {
		t.Fatalf("garbage state error = %v, want ErrMLSState", err)
	}
}

func TestMLSClosedDeviceIsRejected(t *testing.T) {
	device := mlsNewDevice(t, "alice")
	if err := device.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	if err := device.Close(); err != nil {
		t.Fatalf("close must be idempotent, got %v", err)
	}
	_, err := device.Epoch(mlsGroupID)
	if !errors.Is(err, ErrMLSDeviceHandle) {
		t.Fatalf("closed device error = %v, want ErrMLSDeviceHandle", err)
	}
	if !errors.Is(err, ErrInvalidHandle) {
		t.Fatal("an MLS handle error must also match ErrInvalidHandle")
	}
}

func TestMLSSealRejectsAnOversizedPlaintext(t *testing.T) {
	limits, err := NativeMLSLimits()
	if err != nil {
		t.Fatalf("limits: %v", err)
	}
	alice := mlsNewDevice(t, "alice")
	if err := alice.GroupCreate(mlsGroupID); err != nil {
		t.Fatalf("group create: %v", err)
	}
	oversized := make([]byte, limits.MaxPlaintextLen+1)
	if _, err := alice.Seal(mlsGroupID, oversized); !errors.Is(err, ErrMLSLimitExceeded) {
		t.Fatalf("oversized plaintext error = %v, want ErrMLSLimitExceeded", err)
	}
}
