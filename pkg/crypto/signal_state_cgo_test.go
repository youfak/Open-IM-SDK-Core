//go:build e2ee_cgo && !js

package crypto

import (
	"bytes"
	"errors"
	"testing"
)

func exportSignalState(t *testing.T, device SignalDevice) []byte {
	t.Helper()
	stateful, ok := device.(SignalStateDevice)
	if !ok {
		t.Fatalf("the device does not implement SignalStateDevice")
	}
	state, err := stateful.ExportState()
	if err != nil {
		t.Fatalf("ExportState: %v", err)
	}
	if len(state) == 0 {
		t.Fatal("ExportState returned no bytes")
	}
	return state
}

func newRestoredSignalDevice(t *testing.T, account string, deviceID uint32, state []byte) SignalDevice {
	t.Helper()
	device, err := NewSignalDeviceFromState(account, deviceID, state)
	if err != nil {
		t.Fatalf("NewSignalDeviceFromState(%q, %d): %v", account, deviceID, err)
	}
	t.Cleanup(func() { _ = device.Close() })
	return device
}

// A restored pair keeps the identity it already published and continues the
// conversation, including the fact that the session is acknowledged.
func TestNativeSignalStateSurvivesARestart(t *testing.T) {
	alice := newTestSignalDevice(t, signalAliceAccount, signalAliceDeviceID)
	bob := newTestSignalDevice(t, signalBobAccount, signalBobDeviceID)

	bundle, err := bob.PreKeyBundleGenerate(signalTestNowMs, 1, 1, 1)
	if err != nil {
		t.Fatalf("PreKeyBundleGenerate: %v", err)
	}
	if err := alice.InitiateSession(signalBobAccount, signalBobDeviceID, bundle, signalTestNowMs); err != nil {
		t.Fatalf("InitiateSession: %v", err)
	}

	first, firstKind, err := alice.Seal(signalBobAccount, signalBobDeviceID, []byte("one"), signalTestNowMs)
	if err != nil {
		t.Fatalf("alice Seal: %v", err)
	}
	if firstKind != SignalMessageKindPreKey {
		t.Fatalf("first kind = %v, want prekey", firstKind)
	}
	if got, err := bob.Open(signalAliceAccount, signalAliceDeviceID, firstKind, first); err != nil || string(got) != "one" {
		t.Fatalf("bob Open = %q, %v; want %q, nil", got, err, "one")
	}

	reply, replyKind, err := bob.Seal(signalAliceAccount, signalAliceDeviceID, []byte("two"), signalTestNowMs)
	if err != nil {
		t.Fatalf("bob Seal: %v", err)
	}
	if got, err := alice.Open(signalBobAccount, signalBobDeviceID, replyKind, reply); err != nil || string(got) != "two" {
		t.Fatalf("alice Open = %q, %v; want %q, nil", got, err, "two")
	}

	aliceIdentity, err := alice.IdentityPublicKey()
	if err != nil {
		t.Fatalf("alice IdentityPublicKey: %v", err)
	}
	aliceState := exportSignalState(t, alice)
	bobState := exportSignalState(t, bob)

	// The application restarts: both devices are gone.
	if err := alice.Close(); err != nil {
		t.Fatalf("alice Close: %v", err)
	}
	if err := bob.Close(); err != nil {
		t.Fatalf("bob Close: %v", err)
	}

	alice2 := newRestoredSignalDevice(t, signalAliceAccount, signalAliceDeviceID, aliceState)
	bob2 := newRestoredSignalDevice(t, signalBobAccount, signalBobDeviceID, bobState)

	gotIdentity, err := alice2.IdentityPublicKey()
	if err != nil {
		t.Fatalf("restored alice IdentityPublicKey: %v", err)
	}
	if !bytes.Equal(gotIdentity, aliceIdentity) {
		t.Fatal("the restored device changed the identity it already published")
	}

	third, thirdKind, err := alice2.Seal(signalBobAccount, signalBobDeviceID, []byte("three"), signalTestNowMs)
	if err != nil {
		t.Fatalf("restored alice Seal: %v", err)
	}
	if thirdKind != SignalMessageKindWhisper {
		t.Fatalf("third kind = %v, want whisper: the restored session lost its acknowledged state", thirdKind)
	}
	if got, err := bob2.Open(signalAliceAccount, signalAliceDeviceID, thirdKind, third); err != nil || string(got) != "three" {
		t.Fatalf("restored bob Open = %q, %v; want %q, nil", got, err, "three")
	}

	fourth, fourthKind, err := bob2.Seal(signalAliceAccount, signalAliceDeviceID, []byte("four"), signalTestNowMs)
	if err != nil {
		t.Fatalf("restored bob Seal: %v", err)
	}
	if got, err := alice2.Open(signalBobAccount, signalBobDeviceID, fourthKind, fourth); err != nil || string(got) != "four" {
		t.Fatalf("restored alice Open = %q, %v; want %q, nil", got, err, "four")
	}
}

func TestNativeSignalStateFromAForeignOrMalformedBlobIsRefused(t *testing.T) {
	bob := newTestSignalDevice(t, signalBobAccount, signalBobDeviceID)
	state := exportSignalState(t, bob)

	if _, err := NewSignalDeviceFromState("carol", signalBobDeviceID, state); !errors.Is(err, ErrSignalState) {
		t.Fatalf("another account: error = %v, want ErrSignalState", err)
	}
	if _, err := NewSignalDeviceFromState(signalBobAccount, signalBobDeviceID+1, state); !errors.Is(err, ErrSignalState) {
		t.Fatalf("another device: error = %v, want ErrSignalState", err)
	}
	if _, err := NewSignalDeviceFromState(signalBobAccount, signalBobDeviceID, nil); !errors.Is(err, ErrSignalState) {
		t.Fatalf("empty blob: error = %v, want ErrSignalState", err)
	}

	trailing := append(append([]byte(nil), state...), 0)
	if _, err := NewSignalDeviceFromState(signalBobAccount, signalBobDeviceID, trailing); !errors.Is(err, ErrSignalState) {
		t.Fatalf("trailing byte: error = %v, want ErrSignalState", err)
	}

	wrongVersion := append([]byte(nil), state...)
	wrongVersion[0] ^= 0xFF
	if _, err := NewSignalDeviceFromState(signalBobAccount, signalBobDeviceID, wrongVersion); !errors.Is(err, ErrSignalState) {
		t.Fatalf("wrong version: error = %v, want ErrSignalState", err)
	}

	if _, err := NewSignalDeviceFromState(signalBobAccount, signalBobDeviceID, state[:len(state)/2]); !errors.Is(err, ErrSignalState) {
		t.Fatalf("truncated blob: error = %v, want ErrSignalState", err)
	}
}

func TestNativeSignalStateRestoreRefusesInvalidArgumentsBeforeTheLibrary(t *testing.T) {
	if _, err := NewSignalDeviceFromState("", signalBobDeviceID, []byte{1}); !errors.Is(err, ErrSignalProtocol) {
		t.Fatalf("empty account: error = %v, want ErrSignalProtocol", err)
	}
	if _, err := NewSignalDeviceFromState(signalBobAccount, 0, []byte{1}); !errors.Is(err, ErrSignalProtocol) {
		t.Fatalf("device id 0: error = %v, want ErrSignalProtocol", err)
	}
	if _, err := NewSignalDeviceFromState(signalBobAccount, 128, []byte{1}); !errors.Is(err, ErrSignalProtocol) {
		t.Fatalf("device id 128: error = %v, want ErrSignalProtocol", err)
	}
}

func TestNativeSignalStateExportIsRefusedForAClosedDevice(t *testing.T) {
	bob := newTestSignalDevice(t, signalBobAccount, signalBobDeviceID)
	if err := bob.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	stateful, ok := bob.(SignalStateDevice)
	if !ok {
		t.Fatalf("the device does not implement SignalStateDevice")
	}
	if _, err := stateful.ExportState(); !errors.Is(err, ErrSignalDeviceHandle) {
		t.Fatalf("ExportState after Close: error = %v, want ErrSignalDeviceHandle", err)
	}
}

func TestNativeSignalStateExportIsStableAcrossCalls(t *testing.T) {
	bob := newTestSignalDevice(t, signalBobAccount, signalBobDeviceID)
	first := exportSignalState(t, bob)
	second := exportSignalState(t, bob)
	if !bytes.Equal(first, second) {
		t.Fatal("ExportState is a pure read and must produce the same bytes twice")
	}
}
