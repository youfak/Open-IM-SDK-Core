//go:build e2ee_cgo && !js

package crypto

import (
	"bytes"
	"errors"
	"strings"
	"testing"
)

const (
	signalTestNowMs     int64  = 1_735_689_600_000 // 2025-01-01T00:00:00Z
	signalAliceAccount         = "alice"
	signalBobAccount           = "bob"
	signalAliceDeviceID uint32 = 1
	signalBobDeviceID   uint32 = 2
)

func newTestSignalDevice(t *testing.T, account string, deviceID uint32) SignalDevice {
	t.Helper()
	device, err := NewSignalDevice(account, deviceID)
	if err != nil {
		t.Fatalf("NewSignalDevice(%q, %d): %v", account, deviceID, err)
	}
	t.Cleanup(func() { _ = device.Close() })
	return device
}

// establishSignalPair creates alice and bob, stores bob's pre-keys and
// initiates alice's session from bob's bundle.
func establishSignalPair(t *testing.T) (alice, bob SignalDevice, bundle []byte) {
	t.Helper()
	alice = newTestSignalDevice(t, signalAliceAccount, signalAliceDeviceID)
	bob = newTestSignalDevice(t, signalBobAccount, signalBobDeviceID)
	bundle, err := bob.PreKeyBundleGenerate(signalTestNowMs, 1, 1, 1)
	if err != nil {
		t.Fatalf("PreKeyBundleGenerate: %v", err)
	}
	if len(bundle) == 0 || len(bundle) > SignalPreKeyBundleMaxLen {
		t.Fatalf("bundle length = %d, want 1..%d", len(bundle), SignalPreKeyBundleMaxLen)
	}
	if err := alice.InitiateSession(signalBobAccount, signalBobDeviceID, bundle, signalTestNowMs); err != nil {
		t.Fatalf("InitiateSession: %v", err)
	}
	return alice, bob, bundle
}

// TestNativeSignalABIVersionIsStillOne pins the ABI version: the Signal entry
// points were added without bumping it. checkNativeABI calls
// e2ee_core_abi_version() and rejects any value other than ffiABIVersion, so a
// nil error proves the library still reports 1.
func TestNativeSignalABIVersionIsStillOne(t *testing.T) {
	if ffiABIVersion != 1 {
		t.Fatalf("ffiABIVersion = %d, want 1", ffiABIVersion)
	}
	if err := checkNativeABI(); err != nil {
		t.Fatalf("e2ee_core_abi_version check: %v", err)
	}
}

func TestNativeSignalTwoDevicesCompleteAConversation(t *testing.T) {
	alice, bob, _ := establishSignalPair(t)

	identityKey, err := bob.IdentityPublicKey()
	if err != nil {
		t.Fatalf("IdentityPublicKey: %v", err)
	}
	again, err := bob.IdentityPublicKey()
	if err != nil {
		t.Fatalf("IdentityPublicKey second call: %v", err)
	}
	if len(identityKey) == 0 || !bytes.Equal(identityKey, again) {
		t.Fatal("identity public key must be a stable, non-empty value")
	}

	// First message: alice -> bob, PreKey.
	first, kind, err := alice.Seal(signalBobAccount, signalBobDeviceID, []byte("hello bob"), signalTestNowMs)
	if err != nil {
		t.Fatalf("alice Seal: %v", err)
	}
	if kind != SignalMessageKindPreKey {
		t.Fatalf("first message kind = %v, want prekey", kind)
	}
	plaintext, err := bob.Open(signalAliceAccount, signalAliceDeviceID, kind, first)
	if err != nil {
		t.Fatalf("bob Open: %v", err)
	}
	if string(plaintext) != "hello bob" {
		t.Fatalf("bob decrypted %q, want %q", plaintext, "hello bob")
	}

	// Reply: bob -> alice, Whisper on the established session.
	reply, kind, err := bob.Seal(signalAliceAccount, signalAliceDeviceID, []byte("hello alice"), signalTestNowMs)
	if err != nil {
		t.Fatalf("bob Seal reply: %v", err)
	}
	if kind != SignalMessageKindWhisper {
		t.Fatalf("reply kind = %v, want whisper", kind)
	}
	plaintext, err = alice.Open(signalBobAccount, signalBobDeviceID, kind, reply)
	if err != nil {
		t.Fatalf("alice Open reply: %v", err)
	}
	if string(plaintext) != "hello alice" {
		t.Fatalf("alice decrypted %q, want %q", plaintext, "hello alice")
	}

	// A second message on the established session also stays Whisper.
	followUp, kind, err := alice.Seal(signalBobAccount, signalBobDeviceID, []byte("second"), signalTestNowMs+1000)
	if err != nil {
		t.Fatalf("alice Seal follow-up: %v", err)
	}
	if kind != SignalMessageKindWhisper {
		t.Fatalf("follow-up kind = %v, want whisper", kind)
	}
	plaintext, err = bob.Open(signalAliceAccount, signalAliceDeviceID, kind, followUp)
	if err != nil {
		t.Fatalf("bob Open follow-up: %v", err)
	}
	if string(plaintext) != "second" {
		t.Fatalf("bob decrypted %q, want %q", plaintext, "second")
	}
}

func TestNativeSignalEmptyPlaintextRoundTrips(t *testing.T) {
	alice, bob, _ := establishSignalPair(t)
	ciphertext, kind, err := alice.Seal(signalBobAccount, signalBobDeviceID, nil, signalTestNowMs)
	if err != nil {
		t.Fatalf("Seal empty plaintext: %v", err)
	}
	plaintext, err := bob.Open(signalAliceAccount, signalAliceDeviceID, kind, ciphertext)
	if err != nil {
		t.Fatalf("Open empty plaintext: %v", err)
	}
	if len(plaintext) != 0 {
		t.Fatalf("plaintext length = %d, want 0", len(plaintext))
	}
}

func TestNativeSignalTamperedCiphertextYieldsNoPlaintext(t *testing.T) {
	alice, bob, _ := establishSignalPair(t)
	ciphertext, kind, err := alice.Seal(signalBobAccount, signalBobDeviceID, []byte("top secret payload"), signalTestNowMs)
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}

	// Flip the last byte of a copy: authentication must fail, and the failed
	// call must return no plaintext at all.
	tampered := append([]byte(nil), ciphertext...)
	tampered[len(tampered)-1] ^= 0x01
	plaintext, err := bob.Open(signalAliceAccount, signalAliceDeviceID, kind, tampered)
	if err == nil {
		t.Fatal("a tampered ciphertext must be rejected")
	}
	if len(plaintext) != 0 {
		t.Fatalf("a failed Open returned %d bytes of plaintext", len(plaintext))
	}

	// The original ciphertext still decrypts: the failed call did not corrupt
	// the session.
	if _, err := bob.Open(signalAliceAccount, signalAliceDeviceID, kind, ciphertext); err != nil {
		t.Fatalf("Open original after tampered attempt: %v", err)
	}
	// A Whisper message is tampered the same way after the session exists.
	reply, replyKind, err := bob.Seal(signalAliceAccount, signalAliceDeviceID, []byte("reply payload"), signalTestNowMs)
	if err != nil {
		t.Fatalf("bob Seal reply: %v", err)
	}
	if replyKind != SignalMessageKindWhisper {
		t.Fatalf("reply kind = %v, want whisper", replyKind)
	}
	tamperedReply := append([]byte(nil), reply...)
	tamperedReply[len(tamperedReply)/2] ^= 0x01
	plaintext, err = alice.Open(signalBobAccount, signalBobDeviceID, replyKind, tamperedReply)
	if err == nil {
		t.Fatal("a tampered Whisper ciphertext must be rejected")
	}
	if len(plaintext) != 0 {
		t.Fatalf("a failed Open of a Whisper message returned %d bytes", len(plaintext))
	}
}

func TestNativeSignalRejectsInvalidKinds(t *testing.T) {
	alice, bob, _ := establishSignalPair(t)
	ciphertext, kind, err := alice.Seal(signalBobAccount, signalBobDeviceID, []byte("message"), signalTestNowMs)
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}
	for _, bad := range []SignalMessageKind{0, 3, 255} {
		plaintext, err := bob.Open(signalAliceAccount, signalAliceDeviceID, bad, ciphertext)
		if !errors.Is(err, ErrSignalProtocol) {
			t.Fatalf("kind %d: err = %v, want ErrSignalProtocol", bad, err)
		}
		if len(plaintext) != 0 {
			t.Fatalf("kind %d: failed Open returned %d bytes", bad, len(plaintext))
		}
	}
	// The valid message still decrypts after the rejected kinds.
	if _, err := bob.Open(signalAliceAccount, signalAliceDeviceID, kind, ciphertext); err != nil {
		t.Fatalf("Open valid message after invalid kinds: %v", err)
	}
}

func TestNativeSignalRejectsEmptyCiphertext(t *testing.T) {
	_, bob, _ := establishSignalPair(t)
	plaintext, err := bob.Open(signalAliceAccount, signalAliceDeviceID, SignalMessageKindPreKey, nil)
	if !errors.Is(err, ErrSignalProtocol) {
		t.Fatalf("empty ciphertext: err = %v, want ErrSignalProtocol", err)
	}
	if len(plaintext) != 0 {
		t.Fatalf("empty ciphertext: failed Open returned %d bytes", len(plaintext))
	}
}

func TestNativeSignalRejectsUnknownAndReleasedHandles(t *testing.T) {
	// A handle the library never issued.
	unknown := &nativeSignalDevice{handle: 1 << 40}
	if _, err := unknown.IdentityPublicKey(); !errors.Is(err, ErrInvalidHandle) {
		t.Fatalf("unknown handle: err = %v, want ErrInvalidHandle", err)
	}
	if _, err := unknown.PreKeyBundleGenerate(signalTestNowMs, 1, 1, 1); !errors.Is(err, ErrInvalidHandle) {
		t.Fatalf("unknown handle bundle: err = %v, want ErrInvalidHandle", err)
	}
	if err := unknown.InitiateSession(signalBobAccount, signalBobDeviceID, []byte("bundle"), signalTestNowMs); !errors.Is(err, ErrInvalidHandle) {
		t.Fatalf("unknown handle initiate: err = %v, want ErrInvalidHandle", err)
	}
	if _, _, err := unknown.Seal(signalBobAccount, signalBobDeviceID, []byte("x"), signalTestNowMs); !errors.Is(err, ErrInvalidHandle) {
		t.Fatalf("unknown handle seal: err = %v, want ErrInvalidHandle", err)
	}
	if _, err := unknown.Open(signalBobAccount, signalBobDeviceID, SignalMessageKindPreKey, []byte{1, 2, 3}); !errors.Is(err, ErrInvalidHandle) {
		t.Fatalf("unknown handle open: err = %v, want ErrInvalidHandle", err)
	}
	if err := unknown.Close(); !errors.Is(err, ErrInvalidHandle) {
		t.Fatalf("unknown handle release: err = %v, want ErrInvalidHandle", err)
	}

	device := newTestSignalDevice(t, signalAliceAccount, signalAliceDeviceID)
	native, ok := device.(*nativeSignalDevice)
	if !ok {
		t.Fatalf("NewSignalDevice returned %T, want *nativeSignalDevice", device)
	}
	released := native.handle
	if err := device.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if err := device.Close(); err != nil {
		t.Fatalf("a second Close must be harmless, got %v", err)
	}

	// The Go wrapper refuses a closed device.
	if _, err := device.IdentityPublicKey(); !errors.Is(err, ErrInvalidHandle) {
		t.Fatalf("IdentityPublicKey after Close: err = %v, want ErrInvalidHandle", err)
	}
	if _, err := device.PreKeyBundleGenerate(signalTestNowMs, 1, 1, 1); !errors.Is(err, ErrInvalidHandle) {
		t.Fatalf("PreKeyBundleGenerate after Close: err = %v, want ErrInvalidHandle", err)
	}
	if err := device.InitiateSession(signalBobAccount, signalBobDeviceID, []byte("bundle"), signalTestNowMs); !errors.Is(err, ErrInvalidHandle) {
		t.Fatalf("InitiateSession after Close: err = %v, want ErrInvalidHandle", err)
	}
	if _, _, err := device.Seal(signalBobAccount, signalBobDeviceID, []byte("x"), signalTestNowMs); !errors.Is(err, ErrInvalidHandle) {
		t.Fatalf("Seal after Close: err = %v, want ErrInvalidHandle", err)
	}
	if _, err := device.Open(signalBobAccount, signalBobDeviceID, SignalMessageKindPreKey, []byte{1, 2, 3}); !errors.Is(err, ErrInvalidHandle) {
		t.Fatalf("Open after Close: err = %v, want ErrInvalidHandle", err)
	}

	// The library itself rejects the released handle, proving handles are
	// never reused and a stale handle cannot reach a later device.
	stale := &nativeSignalDevice{handle: released}
	if _, err := stale.IdentityPublicKey(); !errors.Is(err, ErrInvalidHandle) {
		t.Fatalf("released handle: err = %v, want ErrInvalidHandle", err)
	}
	if err := stale.InitiateSession(signalBobAccount, signalBobDeviceID, []byte("bundle"), signalTestNowMs); !errors.Is(err, ErrInvalidHandle) {
		t.Fatalf("released handle initiate: err = %v, want ErrInvalidHandle", err)
	}
}

func TestNativeSignalRejectsInvalidAccountsAndDeviceIDs(t *testing.T) {
	invalidUTF8 := string([]byte{0xff, 0xfe})
	for _, account := range []string{"", invalidUTF8} {
		device, err := NewSignalDevice(account, 1)
		if !errors.Is(err, ErrSignalProtocol) {
			t.Fatalf("NewSignalDevice(account=%q): err = %v, want ErrSignalProtocol", account, err)
		}
		if device != nil {
			t.Fatalf("NewSignalDevice(account=%q) returned a device on failure", account)
		}
	}
	for _, id := range []uint32{0, 128, 1000} {
		device, err := NewSignalDevice(signalAliceAccount, id)
		if !errors.Is(err, ErrSignalProtocol) {
			t.Fatalf("NewSignalDevice(device_id=%d): err = %v, want ErrSignalProtocol", id, err)
		}
		if device != nil {
			t.Fatalf("NewSignalDevice(device_id=%d) returned a device on failure", id)
		}
	}

	alice, _, _ := establishSignalPair(t)
	for _, account := range []string{"", invalidUTF8} {
		if err := alice.InitiateSession(account, signalBobDeviceID, nil, signalTestNowMs); !errors.Is(err, ErrSignalProtocol) {
			t.Fatalf("InitiateSession(account=%q): err = %v, want ErrSignalProtocol", account, err)
		}
		if _, _, err := alice.Seal(account, signalBobDeviceID, []byte("x"), signalTestNowMs); !errors.Is(err, ErrSignalProtocol) {
			t.Fatalf("Seal(account=%q): err = %v, want ErrSignalProtocol", account, err)
		}
		if _, err := alice.Open(account, signalBobDeviceID, SignalMessageKindPreKey, []byte{1}); !errors.Is(err, ErrSignalProtocol) {
			t.Fatalf("Open(account=%q): err = %v, want ErrSignalProtocol", account, err)
		}
	}
	for _, id := range []uint32{0, 128} {
		if err := alice.InitiateSession(signalBobAccount, id, nil, signalTestNowMs); !errors.Is(err, ErrSignalProtocol) {
			t.Fatalf("InitiateSession(remote_device_id=%d): err = %v, want ErrSignalProtocol", id, err)
		}
		if _, _, err := alice.Seal(signalBobAccount, id, []byte("x"), signalTestNowMs); !errors.Is(err, ErrSignalProtocol) {
			t.Fatalf("Seal(remote_device_id=%d): err = %v, want ErrSignalProtocol", id, err)
		}
		if _, err := alice.Open(signalBobAccount, id, SignalMessageKindWhisper, []byte{1}); !errors.Is(err, ErrSignalProtocol) {
			t.Fatalf("Open(remote_device_id=%d): err = %v, want ErrSignalProtocol", id, err)
		}
	}
}

func TestNativeSignalRejectsMalformedBundles(t *testing.T) {
	alice, _, bundle := establishSignalPair(t)

	truncated := append([]byte(nil), bundle[:len(bundle)-1]...)
	trailing := append(append([]byte(nil), bundle...), 0x00)
	wrongVersion := append([]byte(nil), bundle...)
	wrongVersion[0] = 2
	zeroVersion := append([]byte(nil), bundle...)
	zeroVersion[0] = 0
	tamperedSignature := append([]byte(nil), bundle...)
	tamperedSignature[len(tamperedSignature)-1] ^= 0x01

	cases := []struct {
		name string
		blob []byte
	}{
		{"empty", nil},
		{"short", []byte{1, 2, 3}},
		{"truncated", truncated},
		{"trailing byte", trailing},
		{"wrong version", wrongVersion},
		{"zero version", zeroVersion},
		{"tampered signature", tamperedSignature},
	}
	for _, tc := range cases {
		if err := alice.InitiateSession(signalBobAccount, signalBobDeviceID, tc.blob, signalTestNowMs); !errors.Is(err, ErrSignalProtocol) {
			t.Fatalf("%s bundle: err = %v, want ErrSignalProtocol", tc.name, err)
		}
	}
	// After every malformed bundle the valid bundle still initiates.
	if err := alice.InitiateSession(signalBobAccount, signalBobDeviceID, bundle, signalTestNowMs); err != nil {
		t.Fatalf("valid bundle after malformed ones: %v", err)
	}
}

func TestNativeSignalRejectsNegativeTimestamps(t *testing.T) {
	alice, bob, bundle := establishSignalPair(t)

	if _, err := bob.PreKeyBundleGenerate(-1, 1, 1, 1); !errors.Is(err, ErrSignalProtocol) {
		t.Fatalf("bundle generate with negative now_ms: err = %v, want ErrSignalProtocol", err)
	}
	if err := alice.InitiateSession(signalBobAccount, signalBobDeviceID, bundle, -1); !errors.Is(err, ErrSignalProtocol) {
		t.Fatalf("initiate with negative now_ms: err = %v, want ErrSignalProtocol", err)
	}
	if _, _, err := alice.Seal(signalBobAccount, signalBobDeviceID, []byte("x"), -1); !errors.Is(err, ErrSignalProtocol) {
		t.Fatalf("seal with negative now_ms: err = %v, want ErrSignalProtocol", err)
	}

	// A rejected seal must not have advanced the ratchet: the next valid seal
	// still decrypts.
	ciphertext, kind, err := alice.Seal(signalBobAccount, signalBobDeviceID, []byte("still works"), signalTestNowMs)
	if err != nil {
		t.Fatalf("Seal after rejected negative timestamp: %v", err)
	}
	plaintext, err := bob.Open(signalAliceAccount, signalAliceDeviceID, kind, ciphertext)
	if err != nil {
		t.Fatalf("Open after rejected negative timestamp: %v", err)
	}
	if string(plaintext) != "still works" {
		t.Fatalf("decrypted %q, want %q", plaintext, "still works")
	}
}

// TestNativeSignalHandleErrorsNameTheSignalDevice pins the handle error
// contract. The native invalid-handle status is shared with the Ed25519 key
// registry, so a Signal handle error must still match ErrInvalidHandle, and
// it must additionally match ErrSignalDeviceHandle and must never describe
// an Ed25519 key handle.
func TestNativeSignalHandleErrorsNameTheSignalDevice(t *testing.T) {
	unknown := &nativeSignalDevice{handle: 1 << 40}
	closed := newTestSignalDevice(t, signalAliceAccount, signalAliceDeviceID)
	if err := closed.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	_, libraryErr := unknown.IdentityPublicKey()
	if libraryErr == nil {
		t.Fatal("the library must reject a handle it never issued")
	}
	_, wrapperErr := closed.IdentityPublicKey()
	if wrapperErr == nil {
		t.Fatal("the wrapper must refuse a closed device")
	}

	for _, tc := range []struct {
		name string
		err  error
	}{
		{"library rejects an unknown handle", libraryErr},
		{"wrapper refuses a closed device", wrapperErr},
	} {
		if !errors.Is(tc.err, ErrSignalDeviceHandle) {
			t.Fatalf("%s: err = %v, want ErrSignalDeviceHandle", tc.name, tc.err)
		}
		if !errors.Is(tc.err, ErrInvalidHandle) {
			t.Fatalf("%s: err = %v, want ErrInvalidHandle", tc.name, tc.err)
		}
		if strings.Contains(tc.err.Error(), "ed25519") {
			t.Fatalf("%s: err = %v, must not describe an Ed25519 key handle", tc.name, tc.err)
		}
	}
}
