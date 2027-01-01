//go:build e2ee_cgo && !js

package crypto

import (
	"context"
	"errors"
	"testing"
)

// These tests drive the real pinned libsignal through the versioned provider
// surface. Nothing is mocked: the key agreement is PQXDH, the ratchet is the
// library's own, and the message kinds come from what the library returned.

const providerTestNowMs int64 = 1_735_689_600_000 // 2025-01-01T00:00:00Z

func newTestProviderV2(t *testing.T, user, device string) ProviderV2 {
	t.Helper()
	p, err := NewSignalProviderV2(SignalAddress{UserID: user, DeviceID: device})
	if err != nil {
		t.Fatalf("NewSignalProviderV2(%q, %q): %v", user, device, err)
	}
	t.Cleanup(func() { _ = p.Close() })
	return p
}

func TestProviderV2TwoDevicesExchangeRealSignalMessages(t *testing.T) {
	ctx := context.Background()
	alice := newTestProviderV2(t, "alice", "alice-device")
	bob := newTestProviderV2(t, "bob", "bob-device")

	aliceAddr := SignalAddress{UserID: "alice", DeviceID: "alice-device"}
	bobAddr := SignalAddress{UserID: "bob", DeviceID: "bob-device"}

	bobIdentity, err := bob.IdentityPublicKey()
	if err != nil {
		t.Fatalf("bob IdentityPublicKey: %v", err)
	}
	if len(bobIdentity) == 0 {
		t.Fatal("the identity public key must not be empty")
	}

	bundle, keyID, err := bob.PreKeyBundle(providerTestNowMs)
	if err != nil {
		t.Fatalf("bob PreKeyBundle: %v", err)
	}
	if len(bundle) == 0 || keyID == "" {
		t.Fatal("a bundle must carry material and an identifier")
	}

	if exists, err := alice.HasSession(bobAddr); err != nil || exists {
		t.Fatalf("HasSession before any message = (%v, %v), want (false, nil)", exists, err)
	}

	first, err := alice.SealV2(ctx, &SealV2Request{
		Kind:           KindSignal,
		ConversationID: "single:alice:bob",
		MessageID:      "msg-1",
		Local:          LocalContext{UserID: "alice", DeviceID: "alice-device"},
		PeerUserID:     "bob",
		Targets: []TargetDevice{{
			Address:           bobAddr,
			IdentityPublicKey: bobIdentity,
			Bundle:            bundle,
			KeyID:             keyID,
		}},
		Plaintext: []byte("hello bob"),
		NowMs:     providerTestNowMs,
	})
	if err != nil {
		t.Fatalf("alice SealV2: %v", err)
	}
	if len(first.Devices) != 1 {
		t.Fatalf("got %d sealed devices, want 1", len(first.Devices))
	}
	if first.Devices[0].Kind != SignalMessageKindPreKey {
		t.Fatalf("first message kind = %v, want prekey", first.Devices[0].Kind)
	}
	if first.Devices[0].KeyID != keyID {
		t.Fatalf("the first message must carry the bundle reference, got %q", first.Devices[0].KeyID)
	}
	if first.Devices[0].TargetDeviceID != "bob-device" {
		t.Fatalf("target device id = %q", first.Devices[0].TargetDeviceID)
	}

	opened, err := bob.OpenV2(ctx, &OpenV2Request{
		Kind:           KindSignal,
		ConversationID: "single:alice:bob",
		Local:          LocalContext{UserID: "bob", DeviceID: "bob-device"},
		Sender:         aliceAddr,
		MessageKind:    first.Devices[0].Kind,
		Ciphertext:     first.Devices[0].Ciphertext,
	})
	if err != nil {
		t.Fatalf("bob OpenV2: %v", err)
	}
	if string(opened.Plaintext) != "hello bob" {
		t.Fatalf("bob decrypted %q", opened.Plaintext)
	}

	// Bob replies on the established session.
	aliceIdentity, err := alice.IdentityPublicKey()
	if err != nil {
		t.Fatalf("alice IdentityPublicKey: %v", err)
	}
	reply, err := bob.SealV2(ctx, &SealV2Request{
		Kind:           KindSignal,
		ConversationID: "single:alice:bob",
		MessageID:      "msg-2",
		Local:          LocalContext{UserID: "bob", DeviceID: "bob-device"},
		PeerUserID:     "alice",
		Targets: []TargetDevice{{
			Address:           aliceAddr,
			IdentityPublicKey: aliceIdentity,
		}},
		Plaintext: []byte("hello alice"),
		NowMs:     providerTestNowMs + 1000,
	})
	if err != nil {
		t.Fatalf("bob SealV2 reply: %v", err)
	}
	if reply.Devices[0].Kind != SignalMessageKindWhisper {
		t.Fatalf("reply kind = %v, want whisper", reply.Devices[0].Kind)
	}
	if reply.Devices[0].KeyID != "" {
		t.Fatalf("a message on an existing session must carry no bundle reference, got %q", reply.Devices[0].KeyID)
	}

	back, err := alice.OpenV2(ctx, &OpenV2Request{
		Kind:           KindSignal,
		ConversationID: "single:alice:bob",
		Local:          LocalContext{UserID: "alice", DeviceID: "alice-device"},
		Sender:         bobAddr,
		MessageKind:    reply.Devices[0].Kind,
		Ciphertext:     reply.Devices[0].Ciphertext,
	})
	if err != nil {
		t.Fatalf("alice OpenV2 reply: %v", err)
	}
	if string(back.Plaintext) != "hello alice" {
		t.Fatalf("alice decrypted %q", back.Plaintext)
	}

	// A second message needs no bundle at all: the session already exists.
	second, err := alice.SealV2(ctx, &SealV2Request{
		Kind:           KindSignal,
		ConversationID: "single:alice:bob",
		MessageID:      "msg-3",
		Local:          LocalContext{UserID: "alice", DeviceID: "alice-device"},
		PeerUserID:     "bob",
		Targets: []TargetDevice{{
			Address:           bobAddr,
			IdentityPublicKey: bobIdentity,
		}},
		Plaintext: []byte("second"),
		NowMs:     providerTestNowMs + 2000,
	})
	if err != nil {
		t.Fatalf("alice second SealV2: %v", err)
	}
	if second.Devices[0].Kind != SignalMessageKindWhisper {
		t.Fatalf("second message kind = %v, want whisper", second.Devices[0].Kind)
	}
}

func TestProviderV2ConsumesNoKeyMaterialWhenAnotherDeviceIsNotReady(t *testing.T) {
	ctx := context.Background()
	alice := newTestProviderV2(t, "alice", "alice-device")
	bob := newTestProviderV2(t, "bob", "bob-device")

	bobAddr := SignalAddress{UserID: "bob", DeviceID: "bob-device"}
	secondAddr := SignalAddress{UserID: "bob", DeviceID: "bob-device-2"}

	bobIdentity, err := bob.IdentityPublicKey()
	if err != nil {
		t.Fatalf("bob IdentityPublicKey: %v", err)
	}
	bundle, keyID, err := bob.PreKeyBundle(providerTestNowMs)
	if err != nil {
		t.Fatalf("bob PreKeyBundle: %v", err)
	}

	_, err = alice.SealV2(ctx, &SealV2Request{
		Kind:           KindSignal,
		ConversationID: "single:alice:bob",
		MessageID:      "msg-1",
		Local:          LocalContext{UserID: "alice", DeviceID: "alice-device"},
		PeerUserID:     "bob",
		Targets: []TargetDevice{
			{Address: bobAddr, IdentityPublicKey: bobIdentity, Bundle: bundle, KeyID: keyID},
			{Address: secondAddr, IdentityPublicKey: []byte("unknown-identity")},
		},
		Plaintext: []byte("hello"),
		NowMs:     providerTestNowMs,
	})
	if !errors.Is(err, ErrNoSessionMaterial) {
		t.Fatalf("err = %v, want ErrNoSessionMaterial", err)
	}
	if exists, err := alice.HasSession(bobAddr); err != nil || exists {
		t.Fatalf("HasSession after a refused send = (%v, %v), want (false, nil): a bundle must not be consumed for a send that never happened", exists, err)
	}
}

func TestProviderV2RejectsABundleWhoseIdentityIsNotTheVerifiedOne(t *testing.T) {
	ctx := context.Background()
	alice := newTestProviderV2(t, "alice", "alice-device")
	bob := newTestProviderV2(t, "bob", "bob-device")

	bobAddr := SignalAddress{UserID: "bob", DeviceID: "bob-device"}
	bundle, keyID, err := bob.PreKeyBundle(providerTestNowMs)
	if err != nil {
		t.Fatalf("bob PreKeyBundle: %v", err)
	}

	_, err = alice.SealV2(ctx, &SealV2Request{
		Kind:           KindSignal,
		ConversationID: "single:alice:bob",
		MessageID:      "msg-1",
		Local:          LocalContext{UserID: "alice", DeviceID: "alice-device"},
		PeerUserID:     "bob",
		Targets: []TargetDevice{{
			Address:           bobAddr,
			IdentityPublicKey: []byte("a substituted identity key"),
			Bundle:            bundle,
			KeyID:             keyID,
		}},
		Plaintext: []byte("hello"),
		NowMs:     providerTestNowMs,
	})
	if !errors.Is(err, ErrBundleIdentityMismatch) {
		t.Fatalf("err = %v, want ErrBundleIdentityMismatch", err)
	}
	if exists, err := alice.HasSession(bobAddr); err != nil || exists {
		t.Fatalf("HasSession = (%v, %v), want (false, nil): a refused bundle must not install a session", exists, err)
	}
}

func TestProviderV2RejectsATamperedCiphertextWithoutPlaintext(t *testing.T) {
	ctx := context.Background()
	alice := newTestProviderV2(t, "alice", "alice-device")
	bob := newTestProviderV2(t, "bob", "bob-device")

	aliceAddr := SignalAddress{UserID: "alice", DeviceID: "alice-device"}
	bobAddr := SignalAddress{UserID: "bob", DeviceID: "bob-device"}

	bobIdentity, err := bob.IdentityPublicKey()
	if err != nil {
		t.Fatalf("bob IdentityPublicKey: %v", err)
	}
	bundle, keyID, err := bob.PreKeyBundle(providerTestNowMs)
	if err != nil {
		t.Fatalf("bob PreKeyBundle: %v", err)
	}
	sealed, err := alice.SealV2(ctx, &SealV2Request{
		Kind:           KindSignal,
		ConversationID: "single:alice:bob",
		MessageID:      "msg-1",
		Local:          LocalContext{UserID: "alice", DeviceID: "alice-device"},
		PeerUserID:     "bob",
		Targets: []TargetDevice{{
			Address:           bobAddr,
			IdentityPublicKey: bobIdentity,
			Bundle:            bundle,
			KeyID:             keyID,
		}},
		Plaintext: []byte("top secret payload"),
		NowMs:     providerTestNowMs,
	})
	if err != nil {
		t.Fatalf("alice SealV2: %v", err)
	}

	tampered := append([]byte(nil), sealed.Devices[0].Ciphertext...)
	tampered[len(tampered)-1] ^= 0x01
	res, err := bob.OpenV2(ctx, &OpenV2Request{
		Kind:           KindSignal,
		ConversationID: "single:alice:bob",
		Local:          LocalContext{UserID: "bob", DeviceID: "bob-device"},
		Sender:         aliceAddr,
		MessageKind:    sealed.Devices[0].Kind,
		Ciphertext:     tampered,
	})
	if err == nil {
		t.Fatal("a tampered ciphertext must be rejected")
	}
	if res != nil {
		t.Fatal("a failed Open must return no result at all")
	}

	// The kind is never guessed: the other kind must be refused as well.
	if _, err := bob.OpenV2(ctx, &OpenV2Request{
		Kind:           KindSignal,
		ConversationID: "single:alice:bob",
		Local:          LocalContext{UserID: "bob", DeviceID: "bob-device"},
		Sender:         aliceAddr,
		MessageKind:    SignalMessageKindWhisper,
		Ciphertext:     sealed.Devices[0].Ciphertext,
	}); err == nil {
		t.Fatal("a message declared with the wrong kind must be refused, never parsed with the other kind")
	}
}
