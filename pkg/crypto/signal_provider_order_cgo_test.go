//go:build e2ee_cgo && !js

package crypto

import (
	"context"
	"fmt"
	"testing"
)

// sealThree seals three messages of one session, the first of which
// establishes it.
func sealThree(t *testing.T, alice, bob ProviderV2, bobAddr SignalAddress) []SealedDevice {
	t.Helper()
	ctx := context.Background()
	bobIdentity, err := bob.IdentityPublicKey()
	if err != nil {
		t.Fatalf("bob IdentityPublicKey: %v", err)
	}
	bundle, keyID, err := bob.PreKeyBundle(providerTestNowMs)
	if err != nil {
		t.Fatalf("bob PreKeyBundle: %v", err)
	}

	sealed := make([]SealedDevice, 0, 3)
	for i, body := range []string{"one", "two", "three"} {
		target := TargetDevice{Address: bobAddr, IdentityPublicKey: bobIdentity}
		if i == 0 {
			target.Bundle = bundle
			target.KeyID = keyID
		}
		res, err := alice.SealV2(ctx, &SealV2Request{
			Kind:           KindSignal,
			ConversationID: "single:alice:bob",
			MessageID:      fmt.Sprintf("msg-%d", i),
			Local:          LocalContext{UserID: "alice", DeviceID: "alice-device"},
			PeerUserID:     "bob",
			Targets:        []TargetDevice{target},
			Plaintext:      []byte(body),
			NowMs:          providerTestNowMs + int64(i),
		})
		if err != nil {
			t.Fatalf("alice SealV2 %d: %v", i, err)
		}
		sealed = append(sealed, res.Devices[0])
	}
	return sealed
}

func openSealed(t *testing.T, bob ProviderV2, aliceAddr, bobAddr SignalAddress, device SealedDevice) ([]byte, error) {
	t.Helper()
	res, err := bob.OpenV2(context.Background(), &OpenV2Request{
		Kind:           KindSignal,
		ConversationID: "single:alice:bob",
		Local:          LocalContext{UserID: bobAddr.UserID, DeviceID: bobAddr.DeviceID},
		Sender:         aliceAddr,
		MessageKind:    device.Kind,
		Ciphertext:     device.Ciphertext,
	})
	if err != nil {
		return nil, err
	}
	return res.Plaintext, nil
}

// Messages of one session that arrive in the reverse of the order they were
// sent must all be delivered.
func TestProviderV2OpensMessagesThatArriveInReverseOrder(t *testing.T) {
	alice := newTestProviderV2(t, "alice", "alice-device")
	bob := newTestProviderV2(t, "bob", "bob-device")
	aliceAddr := SignalAddress{UserID: "alice", DeviceID: "alice-device"}
	bobAddr := SignalAddress{UserID: "bob", DeviceID: "bob-device"}

	sealed := sealThree(t, alice, bob, bobAddr)

	want := []string{"three", "two", "one"}
	for i := len(sealed) - 1; i >= 0; i-- {
		plaintext, err := openSealed(t, bob, aliceAddr, bobAddr, sealed[i])
		if err != nil {
			t.Fatalf("message %d arrived out of order and was refused: %v", i, err)
		}
		if string(plaintext) != want[len(sealed)-1-i] {
			t.Fatalf("message %d plaintext = %q, want %q", i, plaintext, want[len(sealed)-1-i])
		}
	}
}

// A message that is delivered twice must not be opened twice, and the session
// must keep working afterwards.
func TestProviderV2RefusesADuplicateAndKeepsTheSession(t *testing.T) {
	alice := newTestProviderV2(t, "alice", "alice-device")
	bob := newTestProviderV2(t, "bob", "bob-device")
	aliceAddr := SignalAddress{UserID: "alice", DeviceID: "alice-device"}
	bobAddr := SignalAddress{UserID: "bob", DeviceID: "bob-device"}

	sealed := sealThree(t, alice, bob, bobAddr)

	if _, err := openSealed(t, bob, aliceAddr, bobAddr, sealed[0]); err != nil {
		t.Fatalf("first delivery: %v", err)
	}
	if plaintext, err := openSealed(t, bob, aliceAddr, bobAddr, sealed[0]); err == nil {
		t.Fatalf("a duplicate must not be opened twice, got %q", plaintext)
	}
	if plaintext, err := openSealed(t, bob, aliceAddr, bobAddr, sealed[1]); err != nil {
		t.Fatalf("the session must keep working after a duplicate: %v", err)
	} else if string(plaintext) != "two" {
		t.Fatalf("plaintext = %q, want %q", plaintext, "two")
	}
}

// Until the peer acknowledges the session every message carries its own
// handshake, so a receiver that gets them in any order can open each of them
// on its own. Once the peer has answered, the messages of the session no
// longer carry one.
func TestProviderV2SendsSelfContainedMessagesUntilTheSessionIsAcknowledged(t *testing.T) {
	ctx := context.Background()
	alice := newTestProviderV2(t, "alice", "alice-device")
	bob := newTestProviderV2(t, "bob", "bob-device")
	aliceAddr := SignalAddress{UserID: "alice", DeviceID: "alice-device"}
	bobAddr := SignalAddress{UserID: "bob", DeviceID: "bob-device"}

	sealed := sealThree(t, alice, bob, bobAddr)
	for i, device := range sealed {
		if device.Kind != SignalMessageKindPreKey {
			t.Fatalf("message %d kind = %v, want a handshake message: a peer that has not answered yet must be able to open any message first",
				i, device.Kind)
		}
	}

	// The receiver gets the last message first and opens it without having
	// seen the two before it.
	if plaintext, err := openSealed(t, bob, aliceAddr, bobAddr, sealed[2]); err != nil {
		t.Fatalf("a message that carries its own handshake must not depend on an earlier one: %v", err)
	} else if string(plaintext) != "three" {
		t.Fatalf("plaintext = %q, want %q", plaintext, "three")
	}

	// The receiver answers, which acknowledges the session.
	aliceIdentity, err := alice.IdentityPublicKey()
	if err != nil {
		t.Fatalf("alice IdentityPublicKey: %v", err)
	}
	aliceBundle, aliceKeyID, err := alice.PreKeyBundle(providerTestNowMs)
	if err != nil {
		t.Fatalf("alice PreKeyBundle: %v", err)
	}
	reply, err := bob.SealV2(ctx, &SealV2Request{
		Kind:           KindSignal,
		ConversationID: "single:alice:bob",
		MessageID:      "reply-1",
		Local:          LocalContext{UserID: bobAddr.UserID, DeviceID: bobAddr.DeviceID},
		PeerUserID:     aliceAddr.UserID,
		Targets: []TargetDevice{{
			Address:           aliceAddr,
			IdentityPublicKey: aliceIdentity,
			Bundle:            aliceBundle,
			KeyID:             aliceKeyID,
		}},
		Plaintext: []byte("answer"),
		NowMs:     providerTestNowMs,
	})
	if err != nil {
		t.Fatalf("bob SealV2: %v", err)
	}
	if _, err := alice.OpenV2(ctx, &OpenV2Request{
		Kind:           KindSignal,
		ConversationID: "single:alice:bob",
		Local:          LocalContext{UserID: aliceAddr.UserID, DeviceID: aliceAddr.DeviceID},
		Sender:         bobAddr,
		MessageKind:    reply.Devices[0].Kind,
		Ciphertext:     reply.Devices[0].Ciphertext,
	}); err != nil {
		t.Fatalf("alice OpenV2: %v", err)
	}

	// From here on the sender no longer repeats the handshake.
	next, err := alice.SealV2(ctx, &SealV2Request{
		Kind:           KindSignal,
		ConversationID: "single:alice:bob",
		MessageID:      "msg-4",
		Local:          LocalContext{UserID: aliceAddr.UserID, DeviceID: aliceAddr.DeviceID},
		PeerUserID:     bobAddr.UserID,
		Targets: []TargetDevice{{
			Address:           bobAddr,
			IdentityPublicKey: mustIdentity(t, bob),
		}},
		Plaintext: []byte("four"),
		NowMs:     providerTestNowMs,
	})
	if err != nil {
		t.Fatalf("alice SealV2 after the acknowledgement: %v", err)
	}
	if next.Devices[0].Kind != SignalMessageKindWhisper {
		t.Fatalf("kind after the acknowledgement = %v, want a message of the established session", next.Devices[0].Kind)
	}
}

// Messages of an established session that arrive in the reverse of the order
// they were sent must all be delivered.
func TestProviderV2OpensMessagesOfAnEstablishedSessionInReverseOrder(t *testing.T) {
	ctx := context.Background()
	alice := newTestProviderV2(t, "alice", "alice-device")
	bob := newTestProviderV2(t, "bob", "bob-device")
	aliceAddr := SignalAddress{UserID: "alice", DeviceID: "alice-device"}
	bobAddr := SignalAddress{UserID: "bob", DeviceID: "bob-device"}

	sealed := sealThree(t, alice, bob, bobAddr)
	if _, err := openSealed(t, bob, aliceAddr, bobAddr, sealed[0]); err != nil {
		t.Fatalf("first message: %v", err)
	}

	// The receiver answers, so the session is established on both sides.
	aliceIdentity, err := alice.IdentityPublicKey()
	if err != nil {
		t.Fatalf("alice IdentityPublicKey: %v", err)
	}
	aliceBundle, aliceKeyID, err := alice.PreKeyBundle(providerTestNowMs)
	if err != nil {
		t.Fatalf("alice PreKeyBundle: %v", err)
	}
	reply, err := bob.SealV2(ctx, &SealV2Request{
		Kind:           KindSignal,
		ConversationID: "single:alice:bob",
		MessageID:      "reply-1",
		Local:          LocalContext{UserID: bobAddr.UserID, DeviceID: bobAddr.DeviceID},
		PeerUserID:     aliceAddr.UserID,
		Targets: []TargetDevice{{
			Address:           aliceAddr,
			IdentityPublicKey: aliceIdentity,
			Bundle:            aliceBundle,
			KeyID:             aliceKeyID,
		}},
		Plaintext: []byte("answer"),
		NowMs:     providerTestNowMs,
	})
	if err != nil {
		t.Fatalf("bob SealV2: %v", err)
	}
	if _, err := alice.OpenV2(ctx, &OpenV2Request{
		Kind:           KindSignal,
		ConversationID: "single:alice:bob",
		Local:          LocalContext{UserID: aliceAddr.UserID, DeviceID: aliceAddr.DeviceID},
		Sender:         bobAddr,
		MessageKind:    reply.Devices[0].Kind,
		Ciphertext:     reply.Devices[0].Ciphertext,
	}); err != nil {
		t.Fatalf("alice OpenV2: %v", err)
	}

	bobIdentity := mustIdentity(t, bob)
	whispers := make([]SealedDevice, 0, 3)
	for i, body := range []string{"w1", "w2", "w3"} {
		res, err := alice.SealV2(ctx, &SealV2Request{
			Kind:           KindSignal,
			ConversationID: "single:alice:bob",
			MessageID:      fmt.Sprintf("whisper-%d", i),
			Local:          LocalContext{UserID: aliceAddr.UserID, DeviceID: aliceAddr.DeviceID},
			PeerUserID:     bobAddr.UserID,
			Targets: []TargetDevice{{
				Address:           bobAddr,
				IdentityPublicKey: bobIdentity,
			}},
			Plaintext: []byte(body),
			NowMs:     providerTestNowMs + int64(10+i),
		})
		if err != nil {
			t.Fatalf("alice SealV2 %d: %v", i, err)
		}
		if res.Devices[0].Kind != SignalMessageKindWhisper {
			t.Fatalf("message %d kind = %v, want a message of the established session", i, res.Devices[0].Kind)
		}
		whispers = append(whispers, res.Devices[0])
	}

	want := []string{"w3", "w2", "w1"}
	for i := len(whispers) - 1; i >= 0; i-- {
		plaintext, err := openSealed(t, bob, aliceAddr, bobAddr, whispers[i])
		if err != nil {
			t.Fatalf("message %d of the established session arrived out of order and was refused: %v", i, err)
		}
		if string(plaintext) != want[len(whispers)-1-i] {
			t.Fatalf("message %d plaintext = %q, want %q", i, plaintext, want[len(whispers)-1-i])
		}
	}
}

func mustIdentity(t *testing.T, p ProviderV2) []byte {
	t.Helper()
	identity, err := p.IdentityPublicKey()
	if err != nil {
		t.Fatalf("IdentityPublicKey: %v", err)
	}
	return identity
}
