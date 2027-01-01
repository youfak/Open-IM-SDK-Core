// Copyright © 2023 OpenIM SDK. All rights reserved.
//
// Licensed under the GNU Affero General Public License, version 3.

//go:build e2ee_cgo && !js

package crypto_test

import (
	"bytes"
	"testing"

	"github.com/openimsdk/openim-sdk-core/v3/pkg/attachmentaad"
	"github.com/openimsdk/openim-sdk-core/v3/pkg/crypto"
)

// TestAttachmentRefusesEverySingleByteChangeOfTheAAD sweeps the associated
// data byte by byte. Every element of the AAD v1 array is covered, including
// the version label, so no field can be changed after the object was sealed
// without the container refusing to open.
func TestAttachmentRefusesEverySingleByteChangeOfTheAAD(t *testing.T) {
	key := attachmentTestKey(t)
	aad := attachmentTestAAD(t, 0)
	plaintext := bytes.Repeat([]byte{0x33}, 300)

	container, err := crypto.SealAttachment(key, aad, plaintext, crypto.AttachmentDefaultChunkSize)
	if err != nil {
		t.Fatalf("seal: %v", err)
	}

	for i := range aad {
		tampered := append([]byte{}, aad...)
		tampered[i] ^= 0x01
		opened, err := crypto.OpenAttachment(key, tampered, container)
		if err == nil {
			t.Fatalf("changing AAD byte %d opened the container and returned %d bytes", i, len(opened))
		}
		if opened != nil {
			t.Fatalf("changing AAD byte %d returned bytes together with an error", i)
		}
	}
}

// TestAttachmentRefusesEveryFieldChangeOfTheAAD changes one field of the AAD
// at a time, which is the shape a substituted attachment reference takes.
func TestAttachmentRefusesEveryFieldChangeOfTheAAD(t *testing.T) {
	key := attachmentTestKey(t)
	plaintext := []byte("field binding")

	base := attachmentaad.AAD{
		ObjectID:         "k3Jd9xQvT7mZpL2wR8nYcB4hF6sA1uE5gD0iWqXz",
		ContainerVersion: attachmentaad.ContainerVersionV1,
		ChunkSize:        crypto.AttachmentDefaultChunkSize,
		CiphertextLength: 1048864,
		ConversationID:   "sg_7c1f2a9b4d6e8035",
		SenderUserID:     "u_alice",
		SenderDeviceID:   "d_5f0c9a2b7e4d8163",
		AttachmentIndex:  0,
	}
	aad, err := base.Encode()
	if err != nil {
		t.Fatalf("encode aad: %v", err)
	}
	container, err := crypto.SealAttachment(key, aad, plaintext, crypto.AttachmentDefaultChunkSize)
	if err != nil {
		t.Fatalf("seal: %v", err)
	}

	mutations := []struct {
		name   string
		mutate func(*attachmentaad.AAD)
	}{
		{"object id", func(a *attachmentaad.AAD) { a.ObjectID = "Zq7Xn2Lp9Rt4Wv6Yb1Cd3Ef5Gh8Ij0Kl" }},
		{"chunk size", func(a *attachmentaad.AAD) { a.ChunkSize = 4096 }},
		{"ciphertext length", func(a *attachmentaad.AAD) { a.CiphertextLength = 1048865 }},
		{"conversation id", func(a *attachmentaad.AAD) { a.ConversationID = "si_u_alice_u_bob" }},
		{"sender user id", func(a *attachmentaad.AAD) { a.SenderUserID = "u_bob" }},
		{"sender device id", func(a *attachmentaad.AAD) { a.SenderDeviceID = "d_1a2b3c4d5e6f7081" }},
		{"attachment index", func(a *attachmentaad.AAD) { a.AttachmentIndex = 1 }},
	}
	for _, m := range mutations {
		t.Run(m.name, func(t *testing.T) {
			other := base
			m.mutate(&other)
			otherAAD, err := other.Encode()
			if err != nil {
				t.Fatalf("encode the changed aad: %v", err)
			}
			opened, err := crypto.OpenAttachment(key, otherAAD, container)
			if err == nil {
				t.Fatalf("a container opened under another %s and returned %d bytes", m.name, len(opened))
			}
			if opened != nil {
				t.Fatalf("a failed open returned bytes for %s", m.name)
			}
		})
	}

	// The container version cannot even be changed: the encoder refuses every
	// other value, so a container can never be opened under another version.
	other := base
	other.ContainerVersion = 2
	if _, err := other.Encode(); err == nil {
		t.Fatalf("the encoder accepted another container version")
	}
}

// TestAttachmentRoundTripsTwoFullChunks covers the boundary the length formula
// treats differently from a plain ceiling: two full chunks need a third, empty
// final chunk.
func TestAttachmentRoundTripsTwoFullChunks(t *testing.T) {
	key := attachmentTestKey(t)
	aad := attachmentTestAAD(t, 0)
	plaintext := bytes.Repeat([]byte{0x7e}, 2*int(crypto.AttachmentDefaultChunkSize))

	container, err := crypto.SealAttachment(key, aad, plaintext, crypto.AttachmentDefaultChunkSize)
	if err != nil {
		t.Fatalf("seal: %v", err)
	}
	want, err := crypto.AttachmentSealedLength(uint64(len(plaintext)), crypto.AttachmentDefaultChunkSize)
	if err != nil {
		t.Fatalf("sealed length: %v", err)
	}
	if uint64(len(container)) != want {
		t.Fatalf("container length = %d, want %d", len(container), want)
	}
	if want != uint64(16+len(plaintext)+3*16) {
		t.Fatalf("two full chunks must need three chunks, formula gave %d", want)
	}
	opened, err := crypto.OpenAttachment(key, aad, container)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if !bytes.Equal(opened, plaintext) {
		t.Fatalf("round trip mismatch")
	}
}
