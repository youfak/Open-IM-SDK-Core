// Copyright © 2023 OpenIM SDK. All rights reserved.
//
// Licensed under the GNU Affero General Public License, version 3.

//go:build e2ee_cgo && !js

package crypto_test

import (
	"bytes"
	"errors"
	"testing"

	"github.com/openimsdk/openim-sdk-core/v3/pkg/attachmentaad"
	"github.com/openimsdk/openim-sdk-core/v3/pkg/crypto"
)

func attachmentTestAAD(t *testing.T, index uint64) []byte {
	t.Helper()
	a := attachmentaad.AAD{
		ObjectID:         "k3Jd9xQvT7mZpL2wR8nYcB4hF6sA1uE5gD0iWqXz",
		ContainerVersion: attachmentaad.ContainerVersionV1,
		ChunkSize:        crypto.AttachmentDefaultChunkSize,
		CiphertextLength: 1048864,
		ConversationID:   "sg_7c1f2a9b4d6e8035",
		SenderUserID:     "u_alice",
		SenderDeviceID:   "d_5f0c9a2b7e4d8163",
		AttachmentIndex:  index,
	}
	encoded, err := a.Encode()
	if err != nil {
		t.Fatalf("encode aad: %v", err)
	}
	return encoded
}

func attachmentTestKey(t *testing.T) []byte {
	t.Helper()
	key, err := crypto.GenerateAttachmentKey()
	if err != nil {
		t.Fatalf("key generate: %v", err)
	}
	t.Cleanup(func() { crypto.Wipe(key) })
	if len(key) != crypto.AttachmentKeyLen {
		t.Fatalf("key length = %d, want %d", len(key), crypto.AttachmentKeyLen)
	}
	return key
}

func TestAttachmentKeyIsFresh(t *testing.T) {
	first := attachmentTestKey(t)
	second := attachmentTestKey(t)
	if bytes.Equal(first, second) {
		t.Fatalf("two generated keys are identical")
	}
}

func TestAttachmentRoundTripsEveryBoundary(t *testing.T) {
	key := attachmentTestKey(t)
	aad := attachmentTestAAD(t, 0)
	cases := []struct {
		name         string
		plaintextLen int
		chunkSize    uint32
	}{
		{"empty", 0, crypto.AttachmentDefaultChunkSize},
		{"one byte", 1, crypto.AttachmentDefaultChunkSize},
		{"one byte below a chunk", 65535, crypto.AttachmentDefaultChunkSize},
		{"exactly one chunk", 65536, crypto.AttachmentDefaultChunkSize},
		{"one chunk plus one byte", 65537, crypto.AttachmentDefaultChunkSize},
		{"single byte chunks", 3, crypto.AttachmentMinChunkSize},
		{"maximum chunk size", 1, crypto.AttachmentMaxChunkSize},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			plaintext := bytes.Repeat([]byte{0xa5}, tc.plaintextLen)
			container, err := crypto.SealAttachment(key, aad, plaintext, tc.chunkSize)
			if err != nil {
				t.Fatalf("seal: %v", err)
			}
			want, err := crypto.AttachmentSealedLength(uint64(tc.plaintextLen), tc.chunkSize)
			if err != nil {
				t.Fatalf("sealed length: %v", err)
			}
			if uint64(len(container)) != want {
				t.Fatalf("container length = %d, want %d", len(container), want)
			}
			opened, err := crypto.OpenAttachment(key, aad, container)
			if err != nil {
				t.Fatalf("open: %v", err)
			}
			if !bytes.Equal(opened, plaintext) {
				t.Fatalf("round trip returned %d bytes, want the original %d", len(opened), len(plaintext))
			}
		})
	}
}

func TestAttachmentIsBoundToItsKeyAndAAD(t *testing.T) {
	key := attachmentTestKey(t)
	otherKey := attachmentTestKey(t)
	aad := attachmentTestAAD(t, 0)
	otherAAD := attachmentTestAAD(t, 1)
	plaintext := []byte("the quick brown fox")

	container, err := crypto.SealAttachment(key, aad, plaintext, crypto.AttachmentDefaultChunkSize)
	if err != nil {
		t.Fatalf("seal: %v", err)
	}

	if opened, err := crypto.OpenAttachment(otherKey, aad, container); err == nil {
		t.Fatalf("another key opened the container and returned %x", opened)
	} else if opened != nil {
		t.Fatalf("a failed open returned bytes %x", opened)
	}
	if opened, err := crypto.OpenAttachment(key, otherAAD, container); err == nil {
		t.Fatalf("another AAD opened the container and returned %x", opened)
	} else if opened != nil {
		t.Fatalf("a failed open returned bytes %x", opened)
	}
}

func TestAttachmentRefusesATamperedContainer(t *testing.T) {
	key := attachmentTestKey(t)
	aad := attachmentTestAAD(t, 0)
	plaintext := bytes.Repeat([]byte{0x5a}, 4096)
	container, err := crypto.SealAttachment(key, aad, plaintext, crypto.AttachmentDefaultChunkSize)
	if err != nil {
		t.Fatalf("seal: %v", err)
	}

	cases := []struct {
		name   string
		mutate func([]byte) []byte
	}{
		{"magic", func(c []byte) []byte { c[0] ^= 0xff; return c }},
		{"version", func(c []byte) []byte { c[4] ^= 0xff; return c }},
		{"chunk size", func(c []byte) []byte { c[5] ^= 0xff; return c }},
		{"nonce prefix", func(c []byte) []byte { c[9] ^= 0xff; return c }},
		{"body", func(c []byte) []byte { c[len(c)/2] ^= 0xff; return c }},
		{"last tag byte", func(c []byte) []byte { c[len(c)-1] ^= 0xff; return c }},
		{"truncated", func(c []byte) []byte { return c[:len(c)-1] }},
		{"truncated to the header", func(c []byte) []byte { return c[:crypto.AttachmentHeaderLen] }},
		{"extended", func(c []byte) []byte { return append(append([]byte{}, c...), 0x00) }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tampered := tc.mutate(append([]byte{}, container...))
			opened, err := crypto.OpenAttachment(key, aad, tampered)
			if err == nil {
				t.Fatalf("a tampered container opened and returned %d bytes", len(opened))
			}
			if opened != nil {
				t.Fatalf("a failed open returned bytes %x", opened)
			}
		})
	}
}

func TestAttachmentRefusesAnInvalidChunkSize(t *testing.T) {
	key := attachmentTestKey(t)
	aad := attachmentTestAAD(t, 0)
	for _, chunkSize := range []uint32{0, crypto.AttachmentMaxChunkSize + 1} {
		out, err := crypto.SealAttachment(key, aad, []byte("plaintext"), chunkSize)
		if !errors.Is(err, crypto.ErrAttachmentChunkSize) {
			t.Fatalf("chunk size %d: err = %v, want ErrAttachmentChunkSize", chunkSize, err)
		}
		if out != nil {
			t.Fatalf("chunk size %d: a refused seal returned bytes %x", chunkSize, out)
		}
	}
}

func TestAttachmentRefusesAWrongKeyLength(t *testing.T) {
	aad := attachmentTestAAD(t, 0)
	for _, length := range []int{0, crypto.AttachmentKeyLen - 1, crypto.AttachmentKeyLen + 1} {
		key := make([]byte, length)
		out, err := crypto.SealAttachment(key, aad, []byte("plaintext"), crypto.AttachmentDefaultChunkSize)
		if !errors.Is(err, crypto.ErrAttachmentKeyLen) {
			t.Fatalf("key length %d: seal err = %v, want ErrAttachmentKeyLen", length, err)
		}
		if out != nil {
			t.Fatalf("key length %d: a refused seal returned bytes %x", length, out)
		}
	}
}
