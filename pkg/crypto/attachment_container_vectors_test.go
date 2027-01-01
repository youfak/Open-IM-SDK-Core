// Copyright © 2023 OpenIM SDK. All rights reserved.
//
// Licensed under the GNU Affero General Public License, version 3.

//go:build e2ee_cgo && !js

package crypto_test

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/openimsdk/openim-sdk-core/v3/pkg/attachmentaad"
	"github.com/openimsdk/openim-sdk-core/v3/pkg/crypto"
)

// containerVector is one entry of docs/protocol/attachment-container-vectors.json.
//
// The file holds containers produced by the Rust core and containers produced
// by this Go binding, so a container written on one side must open on the
// other. That is what makes the binding's marshalling observable: chunk size
// units, associated data and reported lengths all cross the boundary here.
type containerVector struct {
	Name       string `json:"name"`
	ProducedBy string `json:"producedBy"`
	Key        string `json:"key"`
	AAD        string `json:"aad"`
	AADFields  *struct {
		ObjectID         string `json:"objectID"`
		ContainerVersion uint32 `json:"containerVersion"`
		ChunkSize        uint32 `json:"chunkSize"`
		CiphertextLength uint64 `json:"ciphertextLength"`
		ConversationID   string `json:"conversationID"`
		SenderUserID     string `json:"senderUserID"`
		SenderDeviceID   string `json:"senderDeviceID"`
		AttachmentIndex  uint64 `json:"attachmentIndex"`
	} `json:"aadFields"`
	ChunkSize uint32 `json:"chunkSize"`
	Plaintext string `json:"plaintext"`
	Container string `json:"container"`
}

func containerVectorBytes(t *testing.T, name, value string) []byte {
	t.Helper()
	decoded, err := hex.DecodeString(value)
	if err != nil {
		t.Fatalf("%s is not hex: %v", name, err)
	}
	return decoded
}

func loadContainerVectors(t *testing.T) []containerVector {
	t.Helper()
	path := filepath.Join("..", "..", "..", "docs", "protocol", "attachment-container-vectors.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("cannot read %s: %v", path, err)
	}
	var root struct {
		ContainerVersion uint32            `json:"containerVersion"`
		Vectors          []containerVector `json:"vectors"`
	}
	if err := json.Unmarshal(raw, &root); err != nil {
		t.Fatalf("vectors JSON must parse: %v", err)
	}
	if root.ContainerVersion != attachmentaad.ContainerVersionV1 {
		t.Fatalf("vectors file containerVersion = %d, want %d", root.ContainerVersion, attachmentaad.ContainerVersionV1)
	}
	if len(root.Vectors) < 4 {
		t.Fatalf("vectors file carries %d vectors, want at least 4", len(root.Vectors))
	}
	return root.Vectors
}

func TestPinnedContainersOpenThroughTheGoBinding(t *testing.T) {
	for _, v := range loadContainerVectors(t) {
		t.Run(v.Name, func(t *testing.T) {
			key := containerVectorBytes(t, "key", v.Key)
			aad := containerVectorBytes(t, "aad", v.AAD)
			container := containerVectorBytes(t, "container", v.Container)
			plaintext := containerVectorBytes(t, "plaintext", v.Plaintext)

			opened, err := crypto.OpenAttachment(key, aad, container)
			if err != nil {
				t.Fatalf("open a container produced by %s: %v", v.ProducedBy, err)
			}
			if !bytes.Equal(opened, plaintext) {
				t.Fatalf("opened %d bytes, want the pinned %d", len(opened), len(plaintext))
			}

			want, err := crypto.AttachmentSealedLength(uint64(len(plaintext)), v.ChunkSize)
			if err != nil {
				t.Fatalf("sealed length: %v", err)
			}
			if uint64(len(container)) != want {
				t.Fatalf("container length = %d, want %d", len(container), want)
			}
		})
	}
}

func TestPinnedContainersCarryTheDocumentedHeader(t *testing.T) {
	for _, v := range loadContainerVectors(t) {
		container := containerVectorBytes(t, v.Name, v.Container)
		if len(container) < crypto.AttachmentHeaderLen {
			t.Fatalf("%s: container is shorter than a header", v.Name)
		}
		if string(container[:4]) != "E2AT" {
			t.Fatalf("%s: magic = %q, want E2AT", v.Name, container[:4])
		}
		if container[4] != byte(attachmentaad.ContainerVersionV1) {
			t.Fatalf("%s: container version = %d, want %d", v.Name, container[4], attachmentaad.ContainerVersionV1)
		}
		chunkSize := uint32(container[5])<<24 | uint32(container[6])<<16 | uint32(container[7])<<8 | uint32(container[8])
		if chunkSize != v.ChunkSize {
			t.Fatalf("%s: header chunk size = %d, want %d", v.Name, chunkSize, v.ChunkSize)
		}
	}
}

func TestContainersSealedWithAADV1ReproduceTheAADBytes(t *testing.T) {
	checked := 0
	for _, v := range loadContainerVectors(t) {
		if v.AADFields == nil {
			continue
		}
		checked++
		encoded, err := attachmentaad.AAD{
			ObjectID:         v.AADFields.ObjectID,
			ContainerVersion: v.AADFields.ContainerVersion,
			ChunkSize:        v.AADFields.ChunkSize,
			CiphertextLength: v.AADFields.CiphertextLength,
			ConversationID:   v.AADFields.ConversationID,
			SenderUserID:     v.AADFields.SenderUserID,
			SenderDeviceID:   v.AADFields.SenderDeviceID,
			AttachmentIndex:  v.AADFields.AttachmentIndex,
		}.Encode()
		if err != nil {
			t.Fatalf("%s: encode aad: %v", v.Name, err)
		}
		if !bytes.Equal(encoded, containerVectorBytes(t, v.Name, v.AAD)) {
			t.Fatalf("%s: the AAD of the container is not the AAD v1 encoding of its fields", v.Name)
		}
	}
	if checked == 0 {
		t.Fatalf("no vector carries aadFields, the cross-language AAD tie-in is untested")
	}
}

func TestPinnedContainersRejectAWrongKeyAADAndTruncation(t *testing.T) {
	for _, v := range loadContainerVectors(t) {
		t.Run(v.Name, func(t *testing.T) {
			key := containerVectorBytes(t, "key", v.Key)
			aad := containerVectorBytes(t, "aad", v.AAD)
			container := containerVectorBytes(t, "container", v.Container)

			otherKey := append([]byte{}, key...)
			otherKey[0] ^= 0x01
			if opened, err := crypto.OpenAttachment(otherKey, aad, container); err == nil || opened != nil {
				t.Fatalf("a wrong key opened the container: err = %v, bytes = %d", err, len(opened))
			}

			otherAAD := append(append([]byte{}, aad...), 0x00)
			if opened, err := crypto.OpenAttachment(key, otherAAD, container); err == nil || opened != nil {
				t.Fatalf("a wrong AAD opened the container: err = %v, bytes = %d", err, len(opened))
			}

			if len(container) > 0 {
				truncated := container[:len(container)-1]
				if opened, err := crypto.OpenAttachment(key, aad, truncated); err == nil || opened != nil {
					t.Fatalf("a truncated container opened: err = %v, bytes = %d", err, len(opened))
				}
			}

			headerOnly := container[:crypto.AttachmentHeaderLen]
			if opened, err := crypto.OpenAttachment(key, aad, headerOnly); err == nil || opened != nil {
				t.Fatalf("a header-only container opened: err = %v, bytes = %d", err, len(opened))
			}
		})
	}
}

func TestSealingTheSameInputAgainDiffersButOpens(t *testing.T) {
	for _, v := range loadContainerVectors(t) {
		if v.ChunkSize != 64 {
			continue
		}
		key := containerVectorBytes(t, "key", v.Key)
		aad := containerVectorBytes(t, "aad", v.AAD)
		plaintext := containerVectorBytes(t, "plaintext", v.Plaintext)
		pinned := containerVectorBytes(t, "container", v.Container)

		resealed, err := crypto.SealAttachment(key, aad, plaintext, v.ChunkSize)
		if err != nil {
			t.Fatalf("%s: seal: %v", v.Name, err)
		}
		if bytes.Equal(resealed, pinned) {
			t.Fatalf("%s: resealing reproduced the pinned container, the nonce prefix is not fresh", v.Name)
		}
		if bytes.Equal(resealed[9:16], pinned[9:16]) {
			t.Fatalf("%s: the nonce prefix was reused", v.Name)
		}
		if len(resealed) != len(pinned) {
			t.Fatalf("%s: resealed length = %d, want %d", v.Name, len(resealed), len(pinned))
		}
		opened, err := crypto.OpenAttachment(key, aad, resealed)
		if err != nil {
			t.Fatalf("%s: open the resealed container: %v", v.Name, err)
		}
		if !bytes.Equal(opened, plaintext) {
			t.Fatalf("%s: the resealed container did not open to the plaintext", v.Name)
		}
	}
}
