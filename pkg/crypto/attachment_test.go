// Copyright © 2023 OpenIM SDK. All rights reserved.
//
// Licensed under the GNU Affero General Public License, version 3.

package crypto_test

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/openimsdk/openim-sdk-core/v3/pkg/crypto"
)

// attachmentVector is one entry of docs/protocol/attachment-aad-vectors.json.
type attachmentVector struct {
	Name             string `json:"name"`
	ChunkSize        uint32 `json:"chunkSize"`
	PlaintextLength  uint64 `json:"plaintextLength"`
	CiphertextLength uint64 `json:"ciphertextLength"`
}

func loadAttachmentVectors(t *testing.T) []attachmentVector {
	t.Helper()
	path := filepath.Join("..", "..", "..", "docs", "protocol", "attachment-aad-vectors.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("cannot read %s: %v", path, err)
	}
	var root struct {
		Vectors []attachmentVector `json:"vectors"`
	}
	if err := json.Unmarshal(raw, &root); err != nil {
		t.Fatalf("vectors JSON must parse: %v", err)
	}
	if len(root.Vectors) == 0 {
		t.Fatalf("vectors file carries no vector")
	}
	return root.Vectors
}

func TestAttachmentConstantsMatchTheContainer(t *testing.T) {
	cases := []struct {
		name string
		got  uint64
		want uint64
	}{
		{"key length", crypto.AttachmentKeyLen, 32},
		{"header length", crypto.AttachmentHeaderLen, 16},
		{"tag length", crypto.AttachmentTagLen, 16},
		{"default chunk size", crypto.AttachmentDefaultChunkSize, 64 * 1024},
		{"minimum chunk size", crypto.AttachmentMinChunkSize, 1},
		{"maximum chunk size", crypto.AttachmentMaxChunkSize, 1024 * 1024},
	}
	for _, tc := range cases {
		if tc.got != tc.want {
			t.Fatalf("%s = %d, want %d", tc.name, tc.got, tc.want)
		}
	}
}

func TestAttachmentSealedLengthMatchesTheGoldenVectors(t *testing.T) {
	for _, v := range loadAttachmentVectors(t) {
		got, err := crypto.AttachmentSealedLength(v.PlaintextLength, v.ChunkSize)
		if err != nil {
			t.Fatalf("%s: sealed length: %v", v.Name, err)
		}
		if got != v.CiphertextLength {
			t.Fatalf("%s: sealed length = %d, want %d", v.Name, got, v.CiphertextLength)
		}
	}
}

func TestAttachmentSealedLengthRefusesWhatTheContainerRefuses(t *testing.T) {
	if _, err := crypto.AttachmentSealedLength(0, 0); !errors.Is(err, crypto.ErrAttachmentChunkSize) {
		t.Fatalf("chunk size zero: err = %v, want ErrAttachmentChunkSize", err)
	}
	if _, err := crypto.AttachmentSealedLength(0, crypto.AttachmentMaxChunkSize+1); !errors.Is(err, crypto.ErrAttachmentChunkSize) {
		t.Fatalf("chunk size above the maximum: err = %v, want ErrAttachmentChunkSize", err)
	}
	// One byte per chunk over the whole u32 range needs one chunk more than a
	// container may hold.
	if _, err := crypto.AttachmentSealedLength(4294967295, 1); !errors.Is(err, crypto.ErrBufferTooSmall) {
		t.Fatalf("too many chunks: err = %v, want ErrBufferTooSmall", err)
	}
}
