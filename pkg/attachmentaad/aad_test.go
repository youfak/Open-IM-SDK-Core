// Copyright © 2023 OpenIM SDK. All rights reserved.
//
// Licensed under the GNU Affero General Public License, version 3.

package attachmentaad

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

type goldenVector struct {
	Name             string `json:"name"`
	ObjectID         string `json:"objectID"`
	ContainerVersion uint32 `json:"containerVersion"`
	ChunkSize        uint32 `json:"chunkSize"`
	PlaintextLength  uint64 `json:"plaintextLength"`
	CiphertextLength uint64 `json:"ciphertextLength"`
	ConversationID   string `json:"conversationID"`
	SenderUserID     string `json:"senderUserID"`
	SenderDeviceID   string `json:"senderDeviceID"`
	AttachmentIndex  uint64 `json:"attachmentIndex"`
	AAD              string `json:"aad"`
}

func loadGoldenVectors(t *testing.T) (string, []goldenVector) {
	t.Helper()
	path := filepath.Join("..", "..", "..", "docs", "protocol", "attachment-aad-vectors.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("cannot read %s: %v", path, err)
	}
	var root struct {
		AADVersion string         `json:"aadVersion"`
		Vectors    []goldenVector `json:"vectors"`
	}
	if err := json.Unmarshal(raw, &root); err != nil {
		t.Fatalf("vectors JSON must parse: %v", err)
	}
	if len(root.Vectors) == 0 {
		t.Fatalf("vectors file carries no vector")
	}
	return root.AADVersion, root.Vectors
}

func baseAAD() AAD {
	return AAD{
		ObjectID:         "k3Jd9xQvT7mZpL2wR8nYcB4hF6sA1uE5gD0iWqXz",
		ContainerVersion: ContainerVersionV1,
		ChunkSize:        65536,
		CiphertextLength: 1048864,
		ConversationID:   "sg_7c1f2a9b4d6e8035",
		SenderUserID:     "u_alice",
		SenderDeviceID:   "d_5f0c9a2b7e4d8163",
		AttachmentIndex:  0,
	}
}

func TestEncodeMatchesTheGoldenVectors(t *testing.T) {
	version, vectors := loadGoldenVectors(t)
	if version != Version {
		t.Fatalf("vectors file aadVersion = %q, this build writes %q", version, Version)
	}
	seen := make(map[string]bool, len(vectors))
	for _, v := range vectors {
		if seen[v.Name] {
			t.Fatalf("duplicate vector name %q", v.Name)
		}
		seen[v.Name] = true
		a := AAD{
			ObjectID:         v.ObjectID,
			ContainerVersion: v.ContainerVersion,
			ChunkSize:        v.ChunkSize,
			CiphertextLength: v.CiphertextLength,
			ConversationID:   v.ConversationID,
			SenderUserID:     v.SenderUserID,
			SenderDeviceID:   v.SenderDeviceID,
			AttachmentIndex:  v.AttachmentIndex,
		}
		got, err := a.Encode()
		if err != nil {
			t.Fatalf("%s: Encode: %v", v.Name, err)
		}
		want, err := hex.DecodeString(v.AAD)
		if err != nil {
			t.Fatalf("%s: vector aad is not hex: %v", v.Name, err)
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("%s: encoded AAD mismatch\n got %x\nwant %x", v.Name, got, want)
		}
	}
}

func TestAADCarriesOnlyTheReviewedFields(t *testing.T) {
	want := []string{
		"ObjectID",
		"ContainerVersion",
		"ChunkSize",
		"CiphertextLength",
		"ConversationID",
		"SenderUserID",
		"SenderDeviceID",
		"AttachmentIndex",
	}
	typ := reflect.TypeOf(AAD{})
	if typ.NumField() != len(want) {
		t.Fatalf("AAD has %d fields, the specification fixes %d", typ.NumField(), len(want))
	}
	for i, name := range want {
		if got := typ.Field(i).Name; got != name {
			t.Fatalf("field %d is %q, the specification fixes %q", i, got, name)
		}
	}
	forbidden := []string{
		"expire", "destroy", "availability", "retention", "key", "name", "mime",
		"hash", "exif", "width", "height", "duration", "thumbnail", "cover",
		"waveform", "url", "path", "role", "derived",
	}
	for i := 0; i < typ.NumField(); i++ {
		field := typ.Field(i).Name
		lower := strings.ToLower(field)
		for _, attribute := range forbidden {
			if strings.Contains(lower, attribute) {
				t.Fatalf("field %q carries the forbidden attribute %q", field, attribute)
			}
		}
	}
}

func TestEncodeRefusesAnInvalidAAD(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*AAD)
		want   error
	}{
		{"empty object id", func(a *AAD) { a.ObjectID = "" }, ErrInvalidObjectID},
		{"short object id", func(a *AAD) { a.ObjectID = strings.Repeat("a", MinObjectIDLen-1) }, ErrInvalidObjectID},
		{"long object id", func(a *AAD) { a.ObjectID = strings.Repeat("a", MaxObjectIDLen+1) }, ErrInvalidObjectID},
		{"object id charset", func(a *AAD) { a.ObjectID = strings.Repeat("a", MinObjectIDLen) + "!" }, ErrInvalidObjectID},
		{"object id with a path separator", func(a *AAD) { a.ObjectID = strings.Repeat("a", MinObjectIDLen-1) + "/" }, ErrInvalidObjectID},
		{"object id with a space", func(a *AAD) { a.ObjectID = strings.Repeat("a", MinObjectIDLen-1) + " " }, ErrInvalidObjectID},
		{"container version zero", func(a *AAD) { a.ContainerVersion = 0 }, ErrUnsupportedContainerVersion},
		{"container version two", func(a *AAD) { a.ContainerVersion = 2 }, ErrUnsupportedContainerVersion},
		{"chunk size zero", func(a *AAD) { a.ChunkSize = 0 }, ErrInvalidChunkSize},
		{"chunk size above the maximum", func(a *AAD) { a.ChunkSize = MaxChunkSize + 1 }, ErrInvalidChunkSize},
		{"ciphertext length zero", func(a *AAD) { a.CiphertextLength = 0 }, ErrInvalidCiphertextLength},
		{"ciphertext length below a header and one tag", func(a *AAD) { a.CiphertextLength = MinCiphertextLength - 1 }, ErrInvalidCiphertextLength},
		{"empty conversation id", func(a *AAD) { a.ConversationID = "" }, ErrEmptyIdentifier},
		{"empty sender user id", func(a *AAD) { a.SenderUserID = "" }, ErrEmptyIdentifier},
		{"empty sender device id", func(a *AAD) { a.SenderDeviceID = "" }, ErrEmptyIdentifier},
		{"invalid utf-8 conversation id", func(a *AAD) { a.ConversationID = "sg_\xff\xfe" }, ErrInvalidUTF8},
		{"invalid utf-8 sender user id", func(a *AAD) { a.SenderUserID = "u_\xc3\x28" }, ErrInvalidUTF8},
		{"invalid utf-8 sender device id", func(a *AAD) { a.SenderDeviceID = "d_\xed\xa0\x80" }, ErrInvalidUTF8},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			a := baseAAD()
			tc.mutate(&a)
			got, err := a.Encode()
			if err == nil {
				t.Fatalf("Encode accepted an invalid AAD and returned %x", got)
			}
			if got != nil {
				t.Fatalf("Encode returned bytes %x together with an error", got)
			}
			if !errors.Is(err, tc.want) {
				t.Fatalf("Encode error = %v, want %v", err, tc.want)
			}
		})
	}
}

func TestEncodeIsDeterministicAndBindsEveryField(t *testing.T) {
	base := baseAAD()
	first, err := base.Encode()
	if err != nil {
		t.Fatalf("Encode: %v", err)
	}
	second, err := base.Encode()
	if err != nil {
		t.Fatalf("Encode: %v", err)
	}
	if !bytes.Equal(first, second) {
		t.Fatalf("Encode is not deterministic: %x != %x", first, second)
	}

	mutations := []struct {
		name   string
		mutate func(*AAD)
	}{
		{"object id", func(a *AAD) { a.ObjectID = "Zq7Xn2Lp9Rt4Wv6Yb1Cd3Ef5Gh8Ij0Kl" }},
		{"chunk size", func(a *AAD) { a.ChunkSize = 4096 }},
		{"ciphertext length", func(a *AAD) { a.CiphertextLength = 1048865 }},
		{"conversation id", func(a *AAD) { a.ConversationID = "si_u_alice_u_bob" }},
		{"sender user id", func(a *AAD) { a.SenderUserID = "u_bob" }},
		{"sender device id", func(a *AAD) { a.SenderDeviceID = "d_1a2b3c4d5e6f7081" }},
		{"attachment index", func(a *AAD) { a.AttachmentIndex = 1 }},
	}
	for _, m := range mutations {
		a := base
		m.mutate(&a)
		got, err := a.Encode()
		if err != nil {
			t.Fatalf("%s: Encode: %v", m.name, err)
		}
		if bytes.Equal(got, first) {
			t.Fatalf("%s: changing the field did not change the AAD", m.name)
		}
	}
}

func TestEncoderUsesMinimalLengthHeads(t *testing.T) {
	uints := []struct {
		value uint64
		want  []byte
	}{
		{0, []byte{0x00}},
		{23, []byte{0x17}},
		{24, []byte{0x18, 0x18}},
		{255, []byte{0x18, 0xff}},
		{256, []byte{0x19, 0x01, 0x00}},
		{65535, []byte{0x19, 0xff, 0xff}},
		{65536, []byte{0x1a, 0x00, 0x01, 0x00, 0x00}},
		{4294967295, []byte{0x1a, 0xff, 0xff, 0xff, 0xff}},
		{4294967296, []byte{0x1b, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00}},
	}
	for _, tc := range uints {
		var e encoder
		e.unsigned(tc.value)
		if !bytes.Equal(e.buf, tc.want) {
			t.Fatalf("unsigned(%d) = % x, want % x", tc.value, e.buf, tc.want)
		}
	}

	var short encoder
	short.text("ab")
	if !bytes.Equal(short.buf, []byte{0x62, 'a', 'b'}) {
		t.Fatalf("text(\"ab\") = % x, want 62 61 62", short.buf)
	}

	var long encoder
	long.text(strings.Repeat("a", 300))
	wantLong := append([]byte{0x79, 0x01, 0x2c}, []byte(strings.Repeat("a", 300))...)
	if !bytes.Equal(long.buf, wantLong) {
		t.Fatalf("text of 300 bytes has head % x, want 79 01 2c", long.buf[:3])
	}

	var arr encoder
	arr.array(9)
	if !bytes.Equal(arr.buf, []byte{0x89}) {
		t.Fatalf("array(9) = % x, want 89", arr.buf)
	}
}
