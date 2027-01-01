// Copyright © 2023 OpenIM SDK. All rights reserved.
//
// Licensed under the GNU Affero General Public License, version 3.

package e2eebody

import (
	"bytes"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
)

func sampleAttachment() Attachment {
	return Attachment{
		ObjectID:            "k3Jd9xQvT7mZpL2wR8nYcB4hF6sA1uE5gD0iWqXz",
		Role:                1,
		DerivedFromObjectID: "",
		ContainerVersion:    1,
		ChunkSize:           65536,
		CiphertextLength:    1048864,
		Key:                 bytes.Repeat([]byte{0x2a}, KeyLen),
		FileName:            "holiday photo.jpg",
		MIMEType:            "image/jpeg",
		PlaintextSHA256:     bytes.Repeat([]byte{0x11}, DigestLen),
		PlaintextLength:     1048576,
	}
}

func TestRoundTripCarriesEveryField(t *testing.T) {
	content := []byte(`{"text":"look at this"}`)
	first := sampleAttachment()
	second := sampleAttachment()
	second.ObjectID = "Zq7Xn2Lp9Rt4Wv6Yb1Cd3Ef5Gh8Ij0Kl"
	second.Role = 2
	second.DerivedFromObjectID = first.ObjectID
	second.FileName = ""
	second.MIMEType = ""
	second.PlaintextSHA256 = nil
	second.PlaintextLength = 0

	body, err := Encode(content, []Attachment{first, second})
	if err != nil {
		t.Fatalf("Encode: %v", err)
	}
	if !bytes.HasPrefix(body, []byte(Magic)) {
		t.Fatalf("the body does not start with the magic: %x", body[:len(Magic)])
	}

	gotContent, gotAttachments, versioned, err := Decode(body)
	if err != nil {
		t.Fatalf("Decode: %v", err)
	}
	if !versioned {
		t.Fatalf("a versioned body was reported as legacy")
	}
	if !bytes.Equal(gotContent, content) {
		t.Fatalf("content = %q, want %q", gotContent, content)
	}
	if len(gotAttachments) != 2 {
		t.Fatalf("decoded %d attachments, want 2", len(gotAttachments))
	}
	for i, want := range []Attachment{first, second} {
		got := gotAttachments[i]
		if got.ObjectID != want.ObjectID || got.Role != want.Role ||
			got.DerivedFromObjectID != want.DerivedFromObjectID ||
			got.ContainerVersion != want.ContainerVersion || got.ChunkSize != want.ChunkSize ||
			got.CiphertextLength != want.CiphertextLength || got.FileName != want.FileName ||
			got.MIMEType != want.MIMEType || got.PlaintextLength != want.PlaintextLength {
			t.Fatalf("attachment %d lost a field: got %+v, want %+v", i, got, want)
		}
		if !bytes.Equal(got.Key, want.Key) {
			t.Fatalf("attachment %d lost its key", i)
		}
		if !bytes.Equal(got.PlaintextSHA256, want.PlaintextSHA256) {
			t.Fatalf("attachment %d lost its plaintext checksum", i)
		}
	}
}

func TestLegacyBodyIsReturnedUnchanged(t *testing.T) {
	legacy := []byte(`{"text":"hello"}`)
	content, attachments, versioned, err := Decode(legacy)
	if err != nil {
		t.Fatalf("Decode: %v", err)
	}
	if versioned {
		t.Fatalf("a legacy body was reported as versioned")
	}
	if !bytes.Equal(content, legacy) {
		t.Fatalf("content = %q, want the body unchanged", content)
	}
	if len(attachments) != 0 {
		t.Fatalf("a legacy body carried %d attachments", len(attachments))
	}
}

func TestDecodeRefusesAnUnknownVersion(t *testing.T) {
	body, err := Encode([]byte("content"), []Attachment{sampleAttachment()})
	if err != nil {
		t.Fatalf("Encode: %v", err)
	}
	body[headerLen-1] = Version + 1

	content, attachments, versioned, err := Decode(body)
	if !errors.Is(err, ErrUnsupportedVersion) {
		t.Fatalf("err = %v, want ErrUnsupportedVersion", err)
	}
	if !versioned {
		t.Fatalf("a versioned body was reported as legacy")
	}
	if content != nil || attachments != nil {
		t.Fatalf("a refused body returned content or attachments")
	}
}

func TestDecodeRefusesATruncatedBody(t *testing.T) {
	body, err := Encode([]byte("content"), []Attachment{sampleAttachment()})
	if err != nil {
		t.Fatalf("Encode: %v", err)
	}
	for _, cut := range []int{1, headerLen, len(body) / 2, len(body) - 1} {
		tampered := body[:len(body)-cut]
		if _, _, _, err := Decode(tampered); err == nil {
			t.Fatalf("cutting %d bytes produced a body that still decodes", cut)
		}
	}
	if _, _, _, err := Decode([]byte(Magic)); err == nil {
		t.Fatalf("a magic-only body decoded")
	}
}

func TestDecodeRefusesTrailingBytes(t *testing.T) {
	body, err := Encode([]byte("content"), []Attachment{sampleAttachment()})
	if err != nil {
		t.Fatalf("Encode: %v", err)
	}
	if _, _, _, err := Decode(append(append([]byte{}, body...), 0x00)); !errors.Is(err, ErrMalformed) {
		t.Fatalf("err = %v, want ErrMalformed", err)
	}
}

func TestEncodeAndDecodeRefuseAWrongKeyLength(t *testing.T) {
	short := sampleAttachment()
	short.Key = bytes.Repeat([]byte{0x2a}, KeyLen-1)
	if body, err := Encode([]byte("content"), []Attachment{short}); !errors.Is(err, ErrInvalidAttachment) {
		t.Fatalf("Encode err = %v, want ErrInvalidAttachment (body %x)", err, body)
	}

	// The same refusal must hold for a body that was crafted by hand.
	var e encoder
	e.array(2)
	e.bytes([]byte("content"))
	e.array(1)
	e.array(attachmentElements)
	e.text(short.ObjectID)
	e.unsigned(uint64(short.Role))
	e.text(short.DerivedFromObjectID)
	e.unsigned(uint64(short.ContainerVersion))
	e.unsigned(uint64(short.ChunkSize))
	e.unsigned(short.CiphertextLength)
	e.bytes(short.Key)
	e.text(short.FileName)
	e.text(short.MIMEType)
	e.bytes(short.PlaintextSHA256)
	e.unsigned(short.PlaintextLength)
	crafted := append(append([]byte(Magic), Version), e.buf...)
	if _, _, _, err := Decode(crafted); !errors.Is(err, ErrInvalidAttachment) {
		t.Fatalf("Decode err = %v, want ErrInvalidAttachment", err)
	}
}

func TestDecodeRefusesAnElementOfTheWrongKind(t *testing.T) {
	var e encoder
	e.array(2)
	e.bytes([]byte("content"))
	e.array(1)
	e.array(attachmentElements)
	e.unsigned(7) // where the object reference text belongs
	e.unsigned(1)
	e.text("")
	e.unsigned(1)
	e.unsigned(65536)
	e.unsigned(1048864)
	e.bytes(bytes.Repeat([]byte{0x2a}, KeyLen))
	e.text("name")
	e.text("image/jpeg")
	e.bytes(nil)
	e.unsigned(1)
	crafted := append(append([]byte(Magic), Version), e.buf...)
	if _, _, _, err := Decode(crafted); !errors.Is(err, ErrMalformed) {
		t.Fatalf("err = %v, want ErrMalformed", err)
	}
}

func TestEncodeIsDeterministic(t *testing.T) {
	content := []byte("content")
	attachments := []Attachment{sampleAttachment()}
	first, err := Encode(content, attachments)
	if err != nil {
		t.Fatalf("Encode: %v", err)
	}
	second, err := Encode(content, attachments)
	if err != nil {
		t.Fatalf("Encode: %v", err)
	}
	if !bytes.Equal(first, second) {
		t.Fatalf("Encode is not deterministic")
	}
}

func TestContentIsBinarySafe(t *testing.T) {
	content := make([]byte, 512)
	for i := range content {
		content[i] = byte(i * 7)
	}
	body, err := Encode(content, []Attachment{sampleAttachment()})
	if err != nil {
		t.Fatalf("Encode: %v", err)
	}
	got, _, versioned, err := Decode(body)
	if err != nil || !versioned {
		t.Fatalf("Decode: versioned = %v, err = %v", versioned, err)
	}
	if !bytes.Equal(got, content) {
		t.Fatalf("binary content did not survive the round trip")
	}
}

func TestAttachmentOrderIsPreserved(t *testing.T) {
	var attachments []Attachment
	for i := 0; i < 5; i++ {
		a := sampleAttachment()
		a.ObjectID = strings.Repeat(string(rune('a'+i)), MinObjectIDLenForTest())
		attachments = append(attachments, a)
	}
	body, err := Encode([]byte("content"), attachments)
	if err != nil {
		t.Fatalf("Encode: %v", err)
	}
	_, got, _, err := Decode(body)
	if err != nil {
		t.Fatalf("Decode: %v", err)
	}
	if len(got) != len(attachments) {
		t.Fatalf("decoded %d attachments, want %d", len(got), len(attachments))
	}
	for i := range attachments {
		if got[i].ObjectID != attachments[i].ObjectID {
			t.Fatalf("attachment %d is out of order", i)
		}
	}
}

// MinObjectIDLenForTest keeps the object references of this test inside the
// shape the attachment AAD accepts.
func MinObjectIDLenForTest() int { return 32 }

func TestErrorsCarryNoSecret(t *testing.T) {
	bad := sampleAttachment()
	bad.Key = bytes.Repeat([]byte{0x2a}, KeyLen-1)
	bad.FileName = "secret-file-name.jpg"

	_, err := Encode([]byte("content"), []Attachment{bad})
	if err == nil {
		t.Fatalf("Encode accepted an invalid key")
	}
	text := err.Error()
	if strings.Contains(text, "secret-file-name") {
		t.Fatalf("the error carries the file name: %q", text)
	}
	if strings.Contains(text, hex.EncodeToString(bad.Key)) {
		t.Fatalf("the error carries key material: %q", text)
	}
	if strings.Contains(text, bad.ObjectID) {
		t.Fatalf("the error carries the object reference: %q", text)
	}
}
