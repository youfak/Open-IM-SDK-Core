//go:build e2ee_cgo && !js

package crypto_test

import (
	"bytes"
	"encoding/hex"
	"testing"

	"github.com/openimsdk/openim-sdk-core/v3/pkg/crypto"
)

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// TestNativeRFC8439KnownAnswer runs the RFC 8439 section 2.8.2 vector through
// the cgo boundary. It is the same vector the Rust crate checks in
// e2ee-crypto-core/tests/vectors.rs, so a match proves the FFI marshalling is
// correct, not just that the library loads.
func TestNativeRFC8439KnownAnswer(t *testing.T) {
	a, err := crypto.NewNativeAEAD()
	if err != nil {
		t.Fatalf("NewNativeAEAD: %v", err)
	}

	key := unhex(t, "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f")
	nonce := unhex(t, "070000004041424344454647")
	aad := unhex(t, "50515253c0c1c2c3c4c5c6c7")
	plaintext := []byte("Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.")
	want := unhex(t, "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d63dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b3692ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc3ff4def08e4b7a9de576d26586cec64b61161ae10b594f09e26a7e902ecbd0600691")

	got, err := a.Seal(key, nonce, aad, plaintext)
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("ciphertext differs from RFC 8439:\n got %x\nwant %x", got, want)
	}

	back, err := a.Open(key, nonce, aad, got)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if !bytes.Equal(back, plaintext) {
		t.Fatal("round trip changed the plaintext")
	}
}

func TestNativeRejectsTamperingAndWrongInputs(t *testing.T) {
	a, err := crypto.NewNativeAEAD()
	if err != nil {
		t.Fatalf("NewNativeAEAD: %v", err)
	}
	key := bytes.Repeat([]byte{7}, 32)
	nonce := bytes.Repeat([]byte{9}, 12)
	aad := []byte("aad")
	plaintext := []byte("payload")

	ct, err := a.Seal(key, nonce, aad, plaintext)
	if err != nil {
		t.Fatal(err)
	}

	for i := range ct {
		orig := ct[i]
		ct[i] ^= 0x01
		if _, err := a.Open(key, nonce, aad, ct); err == nil {
			t.Fatalf("flipping byte %d was not detected", i)
		}
		ct[i] = orig
	}

	otherKey := bytes.Repeat([]byte{8}, 32)
	if _, err := a.Open(otherKey, nonce, aad, ct); err == nil {
		t.Fatal("a wrong key must not decrypt")
	}
	if _, err := a.Open(key, nonce, []byte("other"), ct); err == nil {
		t.Fatal("different associated data must not decrypt")
	}
	if _, err := a.Open(key, nonce, aad, ct[:4]); err == nil {
		t.Fatal("a truncated ciphertext must not decrypt")
	}
	if _, err := a.Seal(key[:31], nonce, aad, plaintext); err == nil {
		t.Fatal("a short key must be rejected")
	}
}

func TestNativeEmptyPlaintextAndAAD(t *testing.T) {
	a, err := crypto.NewNativeAEAD()
	if err != nil {
		t.Fatalf("NewNativeAEAD: %v", err)
	}
	key := bytes.Repeat([]byte{1}, 32)
	nonce := bytes.Repeat([]byte{2}, 12)

	ct, err := a.Seal(key, nonce, nil, nil)
	if err != nil {
		t.Fatalf("Seal of empty input: %v", err)
	}
	if len(ct) != 16 {
		t.Fatalf("ciphertext length = %d, want 16", len(ct))
	}
	back, err := a.Open(key, nonce, nil, ct)
	if err != nil {
		t.Fatalf("Open of empty input: %v", err)
	}
	if len(back) != 0 {
		t.Fatalf("plaintext length = %d, want 0", len(back))
	}
}

func TestNativeRandomFillIsNotConstant(t *testing.T) {
	a, err := crypto.NewNativeAEAD()
	if err != nil {
		t.Fatalf("NewNativeAEAD: %v", err)
	}
	first := make([]byte, 32)
	second := make([]byte, 32)
	if err := a.RandomFill(first); err != nil {
		t.Fatal(err)
	}
	if err := a.RandomFill(second); err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(first, second) {
		t.Fatal("two random fills must not be identical")
	}
	if bytes.Equal(first, make([]byte, 32)) {
		t.Fatal("random fill must not return zeros")
	}
}

func TestNativeVersion(t *testing.T) {
	a, err := crypto.NewNativeAEAD()
	if err != nil {
		t.Fatalf("NewNativeAEAD: %v", err)
	}
	v, err := a.Version()
	if err != nil {
		t.Fatalf("Version: %v", err)
	}
	if v == "" {
		t.Fatal("version must not be empty")
	}
	t.Logf("native library version = %s", v)
}
