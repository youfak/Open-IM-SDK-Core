//go:build js && wasm

package crypto_test

import (
	"bytes"
	"encoding/hex"
	"os"
	"syscall/js"
	"testing"

	"github.com/openimsdk/openim-sdk-core/v3/pkg/crypto"
)

// newWasm returns the wasm AEAD, or fails with instructions when the bridge is
// not installed. E2EE_SKIP_WASM_BRIDGE=1 turns the failure into a skip for
// environments that cannot host the module.
func newWasm(t *testing.T) *crypto.WasmAEAD {
	t.Helper()
	a, err := crypto.NewWasmAEAD()
	if err != nil {
		if os.Getenv("E2EE_SKIP_WASM_BRIDGE") == "1" {
			t.Skipf("wasm bridge not installed: %v", err)
		}
		t.Fatalf("NewWasmAEAD: %v (run through pkg/crypto/wasmjs/run-go-tests.js)", err)
	}
	return a
}

func unhexWasm(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// TestWasmRFC8439KnownAnswer runs the RFC 8439 section 2.8.2 vector through the
// syscall/js boundary. It is the same vector the native binding and the Rust
// crate check, so a match proves the bridge marshalling is correct.
func TestWasmRFC8439KnownAnswer(t *testing.T) {
	a := newWasm(t)

	key := unhexWasm(t, "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f")
	nonce := unhexWasm(t, "070000004041424344454647")
	aad := unhexWasm(t, "50515253c0c1c2c3c4c5c6c7")
	plaintext := []byte("Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.")
	want := unhexWasm(t, "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d63dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b3692ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc3ff4def08e4b7a9de576d26586cec64b61161ae10b594f09e26a7e902ecbd0600691")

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

func TestWasmRejectsTamperingAndWrongInputs(t *testing.T) {
	a := newWasm(t)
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

func TestWasmEmptyPlaintextAndAAD(t *testing.T) {
	a := newWasm(t)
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

func TestWasmRandomFillIsNotConstant(t *testing.T) {
	a := newWasm(t)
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

func TestWasmVersion(t *testing.T) {
	a := newWasm(t)
	v, err := a.Version()
	if err != nil {
		t.Fatalf("Version: %v", err)
	}
	if v == "" {
		t.Fatal("version must not be empty")
	}
	t.Logf("wasm library version = %s", v)
}

// TestWasmRejectsMissingBridgeAndABIMismatch proves the provider never works
// against a missing bridge or a module that speaks another ABI version.
func TestWasmRejectsMissingBridgeAndABIMismatch(t *testing.T) {
	saved := js.Global().Get("e2eeCrypto")
	defer js.Global().Set("e2eeCrypto", saved)

	js.Global().Set("e2eeCrypto", js.Undefined())
	if _, err := crypto.NewWasmAEAD(); err == nil {
		t.Fatal("a missing bridge must be rejected")
	}

	stub := js.Global().Get("Object").New()
	stub.Set("abiVersion", js.FuncOf(func(js.Value, []js.Value) any { return 999 }))
	js.Global().Set("e2eeCrypto", stub)
	if _, err := crypto.NewWasmAEAD(); err == nil {
		t.Fatal("an ABI mismatch must be rejected")
	}
}
