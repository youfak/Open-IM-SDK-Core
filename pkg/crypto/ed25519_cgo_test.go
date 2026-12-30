//go:build e2ee_cgo && !js

package crypto_test

import (
	"bytes"
	"errors"
	"sync"
	"testing"

	"github.com/openimsdk/openim-sdk-core/v3/pkg/crypto"
)

// TestNativeEd25519RFC8032Vectors runs the official vectors through the cgo
// boundary. A match proves the marshalling and the handle plumbing, not just
// that the library loads.
func TestNativeEd25519RFC8032Vectors(t *testing.T) {
	for _, v := range rfc8032Vectors() {
		signer, err := crypto.NewEd25519SignerFromSeed(ed25519Hex(t, v.seed))
		if err != nil {
			t.Fatalf("NewEd25519SignerFromSeed: %v", err)
		}
		publicKey, err := signer.PublicKey()
		if err != nil {
			t.Fatalf("PublicKey: %v", err)
		}
		if want := ed25519Hex(t, v.publicKey); !bytes.Equal(publicKey, want) {
			t.Fatalf("public key = %x, want %x", publicKey, want)
		}
		message := ed25519Hex(t, v.message)
		signature, err := signer.Sign(message)
		if err != nil {
			t.Fatalf("Sign: %v", err)
		}
		if want := ed25519Hex(t, v.signature); !bytes.Equal(signature, want) {
			t.Fatalf("signature = %x, want %x", signature, want)
		}
		if err := crypto.VerifyEd25519(publicKey, message, signature); err != nil {
			t.Fatalf("VerifyEd25519: %v", err)
		}
		if err := signer.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}
	}
}

func TestNativeEd25519RejectsEveryKindOfTampering(t *testing.T) {
	signer, err := crypto.NewEd25519Signer()
	if err != nil {
		t.Fatalf("NewEd25519Signer: %v", err)
	}
	defer func() { _ = signer.Close() }()

	publicKey, err := signer.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	if len(publicKey) != crypto.Ed25519PublicKeyLen {
		t.Fatalf("public key length = %d, want %d", len(publicKey), crypto.Ed25519PublicKeyLen)
	}
	message := []byte("device.register")
	signature, err := signer.Sign(message)
	if err != nil {
		t.Fatal(err)
	}
	if err := crypto.VerifyEd25519(publicKey, message, signature); err != nil {
		t.Fatalf("a valid signature must verify: %v", err)
	}

	tamperedMessage := append([]byte(nil), message...)
	tamperedMessage[0] ^= 0x01
	if err := crypto.VerifyEd25519(publicKey, tamperedMessage, signature); !errors.Is(err, crypto.ErrSignatureInvalid) {
		t.Fatalf("tampered message: err = %v, want ErrSignatureInvalid", err)
	}

	tamperedSignature := append([]byte(nil), signature...)
	tamperedSignature[0] ^= 0x01
	if err := crypto.VerifyEd25519(publicKey, message, tamperedSignature); !errors.Is(err, crypto.ErrSignatureInvalid) {
		t.Fatalf("tampered signature: err = %v, want ErrSignatureInvalid", err)
	}

	substitutedKey := append([]byte(nil), publicKey...)
	substitutedKey[0] ^= 0x01
	if err := crypto.VerifyEd25519(substitutedKey, message, signature); !errors.Is(err, crypto.ErrSignatureInvalid) {
		t.Fatalf("substituted public key: err = %v, want ErrSignatureInvalid", err)
	}

	other, err := crypto.NewEd25519Signer()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = other.Close() }()
	otherSignature, err := other.Sign(message)
	if err != nil {
		t.Fatal(err)
	}
	if err := crypto.VerifyEd25519(publicKey, message, otherSignature); !errors.Is(err, crypto.ErrSignatureInvalid) {
		t.Fatalf("signature by another key: err = %v, want ErrSignatureInvalid", err)
	}
}

func TestNativeEd25519SeedRoundTripRestoresTheSameIdentity(t *testing.T) {
	signer, err := crypto.NewEd25519Signer()
	if err != nil {
		t.Fatal(err)
	}
	original, err := signer.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	seed, err := signer.ExportSeed()
	if err != nil {
		t.Fatalf("ExportSeed: %v", err)
	}
	if len(seed) != crypto.Ed25519SeedLen {
		t.Fatalf("seed length = %d, want %d", len(seed), crypto.Ed25519SeedLen)
	}
	if err := signer.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	restored, err := crypto.NewEd25519SignerFromSeed(seed)
	if err != nil {
		t.Fatalf("NewEd25519SignerFromSeed: %v", err)
	}
	defer func() { _ = restored.Close() }()
	restoredKey, err := restored.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(original, restoredKey) {
		t.Fatal("a restored key must have the same public key")
	}

	crypto.Wipe(seed)
	for i, b := range seed {
		if b != 0 {
			t.Fatalf("seed byte %d survived Wipe", i)
		}
	}
}

// TestNativeEd25519ClosedSignerIsRejected proves a released key can never be
// used again, and that Close is idempotent.
func TestNativeEd25519ClosedSignerIsRejected(t *testing.T) {
	signer, err := crypto.NewEd25519Signer()
	if err != nil {
		t.Fatal(err)
	}
	if err := signer.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if err := signer.Close(); err != nil {
		t.Fatalf("a second Close must be harmless, got %v", err)
	}
	if _, err := signer.PublicKey(); !errors.Is(err, crypto.ErrInvalidHandle) {
		t.Fatalf("PublicKey after Close: err = %v, want ErrInvalidHandle", err)
	}
	if _, err := signer.Sign([]byte("m")); !errors.Is(err, crypto.ErrInvalidHandle) {
		t.Fatalf("Sign after Close: err = %v, want ErrInvalidHandle", err)
	}
	if _, err := signer.ExportSeed(); !errors.Is(err, crypto.ErrInvalidHandle) {
		t.Fatalf("ExportSeed after Close: err = %v, want ErrInvalidHandle", err)
	}
}

// TestNativeEd25519VerifiesTheCrossLanguageVectors is the Go side of the
// cross-language check: the same vectors are verified by the Rust crate.
func TestNativeEd25519VerifiesTheCrossLanguageVectors(t *testing.T) {
	for _, v := range loadGoldenVectors(t) {
		publicKey := ed25519Hex(t, v.PublicKey)
		input := ed25519Hex(t, v.Input)
		signature := ed25519Hex(t, v.Signature)

		if err := crypto.VerifyEd25519(publicKey, input, signature); err != nil {
			t.Fatalf("%s: a golden vector must verify: %v", v.Domain, err)
		}

		tampered := append([]byte(nil), input...)
		tampered[len(tampered)-1] ^= 0x01
		if err := crypto.VerifyEd25519(publicKey, tampered, signature); !errors.Is(err, crypto.ErrSignatureInvalid) {
			t.Fatalf("%s: a tampered input must be refused, got %v", v.Domain, err)
		}
	}
}

func TestNativeEd25519SignsConcurrently(t *testing.T) {
	signer, err := crypto.NewEd25519Signer()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = signer.Close() }()

	publicKey, err := signer.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	message := []byte("device.authorize")
	expected, err := signer.Sign(message)
	if err != nil {
		t.Fatal(err)
	}

	var wg sync.WaitGroup
	errs := make(chan error, 8)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			got, err := signer.Sign(message)
			if err != nil {
				errs <- err
				return
			}
			if !bytes.Equal(got, expected) {
				errs <- errors.New("concurrent signing produced a different signature")
				return
			}
			if err := crypto.VerifyEd25519(publicKey, message, got); err != nil {
				errs <- err
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
}
