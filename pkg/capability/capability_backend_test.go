//go:build (e2ee_cgo && !js) || (js && wasm)

// Copyright © 2023 OpenIM SDK. All rights reserved.
//
// Licensed under the GNU Affero General Public License, version 3.

package capability

import (
	"encoding/hex"
	"errors"
	"testing"

	"github.com/openimsdk/openim-sdk-core/v3/pkg/crypto"
)

// The tests in this file need a real device signing key, so they only build
// where the crypto core is linked: -tags e2ee_cgo natively, js/wasm on the
// Web. There is no Go implementation of Ed25519 in this repository to stand
// in for it.

// mustDecodeHex decodes a hex string or fails the test.
func mustDecodeHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("decode hex: %v", err)
	}
	return b
}

// TestTheCrossLanguageVectorVerifiesWithTheCryptoCore is the signature half
// of the cross-language check: the bytes this package produces must verify
// under the signature the server and the Rust crypto core produced.
func TestTheCrossLanguageVectorVerifiesWithTheCryptoCore(t *testing.T) {
	vector := goldenCapabilityVector(t)
	input, err := goldenDeclaration().SigningInput("tenant-1", "user-1", "op-1")
	if err != nil {
		t.Fatalf("SigningInput: %v", err)
	}
	publicKey := mustDecodeHex(t, vector.PublicKey)
	signature := mustDecodeHex(t, vector.Signature)

	if err := crypto.VerifyEd25519(publicKey, input, signature); err != nil {
		t.Fatalf("the vector signature must verify over the bytes this package produced: %v", err)
	}

	tampered := append([]byte(nil), input...)
	tampered[len(tampered)-1] ^= 0x01
	if err := crypto.VerifyEd25519(publicKey, tampered, signature); !errors.Is(err, crypto.ErrSignatureInvalid) {
		t.Fatalf("a tampered input must be refused: err = %v, want ErrSignatureInvalid", err)
	}
}

// TestSignSignsTheCanonicalInput proves Sign hands the signer exactly the
// canonical bytes: a real key signs them, the signature verifies over them,
// and it verifies over nothing else.
func TestSignSignsTheCanonicalInput(t *testing.T) {
	signer, err := crypto.NewEd25519Signer()
	if err != nil {
		t.Fatalf("NewEd25519Signer: %v", err)
	}
	defer func() { _ = signer.Close() }()

	publicKey, err := signer.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	signature, err := goldenDeclaration().Sign(signer, "tenant-1", "user-1", "op-1")
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	input, err := goldenDeclaration().SigningInput("tenant-1", "user-1", "op-1")
	if err != nil {
		t.Fatal(err)
	}
	if err := crypto.VerifyEd25519(publicKey, input, signature); err != nil {
		t.Fatalf("the signature must verify over the canonical input: %v", err)
	}

	other := goldenDeclaration()
	other.DeviceID = "device-2"
	otherInput, err := other.SigningInput("tenant-1", "user-1", "op-1")
	if err != nil {
		t.Fatal(err)
	}
	if err := crypto.VerifyEd25519(publicKey, otherInput, signature); !errors.Is(err, crypto.ErrSignatureInvalid) {
		t.Fatalf("a signature must not verify over another declaration: err = %v, want ErrSignatureInvalid", err)
	}
}
