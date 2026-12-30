package crypto_test

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/openimsdk/openim-sdk-core/v3/pkg/crypto"
)

// ed25519Hex decodes a hex string or fails the test.
func ed25519Hex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("decode hex: %v", err)
	}
	return b
}

// rfc8032Vector is one RFC 8032 section 7.1 test vector.
type rfc8032Vector struct {
	seed      string
	publicKey string
	message   string
	signature string
}

// rfc8032Vectors returns the official Ed25519 vectors. They are hard-coded on
// purpose: this test must not depend on any file outside the repository.
func rfc8032Vectors() []rfc8032Vector {
	return []rfc8032Vector{
		{
			seed:      "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
			publicKey: "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
			message:   "",
			signature: "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e0652249015" +
				"55fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
		},
		{
			seed:      "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
			publicKey: "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
			message:   "72",
			signature: "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da" +
				"085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
		},
		{
			seed:      "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
			publicKey: "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
			message:   "af82",
			signature: "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac" +
				"18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
		},
	}
}

// goldenVector is one entry of docs/protocol/device-signature-vectors.json.
type goldenVector struct {
	Domain    string `json:"domain"`
	Input     string `json:"input"`
	PublicKey string `json:"publicKey"`
	Signature string `json:"signature"`
}

// expectedDomains are the signing domains the specification defines. A file
// that is missing one of them is not the file this test was written against.
var expectedDomains = []string{
	"device.register",
	"device.authorize",
	"device.revoke",
	"device.rotate",
	"device.directory-entry",
	"device.token-binding",
	"directory.checkpoint",
	"device.key-package",
	"device.key-package-fetch",
	"device.capability-report",
}

// loadGoldenVectors reads the cross-language signing vectors.
//
// The file lives in the workspace docs directory, which is not version
// controlled (KI-50), so a missing file skips instead of failing. The RFC 8032
// tests above always run and do not depend on it.
func loadGoldenVectors(t *testing.T) []goldenVector {
	t.Helper()
	path := os.Getenv("E2EE_SIGNATURE_VECTORS")
	if path == "" {
		path = filepath.Join("..", "..", "..", "docs", "protocol", "device-signature-vectors.json")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Skipf("golden vectors not available at %s: %v", path, err)
	}
	var doc struct {
		SignatureAlgorithm    string         `json:"signatureAlgorithm"`
		SignatureInputVersion string         `json:"signatureInputVersion"`
		Vectors               []goldenVector `json:"vectors"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("parse %s: %v", path, err)
	}
	if doc.SignatureAlgorithm != "ed25519" {
		t.Fatalf("signatureAlgorithm = %q, want ed25519", doc.SignatureAlgorithm)
	}
	if doc.SignatureInputVersion != "openim.device.sig.v1" {
		t.Fatalf("signatureInputVersion = %q, want openim.device.sig.v1", doc.SignatureInputVersion)
	}
	seen := make(map[string]bool, len(doc.Vectors))
	for _, v := range doc.Vectors {
		seen[v.Domain] = true
	}
	for _, domain := range expectedDomains {
		if !seen[domain] {
			t.Fatalf("golden vectors are missing domain %q", domain)
		}
	}
	return doc.Vectors
}

// TestEd25519LengthsAreRejectedBeforeAnyBackend proves the length checks are
// part of the shared surface: they must hold in every build, including one
// without a crypto core.
func TestEd25519LengthsAreRejectedBeforeAnyBackend(t *testing.T) {
	message := []byte("device.register")
	publicKey := make([]byte, crypto.Ed25519PublicKeyLen)
	signature := make([]byte, crypto.Ed25519SignatureLen)

	if err := crypto.VerifyEd25519(publicKey[:31], message, signature); !errors.Is(err, crypto.ErrInvalidPublicKeyLen) {
		t.Fatalf("short public key: err = %v, want ErrInvalidPublicKeyLen", err)
	}
	if err := crypto.VerifyEd25519(publicKey, message, signature[:63]); !errors.Is(err, crypto.ErrInvalidSignatureLen) {
		t.Fatalf("short signature: err = %v, want ErrInvalidSignatureLen", err)
	}
	if _, err := crypto.NewEd25519SignerFromSeed(make([]byte, 31)); !errors.Is(err, crypto.ErrInvalidSeedLen) {
		t.Fatalf("short seed: err = %v, want ErrInvalidSeedLen", err)
	}
	if _, err := crypto.NewEd25519SignerFromSeed(nil); !errors.Is(err, crypto.ErrInvalidSeedLen) {
		t.Fatalf("nil seed: err = %v, want ErrInvalidSeedLen", err)
	}
}

func TestWipeClearsTheBuffer(t *testing.T) {
	buf := []byte{1, 2, 3, 4}
	crypto.Wipe(buf)
	for i, b := range buf {
		if b != 0 {
			t.Fatalf("byte %d = %d after Wipe, want 0", i, b)
		}
	}
	crypto.Wipe(nil)
	crypto.Wipe([]byte{})
}
