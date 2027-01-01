// Copyright © 2023 OpenIM SDK. All rights reserved.
//
// Licensed under the GNU Affero General Public License, version 3.

package devicesig

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type goldenVector struct {
	Domain    string `json:"domain"`
	Input     string `json:"input"`
	PublicKey string `json:"publicKey"`
	Signature string `json:"signature"`
}

type goldenFile struct {
	SignatureAlgorithm    string         `json:"signatureAlgorithm"`
	SignatureInputVersion string         `json:"signatureInputVersion"`
	Vectors               []goldenVector `json:"vectors"`
}

// builderCase is one signing input builder together with the fixture the server
// used to produce its cross-language vector.
type builderCase struct {
	domain string
	build  func(Header) ([]byte, error)
}

func goldenHeader() Header {
	return Header{
		TenantID:    "tenant-1",
		UserID:      "user-1",
		OperationID: "op-1",
		IssuedAt:    1700000000000,
		ExpiresAt:   1700000060000,
	}
}

func repeat(b byte) []byte { return bytes.Repeat([]byte{b}, 32) }

func builderCases() []builderCase {
	return []builderCase{
		{
			domain: DomainRegister,
			build: func(h Header) ([]byte, error) {
				return RegisterSigningInput(h, "device-2", repeat(0x01), repeat(0x02), repeat(0x03), 1, 1)
			},
		},
		{
			domain: DomainAuthorize,
			build: func(h Header) ([]byte, error) {
				return AuthorizeSigningInput(h, "device-1", "device-2", repeat(0x01), repeat(0x02), repeat(0x03), 1, "challenge-1", repeat(0x09), "session-1", 7)
			},
		},
		{
			domain: DomainRevoke,
			build: func(h Header) ([]byte, error) {
				return RevokeSigningInput(h, "device-1", "device-2", 7, true, false, "lost device")
			},
		},
		{
			domain: DomainRotate,
			build: func(h Header) ([]byte, error) {
				return RotateSigningInput(h, "device-1", 1, 2, repeat(0x01), repeat(0x02), repeat(0x03))
			},
		},
		{
			domain: DomainDirectoryEntry,
			build: func(h Header) ([]byte, error) {
				return DirectoryEntrySigningInput(h, "device-1", repeat(0x01), repeat(0x02), repeat(0x04), 42, repeat(0x03), 1)
			},
		},
		{
			domain: DomainTokenBinding,
			build: func(h Header) ([]byte, error) {
				return TokenBindingSigningInput(h, "device-1", 1, 1)
			},
		},
		{
			domain: DomainDirectoryCheckpoint,
			build: func(h Header) ([]byte, error) {
				return DirectoryCheckpointSigningInput(h, 7, 42, repeat(0x0a), "dir-key-1")
			},
		},
		{
			domain: DomainKeyPackage,
			build: func(h Header) ([]byte, error) {
				return KeyPackageSigningInput(h, "device-1", "kp-1", "signal", "signal-v1", true, repeat(0x0b), 1)
			},
		},
		{
			domain: DomainKeyPackageFetch,
			build: func(h Header) ([]byte, error) {
				return KeyPackageFetchSigningInput(h, "device-1", "user-2", "device-2", "signal", "signal-v1", true, 1)
			},
		},
	}
}

// loadGoldenFile returns the cross-language vectors. The file is produced by the
// server implementation and consumed by the Rust crypto core as well, so these
// tests are the byte check of this package against the specification.
func loadGoldenFile(t *testing.T) goldenFile {
	t.Helper()
	path := filepath.Join("..", "..", "..", "docs", "protocol", "device-signature-vectors.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Skipf("the cross-language vectors are not available: %v", err)
	}
	var file goldenFile
	if err := json.Unmarshal(raw, &file); err != nil {
		t.Fatalf("parse the vectors: %v", err)
	}
	if file.SignatureInputVersion != SignatureInputVersion {
		t.Fatalf("vector file version = %q, want %q", file.SignatureInputVersion, SignatureInputVersion)
	}
	if file.SignatureAlgorithm != SignatureAlgorithmEd25519 {
		t.Fatalf("vector file algorithm = %q, want %q", file.SignatureAlgorithm, SignatureAlgorithmEd25519)
	}
	return file
}

func TestSigningInputsMatchTheCrossLanguageVectors(t *testing.T) {
	file := loadGoldenFile(t)
	byDomain := make(map[string]string, len(file.Vectors))
	for _, v := range file.Vectors {
		if _, dup := byDomain[v.Domain]; dup {
			t.Fatalf("the vectors contain %q twice", v.Domain)
		}
		byDomain[v.Domain] = v.Input
	}

	cases := builderCases()
	for _, bc := range cases {
		want, ok := byDomain[bc.domain]
		if !ok {
			t.Fatalf("the vectors contain no %q domain", bc.domain)
		}
		got, err := bc.build(goldenHeader())
		if err != nil {
			t.Fatalf("%s: %v", bc.domain, err)
		}
		if hex.EncodeToString(got) != want {
			t.Fatalf("%s: the canonical bytes differ from the cross-language vector:\n got %s\nwant %s",
				bc.domain, hex.EncodeToString(got), want)
		}
	}

	// Every domain of the specification is covered: nine here and
	// device.capability-report in package capability.
	for domain := range byDomain {
		if domain == DomainCapabilityReport {
			continue
		}
		covered := false
		for _, bc := range cases {
			if bc.domain == domain {
				covered = true
				break
			}
		}
		if !covered {
			t.Fatalf("the vectors contain the uncovered domain %q", domain)
		}
	}
}

func TestEveryVectorInputIsDistinct(t *testing.T) {
	file := loadGoldenFile(t)
	seen := make(map[string]string, len(file.Vectors))
	for _, v := range file.Vectors {
		if prev, dup := seen[v.Input]; dup {
			t.Fatalf("%s and %s have the same canonical bytes", prev, v.Domain)
		}
		seen[v.Input] = v.Domain
	}
}

func TestEncoderUsesTheShortestForm(t *testing.T) {
	cases := []struct {
		name  string
		write func(*encoder)
		want  string
	}{
		{"unsigned 0", func(e *encoder) { e.unsigned(0) }, "00"},
		{"unsigned 23", func(e *encoder) { e.unsigned(23) }, "17"},
		{"unsigned 24", func(e *encoder) { e.unsigned(24) }, "1818"},
		{"unsigned 255", func(e *encoder) { e.unsigned(255) }, "18ff"},
		{"unsigned 256", func(e *encoder) { e.unsigned(256) }, "190100"},
		{"unsigned 65535", func(e *encoder) { e.unsigned(65535) }, "19ffff"},
		{"unsigned 65536", func(e *encoder) { e.unsigned(65536) }, "1a00010000"},
		{"unsigned 4294967295", func(e *encoder) { e.unsigned(4294967295) }, "1affffffff"},
		{"unsigned 4294967296", func(e *encoder) { e.unsigned(4294967296) }, "1b0000000100000000"},
		{"empty text", func(e *encoder) { e.text("") }, "60"},
		{"text a", func(e *encoder) { e.text("a") }, "6161"},
		{"empty bytes", func(e *encoder) { e.bytes(nil) }, "40"},
		{"bytes 01", func(e *encoder) { e.bytes([]byte{0x01}) }, "4101"},
		{"false", func(e *encoder) { e.boolean(false) }, "f4"},
		{"true", func(e *encoder) { e.boolean(true) }, "f5"},
		{"empty array", func(e *encoder) { e.array(0) }, "80"},
		{"array of two", func(e *encoder) { e.array(2); e.unsigned(1); e.text("a") }, "82016161"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var e encoder
			tc.write(&e)
			if got := hex.EncodeToString(e.buf); got != tc.want {
				t.Fatalf("got %s, want %s", got, tc.want)
			}
		})
	}
}

func TestHeaderFieldsAreBound(t *testing.T) {
	base := goldenHeader()
	mutations := []struct {
		name string
		h    Header
	}{
		{"tenant", Header{TenantID: "tenant-2", UserID: base.UserID, OperationID: base.OperationID, IssuedAt: base.IssuedAt, ExpiresAt: base.ExpiresAt}},
		{"user", Header{TenantID: base.TenantID, UserID: "user-2", OperationID: base.OperationID, IssuedAt: base.IssuedAt, ExpiresAt: base.ExpiresAt}},
		{"operation", Header{TenantID: base.TenantID, UserID: base.UserID, OperationID: "op-2", IssuedAt: base.IssuedAt, ExpiresAt: base.ExpiresAt}},
		{"issuedAt", Header{TenantID: base.TenantID, UserID: base.UserID, OperationID: base.OperationID, IssuedAt: base.IssuedAt + 1, ExpiresAt: base.ExpiresAt}},
		{"expiresAt", Header{TenantID: base.TenantID, UserID: base.UserID, OperationID: base.OperationID, IssuedAt: base.IssuedAt, ExpiresAt: base.ExpiresAt + 1}},
	}
	for _, bc := range builderCases() {
		want, err := bc.build(base)
		if err != nil {
			t.Fatalf("%s: %v", bc.domain, err)
		}
		for _, m := range mutations {
			got, err := bc.build(m.h)
			if err != nil {
				t.Fatalf("%s (%s): %v", bc.domain, m.name, err)
			}
			if bytes.Equal(got, want) {
				t.Fatalf("%s: changing the header %s must change the signing input", bc.domain, m.name)
			}
		}
	}
}

func TestMalformedFieldsAreRefused(t *testing.T) {
	h := goldenHeader()

	negativeIssuedAt := h
	negativeIssuedAt.IssuedAt = -1
	if _, err := TokenBindingSigningInput(negativeIssuedAt, "device-1", 1, 1); !errors.Is(err, ErrNegativeValue) {
		t.Fatalf("a negative issuedAt must be refused, got %v", err)
	}
	negativeExpiresAt := h
	negativeExpiresAt.ExpiresAt = -1
	if _, err := TokenBindingSigningInput(negativeExpiresAt, "device-1", 1, 1); !errors.Is(err, ErrNegativeValue) {
		t.Fatalf("a negative expiresAt must be refused, got %v", err)
	}
	if _, err := TokenBindingSigningInput(h, "device-1", -1, 1); !errors.Is(err, ErrNegativeValue) {
		t.Fatalf("a negative platformID must be refused, got %v", err)
	}
	if _, err := TokenBindingSigningInput(h, "device-1", 1, -1); !errors.Is(err, ErrNegativeValue) {
		t.Fatalf("a negative keyVersion must be refused, got %v", err)
	}
	if _, err := TokenBindingSigningInput(h, "\xff", 1, 1); !errors.Is(err, ErrInvalidText) {
		t.Fatalf("a text field that is not UTF-8 must be refused, got %v", err)
	}
	if _, err := newInput("", h, 0).result(); !errors.Is(err, ErrEmptyDomain) {
		t.Fatalf("an empty domain must be refused, got %v", err)
	}

	// A refused input never returns bytes, not even a prefix.
	got, err := TokenBindingSigningInput(h, "device-1", 1, -1)
	if err == nil || got != nil {
		t.Fatalf("a refused signing input must return no bytes, got %d bytes and %v", len(got), err)
	}
}

func TestRequireAlgorithmAndVersionIsExact(t *testing.T) {
	if err := RequireAlgorithmAndVersion(SignatureAlgorithmEd25519, SignatureInputVersion); err != nil {
		t.Fatalf("the supported pair must be accepted, got %v", err)
	}
	if err := RequireAlgorithmAndVersion("ed448", SignatureInputVersion); !errors.Is(err, ErrSignatureAlgorithm) {
		t.Fatalf("an unknown algorithm must be refused, got %v", err)
	}
	if err := RequireAlgorithmAndVersion(SignatureAlgorithmEd25519, "openim.device.sig.v2"); !errors.Is(err, ErrSignatureVersion) {
		t.Fatalf("an unknown input version must be refused, got %v", err)
	}
}

// TestThisPackageImplementsNoSignatureAlgorithm keeps the boundary of the
// package: it builds bytes to sign, it never signs and never verifies.
func TestThisPackageImplementsNoSignatureAlgorithm(t *testing.T) {
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		raw, err := os.ReadFile(name)
		if err != nil {
			t.Fatalf("ReadFile %s: %v", name, err)
		}
		if strings.Contains(string(raw), "crypto/ed25519") {
			t.Fatalf("%s imports crypto/ed25519: signing inputs are built here, signatures come from the crypto core", name)
		}
	}
}
