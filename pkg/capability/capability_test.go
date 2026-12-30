// Copyright © 2023 OpenIM SDK. All rights reserved.
//
// Licensed under the GNU Affero General Public License, version 3.

package capability

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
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

// goldenCapabilityVector returns the cross-language vector of the capability
// report domain.
//
// The file is produced by the server implementation and consumed by the Rust
// crypto core as well, so this test is the cross-language byte check of the
// encoder in this package.
func goldenCapabilityVector(t *testing.T) goldenVector {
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
	for _, v := range file.Vectors {
		if v.Domain == DomainCapabilityReport {
			return v
		}
	}
	t.Fatalf("the vectors contain no %q domain", DomainCapabilityReport)
	return goldenVector{}
}

// goldenDeclaration mirrors the fixture the server used to produce the vector.
func goldenDeclaration() Declaration {
	return Declaration{
		DeviceID:          "device-1",
		KeyVersion:        1,
		CapabilityVersion: 5,
		SdkVersion:        "sdk-1.2.3",
		ProtocolVersion:   "openim.e2ee.v1",
		MinSecureVersion:  "1.0.0",
		MaxSecureVersion:  "2.0.0",
		CipherSuite:       "signal-v1",
		Capabilities:      []Capability{10, 2, 1},
		Options: []Option{
			{Name: "beta", Mandatory: false},
			{Name: "alpha", Mandatory: true},
		},
		IssuedAt:  1700000000000,
		ExpiresAt: 1700000060000,
	}
}

func TestSigningInputMatchesTheCrossLanguageVector(t *testing.T) {
	vector := goldenCapabilityVector(t)
	input, err := goldenDeclaration().SigningInput("tenant-1", "user-1", "op-1")
	if err != nil {
		t.Fatalf("SigningInput: %v", err)
	}
	if got := hex.EncodeToString(input); got != vector.Input {
		t.Fatalf("the canonical bytes differ from the cross-language vector:\n got %s\nwant %s", got, vector.Input)
	}

	// The vector signature must verify over the bytes this package produced.
	publicKey, err := hex.DecodeString(vector.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	signature, err := hex.DecodeString(vector.Signature)
	if err != nil {
		t.Fatal(err)
	}
	if !ed25519.Verify(ed25519.PublicKey(publicKey), input, signature) {
		t.Fatal("the vector signature must verify over the bytes this package produced")
	}
}

func TestSigningInputDoesNotDependOnOrder(t *testing.T) {
	ordered := goldenDeclaration()
	ordered.Capabilities = []Capability{1, 2, 10}
	ordered.Options = []Option{{Name: "alpha", Mandatory: true}, {Name: "beta", Mandatory: false}}

	a, err := ordered.SigningInput("tenant-1", "user-1", "op-1")
	if err != nil {
		t.Fatal(err)
	}
	b, err := goldenDeclaration().SigningInput("tenant-1", "user-1", "op-1")
	if err != nil {
		t.Fatal(err)
	}
	if hex.EncodeToString(a) != hex.EncodeToString(b) {
		t.Fatal("the signing input must not depend on the order the caller used")
	}
}

func TestSigningInputRefusesMalformedDeclarations(t *testing.T) {
	cases := []struct {
		name    string
		mutate  func(*Declaration)
		wantErr error
	}{
		{"duplicate capability", func(d *Declaration) { d.Capabilities = []Capability{1, 1} }, ErrInvalidDeclaration},
		{"duplicate option", func(d *Declaration) {
			d.Options = []Option{{Name: "a", Mandatory: true}, {Name: "a"}}
		}, ErrInvalidDeclaration},
		{"empty option name", func(d *Declaration) { d.Options = []Option{{Name: ""}} }, ErrInvalidDeclaration},
		{"empty device", func(d *Declaration) { d.DeviceID = "" }, ErrInvalidDeclaration},
		{"empty cipher suite", func(d *Declaration) { d.CipherSuite = "" }, ErrInvalidDeclaration},
		{"non positive key version", func(d *Declaration) { d.KeyVersion = 0 }, ErrInvalidDeclaration},
		{"non positive capability version", func(d *Declaration) { d.CapabilityVersion = 0 }, ErrInvalidDeclaration},
		{"no expiry", func(d *Declaration) { d.ExpiresAt = 0 }, ErrInvalidDeclaration},
		{"unspecified capability", func(d *Declaration) { d.Capabilities = []Capability{CapabilityUnspecified} }, ErrInvalidDeclaration},
		{"WebRTC claimed", func(d *Declaration) { d.Capabilities = []Capability{CapabilityWebRTC} }, ErrCapabilityOff},
		{"media E2EE claimed", func(d *Declaration) { d.Capabilities = []Capability{CapabilityMediaE2EE} }, ErrCapabilityOff},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d := goldenDeclaration()
			tc.mutate(&d)
			if _, err := d.SigningInput("tenant-1", "user-1", "op-1"); !errors.Is(err, tc.wantErr) {
				t.Fatalf("err = %v, want %v", err, tc.wantErr)
			}
		})
	}
}

func TestSigningInputBindsEveryField(t *testing.T) {
	base, err := goldenDeclaration().SigningInput("tenant-1", "user-1", "op-1")
	if err != nil {
		t.Fatal(err)
	}
	mutations := []struct {
		name   string
		mutate func(*Declaration)
		tenant string
		user   string
		op     string
	}{
		{"tenant", func(d *Declaration) {}, "tenant-2", "user-1", "op-1"},
		{"user", func(d *Declaration) {}, "tenant-1", "user-2", "op-1"},
		{"operation", func(d *Declaration) {}, "tenant-1", "user-1", "op-2"},
		{"device", func(d *Declaration) { d.DeviceID = "device-2" }, "tenant-1", "user-1", "op-1"},
		{"key version", func(d *Declaration) { d.KeyVersion = 2 }, "tenant-1", "user-1", "op-1"},
		{"capability version", func(d *Declaration) { d.CapabilityVersion = 6 }, "tenant-1", "user-1", "op-1"},
		{"capabilities", func(d *Declaration) { d.Capabilities = []Capability{1, 2} }, "tenant-1", "user-1", "op-1"},
		{"option flag", func(d *Declaration) {
			d.Options = []Option{{Name: "alpha", Mandatory: false}, {Name: "beta", Mandatory: false}}
		}, "tenant-1", "user-1", "op-1"},
		{"deprecated", func(d *Declaration) { d.Deprecated = true }, "tenant-1", "user-1", "op-1"},
		{"expiry", func(d *Declaration) { d.ExpiresAt = 1700000060001 }, "tenant-1", "user-1", "op-1"},
	}
	for _, m := range mutations {
		t.Run(m.name, func(t *testing.T) {
			d := goldenDeclaration()
			m.mutate(&d)
			got, err := d.SigningInput(m.tenant, m.user, m.op)
			if err != nil {
				t.Fatal(err)
			}
			if hex.EncodeToString(got) == hex.EncodeToString(base) {
				t.Fatalf("changing %s must change the signing input", m.name)
			}
		})
	}
}

type fakeSigner struct {
	signed []byte
}

func (f *fakeSigner) Sign(message []byte) ([]byte, error) {
	f.signed = append([]byte(nil), message...)
	return make([]byte, ed25519.SignatureSize), nil
}

func TestSignRefusesWithoutASigner(t *testing.T) {
	if _, err := goldenDeclaration().Sign(nil, "tenant-1", "user-1", "op-1"); !errors.Is(err, ErrSignerUnavailable) {
		t.Fatalf("err = %v, want ErrSignerUnavailable", err)
	}
}

func TestSignSignsTheCanonicalInput(t *testing.T) {
	signer := &fakeSigner{}
	if _, err := goldenDeclaration().Sign(signer, "tenant-1", "user-1", "op-1"); err != nil {
		t.Fatal(err)
	}
	want, err := goldenDeclaration().SigningInput("tenant-1", "user-1", "op-1")
	if err != nil {
		t.Fatal(err)
	}
	if hex.EncodeToString(signer.signed) != hex.EncodeToString(want) {
		t.Fatal("the signer must receive exactly the canonical input")
	}
}

func TestEvaluateBlocksBelowTheMinimumSecureVersion(t *testing.T) {
	local := LocalBuild{MinSecureVersion: "0", MaxSecureVersion: "0", Capabilities: []Capability{CapabilitySingleChatE2EE}}
	result, err := Evaluate(local, MinimumSecureVersion{RequiredVersion: "1"}, Policy{}, 0)
	if err != nil {
		t.Fatal(err)
	}
	if result.Decision != DecisionBlock || result.Reason != ReasonBelowMinimumSecureVersion {
		t.Fatalf("result = %+v, want a block below the minimum", result)
	}
}

func TestEvaluateRefusesAnUninterpretableVersion(t *testing.T) {
	local := LocalBuild{MaxSecureVersion: "not-a-version"}
	if _, err := Evaluate(local, MinimumSecureVersion{RequiredVersion: "1"}, Policy{}, 0); !errors.Is(err, ErrUninterpretableVersion) {
		t.Fatalf("err = %v, want ErrUninterpretableVersion", err)
	}
}

func TestEvaluateBlocksOnAMissingSecurityRequiredCapability(t *testing.T) {
	local := LocalBuild{MaxSecureVersion: "2", Capabilities: []Capability{CapabilitySingleChatE2EE}}
	policy := Policy{
		Required:         []Capability{CapabilitySingleChatE2EE, CapabilityGroupMLS},
		SecurityRequired: []Capability{CapabilitySingleChatE2EE, CapabilityGroupMLS},
	}
	result, err := Evaluate(local, MinimumSecureVersion{}, policy, 0)
	if err != nil {
		t.Fatal(err)
	}
	if result.Decision != DecisionBlock {
		t.Fatalf("result = %+v, want a block", result)
	}
	if len(result.SecurityRequiredMissing) != 1 || result.SecurityRequiredMissing[0] != CapabilityGroupMLS {
		t.Fatalf("securityRequiredMissing = %v", result.SecurityRequiredMissing)
	}
}

func TestEvaluateOnlyHidesAnOrdinaryMissingCapability(t *testing.T) {
	local := LocalBuild{MaxSecureVersion: "2", Capabilities: []Capability{CapabilitySingleChatE2EE}}
	policy := Policy{
		Required:         []Capability{CapabilitySingleChatE2EE, CapabilityAutoDelete},
		SecurityRequired: []Capability{CapabilitySingleChatE2EE},
	}
	result, err := Evaluate(local, MinimumSecureVersion{}, policy, 0)
	if err != nil {
		t.Fatal(err)
	}
	if result.Decision != DecisionUnavailable {
		t.Fatalf("result = %+v, want unavailable, not a block", result)
	}
}

func TestEvaluateAllowsWhenEverythingIsPresent(t *testing.T) {
	local := LocalBuild{MaxSecureVersion: "2", Capabilities: []Capability{CapabilitySingleChatE2EE, CapabilityGroupMLS}}
	policy := Policy{
		Required:         []Capability{CapabilitySingleChatE2EE, CapabilityGroupMLS},
		SecurityRequired: []Capability{CapabilitySingleChatE2EE},
	}
	result, err := Evaluate(local, MinimumSecureVersion{}, policy, 0)
	if err != nil {
		t.Fatal(err)
	}
	if result.Decision != DecisionAllow {
		t.Fatalf("result = %+v, want allow", result)
	}
}

func TestInterpretBlocksOnSecurityRequiredAndUnknownOptions(t *testing.T) {
	blocked := Interpret(Negotiation{SecurityRequired: true, SecurityRequiredMissing: []Capability{CapabilityGroupMLS}})
	if blocked.Decision != DecisionBlock {
		t.Fatalf("a security-required negotiation must block, got %+v", blocked)
	}
	unknown := Interpret(Negotiation{UnknownMandatoryOptions: []string{"openim.option.unknown"}})
	if unknown.Decision != DecisionBlock || unknown.Reason != ReasonUnknownMandatoryOption {
		t.Fatalf("an unknown mandatory option must block, got %+v", unknown)
	}
	ordinary := Interpret(Negotiation{Missing: []Capability{CapabilityAutoDelete}})
	if ordinary.Decision != DecisionUnavailable {
		t.Fatalf("an ordinary missing capability must only be unavailable, got %+v", ordinary)
	}
	agreed := Interpret(Negotiation{Agreed: []Capability{CapabilitySingleChatE2EE}})
	if agreed.Decision != DecisionAllow {
		t.Fatalf("a fully agreed negotiation must allow, got %+v", agreed)
	}
}

func TestVersionAtLeast(t *testing.T) {
	cases := []struct {
		have, want string
		ok         bool
	}{
		{"2", "1", true},
		{"1", "2", false},
		{"1.2.0", "1.2", true},
		{"1.0", "1.1", false},
		{"1.10", "1.9", true},
		{"1", "", true},
	}
	for _, tc := range cases {
		got, err := VersionAtLeast(tc.have, tc.want)
		if err != nil {
			t.Fatalf("%s vs %s: %v", tc.have, tc.want, err)
		}
		if got != tc.ok {
			t.Fatalf("%s vs %s = %v, want %v", tc.have, tc.want, got, tc.ok)
		}
	}
	if _, err := VersionAtLeast("", "1"); !errors.Is(err, ErrUninterpretableVersion) {
		t.Fatalf("err = %v, want ErrUninterpretableVersion", err)
	}
	if _, err := VersionAtLeast("1", "x"); !errors.Is(err, ErrUninterpretableVersion) {
		t.Fatalf("err = %v, want ErrUninterpretableVersion", err)
	}
	if _, err := VersionAtLeast("1.-1", "1"); !errors.Is(err, ErrUninterpretableVersion) {
		t.Fatalf("err = %v, want ErrUninterpretableVersion", err)
	}
}
