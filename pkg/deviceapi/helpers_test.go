// Copyright © 2023 OpenIM SDK. All rights reserved.
// Licensed under the GNU Affero General Public License, version 3.

package deviceapi

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/openimsdk/openim-sdk-core/v3/pkg/devicesig"
	"github.com/openimsdk/openim-sdk-core/v3/pkg/identity"
	pbdevice "github.com/openimsdk/protocol/device"
)

// The tests sign and verify with the Ed25519 of the Go standard library instead
// of the crypto core, so that this package is covered by a plain "go test" with
// no build tag and no static library. The production default stays the crypto
// core of this build; the standard library is used here only because it is a
// mature implementation and because a test must not depend on a build tag.

const (
	testTenant = "tenant-1"
	testUser   = "user-1"
	testOpID   = "op-1"
	testNowMs  = int64(1700000000000)
)

// testDeviceID and otherDeviceID are canonical UUIDv4 identifiers.
const (
	testDeviceID  = "3f1b7c2e-9a4d-4c1b-8f2a-6d5e0c3b7a91"
	otherDeviceID = "11111111-2222-4333-8444-555555555555"
)

type testSigner struct {
	deviceID   identity.DeviceID
	keyVersion uint32
	pub        ed25519.PublicKey
	priv       ed25519.PrivateKey
}

func (s *testSigner) DeviceID() identity.DeviceID { return s.deviceID }
func (s *testSigner) KeyVersion() uint32          { return s.keyVersion }
func (s *testSigner) PublicKey() []byte           { return append([]byte(nil), s.pub...) }
func (s *testSigner) Sign(message []byte) ([]byte, error) {
	return ed25519.Sign(s.priv, message), nil
}

func testVerify(publicKey, message, signature []byte) error {
	if len(publicKey) != ed25519.PublicKeySize || len(signature) != ed25519.SignatureSize {
		return errors.New("test: wrong key or signature length")
	}
	if !ed25519.Verify(ed25519.PublicKey(publicKey), message, signature) {
		return errors.New("test: signature does not verify")
	}
	return nil
}

func newSigner(t *testing.T) *testSigner {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	return &testSigner{deviceID: testDeviceID, keyVersion: 1, pub: pub, priv: priv}
}

type recorded struct {
	api  string
	body []byte
	opID string
}

type transport struct {
	t       *testing.T
	calls   []recorded
	respond func(api string, body []byte) any
}

func (tr *transport) post(ctx context.Context, api string, req, resp any) error {
	body, err := json.Marshal(req)
	if err != nil {
		return err
	}
	opID, _ := ctx.Value("operationID").(string)
	tr.calls = append(tr.calls, recorded{api: api, body: body, opID: opID})
	if tr.respond == nil {
		tr.t.Fatalf("no response configured for %s", api)
	}
	data, err := json.Marshal(tr.respond(api, body))
	if err != nil {
		return err
	}
	// The production transport unwraps the "data" member of the envelope and
	// unmarshals it into resp; the envelope itself carries no device state.
	return json.Unmarshal(data, resp)
}

func (tr *transport) only(t *testing.T) recorded {
	t.Helper()
	if len(tr.calls) != 1 {
		t.Fatalf("expected exactly one call, got %d", len(tr.calls))
	}
	return tr.calls[0]
}

func newClient(t *testing.T, signer *testSigner, respond func(api string, body []byte) any) (*Client, *transport) {
	t.Helper()
	tr := &transport{t: t, respond: respond}
	c, err := New(signer, Config{
		TenantID: testTenant,
		UserID:   testUser,
		Now:      func() time.Time { return time.UnixMilli(testNowMs) },
		Post:     tr.post,
		Verify:   testVerify,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return c, tr
}

func ctxWithOp(id string) context.Context {
	return context.WithValue(context.Background(), "operationID", id)
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	return raw
}

func mustUnmarshal(t *testing.T, raw []byte, v any) {
	t.Helper()
	if err := json.Unmarshal(raw, v); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
}

func repeat(b byte, n int) []byte {
	out := make([]byte, n)
	for i := range out {
		out[i] = b
	}
	return out
}

func requireEd25519Fields(t *testing.T, algorithm pbdevice.SignatureAlgorithm, inputVersion string) {
	t.Helper()
	if algorithm != pbdevice.SignatureAlgorithm_SIGNATURE_ALGORITHM_ED25519 {
		t.Fatalf("signature algorithm is %v, want ED25519", algorithm)
	}
	if inputVersion != devicesig.SignatureInputVersion {
		t.Fatalf("signature input version is %q, want %q", inputVersion, devicesig.SignatureInputVersion)
	}
}

func requireOperation(t *testing.T, call recorded, bodyOperationID string) {
	t.Helper()
	if call.opID == "" {
		t.Fatal("the context carried no operationID")
	}
	if bodyOperationID != call.opID {
		t.Fatalf("the body names operation %q while the context names %q", bodyOperationID, call.opID)
	}
}

// The functions below rebuild the signing input from the request body exactly as
// the server does, and verify the signature against the device public key. They
// are the reason a wiring mistake fails here instead of on the server: the
// input is rebuilt from what travelled over the wire, not from the local
// variables of the client.

func verifyRegisterBody(t *testing.T, body []byte, pub ed25519.PublicKey) {
	t.Helper()
	var req pbdevice.RegisterDeviceReq
	mustUnmarshal(t, body, &req)
	requireEd25519Fields(t, req.SignatureAlgorithm, req.SignatureInputVersion)
	input, err := devicesig.RegisterSigningInput(
		devicesig.Header{TenantID: testTenant, UserID: testUser, OperationID: req.OperationID, IssuedAt: req.IssuedAt, ExpiresAt: req.ExpiresAt},
		req.DeviceID, req.SigningPublicKey, req.IdentityPublicKey, req.MlsSignaturePublicKey, req.KeyVersion, int64(req.Platform))
	if err != nil {
		t.Fatalf("register signing input: %v", err)
	}
	if err := testVerify(pub, input, req.Proof); err != nil {
		t.Fatalf("the server would reject the registration proof: %v", err)
	}
}

func verifyAuthorizeBody(t *testing.T, body []byte, pub ed25519.PublicKey, challenge *pbdevice.DeviceAuthChallenge) {
	t.Helper()
	var req pbdevice.AuthorizeDeviceReq
	mustUnmarshal(t, body, &req)
	auth := req.GetAuthorization()
	if auth == nil {
		t.Fatal("the request carries no authorization")
	}
	requireEd25519Fields(t, auth.SignatureAlgorithm, auth.SignatureInputVersion)
	if auth.Method != pbdevice.DeviceAuthorizationMethod_DEVICE_AUTHORIZATION_METHOD_TRUSTED_DEVICE {
		t.Fatalf("authorization method is %v, want TRUSTED_DEVICE", auth.Method)
	}
	input, err := devicesig.AuthorizeSigningInput(
		devicesig.Header{TenantID: testTenant, UserID: testUser, OperationID: req.OperationID, IssuedAt: auth.AuthorizedAt, ExpiresAt: auth.ExpiresAt},
		auth.AuthorizingDeviceID, challenge.RequestingDeviceID,
		challenge.RequestingSigningPublicKey, challenge.RequestingPublicKey,
		challenge.RequestingMLSSignaturePublicKey, challenge.KeyVersion,
		challenge.ChallengeID, challenge.Nonce, challenge.SessionID, challenge.DirectoryVersion)
	if err != nil {
		t.Fatalf("authorize signing input: %v", err)
	}
	if err := testVerify(pub, input, auth.AuthorizationSignature); err != nil {
		t.Fatalf("the server would reject the authorization signature: %v", err)
	}
}

func verifyRevokeBody(t *testing.T, body []byte, pub ed25519.PublicKey) {
	t.Helper()
	var req pbdevice.RevokeDeviceReq
	mustUnmarshal(t, body, &req)
	requireEd25519Fields(t, req.SignatureAlgorithm, req.SignatureInputVersion)
	input, err := devicesig.RevokeSigningInput(
		devicesig.Header{TenantID: testTenant, UserID: testUser, OperationID: req.OperationID, IssuedAt: req.IssuedAt, ExpiresAt: req.ExpiresAt},
		req.AuthorizingDeviceID, req.DeviceID, req.ExpectedDirectoryVersion,
		req.RevokesTrust, req.RevokeAllOtherDevices, req.Reason)
	if err != nil {
		t.Fatalf("revoke signing input: %v", err)
	}
	if err := testVerify(pub, input, req.RevocationSignature); err != nil {
		t.Fatalf("the server would reject the revocation signature: %v", err)
	}
}

func verifyPublishBody(t *testing.T, body []byte, pub ed25519.PublicKey) *pbdevice.PublicKeyDirectoryEntry {
	t.Helper()
	var req pbdevice.PublishDirectoryEntryReq
	mustUnmarshal(t, body, &req)
	entry := req.GetEntry()
	if entry == nil {
		t.Fatal("the request carries no entry")
	}
	requireEd25519Fields(t, entry.SignatureAlgorithm, entry.SignatureInputVersion)
	if entry.TenantID != testTenant {
		t.Fatalf("the entry is bound to tenant %q", entry.TenantID)
	}
	input, err := devicesig.DirectoryEntrySigningInput(
		devicesig.Header{TenantID: testTenant, UserID: testUser, OperationID: req.OperationID, IssuedAt: entry.IssuedAt, ExpiresAt: entry.ExpiresAt},
		entry.DeviceID, entry.SigningPublicKey, entry.IdentityPublicKey,
		entry.SignedPreKey, entry.SignedPreKeyID, entry.MlsSignaturePublicKey, entry.KeyVersion)
	if err != nil {
		t.Fatalf("directory entry signing input: %v", err)
	}
	if err := testVerify(pub, input, entry.Signature); err != nil {
		t.Fatalf("the server would reject the directory entry signature: %v", err)
	}
	return entry
}

func verifyUploadBody(t *testing.T, body []byte, pub ed25519.PublicKey) *pbdevice.UploadKeyPackagesReq {
	t.Helper()
	var req pbdevice.UploadKeyPackagesReq
	mustUnmarshal(t, body, &req)
	if len(req.KeyPackages) == 0 {
		t.Fatal("the request carries no key package")
	}
	for i, pkg := range req.KeyPackages {
		requireEd25519Fields(t, pkg.SignatureAlgorithm, pkg.SignatureInputVersion)
		if pkg.DeviceID != req.DeviceID {
			t.Fatalf("package %d belongs to %q, want %q", i, pkg.DeviceID, req.DeviceID)
		}
		if pkg.TenantID != testTenant {
			t.Fatalf("package %d is bound to tenant %q", i, pkg.TenantID)
		}
		input, err := devicesig.KeyPackageSigningInput(
			devicesig.Header{TenantID: testTenant, UserID: testUser, OperationID: req.OperationID, IssuedAt: pkg.IssuedAt, ExpiresAt: pkg.ExpiresAt},
			req.DeviceID, pkg.KeyPackageID, pkg.Protocol, pkg.CipherSuite, pkg.OneTime, pkg.KeyPackage, pkg.KeyVersion)
		if err != nil {
			t.Fatalf("key package signing input: %v", err)
		}
		if err := testVerify(pub, input, pkg.Signature); err != nil {
			t.Fatalf("the server would reject key package %d: %v", i, err)
		}
	}
	return &req
}

func verifyFetchBody(t *testing.T, body []byte, pub ed25519.PublicKey) {
	t.Helper()
	var req pbdevice.FetchKeyPackageReq
	mustUnmarshal(t, body, &req)
	requireEd25519Fields(t, req.SignatureAlgorithm, req.SignatureInputVersion)
	input, err := devicesig.KeyPackageFetchSigningInput(
		devicesig.Header{TenantID: testTenant, UserID: testUser, OperationID: req.OperationID, IssuedAt: req.IssuedAt, ExpiresAt: req.ExpiresAt},
		req.RequesterDeviceID, req.UserID, req.DeviceID, req.Protocol, req.CipherSuite, req.OneTime, req.RequesterKeyVersion)
	if err != nil {
		t.Fatalf("key package fetch signing input: %v", err)
	}
	if err := testVerify(pub, input, req.Signature); err != nil {
		t.Fatalf("the server would reject the fetch signature: %v", err)
	}
}
