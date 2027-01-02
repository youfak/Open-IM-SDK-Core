// Copyright © 2023 OpenIM SDK. All rights reserved.
// Licensed under the GNU Affero General Public License, version 3.

package deviceapi

import (
	"crypto/ed25519"
	"errors"
	"testing"

	"github.com/openimsdk/openim-sdk-core/v3/pkg/devicesig"
	pbdevice "github.com/openimsdk/protocol/device"
)

// signedNotice builds a notice the way the server would, signed by revoker.
func signedNotice(t *testing.T, revoker *testSigner, targetUserID, targetDeviceID, reason string, revokesTrust, allOthers bool) *pbdevice.DeviceRevocationNotice {
	t.Helper()
	input, err := devicesig.RevokeSigningInput(
		devicesig.Header{
			TenantID:    testTenant,
			UserID:      targetUserID,
			OperationID: "op-revoke",
			IssuedAt:    testNowMs,
			ExpiresAt:   testNowMs + 60000,
		},
		revoker.DeviceID().String(), targetDeviceID, 7, revokesTrust, allOthers, reason)
	if err != nil {
		t.Fatalf("revocation signing input: %v", err)
	}
	return &pbdevice.DeviceRevocationNotice{
		UserID:                   targetUserID,
		DeviceID:                 targetDeviceID,
		RevokedAt:                testNowMs,
		Reason:                   reason,
		TrustVersion:             2,
		RevokeAllOtherDevices:    allOthers,
		RevokesTrust:             revokesTrust,
		DirectoryVersion:         8,
		RevokedByDeviceID:        revoker.DeviceID().String(),
		RevocationSignature:      ed25519.Sign(revoker.priv, input),
		SignatureAlgorithm:       pbdevice.SignatureAlgorithm_SIGNATURE_ALGORITHM_ED25519,
		SignatureInputVersion:    devicesig.SignatureInputVersion,
		TenantID:                 testTenant,
		OperationID:              "op-revoke",
		IssuedAt:                 testNowMs,
		ExpiresAt:                testNowMs + 60000,
		ExpectedDirectoryVersion: 7,
		AuthorizingKeyVersion:    int64(revoker.keyVersion),
		RevokedDeviceID:          targetDeviceID,
	}
}

func TestVerifyRevocationNoticeAcceptsEvidenceFromAnotherAccount(t *testing.T) {
	revoker := newSigner(t)
	c, _ := newClient(t, newSigner(t), nil)
	notice := signedNotice(t, revoker, "user-2", otherDeviceID, "lost", true, false)

	if err := c.VerifyRevocationNotice(notice, revoker.PublicKey()); err != nil {
		t.Fatalf("a signed notice must verify: %v", err)
	}
}

func TestVerifyRevocationNoticeRefusesTamperedEvidence(t *testing.T) {
	revoker := newSigner(t)
	c, _ := newClient(t, newSigner(t), nil)

	tampered := signedNotice(t, revoker, "user-2", otherDeviceID, "lost", true, false)
	tampered.Reason = "something else"
	if err := c.VerifyRevocationNotice(tampered, revoker.PublicKey()); err == nil {
		t.Fatal("a notice whose signed reason was changed must not verify")
	}

	tampered = signedNotice(t, revoker, "user-2", otherDeviceID, "lost", true, false)
	tampered.RevokesTrust = false
	if err := c.VerifyRevocationNotice(tampered, revoker.PublicKey()); err == nil {
		t.Fatal("a notice whose signed trust flag was changed must not verify")
	}

	tampered = signedNotice(t, revoker, "user-2", otherDeviceID, "lost", true, false)
	tampered.TenantID = "tenant-2"
	if err := c.VerifyRevocationNotice(tampered, revoker.PublicKey()); !errors.Is(err, ErrTenantMismatch) {
		t.Fatalf("a notice of another tenant = %v, want ErrTenantMismatch", err)
	}

	tampered = signedNotice(t, revoker, "user-2", otherDeviceID, "lost", true, false)
	tampered.SignatureInputVersion = "openim.device.sig.v2"
	if err := c.VerifyRevocationNotice(tampered, revoker.PublicKey()); !errors.Is(err, ErrUnknownSignatureInput) {
		t.Fatalf("an unknown input version = %v, want ErrUnknownSignatureInput", err)
	}

	tampered = signedNotice(t, revoker, "user-2", otherDeviceID, "lost", true, false)
	tampered.OperationID = ""
	if err := c.VerifyRevocationNotice(tampered, revoker.PublicKey()); !errors.Is(err, ErrSignatureNotVerifiable) {
		t.Fatalf("a notice without its signed header = %v, want ErrSignatureNotVerifiable", err)
	}

	other := newSigner(t)
	if err := c.VerifyRevocationNotice(signedNotice(t, revoker, "user-2", otherDeviceID, "lost", true, false), other.PublicKey()); err == nil {
		t.Fatal("a notice must not verify against another key")
	}
}

func TestVerifyRevocationNoticeRefusesAnInconsistentApplicability(t *testing.T) {
	revoker := newSigner(t)
	c, _ := newClient(t, newSigner(t), nil)

	single := signedNotice(t, revoker, "user-2", otherDeviceID, "lost", true, false)
	single.RevokedDeviceID = "99999999-2222-4333-8444-555555555555"
	if err := c.VerifyRevocationNotice(single, revoker.PublicKey()); !errors.Is(err, ErrInconsistentResponse) {
		t.Fatalf("a single-device notice naming another device = %v, want ErrInconsistentResponse", err)
	}

	all := signedNotice(t, revoker, "user-2", otherDeviceID, "lost", true, true)
	all.RevokedDeviceID = revoker.DeviceID().String()
	if err := c.VerifyRevocationNotice(all, revoker.PublicKey()); !errors.Is(err, ErrInconsistentResponse) {
		t.Fatalf("a revoke-all notice naming the revoking device = %v, want ErrInconsistentResponse", err)
	}
}

func TestRevocationNoticeCoversOnlyWhatWasSigned(t *testing.T) {
	revoker := newSigner(t)

	single := signedNotice(t, revoker, "user-2", otherDeviceID, "lost", true, false)
	if !RevocationNoticeCovers(single, otherDeviceID) {
		t.Fatal("a single-device notice must cover its signed target")
	}
	if RevocationNoticeCovers(single, "99999999-2222-4333-8444-555555555555") {
		t.Fatal("a single-device notice must not cover another device")
	}

	all := signedNotice(t, revoker, "user-2", otherDeviceID, "lost", true, true)
	if !RevocationNoticeCovers(all, otherDeviceID) {
		t.Fatal("a revoke-all notice must cover every other device")
	}
	if !RevocationNoticeCovers(all, "99999999-2222-4333-8444-555555555555") {
		t.Fatal("a revoke-all notice must cover a device the server did not name")
	}
	if RevocationNoticeCovers(all, revoker.DeviceID().String()) {
		t.Fatal("a revoke-all notice must never cover the revoking device")
	}

	// The record of what the server changed never widens the coverage.
	named := signedNotice(t, revoker, "user-2", otherDeviceID, "lost", true, false)
	named.RevokedDeviceID = "99999999-2222-4333-8444-555555555555"
	if RevocationNoticeCovers(named, named.RevokedDeviceID) {
		t.Fatal("the device a server names must not become covered without a signature")
	}
}

func TestListRevocationsSendsTheCursorAndReturnsTheEvidence(t *testing.T) {
	revoker := newSigner(t)
	notice := signedNotice(t, revoker, "user-2", otherDeviceID, "lost", true, false)
	c, tr := newClient(t, newSigner(t), func(api string, body []byte) any {
		return &pbdevice.ListDeviceRevocationsResp{
			Notices:          []*pbdevice.DeviceRevocationNotice{notice},
			DirectoryVersion: 8,
			HasMore:          true,
			Checkpoint:       &pbdevice.DirectoryCheckpoint{DirectoryVersion: 8},
		}
	})

	resp, err := c.ListRevocations(ctxWithOp(testOpID), "user-2", 3, 10)
	if err != nil {
		t.Fatalf("ListRevocations: %v", err)
	}
	call := tr.only(t)
	if call.api != RouteListDeviceRevocations {
		t.Fatalf("route = %q, want %q", call.api, RouteListDeviceRevocations)
	}
	var req pbdevice.ListDeviceRevocationsReq
	mustUnmarshal(t, call.body, &req)
	if req.UserID != "user-2" || req.SinceDirectoryVersion != 3 || req.Limit != 10 {
		t.Fatalf("request = %+v, want the account, the cursor and the limit", &req)
	}
	if len(resp.Notices) != 1 || resp.DirectoryVersion != 8 || !resp.HasMore {
		t.Fatalf("response = %+v", resp)
	}
	if got := HighestRevocationVersion(resp); got != 8 {
		t.Fatalf("cursor = %d, want the highest version present in the notices", got)
	}
	if err := c.VerifyRevocationNotice(resp.Notices[0], revoker.PublicKey()); err != nil {
		t.Fatalf("the returned evidence must verify: %v", err)
	}
}

func TestListRevocationsRefusesAnUnusableRequestOrResponse(t *testing.T) {
	c, _ := newClient(t, newSigner(t), func(api string, body []byte) any {
		return &pbdevice.ListDeviceRevocationsResp{DirectoryVersion: 1}
	})
	if _, err := c.ListRevocations(ctxWithOp(testOpID), "", 0, 0); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("an empty account = %v, want ErrInvalidRequest", err)
	}
	if _, err := c.ListRevocations(ctxWithOp(testOpID), "user-2", -1, 0); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("a negative cursor = %v, want ErrInvalidRequest", err)
	}
	// A response without the signed checkpoint must never be read as evidence.
	if _, err := c.ListRevocations(ctxWithOp(testOpID), "user-2", 0, 0); !errors.Is(err, ErrInconsistentResponse) {
		t.Fatalf("a response without a checkpoint = %v, want ErrInconsistentResponse", err)
	}
}

func TestListRevocationsRefusesEvidenceOfAnotherTenant(t *testing.T) {
	revoker := newSigner(t)
	foreign := signedNotice(t, revoker, "user-2", otherDeviceID, "lost", true, false)
	foreign.TenantID = "tenant-2"
	c, _ := newClient(t, newSigner(t), func(api string, body []byte) any {
		return &pbdevice.ListDeviceRevocationsResp{
			Notices:    []*pbdevice.DeviceRevocationNotice{foreign},
			Checkpoint: &pbdevice.DirectoryCheckpoint{DirectoryVersion: 8},
		}
	})
	if _, err := c.ListRevocations(ctxWithOp(testOpID), "user-2", 0, 0); !errors.Is(err, ErrTenantMismatch) {
		t.Fatalf("evidence of another tenant = %v, want ErrTenantMismatch", err)
	}
}

func TestHighestRevocationVersionIsZeroWithoutEvidence(t *testing.T) {
	if got := HighestRevocationVersion(&pbdevice.ListDeviceRevocationsResp{DirectoryVersion: 12}); got != 0 {
		t.Fatalf("an empty page = %d, want 0 so that the caller keeps its cursor", got)
	}
	if got := HighestRevocationVersion(nil); got != 0 {
		t.Fatalf("a nil response = %d, want 0", got)
	}
}
