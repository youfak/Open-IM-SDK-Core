// Copyright © 2023 OpenIM SDK. All rights reserved.
// Licensed under the GNU Affero General Public License, version 3.

package deviceapi

import (
	"bytes"
	"errors"
	"testing"
	"time"

	"github.com/openimsdk/openim-sdk-core/v3/pkg/devicesig"
	pbdevice "github.com/openimsdk/protocol/device"
)

func TestNewRefusesAnIncompleteConfiguration(t *testing.T) {
	signer := newSigner(t)
	cases := []struct {
		name   string
		signer Signer
		cfg    Config
		want   error
	}{
		{"no signer", nil, Config{TenantID: testTenant, UserID: testUser}, ErrNoSigner},
		{"no tenant", signer, Config{UserID: testUser}, ErrNoTenant},
		{"no account", signer, Config{TenantID: testTenant}, ErrNoUser},
		{"negative window", signer, Config{TenantID: testTenant, UserID: testUser, SignatureTTL: -time.Second}, ErrInvalidTTL},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := New(tc.signer, tc.cfg); !errors.Is(err, tc.want) {
				t.Fatalf("err = %v, want %v", err, tc.want)
			}
		})
	}

	malformed := []struct {
		name   string
		signer *testSigner
	}{
		{"device id is not canonical", &testSigner{deviceID: "not-a-uuid", keyVersion: 1, pub: signer.pub, priv: signer.priv}},
		{"key version is zero", &testSigner{deviceID: testDeviceID, keyVersion: 0, pub: signer.pub, priv: signer.priv}},
		{"signing key is not an Ed25519 public key", &testSigner{deviceID: testDeviceID, keyVersion: 1, pub: repeat(0x01, 31), priv: signer.priv}},
	}
	for _, tc := range malformed {
		t.Run(tc.name, func(t *testing.T) {
			_, err := New(tc.signer, Config{TenantID: testTenant, UserID: testUser})
			if !errors.Is(err, ErrInvalidRequest) {
				t.Fatalf("err = %v, want %v", err, ErrInvalidRequest)
			}
		})
	}
}

func registerResponse(signer *testSigner, identityPublicKey []byte) *pbdevice.RegisterDeviceResp {
	return &pbdevice.RegisterDeviceResp{
		Device: &pbdevice.DeviceIdentity{
			DeviceID:           testDeviceID,
			UserID:             testUser,
			Platform:           pbdevice.DevicePlatform_DEVICE_PLATFORM_WINDOWS,
			IdentityPublicKey:  identityPublicKey,
			DeviceName:         "laptop",
			SigningPublicKey:   signer.pub,
			SignatureAlgorithm: pbdevice.SignatureAlgorithm_SIGNATURE_ALGORITHM_ED25519,
			SigningKeyVersion:  1,
			TrustState:         pbdevice.DeviceTrustState_DEVICE_TRUST_STATE_TRUSTED,
		},
		Policy: &pbdevice.DeviceAccountPolicy{MaxDevices: 5, PolicyVersion: 1},
	}
}

func TestRegisterSendsExactlyWhatTheServerVerifies(t *testing.T) {
	signer := newSigner(t)
	identityPublicKey := repeat(0x02, 32)
	mlsPublicKey := repeat(0x03, 32)
	c, tr := newClient(t, signer, func(api string, body []byte) any {
		return registerResponse(signer, identityPublicKey)
	})

	resp, err := c.Register(ctxWithOp(testOpID), RegisterRequest{
		Platform:              pbdevice.DevicePlatform_DEVICE_PLATFORM_WINDOWS,
		DeviceName:            "laptop",
		IdentityPublicKey:     identityPublicKey,
		MLSSignaturePublicKey: mlsPublicKey,
	})
	if err != nil {
		t.Fatalf("Register: %v", err)
	}

	call := tr.only(t)
	if call.api != RouteRegisterDevice {
		t.Fatalf("route = %q, want %q", call.api, RouteRegisterDevice)
	}
	var req pbdevice.RegisterDeviceReq
	mustUnmarshal(t, call.body, &req)
	requireOperation(t, call, req.OperationID)
	if req.DeviceID != testDeviceID {
		t.Fatalf("deviceID = %q, want %q", req.DeviceID, testDeviceID)
	}
	if req.KeyVersion != 1 {
		t.Fatalf("keyVersion = %d, want 1", req.KeyVersion)
	}
	if req.Platform != pbdevice.DevicePlatform_DEVICE_PLATFORM_WINDOWS {
		t.Fatalf("platform = %v", req.Platform)
	}
	if !bytes.Equal(req.SigningPublicKey, signer.pub) {
		t.Fatal("the request does not carry the signing public key of this device")
	}
	if !bytes.Equal(req.IdentityPublicKey, identityPublicKey) {
		t.Fatal("the request does not carry the identity public key")
	}
	if !bytes.Equal(req.MlsSignaturePublicKey, mlsPublicKey) {
		t.Fatal("the request does not carry the MLS signature public key")
	}
	if req.IssuedAt != testNowMs {
		t.Fatalf("issuedAt = %d, want %d", req.IssuedAt, testNowMs)
	}
	if want := testNowMs + defaultSignatureTTL.Milliseconds(); req.ExpiresAt != want {
		t.Fatalf("expiresAt = %d, want %d", req.ExpiresAt, want)
	}
	verifyRegisterBody(t, call.body, signer.pub)

	if resp.Device == nil || resp.Device.TrustState != pbdevice.DeviceTrustState_DEVICE_TRUST_STATE_TRUSTED {
		t.Fatalf("unexpected device in the response: %+v", resp.Device)
	}
}

func TestRegisterRefusesAnIncompleteRequest(t *testing.T) {
	signer := newSigner(t)
	cases := []struct {
		name string
		req  RegisterRequest
	}{
		{"unspecified platform", RegisterRequest{IdentityPublicKey: repeat(0x02, 32)}},
		{"no identity key", RegisterRequest{Platform: pbdevice.DevicePlatform_DEVICE_PLATFORM_WINDOWS}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c, tr := newClient(t, signer, nil)
			if _, err := c.Register(ctxWithOp(testOpID), tc.req); !errors.Is(err, ErrInvalidRequest) {
				t.Fatalf("err = %v, want %v", err, ErrInvalidRequest)
			}
			if len(tr.calls) != 0 {
				t.Fatalf("the client sent %d requests", len(tr.calls))
			}
		})
	}
}

func TestRegisterRequiresAnOperationID(t *testing.T) {
	signer := newSigner(t)
	c, tr := newClient(t, signer, nil)
	_, err := c.Register(ctxWithOp(""), RegisterRequest{
		Platform:          pbdevice.DevicePlatform_DEVICE_PLATFORM_WINDOWS,
		IdentityPublicKey: repeat(0x02, 32),
	})
	if !errors.Is(err, ErrNoOperationID) {
		t.Fatalf("err = %v, want %v", err, ErrNoOperationID)
	}
	if len(tr.calls) != 0 {
		t.Fatalf("the client sent %d requests", len(tr.calls))
	}
}

func TestRegisterReportsTheDeviceLimitInsteadOfASuccess(t *testing.T) {
	signer := newSigner(t)
	c, _ := newClient(t, signer, func(api string, body []byte) any {
		return &pbdevice.RegisterDeviceResp{
			Policy:             &pbdevice.DeviceAccountPolicy{MaxDevices: 1, PolicyVersion: 1},
			DeviceLimitReached: true,
		}
	})
	resp, err := c.Register(ctxWithOp(testOpID), RegisterRequest{
		Platform:          pbdevice.DevicePlatform_DEVICE_PLATFORM_WINDOWS,
		IdentityPublicKey: repeat(0x02, 32),
	})
	if !errors.Is(err, ErrDeviceLimitReached) {
		t.Fatalf("err = %v, want %v", err, ErrDeviceLimitReached)
	}
	if resp == nil || resp.Policy == nil || resp.Policy.MaxDevices != 1 {
		t.Fatalf("the policy must be returned with the error, got %+v", resp)
	}
	if resp.Device != nil {
		t.Fatal("a reached limit must never come with a device")
	}
}

func TestRegisterRefusesAResponseThatDoesNotDescribeThisDevice(t *testing.T) {
	signer := newSigner(t)
	identityPublicKey := repeat(0x02, 32)
	cases := []struct {
		name   string
		mutate func(*pbdevice.RegisterDeviceResp)
		want   error
	}{
		{"no device", func(r *pbdevice.RegisterDeviceResp) { r.Device = nil }, ErrEmptyResponse},
		{"another device", func(r *pbdevice.RegisterDeviceResp) { r.Device.DeviceID = otherDeviceID }, ErrDeviceMismatch},
		{"another key version", func(r *pbdevice.RegisterDeviceResp) { r.Device.SigningKeyVersion = 2 }, ErrKeyVersionMismatch},
		{"substituted signing key", func(r *pbdevice.RegisterDeviceResp) { r.Device.SigningPublicKey = repeat(0x09, 32) }, ErrDeviceMismatch},
		{"substituted identity key", func(r *pbdevice.RegisterDeviceResp) { r.Device.IdentityPublicKey = repeat(0x09, 32) }, ErrDeviceMismatch},
		{"terminal trust state", func(r *pbdevice.RegisterDeviceResp) {
			r.Device.TrustState = pbdevice.DeviceTrustState_DEVICE_TRUST_STATE_REVOKED
		}, ErrTerminalTrustState},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c, _ := newClient(t, signer, func(api string, body []byte) any {
				resp := registerResponse(signer, identityPublicKey)
				tc.mutate(resp)
				return resp
			})
			_, err := c.Register(ctxWithOp(testOpID), RegisterRequest{
				Platform:          pbdevice.DevicePlatform_DEVICE_PLATFORM_WINDOWS,
				IdentityPublicKey: identityPublicKey,
			})
			if !errors.Is(err, tc.want) {
				t.Fatalf("err = %v, want %v", err, tc.want)
			}
		})
	}
}

func testChallenge() *pbdevice.DeviceAuthChallenge {
	return &pbdevice.DeviceAuthChallenge{
		ChallengeID:                     "challenge-1",
		UserID:                          testUser,
		RequestingDeviceID:              otherDeviceID,
		RequestingPublicKey:             repeat(0x04, 32),
		RequestingPlatform:              pbdevice.DevicePlatform_DEVICE_PLATFORM_IOS,
		DeviceName:                      "phone",
		IssuedAt:                        testNowMs,
		ExpiresAt:                       testNowMs + 60000,
		Nonce:                           repeat(0x05, 32),
		SessionID:                       "session-1",
		RequestingSigningPublicKey:      repeat(0x06, 32),
		RequestingMLSSignaturePublicKey: repeat(0x07, 32),
		SignatureAlgorithm:              pbdevice.SignatureAlgorithm_SIGNATURE_ALGORITHM_ED25519,
		KeyVersion:                      1,
		DirectoryVersion:                7,
		TenantID:                        testTenant,
		SignatureInputVersion:           devicesig.SignatureInputVersion,
	}
}

func approvedResponse() *pbdevice.AuthorizeDeviceResp {
	return &pbdevice.AuthorizeDeviceResp{
		Result: &pbdevice.DeviceAuthorizationResp{
			Approved:                 true,
			Device:                   &pbdevice.DeviceIdentity{DeviceID: otherDeviceID},
			Reason:                   "authorized by a trusted device",
			TrustVersion:             2,
			Outcome:                  pbdevice.DeviceAuthorizationOutcome_DEVICE_AUTHORIZATION_OUTCOME_APPROVED,
			GrantsHistoryAccess:      true,
			CanAuthorizeOtherDevices: true,
		},
	}
}

func TestAuthorizeSignsTheChallengeItWasGiven(t *testing.T) {
	signer := newSigner(t)
	challenge := testChallenge()
	c, tr := newClient(t, signer, func(api string, body []byte) any { return approvedResponse() })

	result, err := c.Authorize(ctxWithOp(testOpID), challenge)
	if err != nil {
		t.Fatalf("Authorize: %v", err)
	}
	if !result.Approved || result.Outcome != pbdevice.DeviceAuthorizationOutcome_DEVICE_AUTHORIZATION_OUTCOME_APPROVED {
		t.Fatalf("unexpected result: %+v", result)
	}

	call := tr.only(t)
	if call.api != RouteAuthorizeDevice {
		t.Fatalf("route = %q, want %q", call.api, RouteAuthorizeDevice)
	}
	var req pbdevice.AuthorizeDeviceReq
	mustUnmarshal(t, call.body, &req)
	requireOperation(t, call, req.OperationID)
	auth := req.GetAuthorization()
	if auth == nil {
		t.Fatal("the request carries no authorization")
	}
	if auth.AuthorizingDeviceID != testDeviceID {
		t.Fatalf("authorizingDeviceID = %q, want %q", auth.AuthorizingDeviceID, testDeviceID)
	}
	if auth.ChallengeID != challenge.ChallengeID {
		t.Fatalf("challengeID = %q, want %q", auth.ChallengeID, challenge.ChallengeID)
	}
	if auth.AuthorizedAt != testNowMs {
		t.Fatalf("authorizedAt = %d, want %d", auth.AuthorizedAt, testNowMs)
	}
	if want := testNowMs + defaultSignatureTTL.Milliseconds(); auth.ExpiresAt != want {
		t.Fatalf("expiresAt = %d, want %d", auth.ExpiresAt, want)
	}
	verifyAuthorizeBody(t, call.body, signer.pub, challenge)
}

func TestAuthorizeRefusesAChallengeItMustNotSign(t *testing.T) {
	signer := newSigner(t)
	cases := []struct {
		name   string
		mutate func(*pbdevice.DeviceAuthChallenge)
		want   error
	}{
		{"another account", func(ch *pbdevice.DeviceAuthChallenge) { ch.UserID = "user-2" }, ErrChallengeAccount},
		{"another tenant", func(ch *pbdevice.DeviceAuthChallenge) { ch.TenantID = "tenant-2" }, ErrTenantMismatch},
		{"expired", func(ch *pbdevice.DeviceAuthChallenge) { ch.ExpiresAt = testNowMs - 1 }, ErrChallengeExpired},
		{"this very device", func(ch *pbdevice.DeviceAuthChallenge) { ch.RequestingDeviceID = testDeviceID }, ErrChallengeSelf},
		{"unknown signature input version", func(ch *pbdevice.DeviceAuthChallenge) { ch.SignatureInputVersion = "openim.device.sig.v2" }, ErrUnknownSignatureInput},
		{"unsupported algorithm", func(ch *pbdevice.DeviceAuthChallenge) {
			ch.SignatureAlgorithm = pbdevice.SignatureAlgorithm_SIGNATURE_ALGORITHM_UNSPECIFIED
		}, ErrUnsupportedAlgorithm},
		{"no nonce", func(ch *pbdevice.DeviceAuthChallenge) { ch.Nonce = nil }, ErrInvalidRequest},
		{"no session", func(ch *pbdevice.DeviceAuthChallenge) { ch.SessionID = "" }, ErrInvalidRequest},
		{"no challenge identifier", func(ch *pbdevice.DeviceAuthChallenge) { ch.ChallengeID = "" }, ErrInvalidRequest},
		{"short requesting signing key", func(ch *pbdevice.DeviceAuthChallenge) { ch.RequestingSigningPublicKey = repeat(0x06, 31) }, ErrInvalidRequest},
		{"no requesting identity key", func(ch *pbdevice.DeviceAuthChallenge) { ch.RequestingPublicKey = nil }, ErrInvalidRequest},
		{"no issue time", func(ch *pbdevice.DeviceAuthChallenge) { ch.IssuedAt = 0 }, ErrInvalidRequest},
		{"key version is zero", func(ch *pbdevice.DeviceAuthChallenge) { ch.KeyVersion = 0 }, ErrInvalidRequest},
		{"negative directory version", func(ch *pbdevice.DeviceAuthChallenge) { ch.DirectoryVersion = -1 }, ErrInvalidRequest},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			challenge := testChallenge()
			tc.mutate(challenge)
			c, tr := newClient(t, signer, nil)
			if _, err := c.Authorize(ctxWithOp(testOpID), challenge); !errors.Is(err, tc.want) {
				t.Fatalf("err = %v, want %v", err, tc.want)
			}
			if len(tr.calls) != 0 {
				t.Fatalf("the client signed and sent %d requests", len(tr.calls))
			}
		})
	}

	t.Run("no challenge", func(t *testing.T) {
		c, tr := newClient(t, signer, nil)
		if _, err := c.Authorize(ctxWithOp(testOpID), nil); !errors.Is(err, ErrInvalidRequest) {
			t.Fatalf("err = %v, want %v", err, ErrInvalidRequest)
		}
		if len(tr.calls) != 0 {
			t.Fatalf("the client sent %d requests", len(tr.calls))
		}
	})
}

func TestAuthorizeNeverReadsAnEmptyResultAsApproval(t *testing.T) {
	signer := newSigner(t)
	cases := []struct {
		name    string
		mutate  func(*pbdevice.AuthorizeDeviceResp)
		wantErr error
	}{
		{"no result", func(r *pbdevice.AuthorizeDeviceResp) { r.Result = nil }, ErrEmptyResponse},
		{"no outcome", func(r *pbdevice.AuthorizeDeviceResp) {
			r.Result.Outcome = pbdevice.DeviceAuthorizationOutcome_DEVICE_AUTHORIZATION_OUTCOME_UNSPECIFIED
		}, ErrEmptyResponse},
		{"approved without a device", func(r *pbdevice.AuthorizeDeviceResp) { r.Result.Device = nil }, ErrEmptyResponse},
		{"approved for another device", func(r *pbdevice.AuthorizeDeviceResp) {
			r.Result.Device.DeviceID = testDeviceID
		}, ErrDeviceMismatch},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c, _ := newClient(t, signer, func(api string, body []byte) any {
				resp := approvedResponse()
				tc.mutate(resp)
				return resp
			})
			result, err := c.Authorize(ctxWithOp(testOpID), testChallenge())
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("err = %v, want %v", err, tc.wantErr)
			}
			if result != nil {
				t.Fatalf("a refused result must not be returned as an approval: %+v", result)
			}
		})
	}

	t.Run("an explicit refusal is information", func(t *testing.T) {
		c, _ := newClient(t, signer, func(api string, body []byte) any {
			return &pbdevice.AuthorizeDeviceResp{
				Result: &pbdevice.DeviceAuthorizationResp{
					Approved: false,
					Reason:   "the challenge was already consumed",
					Outcome:  pbdevice.DeviceAuthorizationOutcome_DEVICE_AUTHORIZATION_OUTCOME_ALREADY_USED,
				},
			}
		})
		result, err := c.Authorize(ctxWithOp(testOpID), testChallenge())
		if err != nil {
			t.Fatalf("a refusal must not be a transport error: %v", err)
		}
		if result.Approved {
			t.Fatal("a refusal must never be reported as approved")
		}
		if result.Outcome != pbdevice.DeviceAuthorizationOutcome_DEVICE_AUTHORIZATION_OUTCOME_ALREADY_USED {
			t.Fatalf("outcome = %v", result.Outcome)
		}
	})
}

func revocationNotice() *pbdevice.DeviceRevocationNotice {
	return &pbdevice.DeviceRevocationNotice{
		UserID:            testUser,
		DeviceID:          otherDeviceID,
		RevokedAt:         testNowMs,
		Reason:            "lost",
		TrustVersion:      3,
		RevokesTrust:      true,
		DirectoryVersion:  8,
		RevokedByDeviceID: testDeviceID,
	}
}

func TestRevokeSignsTheDirectoryVersionItExpects(t *testing.T) {
	signer := newSigner(t)
	c, tr := newClient(t, signer, func(api string, body []byte) any {
		return &pbdevice.RevokeDeviceResp{Notice: revocationNotice()}
	})

	notice, err := c.Revoke(ctxWithOp(testOpID), RevokeRequest{
		TargetDeviceID:           otherDeviceID,
		Reason:                   "lost",
		RevokesTrust:             true,
		ExpectedDirectoryVersion: 7,
	})
	if err != nil {
		t.Fatalf("Revoke: %v", err)
	}
	if notice.DirectoryVersion != 8 {
		t.Fatalf("directoryVersion = %d, want 8", notice.DirectoryVersion)
	}

	call := tr.only(t)
	if call.api != RouteRevokeDevice {
		t.Fatalf("route = %q, want %q", call.api, RouteRevokeDevice)
	}
	var req pbdevice.RevokeDeviceReq
	mustUnmarshal(t, call.body, &req)
	requireOperation(t, call, req.OperationID)
	if req.AuthorizingDeviceID != testDeviceID {
		t.Fatalf("authorizingDeviceID = %q, want %q", req.AuthorizingDeviceID, testDeviceID)
	}
	if req.DeviceID != otherDeviceID {
		t.Fatalf("deviceID = %q, want %q", req.DeviceID, otherDeviceID)
	}
	if req.ExpectedDirectoryVersion != 7 {
		t.Fatalf("expectedDirectoryVersion = %d, want 7", req.ExpectedDirectoryVersion)
	}
	if !req.RevokesTrust || req.RevokeAllOtherDevices {
		t.Fatalf("revokesTrust = %v, revokeAllOtherDevices = %v", req.RevokesTrust, req.RevokeAllOtherDevices)
	}
	verifyRevokeBody(t, call.body, signer.pub)
}

func TestAnOrdinarySignOutDoesNotRevokeTrust(t *testing.T) {
	signer := newSigner(t)
	c, tr := newClient(t, signer, func(api string, body []byte) any {
		notice := revocationNotice()
		notice.RevokesTrust = false
		return &pbdevice.RevokeDeviceResp{Notice: notice}
	})
	if _, err := c.Revoke(ctxWithOp(testOpID), RevokeRequest{
		TargetDeviceID:           otherDeviceID,
		Reason:                   "signed out",
		RevokesTrust:             false,
		ExpectedDirectoryVersion: 7,
	}); err != nil {
		t.Fatalf("Revoke: %v", err)
	}
	var req pbdevice.RevokeDeviceReq
	mustUnmarshal(t, tr.only(t).body, &req)
	if req.RevokesTrust {
		t.Fatal("an ordinary sign-out must not be presented as a loss of trust")
	}
	verifyRevokeBody(t, tr.only(t).body, signer.pub)
}

func TestRevokeRefusesAResponseItMustNotTrust(t *testing.T) {
	signer := newSigner(t)
	cases := []struct {
		name   string
		mutate func(*pbdevice.RevokeDeviceResp)
		want   error
	}{
		{"no notice", func(r *pbdevice.RevokeDeviceResp) { r.Notice = nil }, ErrEmptyResponse},
		{"another revoking device", func(r *pbdevice.RevokeDeviceResp) { r.Notice.RevokedByDeviceID = otherDeviceID }, ErrDeviceMismatch},
		{"directory version not newer", func(r *pbdevice.RevokeDeviceResp) { r.Notice.DirectoryVersion = 7 }, ErrDirectoryRollback},
		{"directory version rolled back", func(r *pbdevice.RevokeDeviceResp) { r.Notice.DirectoryVersion = 3 }, ErrDirectoryRollback},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c, _ := newClient(t, signer, func(api string, body []byte) any {
				resp := &pbdevice.RevokeDeviceResp{Notice: revocationNotice()}
				tc.mutate(resp)
				return resp
			})
			_, err := c.Revoke(ctxWithOp(testOpID), RevokeRequest{
				TargetDeviceID:           otherDeviceID,
				Reason:                   "lost",
				RevokesTrust:             true,
				ExpectedDirectoryVersion: 7,
			})
			if !errors.Is(err, tc.want) {
				t.Fatalf("err = %v, want %v", err, tc.want)
			}
		})
	}
}

func TestRevokeRefusesAnIncompleteRequest(t *testing.T) {
	signer := newSigner(t)
	cases := []struct {
		name string
		req  RevokeRequest
	}{
		{"no target", RevokeRequest{ExpectedDirectoryVersion: 7}},
		{"target is not canonical", RevokeRequest{TargetDeviceID: "nope", ExpectedDirectoryVersion: 7}},
		{"negative directory version", RevokeRequest{TargetDeviceID: otherDeviceID, ExpectedDirectoryVersion: -1}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c, tr := newClient(t, signer, nil)
			if _, err := c.Revoke(ctxWithOp(testOpID), tc.req); !errors.Is(err, ErrInvalidRequest) {
				t.Fatalf("err = %v, want %v", err, ErrInvalidRequest)
			}
			if len(tr.calls) != 0 {
				t.Fatalf("the client sent %d requests", len(tr.calls))
			}
		})
	}
}
