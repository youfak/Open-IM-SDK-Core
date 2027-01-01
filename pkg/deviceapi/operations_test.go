// Copyright © 2023 OpenIM SDK. All rights reserved.
// Licensed under the GNU Affero General Public License, version 3.

package deviceapi

import (
	"bytes"
	"context"
	"errors"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/openimsdk/openim-sdk-core/v3/pkg/devicesig"
	pbdevice "github.com/openimsdk/protocol/device"
)

func TestPublishDirectoryEntrySignsTheStoredKeys(t *testing.T) {
	signer := newSigner(t)
	identityPublicKey := repeat(0x02, 32)
	c, tr := newClient(t, signer, func(api string, body []byte) any {
		return &pbdevice.PublishDirectoryEntryResp{DirectoryVersion: 3, Sequence: 12}
	})

	resp, err := c.PublishDirectoryEntry(ctxWithOp(testOpID), DirectoryEntryRequest{
		IdentityPublicKey:     identityPublicKey,
		SignedPreKey:          repeat(0x08, 64),
		SignedPreKeyID:        42,
		MLSSignaturePublicKey: repeat(0x03, 32),
	})
	if err != nil {
		t.Fatalf("PublishDirectoryEntry: %v", err)
	}
	if resp.DirectoryVersion != 3 || resp.Sequence != 12 {
		t.Fatalf("unexpected response: %+v", resp)
	}

	call := tr.only(t)
	if call.api != RoutePublishDirectoryEntry {
		t.Fatalf("route = %q, want %q", call.api, RoutePublishDirectoryEntry)
	}
	var req pbdevice.PublishDirectoryEntryReq
	mustUnmarshal(t, call.body, &req)
	requireOperation(t, call, req.OperationID)
	entry := req.GetEntry()
	if entry == nil {
		t.Fatal("the request carries no entry")
	}
	if entry.DeviceID != testDeviceID || entry.UserID != testUser {
		t.Fatalf("entry names device %q and account %q", entry.DeviceID, entry.UserID)
	}
	if entry.KeyVersion != 1 {
		t.Fatalf("keyVersion = %d, want 1", entry.KeyVersion)
	}
	if entry.SignedPreKeyID != 42 {
		t.Fatalf("signedPreKeyID = %d, want 42", entry.SignedPreKeyID)
	}
	if entry.IssuedAt != testNowMs {
		t.Fatalf("issuedAt = %d, want %d", entry.IssuedAt, testNowMs)
	}
	if want := testNowMs + defaultSignatureTTL.Milliseconds(); entry.ExpiresAt != want {
		t.Fatalf("expiresAt = %d, want %d", entry.ExpiresAt, want)
	}
	verifyPublishBody(t, call.body, signer.pub)
}

func TestPublishDirectoryEntryUsesTheMaterialExpiryWhenItIsGiven(t *testing.T) {
	signer := newSigner(t)
	expiry := testNowMs + 3600*1000
	c, tr := newClient(t, signer, func(api string, body []byte) any {
		return &pbdevice.PublishDirectoryEntryResp{DirectoryVersion: 1, Sequence: 1}
	})
	if _, err := c.PublishDirectoryEntry(ctxWithOp(testOpID), DirectoryEntryRequest{
		IdentityPublicKey: repeat(0x02, 32),
		SignedPreKey:      repeat(0x08, 64),
		ExpiresAt:         expiry,
	}); err != nil {
		t.Fatalf("PublishDirectoryEntry: %v", err)
	}
	var req pbdevice.PublishDirectoryEntryReq
	mustUnmarshal(t, tr.only(t).body, &req)
	if req.GetEntry().GetExpiresAt() != expiry {
		t.Fatalf("expiresAt = %d, want %d", req.GetEntry().GetExpiresAt(), expiry)
	}
	verifyPublishBody(t, tr.only(t).body, signer.pub)
}

func TestPublishDirectoryEntryRefusesAnIncompleteRequest(t *testing.T) {
	signer := newSigner(t)
	cases := []struct {
		name string
		req  DirectoryEntryRequest
	}{
		{"no identity key", DirectoryEntryRequest{SignedPreKey: repeat(0x08, 64)}},
		{"negative pre-key identifier", DirectoryEntryRequest{IdentityPublicKey: repeat(0x02, 32), SignedPreKeyID: -1}},
		{"expiry in the past", DirectoryEntryRequest{IdentityPublicKey: repeat(0x02, 32), ExpiresAt: testNowMs - 1}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c, tr := newClient(t, signer, nil)
			if _, err := c.PublishDirectoryEntry(ctxWithOp(testOpID), tc.req); !errors.Is(err, ErrInvalidRequest) {
				t.Fatalf("err = %v, want %v", err, ErrInvalidRequest)
			}
			if len(tr.calls) != 0 {
				t.Fatalf("the client sent %d requests", len(tr.calls))
			}
		})
	}
}

func TestPublishDirectoryEntryRefusesAnEmptyResponse(t *testing.T) {
	signer := newSigner(t)
	c, _ := newClient(t, signer, func(api string, body []byte) any {
		return &pbdevice.PublishDirectoryEntryResp{}
	})
	_, err := c.PublishDirectoryEntry(ctxWithOp(testOpID), DirectoryEntryRequest{IdentityPublicKey: repeat(0x02, 32)})
	if !errors.Is(err, ErrEmptyResponse) {
		t.Fatalf("err = %v, want %v", err, ErrEmptyResponse)
	}
}

func testPackage(id string, material byte) KeyPackageUpload {
	return KeyPackageUpload{
		KeyPackageID: id,
		Protocol:     "signal",
		CipherSuite:  "pqxdh+triple-ratchet",
		OneTime:      true,
		Material:     repeat(material, 48),
		ExpiresAt:    testNowMs + 7*24*60*60*1000,
	}
}

func TestUploadKeyPackagesSignsEveryPackage(t *testing.T) {
	signer := newSigner(t)
	c, tr := newClient(t, signer, func(api string, body []byte) any {
		return &pbdevice.UploadKeyPackagesResp{Accepted: 2, Remaining: 2}
	})

	resp, err := c.UploadKeyPackages(ctxWithOp(testOpID), []KeyPackageUpload{
		testPackage("kp-1", 0x0a),
		testPackage("kp-2", 0x0b),
	})
	if err != nil {
		t.Fatalf("UploadKeyPackages: %v", err)
	}
	if resp.Accepted != 2 {
		t.Fatalf("accepted = %d, want 2", resp.Accepted)
	}

	call := tr.only(t)
	if call.api != RouteUploadKeyPackages {
		t.Fatalf("route = %q, want %q", call.api, RouteUploadKeyPackages)
	}
	req := verifyUploadBody(t, call.body, signer.pub)
	requireOperation(t, call, req.OperationID)
	if req.DeviceID != testDeviceID {
		t.Fatalf("deviceID = %q, want %q", req.DeviceID, testDeviceID)
	}
	for i, pkg := range req.KeyPackages {
		if pkg.KeyVersion != 1 {
			t.Fatalf("package %d keyVersion = %d, want 1", i, pkg.KeyVersion)
		}
		if pkg.IssuedAt != testNowMs {
			t.Fatalf("package %d issuedAt = %d, want %d", i, pkg.IssuedAt, testNowMs)
		}
		if !pkg.OneTime {
			t.Fatalf("package %d is not marked one-time", i)
		}
	}
}

func TestUploadKeyPackagesRefusesAnIncompleteBatch(t *testing.T) {
	signer := newSigner(t)
	expired := testPackage("kp-1", 0x0a)
	expired.ExpiresAt = testNowMs
	noMaterial := testPackage("kp-1", 0x0a)
	noMaterial.Material = nil
	noProtocol := testPackage("kp-1", 0x0a)
	noProtocol.Protocol = ""
	noSuite := testPackage("kp-1", 0x0a)
	noSuite.CipherSuite = ""
	noID := testPackage("kp-1", 0x0a)
	noID.KeyPackageID = ""

	cases := []struct {
		name     string
		packages []KeyPackageUpload
	}{
		{"empty batch", nil},
		{"no identifier", []KeyPackageUpload{noID}},
		{"duplicate identifier", []KeyPackageUpload{testPackage("kp-1", 0x0a), testPackage("kp-1", 0x0b)}},
		{"no material", []KeyPackageUpload{noMaterial}},
		{"no protocol", []KeyPackageUpload{noProtocol}},
		{"no cipher suite", []KeyPackageUpload{noSuite}},
		{"already expired", []KeyPackageUpload{expired}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c, tr := newClient(t, signer, nil)
			if _, err := c.UploadKeyPackages(ctxWithOp(testOpID), tc.packages); !errors.Is(err, ErrInvalidRequest) {
				t.Fatalf("err = %v, want %v", err, ErrInvalidRequest)
			}
			if len(tr.calls) != 0 {
				t.Fatalf("the client sent %d requests", len(tr.calls))
			}
		})
	}
}

func TestUploadKeyPackagesRefusesAnInconsistentCount(t *testing.T) {
	signer := newSigner(t)
	c, _ := newClient(t, signer, func(api string, body []byte) any {
		return &pbdevice.UploadKeyPackagesResp{Accepted: 1, Rejected: 0}
	})
	_, err := c.UploadKeyPackages(ctxWithOp(testOpID), []KeyPackageUpload{
		testPackage("kp-1", 0x0a),
		testPackage("kp-2", 0x0b),
	})
	if !errors.Is(err, ErrInconsistentResponse) {
		t.Fatalf("err = %v, want %v", err, ErrInconsistentResponse)
	}
}

func TestUploadKeyPackagesReportsThatNothingWasAccepted(t *testing.T) {
	signer := newSigner(t)
	c, _ := newClient(t, signer, func(api string, body []byte) any {
		return &pbdevice.UploadKeyPackagesResp{
			Accepted: 0,
			Rejected: 1,
			Rejections: []*pbdevice.KeyPackageRejection{
				{KeyPackageID: "kp-1", Reason: "unsupported cipher suite"},
			},
		}
	})
	resp, err := c.UploadKeyPackages(ctxWithOp(testOpID), []KeyPackageUpload{testPackage("kp-1", 0x0a)})
	if !errors.Is(err, ErrNoKeyPackageAccepted) {
		t.Fatalf("err = %v, want %v", err, ErrNoKeyPackageAccepted)
	}
	if resp == nil || len(resp.Rejections) != 1 || resp.Rejections[0].Reason != "unsupported cipher suite" {
		t.Fatalf("the rejections must be returned with the error, got %+v", resp)
	}
}

func fetchedPackage() *pbdevice.KeyPackage {
	return &pbdevice.KeyPackage{
		DeviceID:              otherDeviceID,
		KeyPackage:            repeat(0x0c, 48),
		ExpiresAt:             testNowMs + 1000,
		Consumed:              true,
		KeyPackageID:          "kp-9",
		Signature:             repeat(0x0d, 64),
		SignatureAlgorithm:    pbdevice.SignatureAlgorithm_SIGNATURE_ALGORITHM_ED25519,
		SignatureInputVersion: devicesig.SignatureInputVersion,
		KeyVersion:            1,
		Protocol:              "signal",
		CipherSuite:           "pqxdh+triple-ratchet",
		OneTime:               true,
		IssuedAt:              testNowMs,
		TenantID:              testTenant,
	}
}

func TestFetchKeyPackageSignsTheTarget(t *testing.T) {
	signer := newSigner(t)
	c, tr := newClient(t, signer, func(api string, body []byte) any {
		return &pbdevice.FetchKeyPackageResp{KeyPackage: fetchedPackage(), Remaining: 4}
	})

	resp, err := c.fetchKeyPackage(ctxWithOp(testOpID), KeyPackageFetch{
		TargetUserID:   "user-2",
		TargetDeviceID: otherDeviceID,
		Protocol:       "signal",
		CipherSuite:    "pqxdh+triple-ratchet",
		OneTime:        true,
	})
	if err != nil {
		t.Fatalf("FetchKeyPackage: %v", err)
	}
	if resp.KeyPackage.KeyPackageID != "kp-9" || resp.Remaining != 4 {
		t.Fatalf("unexpected response: %+v", resp)
	}

	call := tr.only(t)
	if call.api != RouteFetchKeyPackage {
		t.Fatalf("route = %q, want %q", call.api, RouteFetchKeyPackage)
	}
	var req pbdevice.FetchKeyPackageReq
	mustUnmarshal(t, call.body, &req)
	requireOperation(t, call, req.OperationID)
	if req.UserID != "user-2" || req.DeviceID != otherDeviceID {
		t.Fatalf("the request targets %q/%q", req.UserID, req.DeviceID)
	}
	if req.RequesterDeviceID != testDeviceID {
		t.Fatalf("requesterDeviceID = %q, want %q", req.RequesterDeviceID, testDeviceID)
	}
	if req.RequesterKeyVersion != 1 {
		t.Fatalf("requesterKeyVersion = %d, want 1", req.RequesterKeyVersion)
	}
	verifyFetchBody(t, call.body, signer.pub)
}

func TestFetchKeyPackageRefusesAnIncompleteRequest(t *testing.T) {
	signer := newSigner(t)
	cases := []struct {
		name string
		req  KeyPackageFetch
	}{
		{"no target account", KeyPackageFetch{TargetDeviceID: otherDeviceID, Protocol: "signal", CipherSuite: "s"}},
		{"no target device", KeyPackageFetch{TargetUserID: "user-2", Protocol: "signal", CipherSuite: "s"}},
		{"no protocol", KeyPackageFetch{TargetUserID: "user-2", TargetDeviceID: otherDeviceID, CipherSuite: "s"}},
		{"no cipher suite", KeyPackageFetch{TargetUserID: "user-2", TargetDeviceID: otherDeviceID, Protocol: "signal"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c, tr := newClient(t, signer, nil)
			if _, err := c.fetchKeyPackage(ctxWithOp(testOpID), tc.req); !errors.Is(err, ErrInvalidRequest) {
				t.Fatalf("err = %v, want %v", err, ErrInvalidRequest)
			}
			if len(tr.calls) != 0 {
				t.Fatalf("the client sent %d requests", len(tr.calls))
			}
		})
	}
}

func TestFetchKeyPackageRefusesAResponseItMustNotTrust(t *testing.T) {
	signer := newSigner(t)
	cases := []struct {
		name   string
		mutate func(*pbdevice.FetchKeyPackageResp)
		want   error
	}{
		{"no package", func(r *pbdevice.FetchKeyPackageResp) { r.KeyPackage = nil }, ErrEmptyResponse},
		{"package of another device", func(r *pbdevice.FetchKeyPackageResp) { r.KeyPackage.DeviceID = testDeviceID }, ErrDeviceMismatch},
		{"exhausted with a package", func(r *pbdevice.FetchKeyPackageResp) { r.Exhausted = true }, ErrInconsistentResponse},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c, _ := newClient(t, signer, func(api string, body []byte) any {
				resp := &pbdevice.FetchKeyPackageResp{KeyPackage: fetchedPackage(), Remaining: 4}
				tc.mutate(resp)
				return resp
			})
			_, err := c.fetchKeyPackage(ctxWithOp(testOpID), KeyPackageFetch{
				TargetUserID:   "user-2",
				TargetDeviceID: otherDeviceID,
				Protocol:       "signal",
				CipherSuite:    "pqxdh+triple-ratchet",
				OneTime:        true,
			})
			if !errors.Is(err, tc.want) {
				t.Fatalf("err = %v, want %v", err, tc.want)
			}
		})
	}
}

func TestFetchKeyPackageReportsExhaustionInsteadOfFallingBack(t *testing.T) {
	signer := newSigner(t)
	c, _ := newClient(t, signer, func(api string, body []byte) any {
		return &pbdevice.FetchKeyPackageResp{Exhausted: true}
	})
	resp, err := c.fetchKeyPackage(ctxWithOp(testOpID), KeyPackageFetch{
		TargetUserID:   "user-2",
		TargetDeviceID: otherDeviceID,
		Protocol:       "signal",
		CipherSuite:    "pqxdh+triple-ratchet",
		OneTime:        true,
	})
	if !errors.Is(err, ErrKeyPackagesExhausted) {
		t.Fatalf("err = %v, want %v", err, ErrKeyPackagesExhausted)
	}
	if resp == nil || !resp.Exhausted || resp.KeyPackage != nil {
		t.Fatalf("the exhausted state must be returned without material, got %+v", resp)
	}
}

func TestQueriesSendNoSignatureAndReturnTheServerState(t *testing.T) {
	signer := newSigner(t)
	cases := []struct {
		name    string
		route   string
		call    func(ctx context.Context, c *Client) error
		respond func() any
	}{
		{
			name:  "list devices",
			route: RouteListDevices,
			call: func(ctx context.Context, c *Client) error {
				resp, err := c.ListDevices(ctx)
				if err == nil && (resp.DirectoryVersion != 5 || resp.Checkpoint == nil) {
					t.Fatalf("unexpected response: %+v", resp)
				}
				return err
			},
			respond: func() any {
				return &pbdevice.ListDevicesResp{
					Devices:          []*pbdevice.DeviceIdentity{{DeviceID: testDeviceID}},
					Trusts:           []*pbdevice.DeviceTrustRecord{{DeviceID: testDeviceID, Version: 1}},
					DirectoryVersion: 5,
					Checkpoint: &pbdevice.DirectoryCheckpoint{
						DirectoryVersion: 5,
						Sequence:         9,
						KeyID:            "dir-key-1",
					},
				}
			},
		},
		{
			name:  "get device",
			route: RouteGetDevice,
			call: func(ctx context.Context, c *Client) error {
				resp, err := c.GetDevice(ctx, otherDeviceID)
				if err == nil && resp.Device.DeviceID != otherDeviceID {
					t.Fatalf("unexpected response: %+v", resp)
				}
				return err
			},
			respond: func() any {
				return &pbdevice.GetDeviceResp{
					Device: &pbdevice.DeviceIdentity{DeviceID: otherDeviceID},
					Trust:  &pbdevice.DeviceTrustRecord{DeviceID: otherDeviceID, Version: 2},
				}
			},
		},
		{
			name:  "rename device",
			route: RouteRenameDevice,
			call: func(ctx context.Context, c *Client) error {
				device, err := c.RenameDevice(ctx, otherDeviceID, "work laptop")
				if err == nil && device.DeviceName != "work laptop" {
					t.Fatalf("unexpected response: %+v", device)
				}
				return err
			},
			respond: func() any {
				return &pbdevice.RenameDeviceResp{Device: &pbdevice.DeviceIdentity{DeviceID: otherDeviceID, DeviceName: "work laptop"}}
			},
		},
		{
			name:  "list login records",
			route: RouteListDeviceLoginRecords,
			call: func(ctx context.Context, c *Client) error {
				resp, err := c.ListDeviceLoginRecords(ctx, otherDeviceID, 0, 10)
				if err == nil && len(resp.Records) != 1 {
					t.Fatalf("unexpected response: %+v", resp)
				}
				return err
			},
			respond: func() any {
				return &pbdevice.ListDeviceLoginRecordsResp{
					Records: []*pbdevice.DeviceLoginRecord{{DeviceID: otherDeviceID, LoggedInAt: testNowMs}},
				}
			},
		},
		{
			name:  "get device policy",
			route: RouteGetDevicePolicy,
			call: func(ctx context.Context, c *Client) error {
				resp, err := c.GetDevicePolicy(ctx)
				if err == nil && (resp.Policy == nil || resp.CurrentDevices != 2) {
					t.Fatalf("unexpected response: %+v", resp)
				}
				return err
			},
			respond: func() any {
				return &pbdevice.GetDevicePolicyResp{
					Policy:         &pbdevice.DeviceAccountPolicy{MaxDevices: 5, PolicyVersion: 1},
					CurrentDevices: 2,
				}
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c, tr := newClient(t, signer, func(api string, body []byte) any { return tc.respond() })
			if err := tc.call(ctxWithOp(testOpID), c); err != nil {
				t.Fatalf("call: %v", err)
			}
			call := tr.only(t)
			if call.api != tc.route {
				t.Fatalf("route = %q, want %q", call.api, tc.route)
			}
			if bytes.Contains(call.body, []byte("ignature")) || bytes.Contains(call.body, []byte("ublicKey")) {
				t.Fatalf("a query must carry no signature and no key material: %s", call.body)
			}
		})
	}
}

func TestQueriesRefuseAResponseTheyMustNotTrust(t *testing.T) {
	signer := newSigner(t)

	t.Run("get device without a device", func(t *testing.T) {
		c, _ := newClient(t, signer, func(api string, body []byte) any { return &pbdevice.GetDeviceResp{} })
		if _, err := c.GetDevice(ctxWithOp(testOpID), otherDeviceID); !errors.Is(err, ErrEmptyResponse) {
			t.Fatalf("err = %v, want %v", err, ErrEmptyResponse)
		}
	})
	t.Run("get device of another device", func(t *testing.T) {
		c, _ := newClient(t, signer, func(api string, body []byte) any {
			return &pbdevice.GetDeviceResp{Device: &pbdevice.DeviceIdentity{DeviceID: testDeviceID}}
		})
		if _, err := c.GetDevice(ctxWithOp(testOpID), otherDeviceID); !errors.Is(err, ErrDeviceMismatch) {
			t.Fatalf("err = %v, want %v", err, ErrDeviceMismatch)
		}
	})
	t.Run("rename without a device", func(t *testing.T) {
		c, _ := newClient(t, signer, func(api string, body []byte) any { return &pbdevice.RenameDeviceResp{} })
		if _, err := c.RenameDevice(ctxWithOp(testOpID), otherDeviceID, "name"); !errors.Is(err, ErrEmptyResponse) {
			t.Fatalf("err = %v, want %v", err, ErrEmptyResponse)
		}
	})
	t.Run("rename another device", func(t *testing.T) {
		c, _ := newClient(t, signer, func(api string, body []byte) any {
			return &pbdevice.RenameDeviceResp{Device: &pbdevice.DeviceIdentity{DeviceID: testDeviceID}}
		})
		if _, err := c.RenameDevice(ctxWithOp(testOpID), otherDeviceID, "name"); !errors.Is(err, ErrDeviceMismatch) {
			t.Fatalf("err = %v, want %v", err, ErrDeviceMismatch)
		}
	})
	t.Run("policy without a policy", func(t *testing.T) {
		c, _ := newClient(t, signer, func(api string, body []byte) any { return &pbdevice.GetDevicePolicyResp{} })
		if _, err := c.GetDevicePolicy(ctxWithOp(testOpID)); !errors.Is(err, ErrEmptyResponse) {
			t.Fatalf("err = %v, want %v", err, ErrEmptyResponse)
		}
	})

	incomplete := []struct {
		name string
		call func(c *Client) error
	}{
		{"get device without a device identifier", func(c *Client) error { _, err := c.GetDevice(ctxWithOp(testOpID), ""); return err }},
		{"rename without a name", func(c *Client) error { _, err := c.RenameDevice(ctxWithOp(testOpID), otherDeviceID, ""); return err }},
		{"login records without a device", func(c *Client) error {
			_, err := c.ListDeviceLoginRecords(ctxWithOp(testOpID), "", 0, 10)
			return err
		}},
		{"login records with a negative since", func(c *Client) error {
			_, err := c.ListDeviceLoginRecords(ctxWithOp(testOpID), otherDeviceID, -1, 10)
			return err
		}},
	}
	for _, tc := range incomplete {
		t.Run(tc.name, func(t *testing.T) {
			c, tr := newClient(t, signer, nil)
			if err := tc.call(c); !errors.Is(err, ErrInvalidRequest) {
				t.Fatalf("err = %v, want %v", err, ErrInvalidRequest)
			}
			if len(tr.calls) != 0 {
				t.Fatalf("the client sent %d requests", len(tr.calls))
			}
		})
	}
}

func serverDirectoryEntry() *pbdevice.PublicKeyDirectoryEntry {
	return &pbdevice.PublicKeyDirectoryEntry{
		DeviceID:              otherDeviceID,
		UserID:                "user-2",
		IdentityPublicKey:     repeat(0x02, 32),
		SignedPreKey:          repeat(0x08, 64),
		SignedPreKeyID:        7,
		Signature:             repeat(0x0e, 64),
		ExpiresAt:             testNowMs + 1000,
		DirectoryVersion:      4,
		Sequence:              11,
		SigningPublicKey:      repeat(0x0f, 32),
		SignatureAlgorithm:    pbdevice.SignatureAlgorithm_SIGNATURE_ALGORITHM_ED25519,
		KeyVersion:            1,
		SignatureInputVersion: devicesig.SignatureInputVersion,
		TenantID:              testTenant,
		// A record written before the server carried the signing context back:
		// the signed header cannot be rebuilt from it.
		IssuedAt: 0,
	}
}

func TestGetDirectoryEntriesReturnsWhatItCanCheck(t *testing.T) {
	signer := newSigner(t)
	c, tr := newClient(t, signer, func(api string, body []byte) any {
		return &pbdevice.GetDirectoryEntriesResp{
			Entries:          []*pbdevice.PublicKeyDirectoryEntry{serverDirectoryEntry()},
			DirectoryVersion: 4,
		}
	})
	resp, err := c.directoryEntries(ctxWithOp(testOpID), "user-2", 0, 100)
	if err != nil {
		t.Fatalf("GetDirectoryEntries: %v", err)
	}
	if len(resp.Entries) != 1 {
		t.Fatalf("entries = %d, want 1", len(resp.Entries))
	}
	call := tr.only(t)
	if call.api != RouteGetDirectoryEntries {
		t.Fatalf("route = %q, want %q", call.api, RouteGetDirectoryEntries)
	}
	var req pbdevice.GetDirectoryEntriesReq
	mustUnmarshal(t, call.body, &req)
	if req.UserID != "user-2" || req.SinceSequence != 0 || req.Limit != 100 {
		t.Fatalf("unexpected request: %+v", &req)
	}
}

func TestGetDirectoryEntriesRefusesMaterialItMustNotAccept(t *testing.T) {
	signer := newSigner(t)
	cases := []struct {
		name   string
		mutate func(*pbdevice.GetDirectoryEntriesResp)
		want   error
	}{
		{"another tenant", func(r *pbdevice.GetDirectoryEntriesResp) { r.Entries[0].TenantID = "tenant-2" }, ErrTenantMismatch},
		{"unknown signature input version", func(r *pbdevice.GetDirectoryEntriesResp) {
			r.Entries[0].SignatureInputVersion = "openim.device.sig.v2"
		}, ErrUnknownSignatureInput},
		{"unsupported algorithm", func(r *pbdevice.GetDirectoryEntriesResp) {
			r.Entries[0].SignatureAlgorithm = pbdevice.SignatureAlgorithm_SIGNATURE_ALGORITHM_UNSPECIFIED
		}, ErrUnsupportedAlgorithm},
		{"short signature", func(r *pbdevice.GetDirectoryEntriesResp) { r.Entries[0].Signature = repeat(0x0e, 63) }, ErrInvalidRequest},
		{"short signing key", func(r *pbdevice.GetDirectoryEntriesResp) { r.Entries[0].SigningPublicKey = repeat(0x0f, 31) }, ErrInvalidRequest},
		{"empty entry", func(r *pbdevice.GetDirectoryEntriesResp) { r.Entries[0] = nil }, ErrInconsistentResponse},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c, _ := newClient(t, signer, func(api string, body []byte) any {
				resp := &pbdevice.GetDirectoryEntriesResp{Entries: []*pbdevice.PublicKeyDirectoryEntry{serverDirectoryEntry()}}
				tc.mutate(resp)
				return resp
			})
			if _, err := c.directoryEntries(ctxWithOp(testOpID), "user-2", 0, 100); !errors.Is(err, tc.want) {
				t.Fatalf("err = %v, want %v", err, tc.want)
			}
		})
	}

	t.Run("incomplete request", func(t *testing.T) {
		c, tr := newClient(t, signer, nil)
		if _, err := c.directoryEntries(ctxWithOp(testOpID), "", 0, 100); !errors.Is(err, ErrInvalidRequest) {
			t.Fatalf("err = %v, want %v", err, ErrInvalidRequest)
		}
		if _, err := c.directoryEntries(ctxWithOp(testOpID), "user-2", -1, 100); !errors.Is(err, ErrInvalidRequest) {
			t.Fatalf("err = %v, want %v", err, ErrInvalidRequest)
		}
		if len(tr.calls) != 0 {
			t.Fatalf("the client sent %d requests", len(tr.calls))
		}
	})
}

func TestVerifyDirectoryEntryRefusesMaterialWithoutSigningContext(t *testing.T) {
	signer := newSigner(t)
	c, _ := newClient(t, signer, nil)

	entry := serverDirectoryEntry()
	if err := c.VerifyDirectoryEntry(entry); !errors.Is(err, ErrSignatureNotVerifiable) {
		t.Fatalf("err = %v, want %v", err, ErrSignatureNotVerifiable)
	}

	entry.IssuedAt = testNowMs
	if err := c.VerifyDirectoryEntry(entry); !errors.Is(err, ErrSignatureNotVerifiable) {
		t.Fatalf("err = %v, want %v", err, ErrSignatureNotVerifiable)
	}
}

func TestVerifyDirectoryEntryVerifiesAnEntryThisDevicePublished(t *testing.T) {
	signer := newSigner(t)
	c, tr := newClient(t, signer, func(api string, body []byte) any {
		return &pbdevice.PublishDirectoryEntryResp{DirectoryVersion: 1, Sequence: 1}
	})
	if _, err := c.PublishDirectoryEntry(ctxWithOp(testOpID), DirectoryEntryRequest{
		IdentityPublicKey: repeat(0x02, 32),
		SignedPreKey:      repeat(0x08, 64),
		SignedPreKeyID:    42,
	}); err != nil {
		t.Fatalf("PublishDirectoryEntry: %v", err)
	}
	var req pbdevice.PublishDirectoryEntryReq
	mustUnmarshal(t, tr.only(t).body, &req)
	entry := req.GetEntry()
	// The server stores the operation of the publication and returns it with
	// the entry, so a round trip must carry it back.
	entry.OperationID = req.OperationID

	if err := c.VerifyDirectoryEntry(entry); err != nil {
		t.Fatalf("VerifyDirectoryEntry: %v", err)
	}

	originalKeyByte := entry.IdentityPublicKey[0]
	entry.IdentityPublicKey[0] ^= 0xff
	if err := c.VerifyDirectoryEntry(entry); err == nil {
		t.Fatal("a tampered identity key must not verify")
	}
	entry.IdentityPublicKey[0] = originalKeyByte

	ownAccount := entry.UserID
	entry.UserID = "user-2"
	if err := c.VerifyDirectoryEntry(entry); err == nil {
		t.Fatal("an entry presented under another account must not verify")
	}
	entry.UserID = ownAccount

	ownTenant := entry.TenantID
	entry.TenantID = "tenant-2"
	if err := c.VerifyDirectoryEntry(entry); !errors.Is(err, ErrTenantMismatch) {
		t.Fatalf("err = %v, want %v", err, ErrTenantMismatch)
	}
	entry.TenantID = ownTenant
}

func TestVerifyKeyPackageVerifiesOnlyWhatItCanRebuild(t *testing.T) {
	signer := newSigner(t)
	c, tr := newClient(t, signer, func(api string, body []byte) any {
		return &pbdevice.UploadKeyPackagesResp{Accepted: 1, Remaining: 1}
	})
	if _, err := c.UploadKeyPackages(ctxWithOp(testOpID), []KeyPackageUpload{testPackage("kp-1", 0x0a)}); err != nil {
		t.Fatalf("UploadKeyPackages: %v", err)
	}
	req := verifyUploadBody(t, tr.only(t).body, signer.pub)
	pkg := req.KeyPackages[0]
	// The server stores the operation of the upload and returns it with the
	// package, so a round trip must carry it back.
	pkg.OperationID = req.OperationID

	if err := c.VerifyKeyPackage(pkg, testUser, signer.pub); err != nil {
		t.Fatalf("VerifyKeyPackage: %v", err)
	}
	ownOperation := pkg.OperationID
	pkg.OperationID = ""
	if err := c.VerifyKeyPackage(pkg, testUser, signer.pub); !errors.Is(err, ErrSignatureNotVerifiable) {
		t.Fatalf("err = %v, want %v", err, ErrSignatureNotVerifiable)
	}
	pkg.OperationID = ownOperation

	originalMaterialByte := pkg.KeyPackage[0]
	pkg.KeyPackage[0] ^= 0xff
	if err := c.VerifyKeyPackage(pkg, testUser, signer.pub); err == nil {
		t.Fatal("tampered material must not verify")
	}
	pkg.KeyPackage[0] = originalMaterialByte
	if err := c.VerifyKeyPackage(pkg, "user-2", signer.pub); err == nil {
		t.Fatal("a package presented under another account must not verify")
	}
	if err := c.VerifyKeyPackage(pkg, testUser, repeat(0x11, 32)); err == nil {
		t.Fatal("a package must not verify under another signing key")
	}

	fetched := fetchedPackage()
	if err := c.VerifyKeyPackage(fetched, "user-2", repeat(0x0f, 32)); !errors.Is(err, ErrSignatureNotVerifiable) {
		t.Fatalf("a package that carries no upload operation must not be verifiable, got %v", err)
	}
}

// signedDirectoryEntry builds a directory entry exactly as the server returns
// it: the entry carries the operation and the issue time the server verified,
// and its signature is produced over the header rebuilt from those fields.
func signedDirectoryEntry(t *testing.T, signer *testSigner, opID string) *pbdevice.PublicKeyDirectoryEntry {
	t.Helper()
	entry := &pbdevice.PublicKeyDirectoryEntry{
		DeviceID:              otherDeviceID,
		UserID:                "user-2",
		IdentityPublicKey:     repeat(0x02, 32),
		SignedPreKey:          repeat(0x08, 64),
		SignedPreKeyID:        7,
		ExpiresAt:             testNowMs + 1000,
		DirectoryVersion:      4,
		Sequence:              11,
		SigningPublicKey:      signer.pub,
		SignatureAlgorithm:    pbdevice.SignatureAlgorithm_SIGNATURE_ALGORITHM_ED25519,
		KeyVersion:            1,
		SignatureInputVersion: devicesig.SignatureInputVersion,
		TenantID:              testTenant,
		OperationID:           opID,
		IssuedAt:              testNowMs,
	}
	input, err := devicesig.DirectoryEntrySigningInput(
		devicesig.Header{
			TenantID:    entry.TenantID,
			UserID:      entry.UserID,
			OperationID: entry.OperationID,
			IssuedAt:    entry.IssuedAt,
			ExpiresAt:   entry.ExpiresAt,
		},
		entry.DeviceID, entry.SigningPublicKey, entry.IdentityPublicKey,
		entry.SignedPreKey, entry.SignedPreKeyID, entry.MlsSignaturePublicKey, entry.KeyVersion,
	)
	if err != nil {
		t.Fatalf("directory entry signing input: %v", err)
	}
	signature, err := signer.Sign(input)
	if err != nil {
		t.Fatalf("sign the directory entry: %v", err)
	}
	entry.Signature = signature
	return entry
}

// signedFetchedPackage builds a key package of another device exactly as the
// server returns it: the package carries the operation of the upload the
// server verified, and its signature is produced over that header.
func signedFetchedPackage(t *testing.T, signer *testSigner, opID string) *pbdevice.KeyPackage {
	t.Helper()
	pkg := &pbdevice.KeyPackage{
		DeviceID:              otherDeviceID,
		KeyPackage:            repeat(0x0c, 48),
		ExpiresAt:             testNowMs + 1000,
		KeyPackageID:          "kp-9",
		SignatureAlgorithm:    pbdevice.SignatureAlgorithm_SIGNATURE_ALGORITHM_ED25519,
		SignatureInputVersion: devicesig.SignatureInputVersion,
		KeyVersion:            1,
		Protocol:              "signal",
		CipherSuite:           "pqxdh+triple-ratchet",
		OneTime:               true,
		IssuedAt:              testNowMs,
		TenantID:              testTenant,
		OperationID:           opID,
	}
	input, err := devicesig.KeyPackageSigningInput(
		devicesig.Header{
			TenantID:    pkg.TenantID,
			UserID:      "user-2",
			OperationID: pkg.OperationID,
			IssuedAt:    pkg.IssuedAt,
			ExpiresAt:   pkg.ExpiresAt,
		},
		pkg.DeviceID, pkg.KeyPackageID, pkg.Protocol, pkg.CipherSuite,
		pkg.OneTime, pkg.KeyPackage, pkg.KeyVersion,
	)
	if err != nil {
		t.Fatalf("key package signing input: %v", err)
	}
	signature, err := signer.Sign(input)
	if err != nil {
		t.Fatalf("sign the key package: %v", err)
	}
	pkg.Signature = signature
	return pkg
}

func TestVerifiedDirectoryEntriesReturnsMaterialItVerifiedItself(t *testing.T) {
	signer := newSigner(t)
	peer := newSigner(t)
	c, tr := newClient(t, signer, func(api string, body []byte) any {
		return &pbdevice.GetDirectoryEntriesResp{
			Entries:          []*pbdevice.PublicKeyDirectoryEntry{signedDirectoryEntry(t, peer, "op-publish-1")},
			DirectoryVersion: 4,
		}
	})
	resp, err := c.VerifiedDirectoryEntries(ctxWithOp(testOpID), "user-2", 0, 100)
	if err != nil {
		t.Fatalf("VerifiedDirectoryEntries: %v", err)
	}
	if len(resp.Entries) != 1 || resp.Entries[0].DeviceID != otherDeviceID {
		t.Fatalf("unexpected response: %+v", resp)
	}
	if call := tr.only(t); call.api != RouteGetDirectoryEntries {
		t.Fatalf("route = %q, want %q", call.api, RouteGetDirectoryEntries)
	}
}

func TestVerifiedDirectoryEntriesRefusesTheWholePageWhenOneEntryFails(t *testing.T) {
	signer := newSigner(t)
	peer := newSigner(t)
	cases := []struct {
		name   string
		mutate func(*pbdevice.PublicKeyDirectoryEntry)
		want   error
	}{
		{"tampered identity key", func(e *pbdevice.PublicKeyDirectoryEntry) { e.IdentityPublicKey[0] ^= 0xff }, nil},
		{"tampered signed pre-key", func(e *pbdevice.PublicKeyDirectoryEntry) { e.SignedPreKey[0] ^= 0xff }, nil},
		{"another account", func(e *pbdevice.PublicKeyDirectoryEntry) { e.UserID = "user-3" }, nil},
		{"another operation", func(e *pbdevice.PublicKeyDirectoryEntry) { e.OperationID = "op-publish-2" }, nil},
		{"another issue time", func(e *pbdevice.PublicKeyDirectoryEntry) { e.IssuedAt = testNowMs + 1 }, nil},
		{"another signing key", func(e *pbdevice.PublicKeyDirectoryEntry) { e.SigningPublicKey = repeat(0x0f, 32) }, nil},
		{"no operation", func(e *pbdevice.PublicKeyDirectoryEntry) { e.OperationID = "" }, ErrSignatureNotVerifiable},
		{"no issue time", func(e *pbdevice.PublicKeyDirectoryEntry) { e.IssuedAt = 0 }, ErrSignatureNotVerifiable},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			good := signedDirectoryEntry(t, peer, "op-publish-1")
			bad := signedDirectoryEntry(t, peer, "op-publish-1")
			tc.mutate(bad)
			c, _ := newClient(t, signer, func(api string, body []byte) any {
				return &pbdevice.GetDirectoryEntriesResp{
					Entries:          []*pbdevice.PublicKeyDirectoryEntry{good, bad},
					DirectoryVersion: 4,
				}
			})
			resp, err := c.VerifiedDirectoryEntries(ctxWithOp(testOpID), "user-2", 0, 100)
			if err == nil {
				t.Fatal("a page that carries an entry which does not verify must be refused")
			}
			if resp != nil {
				t.Fatalf("a refused page must never be returned: %+v", resp)
			}
			if tc.want != nil && !errors.Is(err, tc.want) {
				t.Fatalf("err = %v, want %v", err, tc.want)
			}
		})
	}

	t.Run("a record without signing context", func(t *testing.T) {
		c, _ := newClient(t, signer, func(api string, body []byte) any {
			return &pbdevice.GetDirectoryEntriesResp{
				Entries:          []*pbdevice.PublicKeyDirectoryEntry{serverDirectoryEntry()},
				DirectoryVersion: 4,
			}
		})
		if _, err := c.VerifiedDirectoryEntries(ctxWithOp(testOpID), "user-2", 0, 100); !errors.Is(err, ErrSignatureNotVerifiable) {
			t.Fatalf("err = %v, want %v", err, ErrSignatureNotVerifiable)
		}
	})
}

func verifiedFetch() KeyPackageFetch {
	return KeyPackageFetch{
		TargetUserID:   "user-2",
		TargetDeviceID: otherDeviceID,
		Protocol:       "signal",
		CipherSuite:    "pqxdh+triple-ratchet",
		OneTime:        true,
	}
}

func TestFetchVerifiedKeyPackageReturnsMaterialItVerifiedItself(t *testing.T) {
	signer := newSigner(t)
	peer := newSigner(t)
	c, tr := newClient(t, signer, func(api string, body []byte) any {
		return &pbdevice.FetchKeyPackageResp{KeyPackage: signedFetchedPackage(t, peer, "op-upload-1"), Remaining: 3}
	})
	resp, err := c.FetchVerifiedKeyPackage(ctxWithOp(testOpID), verifiedFetch(), peer.pub)
	if err != nil {
		t.Fatalf("FetchVerifiedKeyPackage: %v", err)
	}
	if resp.KeyPackage.KeyPackageID != "kp-9" || resp.Remaining != 3 {
		t.Fatalf("unexpected response: %+v", resp)
	}
	if call := tr.only(t); call.api != RouteFetchKeyPackage {
		t.Fatalf("route = %q, want %q", call.api, RouteFetchKeyPackage)
	}
}

func TestFetchVerifiedKeyPackageRefusesMaterialItMustNotTrust(t *testing.T) {
	signer := newSigner(t)
	peer := newSigner(t)
	cases := []struct {
		name   string
		mutate func(*pbdevice.KeyPackage)
		key    func() []byte
		want   error
	}{
		{"tampered material", func(p *pbdevice.KeyPackage) { p.KeyPackage[0] ^= 0xff }, func() []byte { return peer.pub }, nil},
		{"another operation", func(p *pbdevice.KeyPackage) { p.OperationID = "op-upload-2" }, func() []byte { return peer.pub }, nil},
		{"another issue time", func(p *pbdevice.KeyPackage) { p.IssuedAt = testNowMs + 1 }, func() []byte { return peer.pub }, nil},
		{"no operation", func(p *pbdevice.KeyPackage) { p.OperationID = "" }, func() []byte { return peer.pub }, ErrSignatureNotVerifiable},
		{"another signing key", func(p *pbdevice.KeyPackage) {}, func() []byte { return repeat(0x11, 32) }, nil},
		{"short signing key", func(p *pbdevice.KeyPackage) {}, func() []byte { return repeat(0x11, 31) }, ErrInvalidRequest},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c, _ := newClient(t, signer, func(api string, body []byte) any {
				pkg := signedFetchedPackage(t, peer, "op-upload-1")
				tc.mutate(pkg)
				return &pbdevice.FetchKeyPackageResp{KeyPackage: pkg, Remaining: 3}
			})
			resp, err := c.FetchVerifiedKeyPackage(ctxWithOp(testOpID), verifiedFetch(), tc.key())
			if err == nil {
				t.Fatal("material that does not verify must be refused")
			}
			if resp != nil {
				t.Fatalf("refused material must never be returned: %+v", resp)
			}
			if tc.want != nil && !errors.Is(err, tc.want) {
				t.Fatalf("err = %v, want %v", err, tc.want)
			}
		})
	}

	t.Run("a package without signing context", func(t *testing.T) {
		c, _ := newClient(t, signer, func(api string, body []byte) any {
			return &pbdevice.FetchKeyPackageResp{KeyPackage: fetchedPackage(), Remaining: 1}
		})
		if _, err := c.FetchVerifiedKeyPackage(ctxWithOp(testOpID), verifiedFetch(), repeat(0x0f, 32)); !errors.Is(err, ErrSignatureNotVerifiable) {
			t.Fatalf("err = %v, want %v", err, ErrSignatureNotVerifiable)
		}
	})

	t.Run("an exhausted inventory never comes with material", func(t *testing.T) {
		c, _ := newClient(t, signer, func(api string, body []byte) any {
			return &pbdevice.FetchKeyPackageResp{Exhausted: true}
		})
		resp, err := c.FetchVerifiedKeyPackage(ctxWithOp(testOpID), verifiedFetch(), peer.pub)
		if !errors.Is(err, ErrKeyPackagesExhausted) {
			t.Fatalf("err = %v, want %v", err, ErrKeyPackagesExhausted)
		}
		if resp == nil || resp.KeyPackage != nil {
			t.Fatalf("an exhausted inventory must never come with material: %+v", resp)
		}
	})
}

func rotateRequest() RotateKeysRequest {
	return RotateKeysRequest{
		NewSigningPublicKey:      repeat(0x21, 32),
		NewIdentityPublicKey:     repeat(0x22, 32),
		NewMLSSignaturePublicKey: repeat(0x23, 32),
		NewKeyVersion:            2,
	}
}

func rotatedDevice(req RotateKeysRequest) *pbdevice.DeviceIdentity {
	return &pbdevice.DeviceIdentity{
		DeviceID:           testDeviceID,
		UserID:             testUser,
		Platform:           pbdevice.DevicePlatform_DEVICE_PLATFORM_WINDOWS,
		IdentityPublicKey:  req.NewIdentityPublicKey,
		SigningPublicKey:   req.NewSigningPublicKey,
		SignatureAlgorithm: pbdevice.SignatureAlgorithm_SIGNATURE_ALGORITHM_ED25519,
		SigningKeyVersion:  req.NewKeyVersion,
		TrustState:         pbdevice.DeviceTrustState_DEVICE_TRUST_STATE_TRUSTED,
	}
}

func TestRotateDeviceKeysSignsTheNewMaterialWithTheCurrentKey(t *testing.T) {
	signer := newSigner(t)
	req := rotateRequest()
	c, tr := newClient(t, signer, func(api string, body []byte) any {
		return &pbdevice.RotateDeviceKeysResp{Device: rotatedDevice(req), DirectoryVersion: 9}
	})

	resp, err := c.RotateDeviceKeys(ctxWithOp(testOpID), req)
	if err != nil {
		t.Fatalf("RotateDeviceKeys: %v", err)
	}
	if resp.DirectoryVersion != 9 || resp.Device.SigningKeyVersion != 2 {
		t.Fatalf("unexpected response: %+v", resp)
	}

	call := tr.only(t)
	if call.api != RouteRotateDeviceKeys {
		t.Fatalf("route = %q, want %q", call.api, RouteRotateDeviceKeys)
	}
	var wire pbdevice.RotateDeviceKeysReq
	mustUnmarshal(t, call.body, &wire)
	requireOperation(t, call, wire.OperationID)
	requireEd25519Fields(t, wire.SignatureAlgorithm, wire.SignatureInputVersion)
	if wire.DeviceID != testDeviceID || wire.OldKeyVersion != 1 || wire.NewKeyVersion != 2 {
		t.Fatalf("unexpected request: %+v", &wire)
	}
	input, err := devicesig.RotateSigningInput(
		devicesig.Header{
			TenantID:    testTenant,
			UserID:      testUser,
			OperationID: wire.OperationID,
			IssuedAt:    wire.IssuedAt,
			ExpiresAt:   wire.ExpiresAt,
		},
		wire.DeviceID, wire.OldKeyVersion, wire.NewKeyVersion,
		wire.NewSigningPublicKey, wire.NewIdentityPublicKey, wire.NewMLSSignaturePublicKey,
	)
	if err != nil {
		t.Fatalf("rotate signing input: %v", err)
	}
	if err := testVerify(signer.pub, input, wire.RotationSignature); err != nil {
		t.Fatalf("the server would reject the rotation signature: %v", err)
	}
}

func TestRotateDeviceKeysRefusesAnIncompleteRequest(t *testing.T) {
	signer := newSigner(t)
	cases := []struct {
		name   string
		mutate func(*RotateKeysRequest)
	}{
		{"short new signing key", func(r *RotateKeysRequest) { r.NewSigningPublicKey = repeat(0x21, 31) }},
		{"no new identity key", func(r *RotateKeysRequest) { r.NewIdentityPublicKey = nil }},
		{"same key version", func(r *RotateKeysRequest) { r.NewKeyVersion = 1 }},
		{"older key version", func(r *RotateKeysRequest) { r.NewKeyVersion = 0 }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := rotateRequest()
			tc.mutate(&req)
			c, tr := newClient(t, signer, nil)
			if _, err := c.RotateDeviceKeys(ctxWithOp(testOpID), req); !errors.Is(err, ErrInvalidRequest) {
				t.Fatalf("err = %v, want %v", err, ErrInvalidRequest)
			}
			if len(tr.calls) != 0 {
				t.Fatalf("the client signed and sent %d requests", len(tr.calls))
			}
		})
	}
}

func TestRotateDeviceKeysRefusesAResponseItMustNotTrust(t *testing.T) {
	signer := newSigner(t)
	req := rotateRequest()
	cases := []struct {
		name   string
		mutate func(*pbdevice.RotateDeviceKeysResp)
		want   error
	}{
		{"no device", func(r *pbdevice.RotateDeviceKeysResp) { r.Device = nil }, ErrEmptyResponse},
		{"another device", func(r *pbdevice.RotateDeviceKeysResp) { r.Device.DeviceID = otherDeviceID }, ErrDeviceMismatch},
		{"another key version", func(r *pbdevice.RotateDeviceKeysResp) { r.Device.SigningKeyVersion = 3 }, ErrKeyVersionMismatch},
		{"substituted signing key", func(r *pbdevice.RotateDeviceKeysResp) { r.Device.SigningPublicKey = repeat(0x09, 32) }, ErrDeviceMismatch},
		{"substituted identity key", func(r *pbdevice.RotateDeviceKeysResp) { r.Device.IdentityPublicKey = repeat(0x09, 32) }, ErrDeviceMismatch},
		{"terminal trust state", func(r *pbdevice.RotateDeviceKeysResp) {
			r.Device.TrustState = pbdevice.DeviceTrustState_DEVICE_TRUST_STATE_REVOKED
		}, ErrTerminalTrustState},
		{"no directory version", func(r *pbdevice.RotateDeviceKeysResp) { r.DirectoryVersion = 0 }, ErrInconsistentResponse},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c, _ := newClient(t, signer, func(api string, body []byte) any {
				resp := &pbdevice.RotateDeviceKeysResp{Device: rotatedDevice(req), DirectoryVersion: 9}
				tc.mutate(resp)
				return resp
			})
			if _, err := c.RotateDeviceKeys(ctxWithOp(testOpID), req); !errors.Is(err, tc.want) {
				t.Fatalf("err = %v, want %v", err, tc.want)
			}
		})
	}
}

// TestThePackageImportsNoLoggerAndNoCryptoImplementation keeps two properties of
// this package in place: it never logs, and it never brings an Ed25519
// implementation of its own next to the crypto core.
func TestThePackageImportsNoLoggerAndNoCryptoImplementation(t *testing.T) {
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatalf("read dir: %v", err)
	}
	forbidden := map[string]bool{
		"github.com/openimsdk/tools/log": true,
		"crypto/ed25519":                 true,
		"log":                            true,
	}
	checked := 0
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		checked++
		file, err := parser.ParseFile(token.NewFileSet(), filepath.Join(".", name), nil, parser.ImportsOnly)
		if err != nil {
			t.Fatalf("parse %s: %v", name, err)
		}
		for _, spec := range file.Imports {
			path := strings.Trim(spec.Path.Value, "\"")
			if forbidden[path] {
				t.Fatalf("%s imports %q, which this package must not import", name, path)
			}
		}
	}
	if checked == 0 {
		t.Fatal("no source file was checked")
	}
}
