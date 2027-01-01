// Copyright © 2023 OpenIM SDK. All rights reserved.
// Licensed under the GNU Affero General Public License, version 3.

package deviceapi

import (
	"context"
	"fmt"

	"github.com/openimsdk/openim-sdk-core/v3/pkg/devicesig"
	"github.com/openimsdk/openim-sdk-core/v3/pkg/identity"
	pbdevice "github.com/openimsdk/protocol/device"
)

// RegisterRequest is what a caller must supply to register this device.
type RegisterRequest struct {
	// Platform is the platform of this device. An unspecified platform is
	// refused: the server cannot map it to an offline push target, so a later
	// revocation could not make that target unreachable.
	Platform pbdevice.DevicePlatform
	// DeviceName is shown to the user in the device centre.
	DeviceName string
	// IdentityPublicKey is the long-term identity public key of the protocol
	// this device speaks. Its private half never leaves the device.
	IdentityPublicKey []byte
	// MLSSignaturePublicKey is the MLS signature public key bound to this
	// device by the signing key. It may be empty until MLS is wired.
	MLSSignaturePublicKey []byte
}

// Register registers this device.
//
// The first device of an account becomes trusted through the atomic first
// registration of the server; every later device is created pending and needs
// Authorize from a device that may authorize.
//
// When the account device limit is reached the server creates nothing and
// returns the policy: this method then returns the response together with
// ErrDeviceLimitReached, so a caller cannot mistake it for a registration. The
// server never evicts a trusted device to make room.
func (c *Client) Register(ctx context.Context, req RegisterRequest) (*pbdevice.RegisterDeviceResp, error) {
	if req.Platform == pbdevice.DevicePlatform_DEVICE_PLATFORM_UNSPECIFIED {
		return nil, fmt.Errorf("%w: the device platform is required", ErrInvalidRequest)
	}
	if len(req.IdentityPublicKey) == 0 {
		return nil, fmt.Errorf("%w: the identity public key is required", ErrInvalidRequest)
	}
	opID, err := operationID(ctx)
	if err != nil {
		return nil, err
	}
	issuedAt, expiresAt := c.window()
	input, err := devicesig.RegisterSigningInput(
		c.header(opID, issuedAt, expiresAt),
		c.DeviceID(), c.signingPublicKey(), req.IdentityPublicKey, req.MLSSignaturePublicKey,
		c.KeyVersion(), int64(req.Platform),
	)
	if err != nil {
		return nil, fmt.Errorf("deviceapi: register signing input: %w", err)
	}
	proof, err := c.sign(input)
	if err != nil {
		return nil, err
	}

	body := &pbdevice.RegisterDeviceReq{
		DeviceID:              c.DeviceID(),
		Platform:              req.Platform,
		IdentityPublicKey:     req.IdentityPublicKey,
		DeviceName:            req.DeviceName,
		Proof:                 proof,
		OperationID:           opID,
		SigningPublicKey:      c.signingPublicKey(),
		SignatureAlgorithm:    pbdevice.SignatureAlgorithm_SIGNATURE_ALGORITHM_ED25519,
		MlsSignaturePublicKey: req.MLSSignaturePublicKey,
		KeyVersion:            c.KeyVersion(),
		SignatureInputVersion: devicesig.SignatureInputVersion,
		IssuedAt:              issuedAt,
		ExpiresAt:             expiresAt,
	}
	resp := &pbdevice.RegisterDeviceResp{}
	if err := c.post(ctx, RouteRegisterDevice, body, resp); err != nil {
		return nil, err
	}
	if resp.DeviceLimitReached {
		return resp, ErrDeviceLimitReached
	}
	if resp.Device == nil {
		return nil, ErrEmptyResponse
	}
	if resp.Device.DeviceID != c.DeviceID() {
		return nil, fmt.Errorf("%w: %q", ErrDeviceMismatch, resp.Device.DeviceID)
	}
	if resp.Device.SigningKeyVersion != c.KeyVersion() {
		return nil, fmt.Errorf("%w: %d", ErrKeyVersionMismatch, resp.Device.SigningKeyVersion)
	}
	if !sameBytes(resp.Device.SigningPublicKey, c.signingPublicKey()) {
		return nil, fmt.Errorf("%w: the stored signing key is not the one this device holds", ErrDeviceMismatch)
	}
	if !sameBytes(resp.Device.IdentityPublicKey, req.IdentityPublicKey) {
		return nil, fmt.Errorf("%w: the stored identity key is not the one this device published", ErrDeviceMismatch)
	}
	if isTerminal(resp.Device.TrustState) {
		return nil, fmt.Errorf("%w: %s", ErrTerminalTrustState, resp.Device.TrustState)
	}
	return resp, nil
}

// Authorize approves a pending device of this account.
//
// The challenge is delivered out of band, so it is untrusted input: every field
// it carries is bound by the signature this method produces, and the server
// verifies that signature against its own stored challenge. A challenge of
// another account, of another tenant, an expired one, an incomplete one or one
// that names this very device is refused before anything is signed.
//
// A refusal by the server is information, not a transport failure: the result
// is returned with a nil error and the caller must read Approved and Outcome.
// An empty result, or one without an outcome, is an error, because it must
// never be read as an approval.
func (c *Client) Authorize(ctx context.Context, challenge *pbdevice.DeviceAuthChallenge) (*pbdevice.DeviceAuthorizationResp, error) {
	if err := c.checkChallenge(challenge); err != nil {
		return nil, err
	}
	opID, err := operationID(ctx)
	if err != nil {
		return nil, err
	}
	issuedAt, expiresAt := c.window()
	input, err := devicesig.AuthorizeSigningInput(
		c.header(opID, issuedAt, expiresAt),
		c.DeviceID(), challenge.RequestingDeviceID,
		challenge.RequestingSigningPublicKey, challenge.RequestingPublicKey,
		challenge.RequestingMLSSignaturePublicKey, challenge.KeyVersion,
		challenge.ChallengeID, challenge.Nonce, challenge.SessionID, challenge.DirectoryVersion,
	)
	if err != nil {
		return nil, fmt.Errorf("deviceapi: authorize signing input: %w", err)
	}
	signature, err := c.sign(input)
	if err != nil {
		return nil, err
	}

	body := &pbdevice.AuthorizeDeviceReq{
		Authorization: &pbdevice.DeviceAuthorizationReq{
			ChallengeID:            challenge.ChallengeID,
			AuthorizingDeviceID:    c.DeviceID(),
			AuthorizationSignature: signature,
			AuthorizedAt:           issuedAt,
			Method:                 pbdevice.DeviceAuthorizationMethod_DEVICE_AUTHORIZATION_METHOD_TRUSTED_DEVICE,
			SignatureAlgorithm:     pbdevice.SignatureAlgorithm_SIGNATURE_ALGORITHM_ED25519,
			SignatureInputVersion:  devicesig.SignatureInputVersion,
			ExpiresAt:              expiresAt,
		},
		OperationID: opID,
	}
	resp := &pbdevice.AuthorizeDeviceResp{}
	if err := c.post(ctx, RouteAuthorizeDevice, body, resp); err != nil {
		return nil, err
	}
	result := resp.Result
	if result == nil {
		return nil, ErrEmptyResponse
	}
	if result.Outcome == pbdevice.DeviceAuthorizationOutcome_DEVICE_AUTHORIZATION_OUTCOME_UNSPECIFIED {
		return nil, ErrEmptyResponse
	}
	if !result.Approved {
		return result, nil
	}
	if result.Device == nil {
		return nil, ErrEmptyResponse
	}
	if result.Device.DeviceID != challenge.RequestingDeviceID {
		return nil, fmt.Errorf("%w: %q", ErrDeviceMismatch, result.Device.DeviceID)
	}
	return result, nil
}

func (c *Client) checkChallenge(challenge *pbdevice.DeviceAuthChallenge) error {
	if challenge == nil {
		return fmt.Errorf("%w: the challenge is required", ErrInvalidRequest)
	}
	if challenge.UserID != c.userID {
		return fmt.Errorf("%w: %q", ErrChallengeAccount, challenge.UserID)
	}
	if challenge.TenantID != c.tenantID {
		return fmt.Errorf("%w: %q", ErrTenantMismatch, challenge.TenantID)
	}
	if challenge.ChallengeID == "" || challenge.SessionID == "" || len(challenge.Nonce) == 0 ||
		challenge.RequestingDeviceID == "" {
		return fmt.Errorf("%w: the challenge is incomplete", ErrInvalidRequest)
	}
	if challenge.RequestingDeviceID == c.DeviceID() {
		return ErrChallengeSelf
	}
	if challenge.SignatureInputVersion != devicesig.SignatureInputVersion {
		return fmt.Errorf("%w: %q", ErrUnknownSignatureInput, challenge.SignatureInputVersion)
	}
	if challenge.SignatureAlgorithm != pbdevice.SignatureAlgorithm_SIGNATURE_ALGORITHM_ED25519 {
		return ErrUnsupportedAlgorithm
	}
	if len(challenge.RequestingSigningPublicKey) != signingPublicKeySize {
		return fmt.Errorf("%w: the requesting signing key is not an Ed25519 public key", ErrInvalidRequest)
	}
	if len(challenge.RequestingPublicKey) == 0 {
		return fmt.Errorf("%w: the requesting identity key is missing", ErrInvalidRequest)
	}
	if challenge.KeyVersion <= 0 {
		return fmt.Errorf("%w: the requesting key version must be positive", ErrInvalidRequest)
	}
	if challenge.DirectoryVersion < 0 {
		return fmt.Errorf("%w: the directory version must not be negative", ErrInvalidRequest)
	}
	if challenge.IssuedAt <= 0 {
		return fmt.Errorf("%w: the challenge carries no issue time", ErrInvalidRequest)
	}
	if challenge.ExpiresAt <= c.nowMs() {
		return ErrChallengeExpired
	}
	return nil
}

// RevokeRequest describes one revocation.
type RevokeRequest struct {
	// TargetDeviceID names the device to revoke. It is required even when
	// RevokeAllOtherDevices is set, because the signature binds it.
	TargetDeviceID string
	Reason         string
	// RevokesTrust must be false for an ordinary sign-out of a device. A trust
	// revocation is terminal and triggers the key and push linkages.
	RevokesTrust bool
	// RevokeAllOtherDevices revokes every device of the account except the one
	// that signs.
	RevokeAllOtherDevices bool
	// ExpectedDirectoryVersion must be the version the caller currently holds.
	// The server refuses a mismatch instead of applying a revocation against a
	// directory state the caller does not know, so a caller must refresh with
	// ListDevices first.
	ExpectedDirectoryVersion int64
}

// Revoke revokes one device, or every other device of the account.
//
// The response must carry a directory version newer than the one the caller
// expected; anything else is refused as a rollback.
func (c *Client) Revoke(ctx context.Context, req RevokeRequest) (*pbdevice.DeviceRevocationNotice, error) {
	if req.TargetDeviceID == "" {
		return nil, fmt.Errorf("%w: the target device is required", ErrInvalidRequest)
	}
	if _, err := identity.ParseDeviceID(req.TargetDeviceID); err != nil {
		return nil, fmt.Errorf("%w: the target device identifier is not canonical: %v", ErrInvalidRequest, err)
	}
	if req.ExpectedDirectoryVersion < 0 {
		return nil, fmt.Errorf("%w: the expected directory version must not be negative", ErrInvalidRequest)
	}
	opID, err := operationID(ctx)
	if err != nil {
		return nil, err
	}
	issuedAt, expiresAt := c.window()
	input, err := devicesig.RevokeSigningInput(
		c.header(opID, issuedAt, expiresAt),
		c.DeviceID(), req.TargetDeviceID, req.ExpectedDirectoryVersion,
		req.RevokesTrust, req.RevokeAllOtherDevices, req.Reason,
	)
	if err != nil {
		return nil, fmt.Errorf("deviceapi: revoke signing input: %w", err)
	}
	signature, err := c.sign(input)
	if err != nil {
		return nil, err
	}

	body := &pbdevice.RevokeDeviceReq{
		DeviceID:                 req.TargetDeviceID,
		Reason:                   req.Reason,
		RevokeAllOtherDevices:    req.RevokeAllOtherDevices,
		OperationID:              opID,
		RevocationSignature:      signature,
		SignatureAlgorithm:       pbdevice.SignatureAlgorithm_SIGNATURE_ALGORITHM_ED25519,
		SignatureInputVersion:    devicesig.SignatureInputVersion,
		ExpectedDirectoryVersion: req.ExpectedDirectoryVersion,
		RevokesTrust:             req.RevokesTrust,
		IssuedAt:                 issuedAt,
		ExpiresAt:                expiresAt,
		AuthorizingDeviceID:      c.DeviceID(),
	}
	resp := &pbdevice.RevokeDeviceResp{}
	if err := c.post(ctx, RouteRevokeDevice, body, resp); err != nil {
		return nil, err
	}
	notice := resp.Notice
	if notice == nil {
		return nil, ErrEmptyResponse
	}
	if notice.RevokedByDeviceID != c.DeviceID() {
		return nil, fmt.Errorf("%w: the notice names %q as the revoking device", ErrDeviceMismatch, notice.RevokedByDeviceID)
	}
	if notice.DirectoryVersion <= req.ExpectedDirectoryVersion {
		return nil, fmt.Errorf("%w: %d after %d", ErrDirectoryRollback, notice.DirectoryVersion, req.ExpectedDirectoryVersion)
	}
	return notice, nil
}

// DirectoryEntryRequest is the public material this device publishes.
type DirectoryEntryRequest struct {
	// IdentityPublicKey must be the identity key the server already holds for
	// this device; the server compares it with stored state.
	IdentityPublicKey     []byte
	SignedPreKey          []byte
	SignedPreKeyID        int64
	MLSSignaturePublicKey []byte
	// ExpiresAt is the expiry of the material in Unix milliseconds. Zero means
	// the validity window of the request signature.
	ExpiresAt int64
}

// PublishDirectoryEntry publishes the public key directory entry of this
// device.
func (c *Client) PublishDirectoryEntry(ctx context.Context, req DirectoryEntryRequest) (*pbdevice.PublishDirectoryEntryResp, error) {
	if len(req.IdentityPublicKey) == 0 {
		return nil, fmt.Errorf("%w: the identity public key is required", ErrInvalidRequest)
	}
	if req.SignedPreKeyID < 0 {
		return nil, fmt.Errorf("%w: the signed pre-key identifier must not be negative", ErrInvalidRequest)
	}
	opID, err := operationID(ctx)
	if err != nil {
		return nil, err
	}
	issuedAt, expiresAt := c.window()
	if req.ExpiresAt != 0 {
		if req.ExpiresAt <= issuedAt {
			return nil, fmt.Errorf("%w: the material expiry must be in the future", ErrInvalidRequest)
		}
		expiresAt = req.ExpiresAt
	}
	input, err := devicesig.DirectoryEntrySigningInput(
		c.header(opID, issuedAt, expiresAt),
		c.DeviceID(), c.signingPublicKey(), req.IdentityPublicKey,
		req.SignedPreKey, req.SignedPreKeyID, req.MLSSignaturePublicKey, c.KeyVersion(),
	)
	if err != nil {
		return nil, fmt.Errorf("deviceapi: directory entry signing input: %w", err)
	}
	signature, err := c.sign(input)
	if err != nil {
		return nil, err
	}

	body := &pbdevice.PublishDirectoryEntryReq{
		Entry: &pbdevice.PublicKeyDirectoryEntry{
			DeviceID:              c.DeviceID(),
			UserID:                c.userID,
			IdentityPublicKey:     req.IdentityPublicKey,
			SignedPreKey:          req.SignedPreKey,
			SignedPreKeyID:        req.SignedPreKeyID,
			Signature:             signature,
			ExpiresAt:             expiresAt,
			SigningPublicKey:      c.signingPublicKey(),
			SignatureAlgorithm:    pbdevice.SignatureAlgorithm_SIGNATURE_ALGORITHM_ED25519,
			MlsSignaturePublicKey: req.MLSSignaturePublicKey,
			KeyVersion:            c.KeyVersion(),
			SignatureInputVersion: devicesig.SignatureInputVersion,
			TenantID:              c.tenantID,
			IssuedAt:              issuedAt,
		},
		OperationID: opID,
	}
	resp := &pbdevice.PublishDirectoryEntryResp{}
	if err := c.post(ctx, RoutePublishDirectoryEntry, body, resp); err != nil {
		return nil, err
	}
	if resp.DirectoryVersion <= 0 || resp.Sequence <= 0 {
		return nil, ErrEmptyResponse
	}
	return resp, nil
}

// KeyPackageUpload is one piece of public key material this device offers.
type KeyPackageUpload struct {
	// KeyPackageID is chosen by this device and must be unique for it.
	KeyPackageID string
	// Protocol and CipherSuite name the material. An unknown suite is refused
	// by the server and is never downgraded.
	Protocol    string
	CipherSuite string
	// OneTime marks material that may be consumed exactly once.
	OneTime bool
	// Material is opaque to the server and to this package.
	Material []byte
	// ExpiresAt is the expiry in Unix milliseconds. It must be in the future
	// and within the maximum lifetime the deployment configures.
	ExpiresAt int64
}

// UploadKeyPackages uploads public key material for this device.
//
// Every package is signed separately. When the server accepted none of them
// the response is returned together with ErrNoKeyPackageAccepted, so a caller
// cannot assume the inventory was replenished.
func (c *Client) UploadKeyPackages(ctx context.Context, packages []KeyPackageUpload) (*pbdevice.UploadKeyPackagesResp, error) {
	if len(packages) == 0 {
		return nil, fmt.Errorf("%w: at least one key package is required", ErrInvalidRequest)
	}
	opID, err := operationID(ctx)
	if err != nil {
		return nil, err
	}
	issuedAt := c.nowMs()
	seen := make(map[string]bool, len(packages))
	body := &pbdevice.UploadKeyPackagesReq{
		DeviceID:    c.DeviceID(),
		OperationID: opID,
	}
	for i, pkg := range packages {
		if pkg.KeyPackageID == "" {
			return nil, fmt.Errorf("%w: package %d carries no identifier", ErrInvalidRequest, i)
		}
		if seen[pkg.KeyPackageID] {
			return nil, fmt.Errorf("%w: package %d repeats the identifier %q", ErrInvalidRequest, i, pkg.KeyPackageID)
		}
		seen[pkg.KeyPackageID] = true
		if pkg.Protocol == "" || pkg.CipherSuite == "" {
			return nil, fmt.Errorf("%w: package %d names no protocol or no cipher suite", ErrInvalidRequest, i)
		}
		if len(pkg.Material) == 0 {
			return nil, fmt.Errorf("%w: package %d carries no material", ErrInvalidRequest, i)
		}
		if pkg.ExpiresAt <= issuedAt {
			return nil, fmt.Errorf("%w: package %d is already expired", ErrInvalidRequest, i)
		}
		input, err := devicesig.KeyPackageSigningInput(
			c.header(opID, issuedAt, pkg.ExpiresAt),
			c.DeviceID(), pkg.KeyPackageID, pkg.Protocol, pkg.CipherSuite,
			pkg.OneTime, pkg.Material, c.KeyVersion(),
		)
		if err != nil {
			return nil, fmt.Errorf("deviceapi: key package signing input: %w", err)
		}
		signature, err := c.sign(input)
		if err != nil {
			return nil, err
		}
		body.KeyPackages = append(body.KeyPackages, &pbdevice.KeyPackage{
			DeviceID:              c.DeviceID(),
			KeyPackage:            pkg.Material,
			ExpiresAt:             pkg.ExpiresAt,
			KeyPackageID:          pkg.KeyPackageID,
			Signature:             signature,
			SignatureAlgorithm:    pbdevice.SignatureAlgorithm_SIGNATURE_ALGORITHM_ED25519,
			SignatureInputVersion: devicesig.SignatureInputVersion,
			KeyVersion:            c.KeyVersion(),
			Protocol:              pkg.Protocol,
			CipherSuite:           pkg.CipherSuite,
			OneTime:               pkg.OneTime,
			IssuedAt:              issuedAt,
			TenantID:              c.tenantID,
		})
	}

	resp := &pbdevice.UploadKeyPackagesResp{}
	if err := c.post(ctx, RouteUploadKeyPackages, body, resp); err != nil {
		return nil, err
	}
	if int(resp.Accepted)+int(resp.Rejected) != len(packages) {
		return nil, fmt.Errorf("%w: %d accepted and %d rejected for %d packages",
			ErrInconsistentResponse, resp.Accepted, resp.Rejected, len(packages))
	}
	if resp.Accepted == 0 {
		return resp, ErrNoKeyPackageAccepted
	}
	return resp, nil
}

// KeyPackageFetch names the material of another device this device wants.
type KeyPackageFetch struct {
	TargetUserID   string
	TargetDeviceID string
	Protocol       string
	CipherSuite    string
	OneTime        bool
}

// fetchKeyPackage consumes one key package of another device and returns it
// unverified. It is unexported on purpose: material that has not been
// verified must never reach a caller, so FetchVerifiedKeyPackage is the
// only way out.
//
// The requester signs as well, so a device that is not authorized never
// receives key material. An exhausted inventory is a recoverable state: the
// response is returned together with ErrKeyPackagesExhausted, and the caller
// must wait for the peer device to replenish. It must never fall back to
// plaintext.
func (c *Client) fetchKeyPackage(ctx context.Context, req KeyPackageFetch) (*pbdevice.FetchKeyPackageResp, error) {
	if req.TargetUserID == "" || req.TargetDeviceID == "" {
		return nil, fmt.Errorf("%w: the target account and device are required", ErrInvalidRequest)
	}
	if req.Protocol == "" || req.CipherSuite == "" {
		return nil, fmt.Errorf("%w: the protocol and the cipher suite are required", ErrInvalidRequest)
	}
	opID, err := operationID(ctx)
	if err != nil {
		return nil, err
	}
	issuedAt, expiresAt := c.window()
	input, err := devicesig.KeyPackageFetchSigningInput(
		c.header(opID, issuedAt, expiresAt),
		c.DeviceID(), req.TargetUserID, req.TargetDeviceID,
		req.Protocol, req.CipherSuite, req.OneTime, c.KeyVersion(),
	)
	if err != nil {
		return nil, fmt.Errorf("deviceapi: key package fetch signing input: %w", err)
	}
	signature, err := c.sign(input)
	if err != nil {
		return nil, err
	}

	body := &pbdevice.FetchKeyPackageReq{
		UserID:                req.TargetUserID,
		DeviceID:              req.TargetDeviceID,
		OperationID:           opID,
		Protocol:              req.Protocol,
		CipherSuite:           req.CipherSuite,
		OneTime:               req.OneTime,
		RequesterDeviceID:     c.DeviceID(),
		RequesterKeyVersion:   c.KeyVersion(),
		Signature:             signature,
		SignatureAlgorithm:    pbdevice.SignatureAlgorithm_SIGNATURE_ALGORITHM_ED25519,
		SignatureInputVersion: devicesig.SignatureInputVersion,
		IssuedAt:              issuedAt,
		ExpiresAt:             expiresAt,
	}
	resp := &pbdevice.FetchKeyPackageResp{}
	if err := c.post(ctx, RouteFetchKeyPackage, body, resp); err != nil {
		return nil, err
	}
	if resp.Exhausted {
		if resp.KeyPackage != nil {
			return nil, ErrInconsistentResponse
		}
		return resp, ErrKeyPackagesExhausted
	}
	if resp.KeyPackage == nil {
		return nil, ErrEmptyResponse
	}
	if resp.KeyPackage.DeviceID != req.TargetDeviceID {
		return nil, fmt.Errorf("%w: the package belongs to %q", ErrDeviceMismatch, resp.KeyPackage.DeviceID)
	}
	return resp, nil
}

// FetchVerifiedKeyPackage consumes one key package of another device and
// verifies it before returning it.
//
// The signing key must come from a directory entry the caller already
// verified through VerifiedDirectoryEntries; this method does not look one
// up. A package whose signature does not verify, whose signed header cannot
// be rebuilt or that belongs to another device is refused, so a caller can
// never treat unverified material as usable.
//
// An exhausted inventory is reported as ErrKeyPackagesExhausted together
// with the response, exactly as in the unverified path.
func (c *Client) FetchVerifiedKeyPackage(ctx context.Context, req KeyPackageFetch, targetSigningPublicKey []byte) (*pbdevice.FetchKeyPackageResp, error) {
	if len(targetSigningPublicKey) != signingPublicKeySize {
		return nil, fmt.Errorf("%w: the target signing key is not an Ed25519 public key", ErrInvalidRequest)
	}
	resp, err := c.fetchKeyPackage(ctx, req)
	if err != nil {
		return resp, err
	}
	if err := c.VerifyKeyPackage(resp.KeyPackage, req.TargetUserID, targetSigningPublicKey); err != nil {
		return nil, err
	}
	return resp, nil
}

// GetDevice returns one device of this account together with its latest trust
// record.
func (c *Client) GetDevice(ctx context.Context, deviceID string) (*pbdevice.GetDeviceResp, error) {
	if deviceID == "" {
		return nil, fmt.Errorf("%w: the device is required", ErrInvalidRequest)
	}
	resp := &pbdevice.GetDeviceResp{}
	body := &pbdevice.GetDeviceReq{UserID: c.userID, DeviceID: deviceID}
	if err := c.post(ctx, RouteGetDevice, body, resp); err != nil {
		return nil, err
	}
	if resp.Device == nil {
		return nil, ErrEmptyResponse
	}
	if resp.Device.DeviceID != deviceID {
		return nil, fmt.Errorf("%w: %q", ErrDeviceMismatch, resp.Device.DeviceID)
	}
	return resp, nil
}

// ListDevices returns the devices and the trust history of this account,
// together with the signed directory checkpoint.
func (c *Client) ListDevices(ctx context.Context) (*pbdevice.ListDevicesResp, error) {
	resp := &pbdevice.ListDevicesResp{}
	body := &pbdevice.ListDevicesReq{UserID: c.userID}
	if err := c.post(ctx, RouteListDevices, body, resp); err != nil {
		return nil, err
	}
	if resp.DirectoryVersion < 0 {
		return nil, ErrInconsistentResponse
	}
	return resp, nil
}

// RenameDevice renames a device of this account. It never changes trust.
func (c *Client) RenameDevice(ctx context.Context, deviceID, deviceName string) (*pbdevice.DeviceIdentity, error) {
	if deviceID == "" || deviceName == "" {
		return nil, fmt.Errorf("%w: the device and the new name are required", ErrInvalidRequest)
	}
	opID, err := operationID(ctx)
	if err != nil {
		return nil, err
	}
	resp := &pbdevice.RenameDeviceResp{}
	body := &pbdevice.RenameDeviceReq{DeviceID: deviceID, DeviceName: deviceName, OperationID: opID}
	if err := c.post(ctx, RouteRenameDevice, body, resp); err != nil {
		return nil, err
	}
	if resp.Device == nil {
		return nil, ErrEmptyResponse
	}
	if resp.Device.DeviceID != deviceID {
		return nil, fmt.Errorf("%w: %q", ErrDeviceMismatch, resp.Device.DeviceID)
	}
	return resp.Device, nil
}

// ListDeviceLoginRecords returns the sign-in history of one device. A limit of
// zero or less lets the server apply its default.
func (c *Client) ListDeviceLoginRecords(ctx context.Context, deviceID string, since int64, limit int32) (*pbdevice.ListDeviceLoginRecordsResp, error) {
	if deviceID == "" {
		return nil, fmt.Errorf("%w: the device is required", ErrInvalidRequest)
	}
	if since < 0 {
		return nil, fmt.Errorf("%w: the since timestamp must not be negative", ErrInvalidRequest)
	}
	resp := &pbdevice.ListDeviceLoginRecordsResp{}
	body := &pbdevice.ListDeviceLoginRecordsReq{DeviceID: deviceID, Since: since, Limit: limit}
	if err := c.post(ctx, RouteListDeviceLoginRecords, body, resp); err != nil {
		return nil, err
	}
	return resp, nil
}

// GetDevicePolicy returns the device policy of this account and the number of
// devices it currently holds.
func (c *Client) GetDevicePolicy(ctx context.Context) (*pbdevice.GetDevicePolicyResp, error) {
	resp := &pbdevice.GetDevicePolicyResp{}
	body := &pbdevice.GetDevicePolicyReq{UserID: c.userID}
	if err := c.post(ctx, RouteGetDevicePolicy, body, resp); err != nil {
		return nil, err
	}
	if resp.Policy == nil {
		return nil, ErrEmptyResponse
	}
	return resp, nil
}

// directoryEntries returns the public key directory of an account without
// verifying it. It is unexported on purpose: VerifiedDirectoryEntries is the
// only way a caller can obtain directory material.
//
// Every entry is still checked for the tenant and the signature input
// version it claims, because an unknown version must be rejected rather
// than interpreted.
func (c *Client) directoryEntries(ctx context.Context, targetUserID string, sinceSequence int64, limit int32) (*pbdevice.GetDirectoryEntriesResp, error) {
	if targetUserID == "" {
		return nil, fmt.Errorf("%w: the account is required", ErrInvalidRequest)
	}
	if sinceSequence < 0 {
		return nil, fmt.Errorf("%w: the since sequence must not be negative", ErrInvalidRequest)
	}
	resp := &pbdevice.GetDirectoryEntriesResp{}
	body := &pbdevice.GetDirectoryEntriesReq{UserID: targetUserID, SinceSequence: sinceSequence, Limit: limit}
	if err := c.post(ctx, RouteGetDirectoryEntries, body, resp); err != nil {
		return nil, err
	}
	for _, entry := range resp.Entries {
		if entry == nil {
			return nil, ErrInconsistentResponse
		}
		if entry.TenantID != c.tenantID {
			return nil, fmt.Errorf("%w: %q", ErrTenantMismatch, entry.TenantID)
		}
		if entry.SignatureInputVersion != devicesig.SignatureInputVersion {
			return nil, fmt.Errorf("%w: %q", ErrUnknownSignatureInput, entry.SignatureInputVersion)
		}
		if entry.SignatureAlgorithm != pbdevice.SignatureAlgorithm_SIGNATURE_ALGORITHM_ED25519 {
			return nil, ErrUnsupportedAlgorithm
		}
		if len(entry.Signature) != signatureSize || len(entry.SigningPublicKey) != signingPublicKeySize {
			return nil, fmt.Errorf("%w: the entry carries no usable signature or signing key", ErrInvalidRequest)
		}
	}
	return resp, nil
}

// VerifiedDirectoryEntries returns the public key directory of an account
// after verifying every entry.
//
// An entry whose signed header cannot be rebuilt (a record written before the
// server carried the context back, or a server that does not return it) and
// an entry whose signature does not verify are both refused, and the whole
// response is refused with them: a caller must never treat a partially
// verified directory as trusted.
func (c *Client) VerifiedDirectoryEntries(ctx context.Context, targetUserID string, sinceSequence int64, limit int32) (*pbdevice.GetDirectoryEntriesResp, error) {
	resp, err := c.directoryEntries(ctx, targetUserID, sinceSequence, limit)
	if err != nil {
		return nil, err
	}
	for _, entry := range resp.Entries {
		if err := c.VerifyDirectoryEntry(entry); err != nil {
			return nil, fmt.Errorf("deviceapi: directory entry of device %q: %w", entry.GetDeviceID(), err)
		}
	}
	return resp, nil
}

// VerifyDirectoryEntry verifies the signature of a directory entry.
//
// The signed header is rebuilt from the entry itself: the server returns the
// operation of the publication and the issue time it verified. Material that
// does not carry them (a record written before the server carried the context
// back) yields ErrSignatureNotVerifiable and must not be trusted; such
// material has to be republished by a device that may act.
//
// The header account is taken from the entry, because the signature binds the
// publishing account: an entry presented under another account fails to verify.
func (c *Client) VerifyDirectoryEntry(entry *pbdevice.PublicKeyDirectoryEntry) error {
	if entry == nil {
		return fmt.Errorf("%w: the entry is required", ErrInvalidRequest)
	}
	if entry.TenantID != c.tenantID {
		return fmt.Errorf("%w: %q", ErrTenantMismatch, entry.TenantID)
	}
	if entry.SignatureInputVersion != devicesig.SignatureInputVersion {
		return fmt.Errorf("%w: %q", ErrUnknownSignatureInput, entry.SignatureInputVersion)
	}
	if entry.SignatureAlgorithm != pbdevice.SignatureAlgorithm_SIGNATURE_ALGORITHM_ED25519 {
		return ErrUnsupportedAlgorithm
	}
	if len(entry.SigningPublicKey) != signingPublicKeySize || len(entry.Signature) != signatureSize {
		return fmt.Errorf("%w: the entry carries no usable signature or signing key", ErrInvalidRequest)
	}
	if entry.UserID == "" || entry.DeviceID == "" {
		return fmt.Errorf("%w: the entry names no account or no device", ErrInvalidRequest)
	}
	if entry.OperationID == "" || entry.IssuedAt <= 0 {
		return ErrSignatureNotVerifiable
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
		return fmt.Errorf("deviceapi: directory entry signing input: %w", err)
	}
	return c.verify(entry.SigningPublicKey, input, entry.Signature)
}

// VerifyKeyPackage verifies the signature of a key package.
//
// The signed header is rebuilt from the package itself: the server returns the
// operation of the upload it verified. A package that does not carry it
// yields ErrSignatureNotVerifiable and must not be trusted. The signing key
// must come from a directory entry the caller already verified; this method
// does not look one up.
func (c *Client) VerifyKeyPackage(pkg *pbdevice.KeyPackage, uploaderUserID string, signingPublicKey []byte) error {
	if pkg == nil {
		return fmt.Errorf("%w: the package is required", ErrInvalidRequest)
	}
	if pkg.TenantID != c.tenantID {
		return fmt.Errorf("%w: %q", ErrTenantMismatch, pkg.TenantID)
	}
	if pkg.SignatureInputVersion != devicesig.SignatureInputVersion {
		return fmt.Errorf("%w: %q", ErrUnknownSignatureInput, pkg.SignatureInputVersion)
	}
	if pkg.SignatureAlgorithm != pbdevice.SignatureAlgorithm_SIGNATURE_ALGORITHM_ED25519 {
		return ErrUnsupportedAlgorithm
	}
	if len(signingPublicKey) != signingPublicKeySize || len(pkg.Signature) != signatureSize {
		return fmt.Errorf("%w: the package carries no usable signature or signing key", ErrInvalidRequest)
	}
	if uploaderUserID == "" || pkg.DeviceID == "" {
		return fmt.Errorf("%w: the package names no account or no device", ErrInvalidRequest)
	}
	if pkg.OperationID == "" || pkg.IssuedAt <= 0 {
		return ErrSignatureNotVerifiable
	}
	input, err := devicesig.KeyPackageSigningInput(
		devicesig.Header{
			TenantID:    pkg.TenantID,
			UserID:      uploaderUserID,
			OperationID: pkg.OperationID,
			IssuedAt:    pkg.IssuedAt,
			ExpiresAt:   pkg.ExpiresAt,
		},
		pkg.DeviceID, pkg.KeyPackageID, pkg.Protocol, pkg.CipherSuite,
		pkg.OneTime, pkg.KeyPackage, pkg.KeyVersion,
	)
	if err != nil {
		return fmt.Errorf("deviceapi: key package signing input: %w", err)
	}
	return c.verify(signingPublicKey, input, pkg.Signature)
}

// RotateKeysRequest describes one rotation of the key material of this device.
//
// The new material must already exist: the rotation is signed by the current
// signing key and binds the new public material, so a caller that cannot hold
// the new key while the current one still signs cannot rotate at all. This
// method therefore takes the new public material as input and does not create
// it; identity.Manager.PrepareRotation creates it and CommitRotation installs
// it, and package deviceenroll drives both around this call.
type RotateKeysRequest struct {
	// NewSigningPublicKey is the Ed25519 signing key that replaces the current
	// one. Its private half must already be held by the caller.
	NewSigningPublicKey []byte
	// NewIdentityPublicKey is the long-term identity public key of the protocol
	// this device speaks after the rotation.
	NewIdentityPublicKey []byte
	// NewMLSSignaturePublicKey is the MLS signature key bound to this device
	// after the rotation. It may be empty until MLS is wired.
	NewMLSSignaturePublicKey []byte
	// NewKeyVersion must be strictly greater than the current key version.
	NewKeyVersion int64
}

// RotateDeviceKeys replaces the key material of this device.
//
// It never changes trust: the device keeps its identifier and its trust state.
// The request is signed by the current signing key, so a rotation cannot be
// replayed into another device or against an older key version.
//
// A successful rotation makes this client stale: its signer still holds the
// retired key, and every later signed request would be refused by the server.
// The caller must therefore install the new identity before it uses this client
// again, and must never fall back to the retired key.
func (c *Client) RotateDeviceKeys(ctx context.Context, req RotateKeysRequest) (*pbdevice.RotateDeviceKeysResp, error) {
	if len(req.NewSigningPublicKey) != signingPublicKeySize {
		return nil, fmt.Errorf("%w: the new signing key is not an Ed25519 public key", ErrInvalidRequest)
	}
	if len(req.NewIdentityPublicKey) == 0 {
		return nil, fmt.Errorf("%w: the new identity public key is required", ErrInvalidRequest)
	}
	if req.NewKeyVersion <= c.KeyVersion() {
		return nil, fmt.Errorf("%w: the new key version must be greater than %d", ErrInvalidRequest, c.KeyVersion())
	}
	opID, err := operationID(ctx)
	if err != nil {
		return nil, err
	}
	issuedAt, expiresAt := c.window()
	input, err := devicesig.RotateSigningInput(
		c.header(opID, issuedAt, expiresAt),
		c.DeviceID(), c.KeyVersion(), req.NewKeyVersion,
		req.NewSigningPublicKey, req.NewIdentityPublicKey, req.NewMLSSignaturePublicKey,
	)
	if err != nil {
		return nil, fmt.Errorf("deviceapi: rotate signing input: %w", err)
	}
	signature, err := c.sign(input)
	if err != nil {
		return nil, err
	}

	body := &pbdevice.RotateDeviceKeysReq{
		DeviceID:                 c.DeviceID(),
		NewSigningPublicKey:      req.NewSigningPublicKey,
		NewIdentityPublicKey:     req.NewIdentityPublicKey,
		NewMLSSignaturePublicKey: req.NewMLSSignaturePublicKey,
		OldKeyVersion:            c.KeyVersion(),
		NewKeyVersion:            req.NewKeyVersion,
		RotationSignature:        signature,
		SignatureAlgorithm:       pbdevice.SignatureAlgorithm_SIGNATURE_ALGORITHM_ED25519,
		SignatureInputVersion:    devicesig.SignatureInputVersion,
		OperationID:              opID,
		IssuedAt:                 issuedAt,
		ExpiresAt:                expiresAt,
	}
	resp := &pbdevice.RotateDeviceKeysResp{}
	if err := c.post(ctx, RouteRotateDeviceKeys, body, resp); err != nil {
		return nil, err
	}
	if resp.Device == nil {
		return nil, ErrEmptyResponse
	}
	if resp.Device.DeviceID != c.DeviceID() {
		return nil, fmt.Errorf("%w: %q", ErrDeviceMismatch, resp.Device.DeviceID)
	}
	if resp.Device.SigningKeyVersion != req.NewKeyVersion {
		return nil, fmt.Errorf("%w: %d", ErrKeyVersionMismatch, resp.Device.SigningKeyVersion)
	}
	if !sameBytes(resp.Device.SigningPublicKey, req.NewSigningPublicKey) {
		return nil, fmt.Errorf("%w: the stored signing key is not the one this rotation published", ErrDeviceMismatch)
	}
	if !sameBytes(resp.Device.IdentityPublicKey, req.NewIdentityPublicKey) {
		return nil, fmt.Errorf("%w: the stored identity key is not the one this rotation published", ErrDeviceMismatch)
	}
	if isTerminal(resp.Device.TrustState) {
		return nil, fmt.Errorf("%w: %s", ErrTerminalTrustState, resp.Device.TrustState)
	}
	if resp.DirectoryVersion <= 0 {
		return nil, ErrInconsistentResponse
	}
	return resp, nil
}
