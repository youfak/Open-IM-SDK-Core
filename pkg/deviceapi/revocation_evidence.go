// Copyright © 2023 OpenIM SDK. All rights reserved.
// Licensed under the GNU Affero General Public License, version 3.

package deviceapi

import (
	"context"
	"fmt"

	"github.com/openimsdk/openim-sdk-core/v3/pkg/devicesig"
	pbdevice "github.com/openimsdk/protocol/device"
)

// RouteListDeviceRevocations serves the signed revocation evidence of an
// account.
const RouteListDeviceRevocations = "/device/list_device_revocations"

// ListRevocations returns the signed revocation evidence of an account.
//
// It is readable for any account, exactly like the public key directory: a
// peer needs the evidence to decide whether a device of another account may
// still take part in a conversation.
//
// The response is not trusted here. A notice is only a trigger signal: a
// caller must verify it with VerifyRevocationNotice against a signing key it
// obtained from a directory entry it already verified, and it must never
// remove a device because the server said so or because the device left the
// directory.
//
// The cursor rule matters: advance to the highest directory version present in
// the notices, never to directoryVersion alone. The evidence of a version is
// written after the version is reserved, so a reader can briefly observe a
// version whose evidence is not there yet. HighestRevocationVersion returns
// that value.
func (c *Client) ListRevocations(ctx context.Context, targetUserID string, sinceDirectoryVersion int64, limit int32) (*pbdevice.ListDeviceRevocationsResp, error) {
	if targetUserID == "" {
		return nil, fmt.Errorf("%w: the account is required", ErrInvalidRequest)
	}
	if sinceDirectoryVersion < 0 {
		return nil, fmt.Errorf("%w: the since directory version must not be negative", ErrInvalidRequest)
	}
	resp := &pbdevice.ListDeviceRevocationsResp{}
	body := &pbdevice.ListDeviceRevocationsReq{
		UserID:                targetUserID,
		SinceDirectoryVersion: sinceDirectoryVersion,
		Limit:                 limit,
	}
	if err := c.post(ctx, RouteListDeviceRevocations, body, resp); err != nil {
		return nil, err
	}
	if resp.DirectoryVersion < 0 {
		return nil, ErrInconsistentResponse
	}
	if resp.Checkpoint == nil {
		// Without the signed checkpoint a reader cannot tell a rollback from a
		// stale page.
		return nil, ErrInconsistentResponse
	}
	for _, notice := range resp.Notices {
		if notice == nil {
			return nil, ErrInconsistentResponse
		}
		if notice.TenantID != c.tenantID {
			return nil, fmt.Errorf("%w: %q", ErrTenantMismatch, notice.TenantID)
		}
		if notice.SignatureInputVersion != devicesig.SignatureInputVersion {
			return nil, fmt.Errorf("%w: %q", ErrUnknownSignatureInput, notice.SignatureInputVersion)
		}
		if notice.SignatureAlgorithm != pbdevice.SignatureAlgorithm_SIGNATURE_ALGORITHM_ED25519 {
			return nil, ErrUnsupportedAlgorithm
		}
	}
	return resp, nil
}

// VerifyRevocationNotice verifies the signature of a revocation notice.
//
// The signed bytes are rebuilt from the notice alone: it carries the tenant,
// the account, the operation, the validity window, the expected directory
// version and the signed target, so a verifier never has to ask the server for
// the header it is verifying against. Material that does not carry them
// yields ErrSignatureNotVerifiable and must not be trusted.
//
// revokerSigningPublicKey must be the signing key of the device named by
// RevokedByDeviceID, taken from a directory entry the caller already verified,
// and its key version must be the one the notice names.
//
// A notice that passes this check proves what the revoking device signed. It
// does not prove which devices the server actually changed: that is what
// RevocationNoticeCovers is for.
func (c *Client) VerifyRevocationNotice(notice *pbdevice.DeviceRevocationNotice, revokerSigningPublicKey []byte) error {
	if notice == nil {
		return fmt.Errorf("%w: the notice is required", ErrInvalidRequest)
	}
	if notice.TenantID != c.tenantID {
		return fmt.Errorf("%w: %q", ErrTenantMismatch, notice.TenantID)
	}
	if notice.SignatureInputVersion != devicesig.SignatureInputVersion {
		return fmt.Errorf("%w: %q", ErrUnknownSignatureInput, notice.SignatureInputVersion)
	}
	if notice.SignatureAlgorithm != pbdevice.SignatureAlgorithm_SIGNATURE_ALGORITHM_ED25519 {
		return ErrUnsupportedAlgorithm
	}
	if len(revokerSigningPublicKey) != signingPublicKeySize || len(notice.RevocationSignature) != signatureSize {
		return fmt.Errorf("%w: the notice carries no usable signature or signing key", ErrInvalidRequest)
	}
	if notice.UserID == "" || notice.DeviceID == "" || notice.RevokedByDeviceID == "" {
		return fmt.Errorf("%w: the notice names no account, no target or no revoking device", ErrInvalidRequest)
	}
	if notice.OperationID == "" || notice.IssuedAt <= 0 {
		return ErrSignatureNotVerifiable
	}
	// The applicability rule is part of the contract of a notice: a reader that
	// accepted an inconsistent one could be talked into removing a device the
	// revoker never named.
	if notice.RevokeAllOtherDevices {
		if notice.RevokedDeviceID == notice.RevokedByDeviceID {
			return fmt.Errorf("%w: a revoke-all notice must not name the revoking device as revoked", ErrInconsistentResponse)
		}
	} else if notice.RevokedDeviceID != notice.DeviceID {
		return fmt.Errorf("%w: a single-device notice must name the signed target as revoked", ErrInconsistentResponse)
	}

	input, err := devicesig.RevokeSigningInput(
		devicesig.Header{
			TenantID:    notice.TenantID,
			UserID:      notice.UserID,
			OperationID: notice.OperationID,
			IssuedAt:    notice.IssuedAt,
			ExpiresAt:   notice.ExpiresAt,
		},
		notice.RevokedByDeviceID, notice.DeviceID, notice.ExpectedDirectoryVersion,
		notice.RevokesTrust, notice.RevokeAllOtherDevices, notice.Reason,
	)
	if err != nil {
		return fmt.Errorf("deviceapi: revocation signing input: %w", err)
	}
	return c.verify(revokerSigningPublicKey, input, notice.RevocationSignature)
}

// RevocationNoticeCovers reports whether a notice is evidence for a device.
//
// The answer comes from what was signed, never from the server:
//
//   - with RevokeAllOtherDevices unset, the notice is evidence for the signed
//     target only;
//   - with it set, the notice is evidence for every device of the account
//     except the revoking device.
//
// RevokedDeviceID is the record of what the server says it changed. It never
// widens the coverage: a server that names a device the revoker did not sign
// for gains nothing.
func RevocationNoticeCovers(notice *pbdevice.DeviceRevocationNotice, deviceID string) bool {
	if notice == nil || deviceID == "" {
		return false
	}
	if notice.RevokeAllOtherDevices {
		return deviceID != notice.RevokedByDeviceID
	}
	return deviceID == notice.DeviceID
}

// HighestRevocationVersion returns the directory version a caller may advance
// its cursor to: the highest version present in the notices. It returns 0 when
// the page carries none, and the caller must then keep its current cursor.
func HighestRevocationVersion(resp *pbdevice.ListDeviceRevocationsResp) int64 {
	if resp == nil {
		return 0
	}
	var highest int64
	for _, notice := range resp.Notices {
		if notice != nil && notice.DirectoryVersion > highest {
			highest = notice.DirectoryVersion
		}
	}
	return highest
}
