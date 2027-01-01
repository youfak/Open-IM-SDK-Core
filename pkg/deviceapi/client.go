// Copyright © 2023 OpenIM SDK. All rights reserved.
// Licensed under the GNU Affero General Public License, version 3.

package deviceapi

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/openimsdk/openim-sdk-core/v3/pkg/crypto"
	"github.com/openimsdk/openim-sdk-core/v3/pkg/devicesig"
	"github.com/openimsdk/openim-sdk-core/v3/pkg/identity"
	"github.com/openimsdk/openim-sdk-core/v3/pkg/network"
	pbdevice "github.com/openimsdk/protocol/device"
)

// Routes of the device trust service. Every one of them requires a token: none
// of them is whitelisted on the server.
const (
	RouteRegisterDevice         = "/device/register_device"
	RouteAuthorizeDevice        = "/device/authorize_device"
	RouteRevokeDevice           = "/device/revoke_device"
	RouteGetDevice              = "/device/get_device"
	RouteListDevices            = "/device/list_devices"
	RoutePublishDirectoryEntry  = "/device/publish_directory_entry"
	RouteGetDirectoryEntries    = "/device/get_directory_entries"
	RouteUploadKeyPackages      = "/device/upload_key_packages"
	RouteFetchKeyPackage        = "/device/fetch_key_package"
	RouteRenameDevice           = "/device/rename_device"
	RouteListDeviceLoginRecords = "/device/list_device_login_records"
	RouteGetDevicePolicy        = "/device/get_device_policy"
	RouteRotateDeviceKeys       = "/device/rotate_device_keys"
)

// Ed25519 lengths, written as literals so that this package imports no crypto
// package of its own: every cryptographic operation goes through package
// crypto or through the signer it is given.
const (
	signingPublicKeySize = 32
	signatureSize        = 64
)

// defaultSignatureTTL bounds how long a request signature stays valid. The
// server tolerates five minutes of clock skew ahead of it and refuses an
// expired signature, so a short window costs nothing and limits replay.
const defaultSignatureTTL = 5 * time.Minute

// Errors of this package. None of them ever carries key material, a token or a
// message body.
var (
	ErrNoSigner               = errors.New("deviceapi: a device signer is required")
	ErrNoTenant               = errors.New("deviceapi: the tenant identifier is required")
	ErrNoUser                 = errors.New("deviceapi: the account identifier is required")
	ErrNoOperationID          = errors.New("deviceapi: the context carries no operationID")
	ErrInvalidTTL             = errors.New("deviceapi: the signature validity window must be positive")
	ErrInvalidRequest         = errors.New("deviceapi: the request is not well formed")
	ErrInvalidSignatureLength = errors.New("deviceapi: the signer returned a signature of the wrong length")
	ErrDeviceLimitReached     = errors.New("deviceapi: the account device limit is reached and no device was created")
	ErrEmptyResponse          = errors.New("deviceapi: the response carries no result and must never be read as success")
	ErrDeviceMismatch         = errors.New("deviceapi: the response names another device")
	ErrKeyVersionMismatch     = errors.New("deviceapi: the response names another key version")
	ErrTenantMismatch         = errors.New("deviceapi: the material is bound to another tenant")
	ErrChallengeAccount       = errors.New("deviceapi: the challenge belongs to another account")
	ErrChallengeExpired       = errors.New("deviceapi: the challenge has expired")
	ErrChallengeSelf          = errors.New("deviceapi: a device cannot authorize itself")
	ErrUnknownSignatureInput  = errors.New("deviceapi: unknown signature input version")
	ErrUnsupportedAlgorithm   = errors.New("deviceapi: unsupported signature algorithm")
	ErrInconsistentResponse   = errors.New("deviceapi: the response does not account for every request element")
	ErrDirectoryRollback      = errors.New("deviceapi: the response carries a directory version that is not newer")
	ErrSignatureNotVerifiable = errors.New("deviceapi: the signed bytes cannot be rebuilt from the returned material")
	ErrTerminalTrustState     = errors.New("deviceapi: the device is in a terminal trust state")
	ErrKeyPackagesExhausted   = errors.New("deviceapi: the key package inventory of the target device is exhausted")
	ErrNoKeyPackageAccepted   = errors.New("deviceapi: the server accepted none of the uploaded key packages")
)

// Signer is the device signing capability this client needs. *identity.Identity
// satisfies it. The private key never leaves the implementation behind it.
type Signer interface {
	DeviceID() identity.DeviceID
	KeyVersion() uint32
	PublicKey() []byte
	Sign(message []byte) ([]byte, error)
}

// Verifier checks one Ed25519 signature over an already built signing input.
type Verifier func(publicKey, message, signature []byte) error

// Config configures a Client.
type Config struct {
	// TenantID must be the tenant of the deployment. A signature is bound to
	// it, so a request signed for one deployment cannot be replayed against
	// another. There is no default.
	TenantID string
	// UserID is the authenticated account. The server takes the account from
	// the token, never from a request field; this value only builds the signed
	// header, so it must match the token.
	UserID string
	// SignatureTTL bounds the validity window of a request signature. Zero
	// means defaultSignatureTTL; a negative value is refused.
	SignatureTTL time.Duration
	// Now is the clock. Tests replace it.
	Now func() time.Time
	// Post is the transport. Tests replace it; the default is network.ApiPost,
	// which redacts bodies and tokens.
	Post func(ctx context.Context, api string, req, resp any) error
	// Verify checks a signature. The default is the crypto core of this build.
	Verify Verifier
}

// Client talks to the device trust service on behalf of one device of one
// account. It is safe for concurrent use as long as the signer is.
type Client struct {
	tenantID string
	userID   string
	signer   Signer
	ttl      time.Duration
	now      func() time.Time
	post     func(ctx context.Context, api string, req, resp any) error
	verify   Verifier
}

// New returns a Client. It refuses an incomplete configuration instead of
// guessing one: a missing tenant, a missing account or a missing signer would
// each produce a request the server has to reject, or worse, a signature that
// is valid for the wrong deployment.
func New(signer Signer, cfg Config) (*Client, error) {
	if signer == nil {
		return nil, ErrNoSigner
	}
	if cfg.TenantID == "" {
		return nil, ErrNoTenant
	}
	if cfg.UserID == "" {
		return nil, ErrNoUser
	}
	ttl := cfg.SignatureTTL
	if ttl == 0 {
		ttl = defaultSignatureTTL
	}
	if ttl < 0 {
		return nil, ErrInvalidTTL
	}
	now := cfg.Now
	if now == nil {
		now = time.Now
	}
	post := cfg.Post
	if post == nil {
		post = network.ApiPost
	}
	verify := cfg.Verify
	if verify == nil {
		verify = crypto.VerifyEd25519
	}
	c := &Client{
		tenantID: cfg.TenantID,
		userID:   cfg.UserID,
		signer:   signer,
		ttl:      ttl,
		now:      now,
		post:     post,
		verify:   verify,
	}
	if !signer.DeviceID().Valid() {
		return nil, fmt.Errorf("%w: the device identifier is not a canonical UUIDv4", ErrInvalidRequest)
	}
	if signer.KeyVersion() == 0 {
		return nil, fmt.Errorf("%w: the signing key version must be positive", ErrInvalidRequest)
	}
	if len(signer.PublicKey()) != signingPublicKeySize {
		return nil, fmt.Errorf("%w: the signing public key is not an Ed25519 public key", ErrInvalidRequest)
	}
	return c, nil
}

// TenantID returns the tenant every signature of this client is bound to.
func (c *Client) TenantID() string { return c.tenantID }

// UserID returns the account this client acts for.
func (c *Client) UserID() string { return c.userID }

// DeviceID returns the device this client acts for.
func (c *Client) DeviceID() string { return c.signer.DeviceID().String() }

// KeyVersion returns the version of the signing key this client signs with.
func (c *Client) KeyVersion() int64 { return int64(c.signer.KeyVersion()) }

func (c *Client) signingPublicKey() []byte { return c.signer.PublicKey() }

func (c *Client) nowMs() int64 { return c.now().UnixMilli() }

// window returns the validity window of one request signature.
func (c *Client) window() (issuedAt, expiresAt int64) {
	issuedAt = c.nowMs()
	return issuedAt, issuedAt + c.ttl.Milliseconds()
}

func (c *Client) header(operationID string, issuedAt, expiresAt int64) devicesig.Header {
	return devicesig.Header{
		TenantID:    c.tenantID,
		UserID:      c.userID,
		OperationID: operationID,
		IssuedAt:    issuedAt,
		ExpiresAt:   expiresAt,
	}
}

func (c *Client) sign(input []byte) ([]byte, error) {
	signature, err := c.signer.Sign(input)
	if err != nil {
		return nil, fmt.Errorf("deviceapi: sign: %w", err)
	}
	if len(signature) != signatureSize {
		return nil, ErrInvalidSignatureLength
	}
	return signature, nil
}

// operationID returns the operation identifier of the call. The transport reads
// the same value from the context, so the signed header, the request body and
// the HTTP header always name the same operation.
func operationID(ctx context.Context) (string, error) {
	id, _ := ctx.Value("operationID").(string)
	if id == "" {
		return "", ErrNoOperationID
	}
	return id, nil
}

// isTerminal reports whether a trust state can never be left again.
func isTerminal(state pbdevice.DeviceTrustState) bool {
	switch state {
	case pbdevice.DeviceTrustState_DEVICE_TRUST_STATE_REVOKED,
		pbdevice.DeviceTrustState_DEVICE_TRUST_STATE_EXPIRED:
		return true
	default:
		return false
	}
}

func sameBytes(a, b []byte) bool { return bytes.Equal(a, b) }
