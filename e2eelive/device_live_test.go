//go:build e2ee_cgo && e2ee_live

package e2eelive

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/openimsdk/openim-sdk-core/v3/open_im_sdk"
	"github.com/openimsdk/openim-sdk-core/v3/pkg/ccontext"
	"github.com/openimsdk/openim-sdk-core/v3/pkg/crypto"
	"github.com/openimsdk/openim-sdk-core/v3/pkg/deviceapi"
	"github.com/openimsdk/openim-sdk-core/v3/pkg/deviceenroll"
	"github.com/openimsdk/openim-sdk-core/v3/pkg/devicesig"
	"github.com/openimsdk/openim-sdk-core/v3/pkg/e2eesignal"
	"github.com/openimsdk/openim-sdk-core/v3/pkg/identity"
	"github.com/openimsdk/openim-sdk-core/v3/sdk_struct"
	pbauth "github.com/openimsdk/protocol/auth"
	pbdevice "github.com/openimsdk/protocol/device"
)

const (
	// deviceProofTTL bounds how long a token binding proof is valid. The
	// server refuses an expired proof, so a short window limits replay.
	deviceProofTTL = 5 * time.Minute
	// directoryEntryLifetime is how long the directory entry published during
	// enrollment stays valid. It matches the lifetime the SDK itself uses.
	directoryEntryLifetime = 7 * 24 * time.Hour
)

func randomOperationID() (string, error) {
	var buf [16]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return "", fmt.Errorf("operation id: %w", err)
	}
	return hex.EncodeToString(buf[:]), nil
}

func mustOperationID(t *testing.T, what string) string {
	t.Helper()
	id, err := randomOperationID()
	if err != nil {
		t.Fatalf("%s: %v", what, err)
	}
	return id
}

// deviceRequestContext carries the deployment address, the account token and
// the tenant into the device trust transport of package network. It mirrors
// what the SDK builds for its own device calls.
func deviceRequestContext(cfg config) context.Context {
	base := ccontext.WithInfo(context.Background(), &ccontext.GlobalConfig{
		UserID: cfg.user,
		Token:  cfg.token,
		IMConfig: &sdk_struct.IMConfig{
			PlatformID: cfg.platform,
			ApiAddr:    cfg.api,
			WsAddr:     cfg.ws,
			DataDir:    cfg.dataDir,
			TenantID:   cfg.tenant,
		},
	})
	return base
}

// deviceCallContext returns a request context with its own operation
// identifier: the server binds one operation identifier to one request.
func deviceCallContext(t *testing.T, cfg config, what string) context.Context {
	t.Helper()
	return ccontext.WithOperationID(deviceRequestContext(cfg), mustOperationID(t, what))
}

func trustStateName(state pbdevice.DeviceTrustState) string {
	switch state {
	case pbdevice.DeviceTrustState_DEVICE_TRUST_STATE_PENDING:
		return "PENDING"
	case pbdevice.DeviceTrustState_DEVICE_TRUST_STATE_TRUSTED:
		return "TRUSTED"
	case pbdevice.DeviceTrustState_DEVICE_TRUST_STATE_ACTIVE:
		return "ACTIVE"
	case pbdevice.DeviceTrustState_DEVICE_TRUST_STATE_INACTIVE:
		return "INACTIVE"
	case pbdevice.DeviceTrustState_DEVICE_TRUST_STATE_SUSPENDED:
		return "SUSPENDED"
	case pbdevice.DeviceTrustState_DEVICE_TRUST_STATE_REVOKED:
		return "REVOKED"
	case pbdevice.DeviceTrustState_DEVICE_TRUST_STATE_EXPIRED:
		return "EXPIRED"
	default:
		return "UNSPECIFIED"
	}
}

func trustStateCanAct(state pbdevice.DeviceTrustState) bool {
	return state == pbdevice.DeviceTrustState_DEVICE_TRUST_STATE_TRUSTED ||
		state == pbdevice.DeviceTrustState_DEVICE_TRUST_STATE_ACTIVE ||
		state == pbdevice.DeviceTrustState_DEVICE_TRUST_STATE_INACTIVE
}

func authorizationOutcomeName(outcome pbdevice.DeviceAuthorizationOutcome) string {
	switch outcome {
	case pbdevice.DeviceAuthorizationOutcome_DEVICE_AUTHORIZATION_OUTCOME_APPROVED:
		return "APPROVED"
	case pbdevice.DeviceAuthorizationOutcome_DEVICE_AUTHORIZATION_OUTCOME_REJECTED:
		return "REJECTED"
	case pbdevice.DeviceAuthorizationOutcome_DEVICE_AUTHORIZATION_OUTCOME_EXPIRED:
		return "EXPIRED"
	case pbdevice.DeviceAuthorizationOutcome_DEVICE_AUTHORIZATION_OUTCOME_ALREADY_USED:
		return "ALREADY_USED"
	case pbdevice.DeviceAuthorizationOutcome_DEVICE_AUTHORIZATION_OUTCOME_NOT_AUTHORIZED_TO_APPROVE:
		return "NOT_AUTHORIZED_TO_APPROVE"
	default:
		return "UNSPECIFIED"
	}
}

func safePathComponent(name, value string) (string, error) {
	if value == "" || strings.ContainsAny(value, "/\\") || strings.Contains(value, "..") {
		return "", fmt.Errorf("%s %q is not a safe path component", name, value)
	}
	return value, nil
}

// challengeFilePath is where one pending device's authorization challenge is
// exchanged out of band with a trusted device of the same account. Only the
// device identifiers appear in the name.
func challengeFilePath(cfg config, targetDeviceID string) (string, error) {
	if cfg.challengeDir == "" {
		return "", fmt.Errorf("E2EE_LIVE_CHALLENGE_DIR is required to exchange an authorization challenge")
	}
	if _, err := identity.ParseDeviceID(targetDeviceID); err != nil {
		return "", fmt.Errorf("device identifier is not canonical: %w", err)
	}
	account, err := safePathComponent("account", cfg.user)
	if err != nil {
		return "", err
	}
	return filepath.Join(cfg.challengeDir, "challenge-"+account+"-"+targetDeviceID+".json"), nil
}

func writeChallenge(cfg config, challenge *pbdevice.DeviceAuthChallenge) error {
	path, err := challengeFilePath(cfg, challenge.RequestingDeviceID)
	if err != nil {
		return err
	}
	body, err := json.Marshal(challenge)
	if err != nil {
		return fmt.Errorf("marshal the challenge: %w", err)
	}
	if err := os.WriteFile(path, body, 0o600); err != nil {
		return fmt.Errorf("write the challenge file: %w", err)
	}
	cfg.report("enroll challenge written device=%s", challenge.RequestingDeviceID)
	return nil
}

// enrollDevice registers this device and publishes its directory entry and key
// packages without enabling end-to-end encryption.
//
// It runs on an unbound token: registration and authorization do not need one,
// and a token that is not bound to this device must never enter an encrypted
// session. A first device becomes trusted at registration; any later device is
// created pending, receives its authorization challenge here, and publishes its
// directory entry and key packages only once a trusted device has approved it.
func enrollDevice(t *testing.T, cfg config, session *deviceenroll.Session) {
	t.Helper()
	if status := open_im_sdk.GetE2EEStatus(); status.State == open_im_sdk.E2EEStateActive {
		t.Fatalf("E2EE_LIVE_SETUP=enroll must run before end-to-end encryption is enabled, but this installation is already active")
	}
	provider, err := crypto.NewSignalProviderV2WithState(context.Background(),
		crypto.SignalAddress{UserID: cfg.user, DeviceID: session.DeviceID()}, session.SignalStateStore())
	if err != nil {
		t.Fatalf("signal provider for enrollment: %v", err)
	}
	defer func() { _ = provider.Close() }()
	identityPublicKey, err := provider.IdentityPublicKey()
	if err != nil {
		t.Fatalf("signal identity public key: %v", err)
	}

	var device *pbdevice.DeviceIdentity
	resp, err := session.Client().Register(deviceCallContext(t, cfg, "enroll-register"), deviceapi.RegisterRequest{
		Platform:          pbdevice.DevicePlatform_DEVICE_PLATFORM_WINDOWS,
		DeviceName:        cfg.deviceName,
		IdentityPublicKey: identityPublicKey,
	})
	switch {
	case err == nil:
		device = resp.Device
		cfg.report("enroll registered device=%s state=%s", session.DeviceID(), trustStateName(device.GetTrustState()))
		if challenge := resp.Challenge; challenge != nil {
			if werr := writeChallenge(cfg, challenge); werr != nil {
				t.Fatalf("hand the authorization challenge to a trusted device: %v", werr)
			}
			cfg.report("enroll challenge id=%s device=%s expiresAt=%d",
				challenge.ChallengeID, challenge.RequestingDeviceID, challenge.ExpiresAt)
		}
	case strings.Contains(strings.ToLower(err.Error()), "already registered"):
		got, gerr := session.Client().GetDevice(deviceCallContext(t, cfg, "enroll-device"), session.DeviceID())
		if gerr != nil {
			t.Fatalf("read the existing enrollment of this device: %v", gerr)
		}
		device = got.Device
		cfg.report("enroll existing device=%s state=%s", session.DeviceID(), trustStateName(device.GetTrustState()))
	default:
		cfg.report("error enroll register: %v", err)
		t.Fatalf("register device: %v", err)
	}
	if device == nil {
		t.Fatalf("the enrollment response names no device")
	}
	if !trustStateCanAct(device.GetTrustState()) {
		cfg.report("enroll pending device=%s publish=deferred", session.DeviceID())
		return
	}

	expiresAt := time.Now().Add(directoryEntryLifetime).UnixMilli()
	if _, err := session.Client().PublishDirectoryEntry(deviceCallContext(t, cfg, "enroll-directory"),
		deviceapi.DirectoryEntryRequest{
			IdentityPublicKey: identityPublicKey,
			ExpiresAt:         expiresAt,
		}); err != nil {
		cfg.report("error enroll directory: %v", err)
		t.Fatalf("publish directory entry: %v", err)
	}
	engine, err := e2eesignal.NewEngine(provider, session.Client(), e2eesignal.Config{
		Local:       crypto.LocalContext{UserID: cfg.user, DeviceID: session.DeviceID()},
		CipherSuite: cfg.suite,
	})
	if err != nil {
		t.Fatalf("signal engine for enrollment: %v", err)
	}
	if err := engine.PublishPreKeys(deviceCallContext(t, cfg, "enroll-prekeys"), cfg.keyPackages); err != nil {
		cfg.report("error enroll keypackages: %v", err)
		t.Fatalf("publish key packages: %v", err)
	}
	cfg.report("enroll published device=%s cipherSuite=%s keyPackages=%d",
		session.DeviceID(), cfg.suite, cfg.keyPackages)
}

// authorizeDevice approves a pending device of this account with the real
// challenge and authorization flow. Only the identifiers and the outcome are
// reported; the challenge itself is never printed.
func authorizeDevice(t *testing.T, cfg config, session *deviceenroll.Session) {
	t.Helper()
	target := cfg.authorizeDevice
	if _, err := identity.ParseDeviceID(target); err != nil {
		t.Fatalf("E2EE_LIVE_AUTHORIZE_DEVICE %q is not a canonical device identifier: %v", target, err)
	}
	if target == session.DeviceID() {
		t.Fatalf("a device cannot authorize itself")
	}
	path, err := challengeFilePath(cfg, target)
	if err != nil {
		cfg.report("error authorize: %v", err)
		t.Fatalf("authorize: %v", err)
	}
	body, err := os.ReadFile(path)
	if err != nil {
		cfg.report("error authorize: challenge for device=%s is unreadable", target)
		t.Fatalf("authorize: read the challenge of %s: %v", target, err)
	}
	var challenge pbdevice.DeviceAuthChallenge
	if err := json.Unmarshal(body, &challenge); err != nil {
		t.Fatalf("authorize: the stored challenge is not readable: %v", err)
	}
	if challenge.RequestingDeviceID != target {
		cfg.report("error authorize: challenge names another device")
		t.Fatalf("authorize: the challenge names device %q, not %q", challenge.RequestingDeviceID, target)
	}
	result, err := session.Client().Authorize(deviceCallContext(t, cfg, "authorize"), &challenge)
	if err != nil {
		cfg.report("error authorize device=%s: %v", target, err)
		t.Fatalf("authorize: %v", err)
	}
	cfg.report("authorize target=%s approved=%t outcome=%s trustVersion=%d",
		target, result.Approved, authorizationOutcomeName(result.Outcome), result.TrustVersion)
	if !result.Approved {
		t.Fatalf("authorize: the device was not approved (outcome %s)", authorizationOutcomeName(result.Outcome))
	}
}

// revokeDevice revokes one device of this account with the real revocation
// flow. The directory version is read first because the violation signature
// binds it.
func revokeDevice(t *testing.T, cfg config, session *deviceenroll.Session) {
	t.Helper()
	target := cfg.revokeDevice
	if _, err := identity.ParseDeviceID(target); err != nil {
		t.Fatalf("E2EE_LIVE_REVOKE_DEVICE %q is not a canonical device identifier: %v", target, err)
	}
	list, err := session.Client().ListDevices(deviceCallContext(t, cfg, "revoke-list"))
	if err != nil {
		cfg.report("error revoke list: %v", err)
		t.Fatalf("revoke: list devices: %v", err)
	}
	notice, err := session.Client().Revoke(deviceCallContext(t, cfg, "revoke"), deviceapi.RevokeRequest{
		TargetDeviceID:           target,
		Reason:                   "live-harness",
		RevokesTrust:             cfg.revokeTrust,
		ExpectedDirectoryVersion: list.DirectoryVersion,
	})
	if err != nil {
		cfg.report("error revoke device=%s: %v", target, err)
		t.Fatalf("revoke: %v", err)
	}
	cfg.report("revoke target=%s revokesTrust=%t directoryVersion=%d trustVersion=%d revokedBy=%s",
		notice.DeviceID, notice.RevokesTrust, notice.DirectoryVersion, notice.TrustVersion, notice.RevokedByDeviceID)
}

// TestLiveDeviceProof produces the device proof of one token binding request in
// the process that holds the device signing key.
//
// The proof is an Ed25519 signature over the canonical CBOR token binding input
// with the device signing key. It is short-lived and is never printed: the
// request body of /auth/get_user_token is written to E2EE_LIVE_PROOF_OUT with
// owner-only permissions, and the caller posts it with its administrator token.
func TestLiveDeviceProof(t *testing.T) {
	out := os.Getenv("E2EE_LIVE_PROOF_OUT")
	if out == "" {
		t.Skip("E2EE_LIVE_PROOF_OUT is not configured: the token proof harness only runs against a real deployment")
	}
	user := os.Getenv("E2EE_LIVE_USER")
	tenant := os.Getenv("E2EE_LIVE_TENANT")
	dataDir := os.Getenv("E2EE_LIVE_DATADIR")
	deviceID := os.Getenv("E2EE_LIVE_BIND_DEVICE_ID")
	if user == "" || tenant == "" || dataDir == "" || deviceID == "" {
		t.Fatalf("E2EE_LIVE_USER, E2EE_LIVE_TENANT, E2EE_LIVE_DATADIR and E2EE_LIVE_BIND_DEVICE_ID are required")
	}
	if _, err := identity.ParseDeviceID(deviceID); err != nil {
		t.Fatalf("E2EE_LIVE_BIND_DEVICE_ID %q is not a canonical device identifier: %v", deviceID, err)
	}
	platform, err := strconv.Atoi(env("E2EE_LIVE_PLATFORM", "1"))
	if err != nil || platform <= 0 {
		t.Fatalf("E2EE_LIVE_PLATFORM must be a positive platform identifier")
	}
	storeDir := filepath.Join(dataDir, "device-identity")
	if info, err := os.Stat(storeDir); err != nil || !info.IsDir() {
		t.Fatalf("this installation holds no device identity; run -Setup enroll for this slot first")
	}
	session, err := deviceenroll.Open(context.Background(), deviceenroll.Config{
		AccountID: user,
		TenantID:  tenant,
		DataDir:   dataDir,
	})
	if err != nil {
		t.Fatalf("open the device identity: %v", err)
	}
	defer func() { _ = session.Close() }()
	if session.DeviceID() != deviceID {
		t.Fatalf("the installation of this slot is device %s, not %s", session.DeviceID(), deviceID)
	}

	opID, err := randomOperationID()
	if err != nil {
		t.Fatalf("%v", err)
	}
	issuedAt := time.Now().UnixMilli()
	expiresAt := issuedAt + deviceProofTTL.Milliseconds()
	keyVersion := int64(session.Identity().KeyVersion())
	input, err := devicesig.TokenBindingSigningInput(devicesig.Header{
		TenantID:    tenant,
		UserID:      user,
		OperationID: opID,
		IssuedAt:    issuedAt,
		ExpiresAt:   expiresAt,
	}, deviceID, int64(platform), keyVersion)
	if err != nil {
		t.Fatalf("token binding signing input: %v", err)
	}
	proof, err := session.Identity().Sign(input)
	if err != nil {
		t.Fatalf("sign the token binding: %v", err)
	}
	request := &pbauth.GetUserTokenReq{
		PlatformID:                  int32(platform),
		UserID:                      user,
		DeviceID:                    deviceID,
		DeviceProof:                 proof,
		DeviceProofIssuedAt:         issuedAt,
		DeviceProofExpiresAt:        expiresAt,
		DeviceKeyVersion:            keyVersion,
		DeviceSignatureInputVersion: devicesig.SignatureInputVersion,
		OperationID:                 opID,
	}
	body, err := json.Marshal(request)
	if err != nil {
		t.Fatalf("encode the token request: %v", err)
	}
	if err := os.WriteFile(out, body, 0o600); err != nil {
		t.Fatalf("write the token request: %v", err)
	}
	fmt.Printf("LIVE proof user=%s device=%s keyVersion=%d issuedAt=%d expiresAt=%d\n",
		user, deviceID, keyVersion, issuedAt, expiresAt)
}
