//go:build e2ee_cgo && e2ee_live

package e2eelive

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/openimsdk/openim-sdk-core/v3/open_im_sdk"
)

// TestLivePolicyRestore logs in on an installation whose data directory already
// holds the policy recorded by an earlier encrypted session, and requires the
// login path to restore it without being asked to enable encryption again.
//
// It calls neither EnableSignalE2EE nor EnableMLSE2EE: the session is observed
// exactly as login left it, so a policy that was not restored cannot be hidden
// by enabling encryption again afterwards.
func TestLivePolicyRestore(t *testing.T) {
	cfg := loadConfig(t)

	listener := newMsgListener()
	open_im_sdk.SetAdvancedMsgListener(listener)

	conn := newConnListener()
	imConfig, err := json.Marshal(map[string]any{
		"systemType":          "live",
		"platformID":          cfg.platform,
		"apiAddr":             cfg.api,
		"wsAddr":              cfg.ws,
		"dataDir":             cfg.dataDir,
		"logLevel":            6,
		"isLogStandardOutput": false,
		"logFilePath":         cfg.dataDir,
		"logRemainCount":      1,
		"tenantID":            cfg.tenant,
	})
	if err != nil {
		t.Fatalf("configuration: %v", err)
	}
	if !open_im_sdk.InitSDK(conn, "live-init", string(imConfig)) {
		t.Fatalf("InitSDK refused the configuration")
	}

	login := newBaseCallback()
	open_im_sdk.Login(login, "live-login", cfg.user, cfg.token)
	if _, err := login.wait(60 * time.Second); err != nil {
		t.Fatalf("login: %v", err)
	}
	select {
	case <-conn.ready:
	case <-time.After(60 * time.Second):
		t.Fatalf("the long connection did not come up")
	}
	if reason := conn.reason(); reason != "" {
		t.Fatalf("the long connection failed: %s", reason)
	}

	session := open_im_sdk.IMUserContext.DeviceSession()
	if session == nil {
		t.Fatalf("this installation holds no device identity: %v", open_im_sdk.IMUserContext.DeviceEnrollmentError())
	}

	status := open_im_sdk.GetE2EEStatus()
	if status.State != open_im_sdk.E2EEStateActive {
		t.Fatalf("the recorded policy was not restored: state=%q reason=%v", status.State, status.Reason)
	}
	if status.CipherSuite != cfg.suite {
		t.Fatalf("restored cipher suite = %q, want %q", status.CipherSuite, cfg.suite)
	}
	if !status.MLSActive {
		t.Fatal("the recorded group policy was not restored: no mls engine is installed")
	}
	cfg.report("restored user=%s device=%s suite=%s mls=%t",
		cfg.user, session.DeviceID(), status.CipherSuite, status.MLSActive)
}
