//go:build windows && e2ee_cgo && !js

package identity_test

import (
	"context"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"

	"github.com/openimsdk/openim-sdk-core/v3/pkg/identity"
)

// restartResultMarker prefixes the single machine readable line a helper
// process prints. Every other line of the child output belongs to go test.
const restartResultMarker = "E2EE-IDENTITY-RESULT "

const (
	restartPhaseEnv = "E2EE_IDENTITY_RESTART_PHASE"
	restartDirEnv   = "E2EE_IDENTITY_RESTART_DIR"
	restartAccount  = "user-a"
	restartMessage  = "device.register"
)

// TestDeviceIdentitySurvivesARealProcessRestart proves that a device identity
// written by one operating system process is restored unchanged by a later,
// separate process: the same device id, the same key version and the same
// signing key, so a signature made after the restart still verifies under the
// public key that existed before it.
//
// The in-process restart tests (TestRestartRestoresTheSameIdentity and
// TestManagerWithDPAPIStoreSurvivesRestart) only build a second Manager
// inside one process. They cannot observe what only a real process boundary
// breaks: a value that lives in memory only, a handle that was never
// released, or a store that is rebuilt per process.
func TestDeviceIdentitySurvivesARealProcessRestart(t *testing.T) {
	dir := t.TempDir()

	created, err := runRestartHelper(t, "create", dir)
	if err != nil {
		t.Fatalf("create phase: %v", err)
	}

	// Two further processes: the identity has to be stable, not merely
	// restored once.
	for i := 1; i <= 2; i++ {
		restored, err := runRestartHelper(t, "restore", dir)
		if err != nil {
			t.Fatalf("restore phase %d: %v", i, err)
		}
		if restored.deviceID != created.deviceID {
			t.Fatalf("restore %d: device id changed across a process restart: %q -> %q", i, created.deviceID, restored.deviceID)
		}
		if restored.keyVersion != created.keyVersion {
			t.Fatalf("restore %d: key version changed across a process restart: %d -> %d", i, created.keyVersion, restored.keyVersion)
		}
		if restored.publicKey != created.publicKey {
			t.Fatalf("restore %d: public key changed across a process restart", i)
		}
		if restored.signature == "" {
			t.Fatalf("restore %d: the helper produced no signature", i)
		}
		verifyWithFreshManager(t, created.publicKey, restartMessage, restored.signature)
	}
}

type restartResult struct {
	deviceID   string
	keyVersion uint32
	publicKey  string
	signature  string
}

func runRestartHelper(t *testing.T, phase, dir string) (restartResult, error) {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run=^TestDeviceIdentityRestartHelper$", "-test.count=1")
	cmd.Env = append(os.Environ(), restartPhaseEnv+"="+phase, restartDirEnv+"="+dir)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return restartResult{}, fmt.Errorf("helper %s failed: %w: %s", phase, err, out)
	}
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, restartResultMarker) {
			continue
		}
		return parseRestartResult(strings.TrimPrefix(line, restartResultMarker))
	}
	return restartResult{}, fmt.Errorf("helper %s printed no result line: %s", phase, out)
}

func parseRestartResult(fields string) (restartResult, error) {
	var res restartResult
	for _, kv := range strings.Fields(fields) {
		key, value, ok := strings.Cut(kv, "=")
		if !ok {
			return restartResult{}, fmt.Errorf("malformed field %q", kv)
		}
		switch key {
		case "deviceID":
			res.deviceID = value
		case "keyVersion":
			v, err := strconv.ParseUint(value, 10, 32)
			if err != nil {
				return restartResult{}, fmt.Errorf("key version %q: %w", value, err)
			}
			res.keyVersion = uint32(v)
		case "publicKey":
			res.publicKey = value
		case "signature":
			res.signature = value
		default:
			return restartResult{}, fmt.Errorf("unexpected field %q", key)
		}
	}
	if res.deviceID == "" || res.publicKey == "" || res.keyVersion == 0 {
		return restartResult{}, fmt.Errorf("incomplete result %q", fields)
	}
	return res, nil
}

// verifyWithFreshManager checks the signature with a Manager of this process
// over an unrelated storage directory, so the verification depends on nothing
// the child process left behind except the public key and the signature.
func verifyWithFreshManager(t *testing.T, publicKeyHex, message, signatureHex string) {
	t.Helper()
	publicKey, err := hex.DecodeString(publicKeyHex)
	if err != nil {
		t.Fatalf("decode public key: %v", err)
	}
	signature, err := hex.DecodeString(signatureHex)
	if err != nil {
		t.Fatalf("decode signature: %v", err)
	}
	store, err := identity.NewDPAPIStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewDPAPIStore: %v", err)
	}
	m, err := identity.NewManager(store)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	defer func() { _ = m.Close() }()
	if err := m.Verify(publicKey, []byte(message), signature); err != nil {
		t.Fatalf("a signature made after the restart must verify under the public key from before it: %v", err)
	}
}

// TestDeviceIdentityRestartHelper is the child process of
// TestDeviceIdentitySurvivesARealProcessRestart. It is skipped unless the
// parent asks for a phase through the environment.
func TestDeviceIdentityRestartHelper(t *testing.T) {
	phase := os.Getenv(restartPhaseEnv)
	if phase == "" {
		t.Skip("helper process of TestDeviceIdentitySurvivesARealProcessRestart")
	}
	dir := os.Getenv(restartDirEnv)
	if dir == "" {
		t.Fatal("no storage directory in the environment")
	}
	store, err := identity.NewDPAPIStore(dir)
	if err != nil {
		t.Fatalf("NewDPAPIStore: %v", err)
	}
	m, err := identity.NewManager(store)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	defer func() { _ = m.Close() }()
	id, err := m.Initialize(context.Background(), restartAccount)
	if err != nil {
		t.Fatalf("Initialize: %v", err)
	}
	fields := fmt.Sprintf("deviceID=%s keyVersion=%d publicKey=%s",
		id.DeviceID(), id.KeyVersion(), hex.EncodeToString(id.PublicKey()))
	if phase == "restore" {
		signature, err := id.Sign([]byte(restartMessage))
		if err != nil {
			t.Fatalf("Sign: %v", err)
		}
		fields += " signature=" + hex.EncodeToString(signature)
	}
	fmt.Print(restartResultMarker + fields + "\n")
}
