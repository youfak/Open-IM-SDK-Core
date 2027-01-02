//go:build e2ee_cgo && e2ee_live

package e2eelive

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/openimsdk/openim-sdk-core/v3/e2eelive/livestore"
	"github.com/openimsdk/openim-sdk-core/v3/open_im_sdk"
)

// The store of the harness is what the SDK asks a platform for, and nothing
// more: the SDK still decides what may be written into it.
var _ open_im_sdk.PlatformSecureStore = (*livestore.Store)(nil)

const (
	// liveStoreKeyEnv names the file that holds the key of this run. The key is
	// generated per run and never printed.
	liveStoreKeyEnv = "E2EE_LIVE_STORE_KEY_FILE"
	// liveStoreDirEnv names the directory of the entries of this account. It
	// defaults to a directory inside E2EE_LIVE_DATADIR.
	liveStoreDirEnv = "E2EE_LIVE_STORE_DIR"
)

// TestMain installs the platform secure store of the harness before any test
// runs, because the SDK enrolls the device identity while a login runs and
// refuses to enroll it at all when the platform supplied no store.
//
// A run that is not aimed at a deployment needs no store: every live test
// skips itself when E2EE_LIVE_API is unset. A run that is aimed at one and has
// no key is a configuration error and stops here, so a misconfigured run can
// never be mistaken for a passing one.
func TestMain(m *testing.M) {
	os.Exit(runWithLiveStore(m))
}

func runWithLiveStore(m *testing.M) int {
	if os.Getenv("E2EE_LIVE_API") == "" {
		return m.Run()
	}
	keyFile := os.Getenv(liveStoreKeyEnv)
	if keyFile == "" {
		fmt.Fprintf(os.Stderr, "e2ee-live: %s is required for a live run\n", liveStoreKeyEnv)
		return 2
	}
	dir, err := liveStoreDir()
	if err != nil {
		fmt.Fprintf(os.Stderr, "e2ee-live: %v\n", err)
		return 2
	}
	store, err := livestore.Open(dir, keyFile)
	if err != nil {
		fmt.Fprintf(os.Stderr, "e2ee-live: open the live store: %v\n", err)
		return 2
	}
	defer func() { _ = store.Close() }()
	if err := open_im_sdk.SetPlatformSecureStore(store); err != nil {
		fmt.Fprintf(os.Stderr, "e2ee-live: install the live store: %v\n", err)
		return 2
	}
	return m.Run()
}

func liveStoreDir() (string, error) {
	if dir := os.Getenv(liveStoreDirEnv); dir != "" {
		return dir, nil
	}
	dataDir := os.Getenv("E2EE_LIVE_DATADIR")
	if dataDir == "" {
		return "", fmt.Errorf("%s or E2EE_LIVE_DATADIR is required for a live run", liveStoreDirEnv)
	}
	return filepath.Join(dataDir, "e2ee-live-store"), nil
}
