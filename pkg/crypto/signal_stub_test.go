//go:build !e2ee_cgo || js

package crypto_test

import (
	"errors"
	"testing"

	"github.com/openimsdk/openim-sdk-core/v3/pkg/crypto"
)

// TestSignalWithoutNativeBackendIsAlwaysUnimplemented is the anti-downgrade
// invariant for builds without the native crypto core, including wasm/js: the
// constructor refuses every input with ErrUnimplemented and hands out no
// device, so no path returns success or plaintext.
func TestSignalWithoutNativeBackendIsAlwaysUnimplemented(t *testing.T) {
	cases := []struct {
		name     string
		account  string
		deviceID uint32
	}{
		{"valid input", "alice", 1},
		{"empty account", "", 1},
		{"zero device id", "alice", 0},
		{"device id above range", "alice", 128},
	}
	for _, tc := range cases {
		device, err := crypto.NewSignalDevice(tc.account, tc.deviceID)
		if !errors.Is(err, crypto.ErrUnimplemented) {
			t.Fatalf("%s: err = %v, want ErrUnimplemented", tc.name, err)
		}
		if device != nil {
			t.Fatalf("%s: device = %v, want nil (no backend must never hand out a usable device)", tc.name, device)
		}
	}
}
