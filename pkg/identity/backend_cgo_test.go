//go:build e2ee_cgo && !js

package identity_test

import "testing"

// TestIdentityWithTheNativeCryptoCore runs the manager against the real Rust
// crypto core instead of the test backend.
func TestIdentityWithTheNativeCryptoCore(t *testing.T) {
	runCryptoCoreIdentityTest(t)
}
