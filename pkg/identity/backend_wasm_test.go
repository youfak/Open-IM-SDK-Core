//go:build js && wasm

package identity_test

import (
	"os"
	"testing"

	"github.com/openimsdk/openim-sdk-core/v3/pkg/crypto"
)

// TestIdentityWithTheWasmCryptoCore runs the manager against the real wasm32
// module through the JavaScript bridge.
func TestIdentityWithTheWasmCryptoCore(t *testing.T) {
	probe, err := crypto.NewEd25519Signer()
	if err != nil {
		if os.Getenv("E2EE_SKIP_WASM_BRIDGE") == "1" {
			t.Skipf("wasm bridge not installed: %v", err)
		}
		t.Fatalf("NewEd25519Signer: %v (run through pkg/crypto/wasmjs/run-go-tests.js)", err)
	}
	if err := probe.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	runCryptoCoreIdentityTest(t)
}
