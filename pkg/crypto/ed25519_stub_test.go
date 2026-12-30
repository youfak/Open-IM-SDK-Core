//go:build (!e2ee_cgo && !js) || (js && !wasm)

package crypto_test

import (
	"errors"
	"testing"

	"github.com/openimsdk/openim-sdk-core/v3/pkg/crypto"
)

// TestNoBackendNeverLooksLikeSuccess is the anti-downgrade invariant for a
// build without a crypto core: every operation must fail, and none of them may
// report success.
func TestNoBackendNeverLooksLikeSuccess(t *testing.T) {
	if _, err := crypto.NewEd25519Signer(); !errors.Is(err, crypto.ErrUnimplemented) {
		t.Fatalf("keygen: err = %v, want ErrUnimplemented", err)
	}
	if _, err := crypto.NewEd25519SignerFromSeed(make([]byte, crypto.Ed25519SeedLen)); !errors.Is(err, crypto.ErrUnimplemented) {
		t.Fatalf("key from seed: err = %v, want ErrUnimplemented", err)
	}
	err := crypto.VerifyEd25519(
		make([]byte, crypto.Ed25519PublicKeyLen),
		[]byte("device.register"),
		make([]byte, crypto.Ed25519SignatureLen),
	)
	if !errors.Is(err, crypto.ErrUnimplemented) {
		t.Fatalf("verify: err = %v, want ErrUnimplemented", err)
	}
}
