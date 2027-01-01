//go:build windows && e2ee_cgo && !js

package identity_test

import (
	"context"
	"testing"

	"github.com/openimsdk/openim-sdk-core/v3/pkg/devicesig"
	"github.com/openimsdk/openim-sdk-core/v3/pkg/identity"
)

// TestDeviceRegisterProofIsBuiltAndVerifies joins the two halves of a device
// registration: the canonical signing input of
// docs/protocol/device-signature-inputs.md section 4.1 and the device signing
// key that pkg/identity keeps in protected storage.
//
// It is the proof of possession the server verifies before a device becomes
// trusted, so the two packages have to compose: the bytes must be built from
// the identity the device actually holds, and the signature must verify under
// the public key that the same identity publishes.
func TestDeviceRegisterProofIsBuiltAndVerifies(t *testing.T) {
	store, err := identity.NewDPAPIStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewDPAPIStore: %v", err)
	}
	m, err := identity.NewManager(store)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	defer func() { _ = m.Close() }()

	id, err := m.Initialize(context.Background(), "user-a")
	if err != nil {
		t.Fatalf("Initialize: %v", err)
	}
	publicKey := id.PublicKey()
	header := devicesig.Header{
		TenantID:    "tenant-1",
		UserID:      "user-a",
		OperationID: "op-1",
		IssuedAt:    1700000000000,
		ExpiresAt:   1700000060000,
	}

	input, err := devicesig.RegisterSigningInput(header, id.DeviceID().String(), publicKey, nil, nil, int64(id.KeyVersion()), 1)
	if err != nil {
		t.Fatalf("RegisterSigningInput: %v", err)
	}
	signature, err := id.Sign(input)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	if err := m.Verify(publicKey, input, signature); err != nil {
		t.Fatalf("the registration proof must verify under the published key: %v", err)
	}

	// The same signature must not verify over a different signing input: the
	// proof is bound to this device, this key version and this operation.
	other, err := devicesig.RegisterSigningInput(header, id.DeviceID().String(), publicKey, nil, nil, int64(id.KeyVersion())+1, 1)
	if err != nil {
		t.Fatalf("RegisterSigningInput (other key version): %v", err)
	}
	if err := m.Verify(publicKey, other, signature); err == nil {
		t.Fatal("a registration proof must not verify over a different signing input")
	}
}
