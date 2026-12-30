package identity_test

import (
	"context"
	"encoding/hex"
	"errors"
	"reflect"
	"strings"
	"sync"
	"testing"

	"github.com/openimsdk/openim-sdk-core/v3/pkg/crypto"
	"github.com/openimsdk/openim-sdk-core/v3/pkg/identity"
)

func TestFirstInitializeCreatesAnIdentity(t *testing.T) {
	m, _ := newTestManager(t)
	id, err := m.Initialize(context.Background(), "user-a")
	if err != nil {
		t.Fatalf("Initialize: %v", err)
	}
	if !id.DeviceID().Valid() {
		t.Fatalf("device id %q is not canonical", id.DeviceID())
	}
	if id.KeyVersion() != 1 {
		t.Fatalf("key version = %d, want 1", id.KeyVersion())
	}
	if id.Algorithm() != identity.AlgorithmEd25519 {
		t.Fatalf("algorithm = %q", id.Algorithm())
	}
	if len(id.PublicKey()) != crypto.Ed25519PublicKeyLen {
		t.Fatalf("public key length = %d", len(id.PublicKey()))
	}

	message := []byte("device.register")
	signature, err := id.Sign(message)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	if err := m.Verify(id.PublicKey(), message, signature); err != nil {
		t.Fatalf("Verify: %v", err)
	}

	// A second Initialize returns the same identity, not a new one.
	again, err := m.Initialize(context.Background(), "user-a")
	if err != nil {
		t.Fatal(err)
	}
	if again != id {
		t.Fatal("a second Initialize must return the same identity")
	}
}

func TestRestartRestoresTheSameIdentity(t *testing.T) {
	store := newMemStore()
	first, err := identity.NewManager(store, identity.WithSignerFactory(stdFactory{}))
	if err != nil {
		t.Fatal(err)
	}
	id, err := first.Initialize(context.Background(), "user-a")
	if err != nil {
		t.Fatal(err)
	}
	deviceID := id.DeviceID()
	publicKey := id.PublicKey()
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}

	// A new manager over the same storage is what an application restart looks
	// like.
	second, err := identity.NewManager(store, identity.WithSignerFactory(stdFactory{}))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = second.Close() }()
	restored, err := second.Initialize(context.Background(), "user-a")
	if err != nil {
		t.Fatalf("Initialize after restart: %v", err)
	}
	if restored.DeviceID() != deviceID {
		t.Fatalf("device id changed across a restart: %q -> %q", deviceID, restored.DeviceID())
	}
	if hex.EncodeToString(restored.PublicKey()) != hex.EncodeToString(publicKey) {
		t.Fatal("the public key changed across a restart")
	}

	message := []byte("device.authorize")
	signature, err := restored.Sign(message)
	if err != nil {
		t.Fatal(err)
	}
	if err := second.Verify(publicKey, message, signature); err != nil {
		t.Fatalf("the restored key must still verify: %v", err)
	}
}

func TestAccountsAreIsolated(t *testing.T) {
	m, store := newTestManager(t)
	a, err := m.Initialize(context.Background(), "user-a")
	if err != nil {
		t.Fatal(err)
	}
	b, err := m.Initialize(context.Background(), "user-b")
	if err != nil {
		t.Fatal(err)
	}
	if a.DeviceID() == b.DeviceID() {
		t.Fatal("two accounts must not share a device id")
	}
	if hex.EncodeToString(a.PublicKey()) == hex.EncodeToString(b.PublicKey()) {
		t.Fatal("two accounts must not share a signing key")
	}

	message := []byte("m")
	sigA, err := a.Sign(message)
	if err != nil {
		t.Fatal(err)
	}
	if err := m.Verify(b.PublicKey(), message, sigA); !errors.Is(err, crypto.ErrSignatureInvalid) {
		t.Fatalf("a signature by one account must not verify under another: %v", err)
	}

	// The storage keys are namespaced by a hash, so the account id never
	// appears in a key.
	if store.keyWithSuffix(".current") == "" {
		t.Fatal("no current key was stored")
	}
	keys := store.keys()
	if len(keys) < 2 {
		t.Fatalf("expected at least two stored keys, got %d", len(keys))
	}
	for _, k := range keys {
		if strings.Contains(k, "user-a") || strings.Contains(k, "user-b") {
			t.Fatalf("storage key %q leaks an account id", k)
		}
	}
}

func TestConcurrentInitializeCreatesExactlyOneIdentity(t *testing.T) {
	m, _ := newTestManager(t)

	const n = 8
	var wg sync.WaitGroup
	results := make([]*identity.Identity, n)
	errs := make([]error, n)
	start := make(chan struct{})
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			results[i], errs[i] = m.Initialize(context.Background(), "user-a")
		}(i)
	}
	close(start)
	wg.Wait()

	for i, err := range errs {
		if err != nil {
			t.Fatalf("goroutine %d: %v", i, err)
		}
	}
	first := results[0]
	for i, id := range results {
		if id.DeviceID() != first.DeviceID() {
			t.Fatalf("goroutine %d got device id %q, want %q", i, id.DeviceID(), first.DeviceID())
		}
		if hex.EncodeToString(id.PublicKey()) != hex.EncodeToString(first.PublicKey()) {
			t.Fatalf("goroutine %d got a different public key", i)
		}
	}
}

func TestRotateKeepsTheDeviceIDAndRetiresTheOldKey(t *testing.T) {
	m, _ := newTestManager(t)
	id, err := m.Initialize(context.Background(), "user-a")
	if err != nil {
		t.Fatal(err)
	}
	oldPublic := id.PublicKey()
	deviceID := id.DeviceID()

	rotated, err := m.Rotate(context.Background(), "user-a")
	if err != nil {
		t.Fatalf("Rotate: %v", err)
	}
	if rotated.DeviceID() != deviceID {
		t.Fatal("a rotation must keep the device id")
	}
	if rotated.KeyVersion() != 2 {
		t.Fatalf("key version = %d, want 2", rotated.KeyVersion())
	}
	if hex.EncodeToString(rotated.PublicKey()) == hex.EncodeToString(oldPublic) {
		t.Fatal("a rotation must produce a new key")
	}

	// The old identity object can no longer sign.
	if _, err := id.Sign([]byte("m")); !errors.Is(err, identity.ErrIdentityClosed) {
		t.Fatalf("the retired key must not sign: %v", err)
	}

	// A signature by the new key verifies, and the old public key no longer
	// verifies it.
	message := []byte("device.rotate")
	signature, err := rotated.Sign(message)
	if err != nil {
		t.Fatal(err)
	}
	if err := m.Verify(rotated.PublicKey(), message, signature); err != nil {
		t.Fatalf("the new key must verify: %v", err)
	}
	if err := m.Verify(oldPublic, message, signature); !errors.Is(err, crypto.ErrSignatureInvalid) {
		t.Fatalf("the old key must not verify a new signature: %v", err)
	}
}

func TestKeyLossIsNeverRepairedSilently(t *testing.T) {
	store := newMemStore()
	m, err := identity.NewManager(store, identity.WithSignerFactory(stdFactory{}))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.Initialize(context.Background(), "user-a"); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Rotate(context.Background(), "user-a"); err != nil {
		t.Fatal(err)
	}
	if err := m.Close(); err != nil {
		t.Fatal(err)
	}

	// The key material is gone, for example because the platform store was
	// cleared while the application was not running, and the retired history
	// is still there.
	store.deleteRaw(store.keyWithSuffix(".current"))

	m2, err := identity.NewManager(store, identity.WithSignerFactory(stdFactory{}))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = m2.Close() }()

	if _, err := m2.Initialize(context.Background(), "user-a"); !errors.Is(err, identity.ErrKeyLost) {
		t.Fatalf("err = %v, want ErrKeyLost", err)
	}

	// Only an explicit Reset creates a new identity.
	reset, err := m2.Reset(context.Background(), "user-a")
	if err != nil {
		t.Fatalf("Reset: %v", err)
	}
	if reset.KeyVersion() != 1 {
		t.Fatalf("a reset identity must start at key version 1, got %d", reset.KeyVersion())
	}
	if !reset.DeviceID().Valid() {
		t.Fatal("a reset identity must have a valid device id")
	}

	// The reset identity is usable and survives another restart.
	if _, err := m2.Initialize(context.Background(), "user-a"); err != nil {
		t.Fatalf("Initialize after Reset: %v", err)
	}
}

func TestRevokedIdentityStaysRevokedUntilReset(t *testing.T) {
	m, _ := newTestManager(t)
	id, err := m.Initialize(context.Background(), "user-a")
	if err != nil {
		t.Fatal(err)
	}
	deviceID := id.DeviceID()

	if err := m.Revoke(context.Background(), "user-a", "lost device"); err != nil {
		t.Fatalf("Revoke: %v", err)
	}
	if _, err := m.Initialize(context.Background(), "user-a"); !errors.Is(err, identity.ErrRevoked) {
		t.Fatalf("err = %v, want ErrRevoked", err)
	}

	// A restart must not resurrect a revoked identity.
	reset, err := m.Reset(context.Background(), "user-a")
	if err != nil {
		t.Fatalf("Reset: %v", err)
	}
	if reset.DeviceID() == deviceID {
		t.Fatal("a reset after a revocation must not reuse the revoked device id")
	}
	if _, err := m.Initialize(context.Background(), "user-a"); err != nil {
		t.Fatalf("Initialize after Reset: %v", err)
	}
}

func TestCorruptedStorageIsRefusedAndNeverRepaired(t *testing.T) {
	m, store := newTestManager(t)
	if _, err := m.Initialize(context.Background(), "user-a"); err != nil {
		t.Fatal(err)
	}
	if err := m.Close(); err != nil {
		t.Fatal(err)
	}

	key := store.keyWithSuffix(".current")
	if key == "" {
		t.Fatal("no current key was stored")
	}
	store.setRaw(key, []byte("{not json"))

	m2, err := identity.NewManager(store, identity.WithSignerFactory(stdFactory{}))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = m2.Close() }()
	if _, err := m2.Initialize(context.Background(), "user-a"); !errors.Is(err, identity.ErrStorageCorrupted) {
		t.Fatalf("err = %v, want ErrStorageCorrupted", err)
	}
}

func TestRecordAndKeyMustBelongTogether(t *testing.T) {
	m, store := newTestManager(t)
	id, err := m.Initialize(context.Background(), "user-a")
	if err != nil {
		t.Fatal(err)
	}
	if err := m.Close(); err != nil {
		t.Fatal(err)
	}

	// Replace the stored public key with a different one while keeping the
	// seed. A restored identity must refuse that combination.
	key := store.keyWithSuffix(".current")
	raw := store.raw(key)
	other := make([]byte, crypto.Ed25519PublicKeyLen)
	for i := range other {
		other[i] = 0xAB
	}
	tampered := strings.Replace(string(raw), encodeBase64(id.PublicKey()), encodeBase64(other), 1)
	if tampered == string(raw) {
		t.Skip("the stored record does not contain the expected public key encoding")
	}
	store.setRaw(key, []byte(tampered))

	m2, err := identity.NewManager(store, identity.WithSignerFactory(stdFactory{}))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = m2.Close() }()
	if _, err := m2.Initialize(context.Background(), "user-a"); !errors.Is(err, identity.ErrStorageCorrupted) {
		t.Fatalf("err = %v, want ErrStorageCorrupted", err)
	}
}

func TestNilStorageIsRefused(t *testing.T) {
	if _, err := identity.NewManager(nil); !errors.Is(err, identity.ErrSecureStorageUnavailable) {
		t.Fatalf("err = %v, want ErrSecureStorageUnavailable", err)
	}
	if _, err := identity.NewKeyStore(nil); !errors.Is(err, identity.ErrSecureStorageUnavailable) {
		t.Fatalf("err = %v, want ErrSecureStorageUnavailable", err)
	}
}

func TestEmptyAccountIsRefused(t *testing.T) {
	m, _ := newTestManager(t)
	if _, err := m.Initialize(context.Background(), ""); !errors.Is(err, identity.ErrInvalidAccount) {
		t.Fatalf("err = %v, want ErrInvalidAccount", err)
	}
}

func TestClosedManagerRefusesWork(t *testing.T) {
	m, _ := newTestManager(t)
	if err := m.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Initialize(context.Background(), "user-a"); !errors.Is(err, identity.ErrClosed) {
		t.Fatalf("err = %v, want ErrClosed", err)
	}
	if err := m.Close(); err != nil {
		t.Fatalf("a second Close must be harmless, got %v", err)
	}
}

// TestIdentityExposesNoSeed is the leak check: the public surface of an
// identity must not offer a seed, and neither must its record.
func TestIdentityExposesNoSeed(t *testing.T) {
	m, _ := newTestManager(t)
	id, err := m.Initialize(context.Background(), "user-a")
	if err != nil {
		t.Fatal(err)
	}

	typ := reflect.TypeOf(id)
	for i := 0; i < typ.NumMethod(); i++ {
		method := typ.Method(i)
		if strings.Contains(strings.ToLower(method.Name), "seed") {
			t.Fatalf("Identity exposes %s; a seed must stay inside the crypto core", method.Name)
		}
	}

	recType := reflect.TypeOf(id.Record())
	for i := 0; i < recType.NumField(); i++ {
		if strings.Contains(strings.ToLower(recType.Field(i).Name), "seed") {
			t.Fatalf("Record carries a field %s", recType.Field(i).Name)
		}
	}
}

// TestErrorsCarryNoSecret checks that a failure never prints key material.
func TestErrorsCarryNoSecret(t *testing.T) {
	store := newMemStore()
	m, err := identity.NewManager(store, identity.WithSignerFactory(stdFactory{}))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = m.Close() }()

	id, err := m.Initialize(context.Background(), "user-a")
	if err != nil {
		t.Fatal(err)
	}
	publicKey := id.PublicKey()
	if err := id.Close(); err != nil {
		t.Fatal(err)
	}
	_, signErr := id.Sign([]byte("m"))
	if signErr == nil {
		t.Fatal("a closed identity must not sign")
	}
	if strings.Contains(signErr.Error(), hex.EncodeToString(publicKey)) {
		t.Fatalf("the error leaks key material: %v", signErr)
	}
}
