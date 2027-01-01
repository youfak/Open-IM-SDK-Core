//go:build (e2ee_cgo && !js) || (js && wasm)

package identity_test

import (
	"context"
	"encoding/hex"
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/openimsdk/openim-sdk-core/v3/pkg/crypto"
	"github.com/openimsdk/openim-sdk-core/v3/pkg/identity"
)

// failPendingDeleteStore refuses to delete the pending rotation record. It
// stands for a process that died between the atomic switch of the current key
// and the cleanup of the pending record.
type failPendingDeleteStore struct {
	*memStore
	failPendingDelete bool
}

func (f *failPendingDeleteStore) Delete(ctx context.Context, key string) error {
	if f.failPendingDelete && strings.HasSuffix(key, ".pending") {
		return errors.New("test: the secure store refused the delete")
	}
	return f.memStore.Delete(ctx, key)
}

func TestPrepareRotationKeepsTheCurrentKeySigning(t *testing.T) {
	m, store := newTestManager(t)
	ctx := context.Background()
	id, err := m.Initialize(ctx, "user-a")
	if err != nil {
		t.Fatal(err)
	}
	currentPublic := id.PublicKey()

	prepared, err := m.PrepareRotation(ctx, "user-a")
	if err != nil {
		t.Fatalf("PrepareRotation: %v", err)
	}
	if prepared.AccountID() != "user-a" {
		t.Fatalf("account = %q", prepared.AccountID())
	}
	if prepared.DeviceID() != id.DeviceID() {
		t.Fatalf("device id = %q, want %q", prepared.DeviceID(), id.DeviceID())
	}
	if prepared.KeyVersion() != id.KeyVersion()+1 {
		t.Fatalf("key version = %d, want %d", prepared.KeyVersion(), id.KeyVersion()+1)
	}
	if len(prepared.PublicKey()) != crypto.Ed25519PublicKeyLen {
		t.Fatalf("public key length = %d", len(prepared.PublicKey()))
	}
	if hex.EncodeToString(prepared.PublicKey()) == hex.EncodeToString(currentPublic) {
		t.Fatal("a prepared rotation must produce a new key")
	}
	if store.keyWithSuffix(".pending") == "" {
		t.Fatal("a prepared rotation must be persisted before anything is published")
	}

	// The current key must still be the current one and must still sign.
	message := []byte("device.rotate")
	signature, err := id.Sign(message)
	if err != nil {
		t.Fatalf("the current key must still sign while a rotation is prepared: %v", err)
	}
	if err := m.Verify(currentPublic, message, signature); err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if id.KeyVersion() != 1 {
		t.Fatalf("the current key version changed to %d", id.KeyVersion())
	}
}

func TestPrepareRotationRefusesASecondPendingRotation(t *testing.T) {
	m, _ := newTestManager(t)
	ctx := context.Background()
	if _, err := m.Initialize(ctx, "user-a"); err != nil {
		t.Fatal(err)
	}
	if _, err := m.PrepareRotation(ctx, "user-a"); err != nil {
		t.Fatal(err)
	}
	if _, err := m.PrepareRotation(ctx, "user-a"); !errors.Is(err, identity.ErrRotationPending) {
		t.Fatalf("err = %v, want ErrRotationPending", err)
	}
}

func TestCommitRotationInstallsThePreparedKeyAndRetiresTheOldOne(t *testing.T) {
	m, store := newTestManager(t)
	ctx := context.Background()
	id, err := m.Initialize(ctx, "user-a")
	if err != nil {
		t.Fatal(err)
	}
	deviceID := id.DeviceID()
	oldPublic := id.PublicKey()

	prepared, err := m.PrepareRotation(ctx, "user-a")
	if err != nil {
		t.Fatal(err)
	}
	rotated, err := m.CommitRotation(ctx, "user-a", prepared)
	if err != nil {
		t.Fatalf("CommitRotation: %v", err)
	}
	if rotated.DeviceID() != deviceID {
		t.Fatal("a committed rotation must keep the device id")
	}
	if rotated.KeyVersion() != 2 {
		t.Fatalf("key version = %d, want 2", rotated.KeyVersion())
	}
	if hex.EncodeToString(rotated.PublicKey()) != hex.EncodeToString(prepared.PublicKey()) {
		t.Fatal("the committed identity must hold the prepared key")
	}
	if store.keyWithSuffix(".pending") != "" {
		t.Fatal("a committed rotation must not leave a pending record")
	}

	// The retired key can no longer sign.
	if _, err := id.Sign([]byte("m")); !errors.Is(err, identity.ErrIdentityClosed) {
		t.Fatalf("the retired key must not sign: %v", err)
	}

	message := []byte("device.rotate")
	signature, err := rotated.Sign(message)
	if err != nil {
		t.Fatal(err)
	}
	if err := m.Verify(rotated.PublicKey(), message, signature); err != nil {
		t.Fatalf("the committed key must verify: %v", err)
	}
	if err := m.Verify(oldPublic, message, signature); !errors.Is(err, crypto.ErrSignatureInvalid) {
		t.Fatalf("the retired key must not verify a new signature: %v", err)
	}
}

func TestCommitRotationRefusesARequestWithoutThePreparedRotation(t *testing.T) {
	m, store := newTestManager(t)
	ctx := context.Background()
	if _, err := m.Initialize(ctx, "user-a"); err != nil {
		t.Fatal(err)
	}
	if _, err := m.PrepareRotation(ctx, "user-a"); err != nil {
		t.Fatal(err)
	}
	if _, err := m.CommitRotation(ctx, "user-a", nil); !errors.Is(err, identity.ErrRotationMismatch) {
		t.Fatalf("err = %v, want ErrRotationMismatch", err)
	}
	if store.keyWithSuffix(".pending") == "" {
		t.Fatal("a refused commit must not remove the pending record")
	}
}

func TestCommitRotationRefusesAPendingRecordOfAnotherAccount(t *testing.T) {
	m, _ := newTestManager(t)
	ctx := context.Background()
	if _, err := m.Initialize(ctx, "user-a"); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Initialize(ctx, "user-b"); err != nil {
		t.Fatal(err)
	}
	preparedA, err := m.PrepareRotation(ctx, "user-a")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.PrepareRotation(ctx, "user-b"); err != nil {
		t.Fatal(err)
	}
	if _, err := m.CommitRotation(ctx, "user-b", preparedA); !errors.Is(err, identity.ErrRotationMismatch) {
		t.Fatalf("err = %v, want ErrRotationMismatch", err)
	}
}

func TestCommitRotationWithoutAPendingRecordIsRefused(t *testing.T) {
	m, _ := newTestManager(t)
	ctx := context.Background()
	if _, err := m.Initialize(ctx, "user-a"); err != nil {
		t.Fatal(err)
	}
	prepared, err := m.PrepareRotation(ctx, "user-a")
	if err != nil {
		t.Fatal(err)
	}
	if err := m.AbortRotation(ctx, "user-a", prepared); err != nil {
		t.Fatalf("AbortRotation: %v", err)
	}
	if _, err := m.CommitRotation(ctx, "user-a", prepared); !errors.Is(err, identity.ErrNoPendingRotation) {
		t.Fatalf("err = %v, want ErrNoPendingRotation", err)
	}
}

func TestAbortRotationKeepsTheCurrentKey(t *testing.T) {
	m, store := newTestManager(t)
	ctx := context.Background()
	id, err := m.Initialize(ctx, "user-a")
	if err != nil {
		t.Fatal(err)
	}
	publicKey := id.PublicKey()

	prepared, err := m.PrepareRotation(ctx, "user-a")
	if err != nil {
		t.Fatal(err)
	}
	if err := m.AbortRotation(ctx, "user-a", prepared); err != nil {
		t.Fatalf("AbortRotation: %v", err)
	}
	if store.keyWithSuffix(".pending") != "" {
		t.Fatal("an aborted rotation must not leave a pending record")
	}

	message := []byte("m")
	signature, err := id.Sign(message)
	if err != nil {
		t.Fatalf("the current key must still sign after an abort: %v", err)
	}
	if err := m.Verify(publicKey, message, signature); err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if _, err := m.PrepareRotation(ctx, "user-a"); err != nil {
		t.Fatalf("a new rotation must be possible after an abort: %v", err)
	}
}

func TestInitializeRefusesWhileARotationIsPending(t *testing.T) {
	store := newMemStore()
	first, err := identity.NewManager(store)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if _, err := first.Initialize(ctx, "user-a"); err != nil {
		t.Fatal(err)
	}
	if _, err := first.PrepareRotation(ctx, "user-a"); err != nil {
		t.Fatal(err)
	}
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}

	// A restart with an unresolved rotation must not hand out the old key.
	second, err := identity.NewManager(store)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = second.Close() }()
	if _, err := second.Initialize(ctx, "user-a"); !errors.Is(err, identity.ErrRotationPending) {
		t.Fatalf("err = %v, want ErrRotationPending", err)
	}
}

func TestPendingRotationIsReportedWithoutASeed(t *testing.T) {
	store := newMemStore()
	m, err := identity.NewManager(store)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = m.Close() }()
	ctx := context.Background()
	if _, err := m.Initialize(ctx, "user-a"); err != nil {
		t.Fatal(err)
	}
	prepared, err := m.PrepareRotation(ctx, "user-a")
	if err != nil {
		t.Fatal(err)
	}
	if err := m.Close(); err != nil {
		t.Fatal(err)
	}

	second, err := identity.NewManager(store)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = second.Close() }()
	pending, ok, err := second.PendingRotation(ctx, "user-a")
	if err != nil {
		t.Fatalf("PendingRotation: %v", err)
	}
	if !ok {
		t.Fatal("a persisted rotation must be reported after a restart")
	}
	if pending.KeyVersion() != prepared.KeyVersion() {
		t.Fatalf("key version = %d, want %d", pending.KeyVersion(), prepared.KeyVersion())
	}
	if hex.EncodeToString(pending.PublicKey()) != hex.EncodeToString(prepared.PublicKey()) {
		t.Fatal("the reported pending key must be the prepared one")
	}

	typ := reflect.TypeOf(pending)
	for i := 0; i < typ.NumMethod(); i++ {
		if strings.Contains(strings.ToLower(typ.Method(i).Name), "seed") {
			t.Fatalf("PreparedRotation exposes %s; a seed must stay inside the crypto core", typ.Method(i).Name)
		}
	}
}

func TestPendingRotationReportsNothingWhenThereIsNone(t *testing.T) {
	m, _ := newTestManager(t)
	ctx := context.Background()
	if _, err := m.Initialize(ctx, "user-a"); err != nil {
		t.Fatal(err)
	}
	pending, ok, err := m.PendingRotation(ctx, "user-a")
	if err != nil {
		t.Fatalf("PendingRotation: %v", err)
	}
	if ok || pending != nil {
		t.Fatal("an account without a pending rotation must report none")
	}
}

func TestResolvePendingRotationCommitsWhenTheServerHoldsTheNewKey(t *testing.T) {
	store := newMemStore()
	first, err := identity.NewManager(store)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	id, err := first.Initialize(ctx, "user-a")
	if err != nil {
		t.Fatal(err)
	}
	deviceID := id.DeviceID()
	prepared, err := first.PrepareRotation(ctx, "user-a")
	if err != nil {
		t.Fatal(err)
	}
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}

	second, err := identity.NewManager(store)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = second.Close() }()
	resolved, err := second.ResolvePendingRotation(ctx, "user-a", identity.ServerKeyState{
		KeyVersion:       prepared.KeyVersion(),
		SigningPublicKey: prepared.PublicKey(),
	})
	if err != nil {
		t.Fatalf("ResolvePendingRotation: %v", err)
	}
	if resolved.KeyVersion() != prepared.KeyVersion() {
		t.Fatalf("key version = %d, want %d", resolved.KeyVersion(), prepared.KeyVersion())
	}
	if resolved.DeviceID() != deviceID {
		t.Fatal("a resolved rotation must keep the device id")
	}
	if store.keyWithSuffix(".pending") != "" {
		t.Fatal("a resolved rotation must not leave a pending record")
	}
	if _, err := second.Initialize(ctx, "user-a"); err != nil {
		t.Fatalf("Initialize after a resolved rotation: %v", err)
	}
}

func TestResolvePendingRotationAbortsWhenTheServerStillHoldsTheOldKey(t *testing.T) {
	store := newMemStore()
	first, err := identity.NewManager(store)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	id, err := first.Initialize(ctx, "user-a")
	if err != nil {
		t.Fatal(err)
	}
	oldVersion := id.KeyVersion()
	oldPublic := id.PublicKey()
	if _, err := first.PrepareRotation(ctx, "user-a"); err != nil {
		t.Fatal(err)
	}
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}

	second, err := identity.NewManager(store)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = second.Close() }()
	resolved, err := second.ResolvePendingRotation(ctx, "user-a", identity.ServerKeyState{
		KeyVersion:       oldVersion,
		SigningPublicKey: oldPublic,
	})
	if err != nil {
		t.Fatalf("ResolvePendingRotation: %v", err)
	}
	if resolved.KeyVersion() != oldVersion {
		t.Fatalf("key version = %d, want %d", resolved.KeyVersion(), oldVersion)
	}
	if hex.EncodeToString(resolved.PublicKey()) != hex.EncodeToString(oldPublic) {
		t.Fatal("an aborted rotation must keep the old key")
	}
	if store.keyWithSuffix(".pending") != "" {
		t.Fatal("an aborted rotation must not leave a pending record")
	}
}

func TestResolvePendingRotationRefusesAStateThatMatchesNeither(t *testing.T) {
	store := newMemStore()
	first, err := identity.NewManager(store)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if _, err := first.Initialize(ctx, "user-a"); err != nil {
		t.Fatal(err)
	}
	if _, err := first.PrepareRotation(ctx, "user-a"); err != nil {
		t.Fatal(err)
	}
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}

	second, err := identity.NewManager(store)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = second.Close() }()
	unknown := make([]byte, crypto.Ed25519PublicKeyLen)
	for i := range unknown {
		unknown[i] = 0x5A
	}
	if _, err := second.ResolvePendingRotation(ctx, "user-a", identity.ServerKeyState{
		KeyVersion:       7,
		SigningPublicKey: unknown,
	}); !errors.Is(err, identity.ErrRotationStateMismatch) {
		t.Fatalf("err = %v, want ErrRotationStateMismatch", err)
	}
	if store.keyWithSuffix(".pending") == "" {
		t.Fatal("an unresolved rotation must stay pending")
	}
	if _, err := second.Initialize(ctx, "user-a"); !errors.Is(err, identity.ErrRotationPending) {
		t.Fatalf("err = %v, want ErrRotationPending", err)
	}
}

func TestResolvePendingRotationWithoutAPendingRecordIsRefused(t *testing.T) {
	m, _ := newTestManager(t)
	ctx := context.Background()
	id, err := m.Initialize(ctx, "user-a")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.ResolvePendingRotation(ctx, "user-a", identity.ServerKeyState{
		KeyVersion:       id.KeyVersion(),
		SigningPublicKey: id.PublicKey(),
	}); !errors.Is(err, identity.ErrNoPendingRotation) {
		t.Fatalf("err = %v, want ErrNoPendingRotation", err)
	}
}

func TestAnInterruptedCommitIsRepairedOnTheNextInitialize(t *testing.T) {
	store := &failPendingDeleteStore{memStore: newMemStore(), failPendingDelete: true}
	first, err := identity.NewManager(store)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	id, err := first.Initialize(ctx, "user-a")
	if err != nil {
		t.Fatal(err)
	}
	deviceID := id.DeviceID()
	prepared, err := first.PrepareRotation(ctx, "user-a")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := first.CommitRotation(ctx, "user-a", prepared); err == nil {
		t.Fatal("a commit whose cleanup fails must report the failure")
	}
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}

	// The current key was already switched; only the cleanup was lost.
	store.failPendingDelete = false
	second, err := identity.NewManager(store)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = second.Close() }()
	restored, err := second.Initialize(ctx, "user-a")
	if err != nil {
		t.Fatalf("Initialize after an interrupted commit: %v", err)
	}
	if restored.KeyVersion() != prepared.KeyVersion() {
		t.Fatalf("key version = %d, want %d", restored.KeyVersion(), prepared.KeyVersion())
	}
	if restored.DeviceID() != deviceID {
		t.Fatal("a repaired commit must keep the device id")
	}
	if hex.EncodeToString(restored.PublicKey()) != hex.EncodeToString(prepared.PublicKey()) {
		t.Fatal("a repaired commit must keep the committed key")
	}
	if store.keyWithSuffix(".pending") != "" {
		t.Fatal("the repair must remove the stale pending record")
	}
}

func TestRotateRefusesWhileARotationIsPending(t *testing.T) {
	m, _ := newTestManager(t)
	ctx := context.Background()
	if _, err := m.Initialize(ctx, "user-a"); err != nil {
		t.Fatal(err)
	}
	if _, err := m.PrepareRotation(ctx, "user-a"); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Rotate(ctx, "user-a"); !errors.Is(err, identity.ErrRotationPending) {
		t.Fatalf("err = %v, want ErrRotationPending", err)
	}
}

func TestResetDiscardsAPendingRotation(t *testing.T) {
	m, store := newTestManager(t)
	ctx := context.Background()
	id, err := m.Initialize(ctx, "user-a")
	if err != nil {
		t.Fatal(err)
	}
	deviceID := id.DeviceID()
	if _, err := m.PrepareRotation(ctx, "user-a"); err != nil {
		t.Fatal(err)
	}
	reset, err := m.Reset(ctx, "user-a")
	if err != nil {
		t.Fatalf("Reset: %v", err)
	}
	if store.keyWithSuffix(".pending") != "" {
		t.Fatal("a reset must not leave a pending rotation behind")
	}
	if reset.DeviceID() == deviceID {
		t.Fatal("a reset must create a new device identity")
	}
	if _, err := m.Initialize(ctx, "user-a"); err != nil {
		t.Fatalf("Initialize after Reset: %v", err)
	}
}

func TestRevokeDiscardsAPendingRotation(t *testing.T) {
	m, store := newTestManager(t)
	ctx := context.Background()
	if _, err := m.Initialize(ctx, "user-a"); err != nil {
		t.Fatal(err)
	}
	if _, err := m.PrepareRotation(ctx, "user-a"); err != nil {
		t.Fatal(err)
	}
	if err := m.Revoke(ctx, "user-a", "lost device"); err != nil {
		t.Fatalf("Revoke: %v", err)
	}
	if store.keyWithSuffix(".pending") != "" {
		t.Fatal("a revocation must not leave a pending rotation behind")
	}
	if _, err := m.Initialize(ctx, "user-a"); !errors.Is(err, identity.ErrRevoked) {
		t.Fatalf("err = %v, want ErrRevoked", err)
	}
}
