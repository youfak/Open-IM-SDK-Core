package identity_test

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"github.com/openimsdk/openim-sdk-core/v3/pkg/crypto"
	"github.com/openimsdk/openim-sdk-core/v3/pkg/identity"
)

func trustRecord(deviceID identity.DeviceID, keyVersion uint32, state identity.TrustState, dirVersion int64) identity.TrustRecord {
	return identity.TrustRecord{
		UserID:           "user-b",
		DeviceID:         deviceID,
		SigningPublicKey: bytes.Repeat([]byte{0x11}, crypto.Ed25519PublicKeyLen),
		KeyVersion:       keyVersion,
		State:            state,
		AuthorizedBy:     identity.DeviceID("00000000-0000-4000-8000-000000000001"),
		DirectoryVersion: dirVersion,
	}
}

func newPeerDeviceID(t *testing.T) identity.DeviceID {
	t.Helper()
	id, err := identity.NewDeviceID()
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func TestTrustStateMachine(t *testing.T) {
	m, _ := newTestManager(t)
	trust := m.Trust()
	ctx := context.Background()
	device := newPeerDeviceID(t)

	if err := trust.Put(ctx, "user-a", trustRecord(device, 1, identity.TrustPending, 1)); err != nil {
		t.Fatalf("a first record must be accepted: %v", err)
	}

	if err := trust.Authorize(ctx, "user-a", trustRecord(device, 1, identity.TrustPending, 2)); err != nil {
		t.Fatalf("PENDING -> ACTIVE must be allowed: %v", err)
	}
	got, err := trust.Get(ctx, "user-a", device)
	if err != nil {
		t.Fatal(err)
	}
	if got.State != identity.TrustActive {
		t.Fatalf("state = %q, want ACTIVE", got.State)
	}

	// ACTIVE -> PENDING is a downgrade and must be refused.
	if err := trust.Put(ctx, "user-a", trustRecord(device, 1, identity.TrustPending, 3)); !errors.Is(err, identity.ErrIllegalTransition) {
		t.Fatalf("ACTIVE -> PENDING: err = %v, want ErrIllegalTransition", err)
	}

	// A key rotation of an active device keeps it ACTIVE.
	if err := trust.UpdateKey(ctx, "user-a", device,
		bytes.Repeat([]byte{0x22}, crypto.Ed25519PublicKeyLen), 2, 4); err != nil {
		t.Fatalf("a key rotation of an active device must be allowed: %v", err)
	}

	// A key version that moves backwards is refused.
	if err := trust.Put(ctx, "user-a", trustRecord(device, 1, identity.TrustActive, 5)); !errors.Is(err, identity.ErrIllegalTransition) {
		t.Fatalf("a lower key version: err = %v, want ErrIllegalTransition", err)
	}

	if err := trust.Revoke(ctx, "user-a", device, 6); err != nil {
		t.Fatalf("ACTIVE -> REVOKED must be allowed: %v", err)
	}

	// REVOKED is terminal.
	if err := trust.Put(ctx, "user-a", trustRecord(device, 2, identity.TrustActive, 7)); !errors.Is(err, identity.ErrIllegalTransition) {
		t.Fatalf("REVOKED -> ACTIVE: err = %v, want ErrIllegalTransition", err)
	}
	if err := trust.Put(ctx, "user-a", trustRecord(device, 1, identity.TrustRevoked, 8)); !errors.Is(err, identity.ErrIllegalTransition) {
		t.Fatalf("a revoked device must not change its key: %v", err)
	}

	// Repeating the same revocation is harmless.
	if err := trust.Revoke(ctx, "user-a", device, 9); err != nil {
		t.Fatalf("an idempotent revocation must be accepted: %v", err)
	}
}

func TestDirectoryRollbackIsRefused(t *testing.T) {
	m, _ := newTestManager(t)
	trust := m.Trust()
	ctx := context.Background()
	device := newPeerDeviceID(t)

	if err := trust.Put(ctx, "user-a", trustRecord(device, 1, identity.TrustPending, 5)); err != nil {
		t.Fatal(err)
	}
	if err := trust.Put(ctx, "user-a", trustRecord(device, 1, identity.TrustActive, 4)); !errors.Is(err, identity.ErrDirectoryRollback) {
		t.Fatalf("err = %v, want ErrDirectoryRollback", err)
	}
}

func TestRevokingAnUnknownDeviceIsAnError(t *testing.T) {
	m, _ := newTestManager(t)
	trust := m.Trust()
	if err := trust.Revoke(context.Background(), "user-a", newPeerDeviceID(t), 1); !errors.Is(err, identity.ErrNotFound) {
		t.Fatalf("err = %v, want ErrNotFound", err)
	}
}

func TestOnlyAnActiveDeviceMayRotateItsKey(t *testing.T) {
	m, _ := newTestManager(t)
	trust := m.Trust()
	ctx := context.Background()
	device := newPeerDeviceID(t)

	if err := trust.Put(ctx, "user-a", trustRecord(device, 1, identity.TrustPending, 1)); err != nil {
		t.Fatal(err)
	}
	err := trust.UpdateKey(ctx, "user-a", device,
		bytes.Repeat([]byte{0x33}, crypto.Ed25519PublicKeyLen), 2, 2)
	if !errors.Is(err, identity.ErrIllegalTransition) {
		t.Fatalf("err = %v, want ErrIllegalTransition", err)
	}
}

func TestInvalidTrustRecordsAreRefused(t *testing.T) {
	m, _ := newTestManager(t)
	trust := m.Trust()
	ctx := context.Background()
	device := newPeerDeviceID(t)

	shortKey := trustRecord(device, 1, identity.TrustPending, 1)
	shortKey.SigningPublicKey = []byte{1, 2, 3}

	cases := []struct {
		name    string
		account string
		rec     identity.TrustRecord
	}{
		{"bad device id", "user-a", trustRecord(identity.DeviceID("nope"), 1, identity.TrustPending, 1)},
		{"short public key", "user-a", shortKey},
		{"key version zero", "user-a", trustRecord(device, 0, identity.TrustPending, 1)},
		{"unknown state", "user-a", trustRecord(device, 1, identity.TrustState("MAYBE"), 1)},
		{"empty account", "", trustRecord(device, 1, identity.TrustPending, 1)},
	}

	for _, c := range cases {
		if err := trust.Put(ctx, c.account, c.rec); err == nil {
			t.Fatalf("%s: an invalid record must be refused", c.name)
		}
	}
}

func TestTrustRecordsSurviveARestart(t *testing.T) {
	store := newMemStore()
	m, err := identity.NewManager(store, identity.WithSignerFactory(stdFactory{}))
	if err != nil {
		t.Fatal(err)
	}
	device := newPeerDeviceID(t)
	if err := m.Trust().Put(context.Background(), "user-a",
		trustRecord(device, 1, identity.TrustPending, 1)); err != nil {
		t.Fatal(err)
	}
	if err := m.Close(); err != nil {
		t.Fatal(err)
	}

	m2, err := identity.NewManager(store, identity.WithSignerFactory(stdFactory{}))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = m2.Close() }()

	records, err := m2.Trust().List(context.Background(), "user-a")
	if err != nil {
		t.Fatal(err)
	}
	if len(records) != 1 || records[0].DeviceID != device {
		t.Fatalf("records = %+v, want one record for %s", records, device)
	}

	// An account without records returns an empty list, not an error.
	empty, err := m2.Trust().List(context.Background(), "user-b")
	if err != nil {
		t.Fatalf("List for an unknown account: %v", err)
	}
	if len(empty) != 0 {
		t.Fatalf("expected no records, got %d", len(empty))
	}
}
