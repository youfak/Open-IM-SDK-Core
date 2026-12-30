package identity_test

import (
	"context"
	"errors"
	"testing"

	"github.com/openimsdk/openim-sdk-core/v3/pkg/identity"
)

// The tests in this file need no device signing key, so they run in every
// build, including one without a crypto core. Everything that needs a key
// lives in manager_test.go and only builds under -tags e2ee_cgo or js/wasm.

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
