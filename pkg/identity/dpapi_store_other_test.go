//go:build !windows

package identity

import (
	"errors"
	"os"
	"testing"
)

// On a non-Windows build NewDPAPIStore is a stub: it must refuse with the
// existing unavailable-storage error and must not create or write anything.
func TestDPAPIStoreIsUnavailableOffWindows(t *testing.T) {
	dir := t.TempDir()
	store, err := NewDPAPIStore(dir)
	if store != nil {
		t.Fatalf("NewDPAPIStore returned %T on a non-Windows build, want nil", store)
	}
	if !errors.Is(err, ErrSecureStorageUnavailable) {
		t.Fatalf("err = %v, want ErrSecureStorageUnavailable", err)
	}
	if m, err := NewManager(store); m != nil || !errors.Is(err, ErrSecureStorageUnavailable) {
		t.Fatalf("NewManager(stub) = (%v, %v), want (nil, ErrSecureStorageUnavailable)", m, err)
	}
	entries, rerr := os.ReadDir(dir)
	if rerr != nil {
		t.Fatalf("ReadDir: %v", rerr)
	}
	if len(entries) != 0 {
		t.Fatalf("a non-Windows stub must not write anything, found %d entries", len(entries))
	}
}
