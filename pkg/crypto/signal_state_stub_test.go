//go:build !e2ee_cgo || js

package crypto

import (
	"errors"
	"testing"
)

// A build without a native crypto core must refuse to restore a device as
// well: a caller must never receive something that looks like a working
// device.
func TestSignalStateRestoreIsRefusedWithoutANativeBackend(t *testing.T) {
	device, err := NewSignalDeviceFromState("alice", 1, []byte{1, 2, 3})
	if device != nil {
		t.Fatalf("NewSignalDeviceFromState returned a device in a build without a native backend")
	}
	if !errors.Is(err, ErrUnimplemented) {
		t.Fatalf("NewSignalDeviceFromState error = %v, want ErrUnimplemented", err)
	}
}
