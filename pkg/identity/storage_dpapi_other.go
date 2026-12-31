//go:build !windows

package identity

import "fmt"

// NewDPAPIStore has no implementation on this platform.
//
// Windows DPAPI does not exist here, and this package never substitutes a
// weaker or unprotected store: the call refuses with
// ErrSecureStorageUnavailable, the same error the package uses when no secure
// storage is configured, and writes nothing.
func NewDPAPIStore(dir string) (SecureStorage, error) {
	return nil, fmt.Errorf("identity: dpapi secure storage: %w: only available on Windows", ErrSecureStorageUnavailable)
}
