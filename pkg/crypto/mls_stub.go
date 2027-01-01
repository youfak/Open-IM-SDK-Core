//go:build !e2ee_cgo || js

package crypto

import "fmt"

// This build has no MLS backend. The Rust MLS module is native-only: it is
// compiled only for targets that are not wasm32, so neither the default
// cgo-free build nor a js/wasm build can provide it. Every operation therefore
// fails with ErrUnimplemented.
//
// This is deliberately not a fallback. A build without a native crypto core
// must not be able to create an MLS device, join a group, seal or open a
// message, and must never look as if it could.

func mlsUnimplemented(op string) error {
	return fmt.Errorf(
		"%s: %w: no native MLS backend in this build (needs -tags e2ee_cgo on a native target; wasm/js does not provide MLS)",
		op, ErrUnimplemented)
}

// NativeMLSLimits reports that this build has no MLS backend.
func NativeMLSLimits() (MLSLimits, error) {
	return MLSLimits{}, mlsUnimplemented("mls limits")
}

// NewMLSDevice reports that this build has no MLS backend.
func NewMLSDevice(identity []byte) (MLSDevice, error) {
	return nil, mlsUnimplemented("mls device new")
}

// NewMLSDeviceFromState reports that this build has no MLS backend.
func NewMLSDeviceFromState(state []byte) (MLSDevice, error) {
	return nil, mlsUnimplemented("mls device from state")
}

// MLSKeyPackageIdentity reports that this build has no MLS backend.
func MLSKeyPackageIdentity(keyPackage []byte) ([]byte, []byte, error) {
	return nil, nil, mlsUnimplemented("mls key package identity")
}
