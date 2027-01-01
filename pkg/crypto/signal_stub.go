//go:build !e2ee_cgo || js

package crypto

import "fmt"

// This build has no Signal backend. The Rust Signal module is native-only: it
// is compiled only for targets that are not wasm32, so neither the default
// cgo-free build nor a js/wasm build can provide it. Every operation therefore
// fails with ErrUnimplemented.
//
// This is deliberately not a fallback. A build without a native crypto core
// must not be able to create a Signal device, agree a session, seal or open a
// message, and must never look as if it could. wasm/js does not provide
// Signal at all: the native-only Rust exports do not exist in the wasm32
// module.

// SignalBundleIdentity reports that this build has no Signal backend.
func SignalBundleIdentity(bundle []byte) ([]byte, uint32, error) {
	return nil, 0, fmt.Errorf(
		"signal bundle identity: %w: no native Signal backend in this build (needs -tags e2ee_cgo on a native target; wasm/js does not provide Signal)",
		ErrUnimplemented)
}

// NewSignalDeviceFromState reports that this build has no Signal backend.
func NewSignalDeviceFromState(account string, deviceID uint32, state []byte) (SignalDevice, error) {
	return nil, fmt.Errorf(
		"signal device from state: %w: no native Signal backend in this build (needs -tags e2ee_cgo on a native target; wasm/js does not provide Signal)",
		ErrUnimplemented)
}

// NewSignalDevice reports that this build has no Signal backend.
func NewSignalDevice(account string, deviceID uint32) (SignalDevice, error) {
	return nil, fmt.Errorf(
		"signal device new: %w: no native Signal backend in this build (needs -tags e2ee_cgo on a native target; wasm/js does not provide Signal)",
		ErrUnimplemented)
}
