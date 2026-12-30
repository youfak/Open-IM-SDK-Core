//go:build js && wasm

package crypto

import (
	"fmt"
	"syscall/js"
)

// WasmAEAD is the syscall/js binding to the e2ee-crypto-core wasm32 module.
//
// The module is instantiated by the JavaScript bridge in
// wasmjs/e2ee-crypto.js, which also supplies the only host import the module
// needs: e2ee_host.e2ee_host_random_fill, backed by crypto.getRandomValues.
// The bridge installs itself as globalThis.e2eeCrypto.
//
// When the bridge is missing the provider refuses to work. There is no
// fallback: an absent entropy source or an absent library must never be
// papered over with a weaker path.
type WasmAEAD struct {
	bridge js.Value
}

// NewWasmAEAD returns the wasm AEAD after checking the ABI version.
//
// A module that reports a different ABI version is rejected: a mismatch means
// struct layouts, buffer ownership or status codes may have changed, and
// continuing could read freed memory or misinterpret a status code as success.
func NewWasmAEAD() (*WasmAEAD, error) {
	bridge := js.Global().Get("e2eeCrypto")
	if bridge.IsUndefined() || bridge.IsNull() {
		return nil, fmt.Errorf("wasm aead: %w: globalThis.e2eeCrypto is not installed (see pkg/crypto/wasmjs/e2ee-crypto.js)", ErrNotReady)
	}
	abi := bridge.Get("abiVersion")
	if abi.Type() != js.TypeFunction {
		return nil, fmt.Errorf("wasm aead: %w: the bridge does not expose abiVersion", ErrNotReady)
	}
	got := uint32(bridge.Call("abiVersion").Int())
	if got != ffiABIVersion {
		return nil, fmt.Errorf("wasm aead: %w: library reports %d, this build expects %d",
			ErrABIMismatch, got, ffiABIVersion)
	}
	return &WasmAEAD{bridge: bridge}, nil
}

// Version returns the crate version of the loaded module.
func (w *WasmAEAD) Version() (string, error) {
	status, data, err := w.call("version")
	if err != nil {
		return "", err
	}
	if err := ffiError("wasm version", status); err != nil {
		return "", err
	}
	return string(data), nil
}

// Seal encrypts plaintext and returns plaintext||tag.
//
// The nonce is supplied by the caller and must never be reused with the same
// key; this layer never generates one.
func (w *WasmAEAD) Seal(key, nonce, aad, plaintext []byte) ([]byte, error) {
	if len(key) != ffiKeyLen {
		return nil, fmt.Errorf("wasm seal: %w: key length %d", ErrProtocolMismatch, len(key))
	}
	if len(nonce) != ffiNonceLen {
		return nil, fmt.Errorf("wasm seal: %w: nonce length %d", ErrProtocolMismatch, len(nonce))
	}
	status, data, err := w.call("seal",
		bytesToJS(key), bytesToJS(nonce), bytesToJS(aad), bytesToJS(plaintext))
	if err != nil {
		return nil, err
	}
	if err := ffiError("wasm seal", status); err != nil {
		return nil, err
	}
	return data, nil
}

// Open decrypts ciphertext, which must be plaintext||tag.
//
// A truncated ciphertext, a modified ciphertext, a different key, a different
// nonce and different associated data all return ErrAuthenticationFailed. The
// reason is never reported, and a failed call never returns a partial
// plaintext: the bridge returns an empty buffer for every non-zero status.
func (w *WasmAEAD) Open(key, nonce, aad, ciphertext []byte) ([]byte, error) {
	if len(key) != ffiKeyLen {
		return nil, fmt.Errorf("wasm open: %w: key length %d", ErrProtocolMismatch, len(key))
	}
	if len(nonce) != ffiNonceLen {
		return nil, fmt.Errorf("wasm open: %w: nonce length %d", ErrProtocolMismatch, len(nonce))
	}
	if len(ciphertext) < ffiTagLen {
		return nil, fmt.Errorf("wasm open: %w", ErrAuthenticationFailed)
	}
	status, data, err := w.call("open",
		bytesToJS(key), bytesToJS(nonce), bytesToJS(aad), bytesToJS(ciphertext))
	if err != nil {
		return nil, err
	}
	if err := ffiError("wasm open", status); err != nil {
		return nil, err
	}
	return data, nil
}

// RandomFill fills buf with cryptographically secure random bytes.
//
// The bytes come from the host CSPRNG through the bridge. When the host cannot
// supply them the call fails; it never returns predictable bytes.
func (w *WasmAEAD) RandomFill(buf []byte) error {
	if len(buf) == 0 {
		return nil
	}
	status, data, err := w.call("randomFill", len(buf))
	if err != nil {
		return err
	}
	if err := ffiError("wasm random", status); err != nil {
		return err
	}
	if len(data) != len(buf) {
		return errf("wasm random: %w: bridge returned %d bytes for a %d byte request",
			ErrNotReady, len(data), len(buf))
	}
	copy(buf, data)
	return nil
}

// call invokes one bridge method and unpacks { status, data }.
func (w *WasmAEAD) call(op string, args ...any) (int32, []byte, error) {
	res := w.bridge.Call(op, args...)
	if res.IsUndefined() || res.IsNull() {
		return 0, nil, errf("wasm %s: %w: the bridge returned nothing", op, ErrNotReady)
	}
	statusVal := res.Get("status")
	dataVal := res.Get("data")
	if statusVal.IsUndefined() || dataVal.IsUndefined() {
		return 0, nil, errf("wasm %s: %w: the bridge returned a malformed result", op, ErrNotReady)
	}
	status := int32(statusVal.Int())
	var data []byte
	if !dataVal.IsNull() {
		if n := dataVal.Get("length").Int(); n > 0 {
			data = make([]byte, n)
			js.CopyBytesToGo(data, dataVal)
		}
	}
	return status, data, nil
}

// bytesToJS copies a Go slice into a fresh Uint8Array. The copy is owned by the
// JavaScript side; the bridge zeroes its own wasm buffers, not this one.
func bytesToJS(b []byte) js.Value {
	arr := js.Global().Get("Uint8Array").New(len(b))
	if len(b) > 0 {
		js.CopyBytesToJS(arr, b)
	}
	return arr
}
