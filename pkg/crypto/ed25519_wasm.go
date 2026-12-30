//go:build js && wasm

package crypto

import (
	"fmt"
	"sync"
	"syscall/js"
)

// wasmSigner is the syscall/js binding to an Ed25519 key that lives inside the
// wasm32 module.
//
// The id is the bridge's own opaque number. The 64 bit handle stays inside the
// bridge, because a JavaScript number cannot hold it and because the private
// key must not become reachable from the Go side.
type wasmSigner struct {
	mu     sync.RWMutex
	bridge js.Value
	id     int
	closed bool
}

// wasmBridge returns the installed bridge after checking the ABI version.
func wasmBridge() (js.Value, error) {
	bridge := js.Global().Get("e2eeCrypto")
	if bridge.IsUndefined() || bridge.IsNull() {
		return js.Undefined(), fmt.Errorf(
			"wasm ed25519: %w: globalThis.e2eeCrypto is not installed (see pkg/crypto/wasmjs/e2ee-crypto.js)",
			ErrNotReady)
	}
	abi := bridge.Get("abiVersion")
	if abi.Type() != js.TypeFunction {
		return js.Undefined(), fmt.Errorf("wasm ed25519: %w: the bridge does not expose abiVersion", ErrNotReady)
	}
	got := uint32(bridge.Call("abiVersion").Int())
	if got != ffiABIVersion {
		return js.Undefined(), fmt.Errorf("wasm ed25519: %w: library reports %d, this build expects %d",
			ErrABIMismatch, got, ffiABIVersion)
	}
	return bridge, nil
}

// callBridge invokes one bridge method and unpacks { status, data }.
func callBridge(bridge js.Value, op string, args ...any) (int32, []byte, error) {
	res := bridge.Call(op, args...)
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
	if !dataVal.IsNull() && !dataVal.IsUndefined() {
		if n := dataVal.Get("length").Int(); n > 0 {
			data = make([]byte, n)
			js.CopyBytesToGo(data, dataVal)
		}
	}
	return status, data, nil
}

// callBridgeHandle invokes a bridge method that returns { status, handle }.
func callBridgeHandle(bridge js.Value, op string, args ...any) (int32, int, error) {
	res := bridge.Call(op, args...)
	if res.IsUndefined() || res.IsNull() {
		return 0, 0, errf("wasm %s: %w: the bridge returned nothing", op, ErrNotReady)
	}
	statusVal := res.Get("status")
	handleVal := res.Get("handle")
	if statusVal.IsUndefined() || handleVal.IsUndefined() {
		return 0, 0, errf("wasm %s: %w: the bridge returned a malformed result", op, ErrNotReady)
	}
	return int32(statusVal.Int()), handleVal.Int(), nil
}

// NewEd25519Signer generates a new device signing key from the host CSPRNG.
func NewEd25519Signer() (Signer, error) {
	bridge, err := wasmBridge()
	if err != nil {
		return nil, err
	}
	status, id, err := callBridgeHandle(bridge, "ed25519Keygen")
	if err != nil {
		return nil, err
	}
	if err := ffiError("wasm ed25519 keygen", status); err != nil {
		return nil, err
	}
	return &wasmSigner{bridge: bridge, id: id}, nil
}

// NewEd25519SignerFromSeed restores a key from a 32 byte secret seed.
func NewEd25519SignerFromSeed(seed []byte) (Signer, error) {
	if err := validateSeed(seed); err != nil {
		return nil, err
	}
	bridge, err := wasmBridge()
	if err != nil {
		return nil, err
	}
	status, id, err := callBridgeHandle(bridge, "ed25519KeyFromSeed", bytesToJS(seed))
	if err != nil {
		return nil, err
	}
	if err := ffiError("wasm ed25519 key from seed", status); err != nil {
		return nil, err
	}
	return &wasmSigner{bridge: bridge, id: id}, nil
}

// VerifyEd25519 verifies a signature over message.
func VerifyEd25519(publicKey, message, signature []byte) error {
	if err := validateVerify(publicKey, signature); err != nil {
		return err
	}
	bridge, err := wasmBridge()
	if err != nil {
		return err
	}
	status, _, err := callBridge(bridge, "ed25519Verify",
		bytesToJS(publicKey), bytesToJS(message), bytesToJS(signature))
	if err != nil {
		return err
	}
	return ffiError("wasm ed25519 verify", status)
}

// PublicKey implements Signer.
func (s *wasmSigner) PublicKey() ([]byte, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.closed {
		return nil, fmt.Errorf("wasm ed25519 public key: %w", ErrInvalidHandle)
	}
	status, data, err := callBridge(s.bridge, "ed25519PublicKey", s.id)
	if err != nil {
		return nil, err
	}
	if err := ffiError("wasm ed25519 public key", status); err != nil {
		return nil, err
	}
	if len(data) != Ed25519PublicKeyLen {
		return nil, errf("wasm ed25519 public key: %w: bridge returned %d bytes",
			ErrNotReady, len(data))
	}
	return data, nil
}

// Sign implements Signer.
func (s *wasmSigner) Sign(message []byte) ([]byte, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.closed {
		return nil, fmt.Errorf("wasm ed25519 sign: %w", ErrInvalidHandle)
	}
	status, data, err := callBridge(s.bridge, "ed25519Sign", s.id, bytesToJS(message))
	if err != nil {
		return nil, err
	}
	if err := ffiError("wasm ed25519 sign", status); err != nil {
		return nil, err
	}
	if len(data) != Ed25519SignatureLen {
		return nil, errf("wasm ed25519 sign: %w: bridge returned %d bytes", ErrNotReady, len(data))
	}
	return data, nil
}

// ExportSeed implements Signer.
//
// The seed is returned to the caller, who must place it in protected storage
// and wipe the buffer. The bridge zeroes its own wasm buffers.
func (s *wasmSigner) ExportSeed() ([]byte, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.closed {
		return nil, fmt.Errorf("wasm ed25519 export seed: %w", ErrInvalidHandle)
	}
	status, data, err := callBridge(s.bridge, "ed25519ExportSeed", s.id)
	if err != nil {
		return nil, err
	}
	if err := ffiError("wasm ed25519 export seed", status); err != nil {
		return nil, err
	}
	if len(data) != Ed25519SeedLen {
		Wipe(data)
		return nil, errf("wasm ed25519 export seed: %w: bridge returned %d bytes",
			ErrNotReady, len(data))
	}
	return data, nil
}

// Close implements Signer. It is idempotent.
func (s *wasmSigner) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	s.closed = true
	status, _, err := callBridge(s.bridge, "ed25519KeyRelease", s.id)
	if err != nil {
		return err
	}
	return ffiError("wasm ed25519 release", status)
}
