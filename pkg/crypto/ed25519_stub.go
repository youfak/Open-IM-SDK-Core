//go:build (!e2ee_cgo && !js) || (js && !wasm)

package crypto

import "fmt"

// This build has no Ed25519 backend: the native binding needs the e2ee_cgo
// tag and the static library, and the Web binding needs js/wasm and the
// JavaScript bridge. Every operation therefore fails with ErrUnimplemented.
//
// This is deliberately not a fallback. A build without a crypto core must not
// be able to generate, sign, verify or export a key, and must never look as if
// it could.

// NewEd25519Signer reports that this build cannot generate a key.
func NewEd25519Signer() (Signer, error) {
	return nil, fmt.Errorf(
		"ed25519 keygen: %w: no backend in this build (native needs -tags e2ee_cgo, web needs js/wasm)",
		ErrUnimplemented)
}

// NewEd25519SignerFromSeed reports that this build cannot restore a key.
func NewEd25519SignerFromSeed(seed []byte) (Signer, error) {
	if err := validateSeed(seed); err != nil {
		return nil, err
	}
	return nil, fmt.Errorf(
		"ed25519 key from seed: %w: no backend in this build (native needs -tags e2ee_cgo, web needs js/wasm)",
		ErrUnimplemented)
}

// VerifyEd25519 reports that this build cannot verify a signature.
func VerifyEd25519(publicKey, message, signature []byte) error {
	if err := validateVerify(publicKey, signature); err != nil {
		return err
	}
	return fmt.Errorf(
		"ed25519 verify: %w: no backend in this build (native needs -tags e2ee_cgo, web needs js/wasm)",
		ErrUnimplemented)
}
