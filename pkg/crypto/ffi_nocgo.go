//go:build !e2ee_cgo || js

// This file exists so that the cgo-free build has a place to document the
// difference between the two build modes. It intentionally declares nothing.
//
// Default build (no e2ee_cgo tag): the package is cgo-free, so gomobile bind,
// cross-compilation and the wasm build keep working unchanged. NativeAEAD is
// not available.
//
// Tagged build (-tags e2ee_cgo): pkg/crypto/provider_cgo.go is compiled and
// links libe2ee_crypto_core. The caller must provide the library path, for
// example:
//
//	CGO_ENABLED=1 CGO_LDFLAGS="<path>/e2ee-crypto-core/target/release/libe2ee_crypto_core.a" \
//	  go test -tags e2ee_cgo ./pkg/crypto/...
//
// On Windows the archive must be named explicitly and the system libraries the
// Rust standard library needs must follow it:
//
//	CGO_LDFLAGS="<archive> -lws2_32 -lbcrypt -luserenv -lntdll"
package crypto
