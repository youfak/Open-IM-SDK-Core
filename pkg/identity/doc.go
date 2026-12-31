// Package identity owns the device identity of this installation: the logical
// device identifier, the device signing key, the protected storage that keeps
// both across restarts, and the local trust state of other devices.
//
// # Scope
//
// This package implements task T2.4 of the Secure OpenIM workspace. It creates
// and restores a device identity, keeps the signing key inside the crypto core
// behind an opaque handle, persists it through a platform secure storage
// adapter, and maintains the local trust records of other devices.
//
// # What it deliberately does not do
//
//   - It does not build the canonical signing inputs of
//     docs/protocol/device-signature-inputs.md. Those belong to the protocol
//     layer (tasks T2.6 and T2.7); this package verifies signatures over bytes
//     it is handed.
//   - It does not talk to the server. Registration, authorization and
//     revocation are server side (T2.3) and are driven by the protocol layer.
//   - It implements only the Windows DPAPI adapter (NewDPAPIStore). No other
//     platform adapter exists yet, and on non-Windows builds NewDPAPIStore
//     refuses with ErrSecureStorageUnavailable. NewManager still refuses a
//     nil storage and never falls back to an unprotected one.
//
// # Trust boundary
//
// A device identity is an identifier plus a signing key. The device ID alone
// proves nothing: it is never a credential, and no trust decision is ever made
// from its value. Trust comes from a signature by a device signing key that an
// already trusted device authorized.
package identity
