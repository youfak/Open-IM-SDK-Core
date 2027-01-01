// Copyright © 2023 OpenIM SDK. All rights reserved.
//
// Licensed under the GNU Affero General Public License, version 3.

// Package devicesig builds the canonical signing inputs of
// docs/protocol/device-signature-inputs.md.
//
// # Scope
//
// Every device trust operation is authenticated by an Ed25519 signature over a
// canonical CBOR array, never over a protobuf serialization: two runtimes must
// produce the same signed bytes. This package produces those bytes for the nine
// operations whose input the SDK Core builds itself:
//
//	device.register, device.authorize, device.revoke, device.rotate,
//	device.directory-entry, device.token-binding, directory.checkpoint,
//	device.key-package, device.key-package-fetch
//
// The tenth domain, device.capability-report, is owned by package capability,
// which builds it from a Declaration. Both encoders are checked against the same
// cross-language vectors in docs/protocol/device-signature-vectors.json, so
// neither can drift from the specification without a test failing.
//
// # What it deliberately does not do
//
//   - It implements no cryptography. It never signs and never verifies: the
//     signature is produced by the crypto core through pkg/identity.
//   - It does not decide whether an operation is allowed. Trust, authorization
//     and revocation rules live in the protocol layer and on the server.
//   - It does not build a request message. It only returns the bytes to sign.
//
// # Trust boundary
//
// A signing input is public data: identifiers, public keys and timestamps. It
// never carries a private key, a seed, a session secret or a plaintext message.
// An unknown algorithm or an unknown input version is refused instead of being
// interpreted, and a malformed field is refused instead of being normalised
// into something signable.
package devicesig
