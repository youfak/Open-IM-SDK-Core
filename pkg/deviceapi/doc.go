// Copyright © 2023 OpenIM SDK. All rights reserved.
// Licensed under the GNU Affero General Public License, version 3.

// Package deviceapi is the SDK side of the device trust service
// (AGENTS.md sections 11 and 35, ADR 0004).
//
// It turns the local device identity of package identity into signed requests
// and posts them to the /device/* HTTP routes of the server. It owns no key
// material: the device signing key stays inside the crypto core behind package
// identity, and every signature is produced by that key over the canonical CBOR
// signing input of package devicesig.
//
// What this package deliberately does not do:
//
//   - It never logs a request body, a response body, a token, a signature or key
//     material. It has no logger at all; the transport it uses already redacts
//     them (DEC-81 B4).
//   - It never decides trust. The server decides whether a device may act, and
//     the caller decides what a response means for the user.
//   - It never falls back. A refused signature, an unknown signature input
//     version, an empty response, a reached device limit or an exhausted key
//     package inventory is returned to the caller as an error; nothing is
//     retried in a weaker form and nothing is sent in the clear.
//
// One gap is recorded here rather than papered over.
//
//  1. RotateDeviceKeys takes the new public material as input and does not
//     create it. The rotation signature is made by the current signing key and
//     binds the new public material, so the new key must exist before the
//     request is signed. Package identity now prepares, commits, aborts and
//     resolves such a rotation (PrepareRotation, CommitRotation,
//     AbortRotation, ResolvePendingRotation), and package deviceenroll drives
//     it end to end with Session.RotateKeys and RecoverPendingRotation, and
//     open_im_sdk exposes it to an application with RotateDeviceKeys and
//     ResolvePendingDeviceRotation. What is still missing is the protocol key
//     material: the identity key this device speaks with after the rotation is
//     supplied by the caller, so no rotation of a Signal or MLS identity key
//     is driven from here.
//
// Material that has not been verified never leaves this package. The server
// stores the operation that carried a signature and returns it with the
// material, so VerifiedDirectoryEntries and FetchVerifiedKeyPackage rebuild
// the signed bytes themselves and refuse a page or a package whose signature
// does not verify. The unverified paths are unexported for that reason.
//
// A record written before the server carried that context back cannot be
// verified at all: it yields ErrSignatureNotVerifiable and must not be
// trusted. Such material has to be republished by a device that may act; this
// package never reconstructs a missing operation, and no caller may treat the
// material as verified in the meantime.
package deviceapi
