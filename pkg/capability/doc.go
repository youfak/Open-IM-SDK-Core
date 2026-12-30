// Copyright © 2023 OpenIM SDK. All rights reserved.
//
// Licensed under the GNU Affero General Public License, version 3.

// Package capability builds and evaluates client capability declarations
// (AGENTS.md section 45).
//
// A declaration states what this build can do. It is signed by the device
// signing key, so it cannot be replayed across devices, accounts, tenants or
// older capability versions. It never grants anything by itself and never
// substitutes for actual protocol verification: it only records what a build
// says it can do, so that the intersection with the minimum policy of a
// conversation can be computed.
//
// Three rules are load bearing and must never be relaxed:
//
//   - A missing security-required capability blocks the operation. It is never
//     resolved by falling back to plaintext.
//   - An option nobody understands must never be ignored when it is mandatory.
//   - A build below the minimum secure version of the deployment is refused,
//     never downgraded.
//
// The package deliberately depends on no protocol package: it speaks plain Go
// types, so this module keeps building against the protocol version pinned in
// its own go.mod. A transport adapter maps these types to the wire.
//
// WebRTC and media end-to-end encryption are off in this phase. A declaration
// that claims either is refused instead of being signed.
package capability
