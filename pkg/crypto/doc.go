// Package crypto is the single entry point for every cryptographic operation
// in the SDK Core.
//
// # Architecture
//
// ADR 0002 fixes single chats to the Signal Protocol and group chats to MLS
// (RFC 9420). This package exposes one Provider abstraction and dispatches to
// the provider that owns a conversation's protocol:
//
//	single chat -> SignalProvider
//	group chat  -> MLSProvider
//
// The two protocols keep separate internal state and separate key material.
// Secret keys are never reused across protocols.
//
// # Invariants
//
// These are enforced by the types and covered by tests; they are not
// conventions that a caller may ignore.
//
//  1. No plaintext fallback. A provider that is not ready, a protocol mismatch,
//     an authentication failure and an unimplemented operation all return an
//     error. None of them ever yields plaintext, and none of them ever yields a
//     success that implies the operation happened.
//  2. No protocol switching. The protocol is decided by the conversation type
//     and is never inferred from a message, a version or a platform name. A
//     conversation never falls back to the other protocol.
//  3. No downgrade. A missing capability, an unsupported version or an
//     unavailable library blocks the operation.
//  4. No secret in an error. Error values carry no key material, plaintext or
//     ciphertext.
//
// # Test doubles
//
// Mock providers live in the subpackage cryptotest so that production code
// cannot import them by accident.
package crypto
