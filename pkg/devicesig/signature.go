// Copyright © 2023 OpenIM SDK. All rights reserved.
//
// Licensed under the GNU Affero General Public License, version 3.

package devicesig

import (
	"errors"
	"unicode/utf8"
)

// SignatureInputVersion is the version of the canonical signing input. A
// request that names any other version must be refused, never interpreted.
const SignatureInputVersion = "openim.device.sig.v1"

// SignatureAlgorithmEd25519 is the only algorithm identifier this build speaks.
// Downgrading to anything else is forbidden.
const SignatureAlgorithmEd25519 = "ed25519"

// Signing domains. The domain is part of the signed bytes, so a signature made
// for one operation can never be replayed as another.
const (
	DomainRegister            = "device.register"
	DomainAuthorize           = "device.authorize"
	DomainRevoke              = "device.revoke"
	DomainRotate              = "device.rotate"
	DomainDirectoryEntry      = "device.directory-entry"
	DomainTokenBinding        = "device.token-binding"
	DomainDirectoryCheckpoint = "directory.checkpoint"
	// DomainKeyPackage authenticates one uploaded key package: the material is
	// opaque to the server, so the device signing key binds it to the device,
	// the protocol, the suite and the expiry.
	DomainKeyPackage = "device.key-package"
	// DomainKeyPackageFetch authenticates a request to consume one key package
	// of another device. An unauthorized device must never receive key
	// material, so the requester signs as well.
	DomainKeyPackageFetch = "device.key-package-fetch"
	// DomainCapabilityReport is built by package capability from a
	// Declaration. It is listed here so that a caller can check the domain of
	// a declaration without importing that package.
	DomainCapabilityReport = "device.capability-report"
)

// Errors of this package. None of them ever carries key material.
var (
	ErrSignatureAlgorithm = errors.New("devicesig: unsupported signature algorithm")
	ErrSignatureVersion   = errors.New("devicesig: unsupported signature input version")
	ErrEmptyDomain        = errors.New("devicesig: the signing domain must not be empty")
	ErrNegativeValue      = errors.New("devicesig: a numeric field must not be negative")
	ErrInvalidText        = errors.New("devicesig: a text field is not valid UTF-8")
)

// Header is the common prefix of every signing input.
//
// TenantID identifies the service instance, so a signature made against one
// deployment cannot be replayed against another. UserID is the account of the
// signer. OperationID identifies this operation. IssuedAt and ExpiresAt are Unix
// milliseconds; ExpiresAt is 0 when the operation has no expiry.
type Header struct {
	TenantID    string
	UserID      string
	OperationID string
	IssuedAt    int64
	ExpiresAt   int64
}

// RequireAlgorithmAndVersion refuses anything this build does not speak.
//
// The check is exact on purpose: an unknown algorithm or an unknown signature
// input version must never be interpreted, and there is no fallback.
func RequireAlgorithmAndVersion(algorithm, inputVersion string) error {
	if algorithm != SignatureAlgorithmEd25519 {
		return ErrSignatureAlgorithm
	}
	if inputVersion != SignatureInputVersion {
		return ErrSignatureVersion
	}
	return nil
}

// input writes one canonical signing input.
//
// The first error is sticky and a refused input never returns bytes, not even a
// prefix: a partially written signing input must never reach a signer.
type input struct {
	enc encoder
	err error
}

func newInput(domain string, h Header, tail int) *input {
	in := &input{}
	if domain == "" {
		in.err = ErrEmptyDomain
		return in
	}
	in.enc.array(8 + tail)
	in.text(SignatureInputVersion)
	in.text(SignatureAlgorithmEd25519)
	in.text(domain)
	in.text(h.TenantID)
	in.text(h.UserID)
	in.text(h.OperationID)
	in.unsigned(h.IssuedAt)
	in.unsigned(h.ExpiresAt)
	return in
}

func (in *input) text(s string) {
	if in.err != nil {
		return
	}
	if !utf8.ValidString(s) {
		in.err = ErrInvalidText
		return
	}
	in.enc.text(s)
}

func (in *input) bytes(b []byte) {
	if in.err != nil {
		return
	}
	in.enc.bytes(b)
}

func (in *input) unsigned(v int64) {
	if in.err != nil {
		return
	}
	if v < 0 {
		in.err = ErrNegativeValue
		return
	}
	in.enc.unsigned(uint64(v))
}

func (in *input) boolean(v bool) {
	if in.err != nil {
		return
	}
	in.enc.boolean(v)
}

func (in *input) result() ([]byte, error) {
	if in.err != nil {
		return nil, in.err
	}
	return in.enc.buf, nil
}

// RegisterSigningInput is signed by the device being registered: it proves the
// caller holds the private half of the device signing key.
func RegisterSigningInput(h Header, targetDeviceID string, targetSigningPublicKey, targetIdentityPublicKey, targetMLSSignaturePublicKey []byte, keyVersion, platform int64) ([]byte, error) {
	in := newInput(DomainRegister, h, 6)
	in.text(targetDeviceID)
	in.bytes(targetSigningPublicKey)
	in.bytes(targetIdentityPublicKey)
	in.bytes(targetMLSSignaturePublicKey)
	in.unsigned(keyVersion)
	in.unsigned(platform)
	return in.result()
}

// AuthorizeSigningInput is signed by an already trusted device that has the
// right to authorize another device.
func AuthorizeSigningInput(h Header, authorizingDeviceID, targetDeviceID string, targetSigningPublicKey, targetIdentityPublicKey, targetMLSSignaturePublicKey []byte, keyVersion int64, challengeID string, challengeNonce []byte, sessionID string, directoryVersion int64) ([]byte, error) {
	in := newInput(DomainAuthorize, h, 10)
	in.text(authorizingDeviceID)
	in.text(targetDeviceID)
	in.bytes(targetSigningPublicKey)
	in.bytes(targetIdentityPublicKey)
	in.bytes(targetMLSSignaturePublicKey)
	in.unsigned(keyVersion)
	in.text(challengeID)
	in.bytes(challengeNonce)
	in.text(sessionID)
	in.unsigned(directoryVersion)
	return in.result()
}

// RevokeSigningInput is signed by a device that has the right to revoke.
func RevokeSigningInput(h Header, authorizingDeviceID, targetDeviceID string, expectedDirectoryVersion int64, revokesTrust, revokeAllOtherDevices bool, reason string) ([]byte, error) {
	in := newInput(DomainRevoke, h, 6)
	in.text(authorizingDeviceID)
	in.text(targetDeviceID)
	in.unsigned(expectedDirectoryVersion)
	in.boolean(revokesTrust)
	in.boolean(revokeAllOtherDevices)
	in.text(reason)
	return in.result()
}

// RotateSigningInput is signed by the device itself with its current signing
// key, and binds the new public material.
func RotateSigningInput(h Header, deviceID string, oldKeyVersion, newKeyVersion int64, newSigningPublicKey, newIdentityPublicKey, newMLSSignaturePublicKey []byte) ([]byte, error) {
	in := newInput(DomainRotate, h, 6)
	in.text(deviceID)
	in.unsigned(oldKeyVersion)
	in.unsigned(newKeyVersion)
	in.bytes(newSigningPublicKey)
	in.bytes(newIdentityPublicKey)
	in.bytes(newMLSSignaturePublicKey)
	return in.result()
}

// DirectoryEntrySigningInput is signed by the device that publishes the entry.
// The server assigned sequence and directory version are deliberately absent:
// the client cannot know them when it signs.
func DirectoryEntrySigningInput(h Header, deviceID string, signingPublicKey, identityPublicKey, signedPreKey []byte, signedPreKeyID int64, mlsSignaturePublicKey []byte, keyVersion int64) ([]byte, error) {
	in := newInput(DomainDirectoryEntry, h, 7)
	in.text(deviceID)
	in.bytes(signingPublicKey)
	in.bytes(identityPublicKey)
	in.bytes(signedPreKey)
	in.unsigned(signedPreKeyID)
	in.bytes(mlsSignaturePublicKey)
	in.unsigned(keyVersion)
	return in.result()
}

// TokenBindingSigningInput is signed by the device that asks for a token, so a
// token can be bound to a device instead of only to an account and platform.
func TokenBindingSigningInput(h Header, deviceID string, platformID, keyVersion int64) ([]byte, error) {
	in := newInput(DomainTokenBinding, h, 3)
	in.text(deviceID)
	in.unsigned(platformID)
	in.unsigned(keyVersion)
	return in.result()
}

// DirectoryCheckpointSigningInput is signed by the independent server directory
// signing key. A client builds it to verify a checkpoint: it proves consistency
// and detects rollback, and it never grants trust in a device.
func DirectoryCheckpointSigningInput(h Header, directoryVersion, sequence int64, rootHash []byte, keyID string) ([]byte, error) {
	in := newInput(DomainDirectoryCheckpoint, h, 4)
	in.unsigned(directoryVersion)
	in.unsigned(sequence)
	in.bytes(rootHash)
	in.text(keyID)
	return in.result()
}

// KeyPackageSigningInput is signed by the device that uploads the material.
//
// The server never interprets the package bytes; the signature binds them to the
// device, the package identifier, the protocol, the cipher suite, the one-time
// flag and the key version, so a package cannot be replayed as another device's,
// another suite's or another purpose's material.
func KeyPackageSigningInput(h Header, deviceID, keyPackageID, protocol, cipherSuite string, oneTime bool, keyPackage []byte, keyVersion int64) ([]byte, error) {
	in := newInput(DomainKeyPackage, h, 7)
	in.text(deviceID)
	in.text(keyPackageID)
	in.text(protocol)
	in.text(cipherSuite)
	in.boolean(oneTime)
	in.bytes(keyPackage)
	in.unsigned(keyVersion)
	return in.result()
}

// KeyPackageFetchSigningInput is signed by the device that asks for material.
//
// The header user is the requester; the target account is bound in the tail, so
// a fetch signed for one peer cannot be replayed against another.
func KeyPackageFetchSigningInput(h Header, requesterDeviceID, targetUserID, targetDeviceID, protocol, cipherSuite string, oneTime bool, requesterKeyVersion int64) ([]byte, error) {
	in := newInput(DomainKeyPackageFetch, h, 7)
	in.text(requesterDeviceID)
	in.text(targetUserID)
	in.text(targetDeviceID)
	in.text(protocol)
	in.text(cipherSuite)
	in.boolean(oneTime)
	in.unsigned(requesterKeyVersion)
	return in.result()
}
