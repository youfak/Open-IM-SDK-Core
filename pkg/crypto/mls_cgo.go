//go:build e2ee_cgo && !js

package crypto

/*
#cgo CFLAGS: -I${SRCDIR}

// The library is deliberately NOT named here, for the same reason as in
// provider_cgo.go: on Windows "-le2ee_crypto_core" resolves to the import
// library and the binary then needs e2ee_crypto_core.dll at runtime. The
// caller passes the static archive through CGO_LDFLAGS, together with the
// system libraries the Rust standard library needs (-lws2_32 -lbcrypt
// -luserenv -lntdll on Windows).
#include <stdlib.h>
#include "capi.h"
*/
import "C"

import (
	"encoding/binary"
	"sync"
	"unsafe"
)

// mlsSealHeadroom is added to the plaintext length when sealing. An MLS
// private message carries a header, sender data and an AEAD tag around the
// plaintext; 64 KiB is far above the real overhead.
const mlsSealHeadroom = 64 * 1024

// mlsSignatureKeyCap is the output buffer size for a signature public key.
const mlsSignatureKeyCap = 128

// mlsMemberListInitialCap is the first buffer size offered when the member
// list of a group is read, and mlsMemberListMaxLen bounds the largest list
// this binding accepts. Reading is a pure read, so a sizing call followed by
// one retry is safe here.
const (
	mlsMemberListInitialCap = 512
	mlsMemberListMaxLen     = 8 * 1024 * 1024
)

// mlsGroupListInitialCap is the first buffer size offered when the group list
// of a device is read, and mlsGroupListMaxLen bounds the largest list this
// binding accepts. Reading is a pure read, so a sizing call followed by one
// retry is safe here.
const (
	mlsGroupListInitialCap = 512
	mlsGroupListMaxLen     = 8 * 1024 * 1024
)

// mlsStateInitialCap is the first buffer size offered when the device state is
// exported. mlsStateMaxLen is the largest snapshot the crypto core accepts
// (64 MiB). Exporting is a pure read, so a sizing call followed by one retry
// is safe here, unlike the stateful seal and key package calls.
const (
	mlsStateInitialCap = 1024 * 1024
	mlsStateMaxLen     = 64 * 1024 * 1024
)

// nativeMLSDevice is the cgo binding to an MLS device held by the crypto core.
// The handle is an opaque positive integer; the signature private key and the
// group secrets never cross into Go except through ExportState.
type nativeMLSDevice struct {
	mu     sync.RWMutex
	handle C.uint64_t
	closed bool
}

// mlsFFIError maps a native status code for an MLS operation.
//
// It differs from ffiError for the shared invalid-handle status, which must
// read as an MLS device handle rather than an Ed25519 key handle, and for the
// MLS specific statuses.
func mlsFFIError(op string, code int32) error {
	switch code {
	case ffiInvalidHandle:
		return &mlsHandleError{op: op}
	case ffiMLSGroupNotFound:
		return errf("%s: %w", op, ErrMLSGroupNotFound)
	case ffiMLSGroupExists:
		return errf("%s: %w", op, ErrMLSGroupExists)
	case ffiMLSInvalidWelcome:
		return errf("%s: %w", op, ErrMLSInvalidWelcome)
	case ffiMLSMessageRejected:
		return errf("%s: %w", op, ErrMLSMessageRejected)
	case ffiMLSInvalidState:
		return errf("%s: %w", op, ErrMLSState)
	case ffiMLSLimitExceeded:
		return errf("%s: %w", op, ErrMLSLimitExceeded)
	case ffiMLSInvalidIdentity, ffiMLSInvalidGroupID, ffiMLSMemberNotFound,
		ffiMLSInvalidMessage, ffiMLSUnsupportedMessage, ffiMLSProtocolFailure:
		return errf("%s: %w", op, ErrMLSProtocol)
	default:
		return ffiError(op, code)
	}
}

// mlsHandleError reports an unknown or already released MLS device handle.
type mlsHandleError struct{ op string }

func (e *mlsHandleError) Error() string {
	return e.op + ": " + ErrMLSDeviceHandle.Error()
}

// Unwrap exposes the MLS specific sentinel.
func (e *mlsHandleError) Unwrap() error { return ErrMLSDeviceHandle }

// Is reports true for both handle sentinels.
func (e *mlsHandleError) Is(target error) bool {
	return target == ErrMLSDeviceHandle || target == ErrInvalidHandle
}

func errMLSHandle(op string) error { return &mlsHandleError{op: op} }

// NativeMLSLimits returns the boundary limits the crypto core enforces.
func NativeMLSLimits() (MLSLimits, error) {
	const op = "native mls limits"
	if err := checkNativeABI(); err != nil {
		return MLSLimits{}, err
	}
	var plaintext, control, groupID, identity C.size_t
	code := int32(C.e2ee_core_mls_limits(&plaintext, &control, &groupID, &identity))
	if err := mlsFFIError(op, code); err != nil {
		return MLSLimits{}, err
	}
	limits := MLSLimits{
		MaxPlaintextLen: int(plaintext),
		MaxControlLen:   int(control),
		MaxGroupIDLen:   int(groupID),
		MaxIdentityLen:  int(identity),
	}
	if limits.MaxPlaintextLen <= 0 || limits.MaxControlLen <= 0 ||
		limits.MaxGroupIDLen <= 0 || limits.MaxIdentityLen <= 0 {
		return MLSLimits{}, errf("%s: %w: library reported a non-positive limit", op, ErrNotReady)
	}
	return limits, nil
}

// NewMLSDevice creates an MLS device with a freshly generated signature key.
func NewMLSDevice(identity []byte) (MLSDevice, error) {
	const op = "native mls device new"
	if len(identity) == 0 {
		return nil, errf("%s: %w: empty identity", op, ErrMLSProtocol)
	}
	if err := checkNativeABI(); err != nil {
		return nil, err
	}
	var handle C.uint64_t
	code := int32(C.e2ee_core_mls_device_new(
		slicePtr(identity), C.size_t(len(identity)), &handle))
	if err := mlsFFIError(op, code); err != nil {
		return nil, err
	}
	return &nativeMLSDevice{handle: handle}, nil
}

// NewMLSDeviceFromState recreates a device from a snapshot produced by
// ExportState.
//
// A snapshot that is malformed, truncated, padded or of another version is
// refused with ErrMLSState and no device is created.
func NewMLSDeviceFromState(state []byte) (MLSDevice, error) {
	const op = "native mls device from state"
	if len(state) == 0 {
		return nil, errf("%s: %w: empty state", op, ErrMLSState)
	}
	if err := checkNativeABI(); err != nil {
		return nil, err
	}
	var handle C.uint64_t
	code := int32(C.e2ee_core_mls_device_create_from_state(
		slicePtr(state), C.size_t(len(state)), &handle))
	if err := mlsFFIError(op, code); err != nil {
		return nil, err
	}
	return &nativeMLSDevice{handle: handle}, nil
}

// MLSKeyPackageIdentity returns the identity and the signature public key an
// unvalidated KeyPackage claims.
//
// Nothing is verified and nothing is consumed, so a caller can bind a
// KeyPackage to an already authenticated directory entry before spending key
// material on it.
func MLSKeyPackageIdentity(keyPackage []byte) ([]byte, []byte, error) {
	const op = "native mls key package identity"
	if len(keyPackage) == 0 {
		return nil, nil, errf("%s: %w: empty key package", op, ErrMLSProtocol)
	}
	limits, err := NativeMLSLimits()
	if err != nil {
		return nil, nil, err
	}
	identity := make([]byte, limits.MaxIdentityLen)
	signatureKey := make([]byte, mlsSignatureKeyCap)
	var identityLen, signatureKeyLen C.size_t
	code := int32(C.e2ee_core_mls_key_package_identity(
		slicePtr(keyPackage), C.size_t(len(keyPackage)),
		(*C.uint8_t)(unsafe.Pointer(&identity[0])), C.size_t(len(identity)), &identityLen,
		(*C.uint8_t)(unsafe.Pointer(&signatureKey[0])), C.size_t(len(signatureKey)), &signatureKeyLen))
	if err := mlsFFIError(op, code); err != nil {
		return nil, nil, err
	}
	if int(identityLen) > len(identity) || int(signatureKeyLen) > len(signatureKey) {
		return nil, nil, errf("%s: %w: library reported %d/%d bytes for a %d/%d byte buffer",
			op, ErrNotReady, int(identityLen), int(signatureKeyLen), len(identity), len(signatureKey))
	}
	return identity[:int(identityLen)], signatureKey[:int(signatureKeyLen)], nil
}

// SignaturePublicKey implements MLSDevice.
func (d *nativeMLSDevice) SignaturePublicKey() ([]byte, error) {
	const op = "native mls signature public key"
	d.mu.RLock()
	defer d.mu.RUnlock()
	if d.closed {
		return nil, errMLSHandle(op)
	}
	out := make([]byte, mlsSignatureKeyCap)
	var outLen C.size_t
	code := int32(C.e2ee_core_mls_signature_public_key(
		d.handle, (*C.uint8_t)(unsafe.Pointer(&out[0])), C.size_t(len(out)), &outLen))
	if err := mlsFFIError(op, code); err != nil {
		return nil, err
	}
	if int(outLen) > len(out) {
		return nil, errf("%s: %w: library reported %d bytes for a %d byte buffer",
			op, ErrNotReady, int(outLen), len(out))
	}
	return out[:int(outLen)], nil
}

// KeyPackageGenerate implements MLSDevice.
//
// The output capacity is the documented control bound, supplied in one call.
// A sizing call followed by a retry is forbidden: the core has already stored
// the private init key of the KeyPackage it generated, and the retry generates
// a different one.
func (d *nativeMLSDevice) KeyPackageGenerate() ([]byte, error) {
	const op = "native mls key package generate"
	d.mu.RLock()
	defer d.mu.RUnlock()
	if d.closed {
		return nil, errMLSHandle(op)
	}
	limits, err := NativeMLSLimits()
	if err != nil {
		return nil, err
	}
	out := make([]byte, limits.MaxControlLen)
	var outLen C.size_t
	code := int32(C.e2ee_core_mls_key_package_generate(
		d.handle, (*C.uint8_t)(unsafe.Pointer(&out[0])), C.size_t(len(out)), &outLen))
	if code == ffiBufferTooSmall {
		return nil, errf("%s: %w: the crypto core refused the %d byte buffer; no retry is attempted",
			op, ErrBufferTooSmall, len(out))
	}
	if err := mlsFFIError(op, code); err != nil {
		return nil, err
	}
	if int(outLen) > len(out) {
		return nil, errf("%s: %w: library reported %d bytes for a %d byte buffer",
			op, ErrNotReady, int(outLen), len(out))
	}
	return out[:int(outLen)], nil
}

// GroupCreate implements MLSDevice.
func (d *nativeMLSDevice) GroupCreate(groupID []byte) error {
	const op = "native mls group create"
	d.mu.RLock()
	defer d.mu.RUnlock()
	if d.closed {
		return errMLSHandle(op)
	}
	if len(groupID) == 0 {
		return errf("%s: %w: empty group id", op, ErrMLSProtocol)
	}
	code := int32(C.e2ee_core_mls_group_create(d.handle, slicePtr(groupID), C.size_t(len(groupID))))
	return mlsFFIError(op, code)
}

// GroupJoin implements MLSDevice.
//
// Joining stores group state and cannot be repeated, so the documented group
// id capacity is supplied in a single call.
func (d *nativeMLSDevice) GroupJoin(welcome []byte) ([]byte, error) {
	const op = "native mls group join"
	d.mu.RLock()
	defer d.mu.RUnlock()
	if d.closed {
		return nil, errMLSHandle(op)
	}
	if len(welcome) == 0 {
		return nil, errf("%s: %w: empty welcome", op, ErrMLSInvalidWelcome)
	}
	limits, err := NativeMLSLimits()
	if err != nil {
		return nil, err
	}
	out := make([]byte, limits.MaxGroupIDLen)
	var outLen C.size_t
	code := int32(C.e2ee_core_mls_group_join(
		d.handle, slicePtr(welcome), C.size_t(len(welcome)),
		(*C.uint8_t)(unsafe.Pointer(&out[0])), C.size_t(len(out)), &outLen))
	if err := mlsFFIError(op, code); err != nil {
		return nil, err
	}
	if int(outLen) > len(out) {
		return nil, errf("%s: %w: library reported %d bytes for a %d byte buffer",
			op, ErrNotReady, int(outLen), len(out))
	}
	return out[:int(outLen)], nil
}

// AddMember implements MLSDevice.
//
// Adding a member advances the epoch and cannot be repeated, so the documented
// control capacity is supplied for both outputs in a single call.
func (d *nativeMLSDevice) AddMember(groupID, keyPackage []byte) ([]byte, []byte, error) {
	const op = "native mls add member"
	d.mu.RLock()
	defer d.mu.RUnlock()
	if d.closed {
		return nil, nil, errMLSHandle(op)
	}
	if len(groupID) == 0 {
		return nil, nil, errf("%s: %w: empty group id", op, ErrMLSProtocol)
	}
	if len(keyPackage) == 0 {
		return nil, nil, errf("%s: %w: empty key package", op, ErrMLSProtocol)
	}
	limits, err := NativeMLSLimits()
	if err != nil {
		return nil, nil, err
	}
	commit := make([]byte, limits.MaxControlLen)
	welcome := make([]byte, limits.MaxControlLen)
	var commitLen, welcomeLen C.size_t
	code := int32(C.e2ee_core_mls_add_member(
		d.handle, slicePtr(groupID), C.size_t(len(groupID)),
		slicePtr(keyPackage), C.size_t(len(keyPackage)),
		(*C.uint8_t)(unsafe.Pointer(&commit[0])), C.size_t(len(commit)), &commitLen,
		(*C.uint8_t)(unsafe.Pointer(&welcome[0])), C.size_t(len(welcome)), &welcomeLen))
	if err := mlsFFIError(op, code); err != nil {
		return nil, nil, err
	}
	if int(commitLen) > len(commit) || int(welcomeLen) > len(welcome) {
		return nil, nil, errf("%s: %w: library reported %d/%d bytes for a %d byte buffer",
			op, ErrNotReady, int(commitLen), int(welcomeLen), len(commit))
	}
	return commit[:int(commitLen)], welcome[:int(welcomeLen)], nil
}

// RemoveMember implements MLSDevice.
func (d *nativeMLSDevice) RemoveMember(groupID, identity []byte) ([]byte, error) {
	const op = "native mls remove member"
	d.mu.RLock()
	defer d.mu.RUnlock()
	if d.closed {
		return nil, errMLSHandle(op)
	}
	if len(groupID) == 0 || len(identity) == 0 {
		return nil, errf("%s: %w: empty group id or identity", op, ErrMLSProtocol)
	}
	limits, err := NativeMLSLimits()
	if err != nil {
		return nil, err
	}
	commit := make([]byte, limits.MaxControlLen)
	var commitLen C.size_t
	code := int32(C.e2ee_core_mls_remove_member(
		d.handle, slicePtr(groupID), C.size_t(len(groupID)),
		slicePtr(identity), C.size_t(len(identity)),
		(*C.uint8_t)(unsafe.Pointer(&commit[0])), C.size_t(len(commit)), &commitLen))
	if err := mlsFFIError(op, code); err != nil {
		return nil, err
	}
	if int(commitLen) > len(commit) {
		return nil, errf("%s: %w: library reported %d bytes for a %d byte buffer",
			op, ErrNotReady, int(commitLen), len(commit))
	}
	return commit[:int(commitLen)], nil
}

// Seal implements MLSDevice.
//
// A plaintext above the documented limit is refused before any FFI call, so no
// state is touched. The output capacity is len(plaintext)+mlsSealHeadroom,
// supplied in one call: a sizing call followed by a retry is forbidden, because
// the core has already advanced the sender state and a retry would seal a
// different ciphertext.
func (d *nativeMLSDevice) Seal(groupID, plaintext []byte) ([]byte, error) {
	const op = "native mls seal"
	d.mu.RLock()
	defer d.mu.RUnlock()
	if d.closed {
		return nil, errMLSHandle(op)
	}
	if len(groupID) == 0 {
		return nil, errf("%s: %w: empty group id", op, ErrMLSProtocol)
	}
	limits, err := NativeMLSLimits()
	if err != nil {
		return nil, err
	}
	if len(plaintext) > limits.MaxPlaintextLen {
		return nil, errf("%s: %w: plaintext of %d bytes exceeds the %d byte limit",
			op, ErrMLSLimitExceeded, len(plaintext), limits.MaxPlaintextLen)
	}
	out := make([]byte, len(plaintext)+mlsSealHeadroom)
	var outLen C.size_t
	code := int32(C.e2ee_core_mls_seal(
		d.handle, slicePtr(groupID), C.size_t(len(groupID)),
		slicePtr(plaintext), C.size_t(len(plaintext)),
		(*C.uint8_t)(unsafe.Pointer(&out[0])), C.size_t(len(out)), &outLen))
	if code == ffiBufferTooSmall {
		return nil, errf("%s: %w: the crypto core refused the %d byte buffer; the sender state has already advanced and no retry is attempted",
			op, ErrBufferTooSmall, len(out))
	}
	if err := mlsFFIError(op, code); err != nil {
		return nil, err
	}
	if int(outLen) > len(out) {
		return nil, errf("%s: %w: library reported %d bytes for a %d byte buffer",
			op, ErrNotReady, int(outLen), len(out))
	}
	return out[:int(outLen)], nil
}

// Receive implements MLSDevice.
//
// Receiving consumes the message key and cannot be repeated, so the documented
// plaintext capacity is supplied in a single call. On every failure the
// library has already wiped the output buffer, and this binding wipes its Go
// copy as well.
func (d *nativeMLSDevice) Receive(groupID, message []byte) (MLSReceived, error) {
	const op = "native mls receive"
	d.mu.RLock()
	defer d.mu.RUnlock()
	if d.closed {
		return MLSReceived{}, errMLSHandle(op)
	}
	if len(groupID) == 0 {
		return MLSReceived{}, errf("%s: %w: empty group id", op, ErrMLSProtocol)
	}
	limits, err := NativeMLSLimits()
	if err != nil {
		return MLSReceived{}, err
	}
	out := make([]byte, limits.MaxPlaintextLen)
	var kind C.uint8_t
	var epoch C.uint64_t
	var outLen C.size_t
	code := int32(C.e2ee_core_mls_receive(
		d.handle, slicePtr(groupID), C.size_t(len(groupID)),
		slicePtr(message), C.size_t(len(message)),
		&kind, &epoch,
		(*C.uint8_t)(unsafe.Pointer(&out[0])), C.size_t(len(out)), &outLen))
	if err := mlsFFIError(op, code); err != nil {
		Wipe(out)
		return MLSReceived{}, err
	}
	if int(outLen) > len(out) {
		Wipe(out)
		return MLSReceived{}, errf("%s: %w: library reported %d bytes for a %d byte buffer",
			op, ErrNotReady, int(outLen), len(out))
	}
	switch MLSMessageKind(uint8(kind)) {
	case MLSMessageKindApplication:
		return MLSReceived{Kind: MLSMessageKindApplication, Plaintext: out[:int(outLen)]}, nil
	case MLSMessageKindCommit:
		return MLSReceived{Kind: MLSMessageKindCommit, Epoch: uint64(epoch)}, nil
	default:
		Wipe(out)
		return MLSReceived{}, errf("%s: %w: library reported an unknown message kind %d",
			op, ErrNotReady, uint8(kind))
	}
}

// Epoch implements MLSDevice.
func (d *nativeMLSDevice) Epoch(groupID []byte) (uint64, error) {
	const op = "native mls epoch"
	d.mu.RLock()
	defer d.mu.RUnlock()
	if d.closed {
		return 0, errMLSHandle(op)
	}
	if len(groupID) == 0 {
		return 0, errf("%s: %w: empty group id", op, ErrMLSProtocol)
	}
	var epoch C.uint64_t
	code := int32(C.e2ee_core_mls_epoch(d.handle, slicePtr(groupID), C.size_t(len(groupID)), &epoch))
	if err := mlsFFIError(op, code); err != nil {
		return 0, err
	}
	return uint64(epoch), nil
}

// MemberCount implements MLSDevice.
func (d *nativeMLSDevice) MemberCount(groupID []byte) (int, error) {
	const op = "native mls member count"
	d.mu.RLock()
	defer d.mu.RUnlock()
	if d.closed {
		return 0, errMLSHandle(op)
	}
	if len(groupID) == 0 {
		return 0, errf("%s: %w: empty group id", op, ErrMLSProtocol)
	}
	var count C.size_t
	code := int32(C.e2ee_core_mls_member_count(d.handle, slicePtr(groupID), C.size_t(len(groupID)), &count))
	if err := mlsFFIError(op, code); err != nil {
		return 0, err
	}
	return int(count), nil
}

// MemberIdentities implements MLSDevice.
//
// The list is a pure read, so a call that reports a too small buffer is
// retried once with the capacity the crypto core reports.
func (d *nativeMLSDevice) MemberIdentities(groupID []byte) ([][]byte, error) {
	const op = "native mls member identities"
	d.mu.RLock()
	defer d.mu.RUnlock()
	if d.closed {
		return nil, errMLSHandle(op)
	}
	if len(groupID) == 0 {
		return nil, errf("%s: %w: empty group id", op, ErrMLSProtocol)
	}
	out := make([]byte, mlsMemberListInitialCap)
	for attempt := 0; attempt < 2; attempt++ {
		var outLen C.size_t
		code := int32(C.e2ee_core_mls_member_identities(
			d.handle, slicePtr(groupID), C.size_t(len(groupID)),
			(*C.uint8_t)(unsafe.Pointer(&out[0])), C.size_t(len(out)), &outLen))
		if code == ffiBufferTooSmall {
			required := int(outLen)
			if required <= 0 || required > mlsMemberListMaxLen {
				return nil, errf("%s: %w: the library reported %d bytes", op, ErrNotReady, required)
			}
			out = make([]byte, required)
			continue
		}
		if err := mlsFFIError(op, code); err != nil {
			return nil, err
		}
		if int(outLen) > len(out) {
			return nil, errf("%s: %w: library reported %d bytes for a %d byte buffer",
				op, ErrNotReady, int(outLen), len(out))
		}
		return decodeMLSMemberIdentities(op, out[:int(outLen)])
	}
	return nil, errf("%s: %w: the member list buffer could not be sized in two calls", op, ErrNotReady)
}

// decodeMLSEntryList parses a list the crypto core writes: a big-endian uint32
// count, then for every entry a big-endian uint32 length and that many bytes.
//
// A list that does not parse exactly is refused: a caller must never act on a
// view it could not read completely.
func decodeMLSEntryList(op, what string, encoded []byte) ([][]byte, error) {
	if len(encoded) < 4 {
		return nil, errf("%s: %w: %s carries no count", op, ErrNotReady, what)
	}
	count := binary.BigEndian.Uint32(encoded[:4])
	rest := encoded[4:]
	if uint64(count) > uint64(len(rest)/4) {
		return nil, errf("%s: %w: %s claims %d entries", op, ErrNotReady, what, count)
	}
	entries := make([][]byte, 0, count)
	for i := uint32(0); i < count; i++ {
		if len(rest) < 4 {
			return nil, errf("%s: %w: entry %d carries no length", op, ErrNotReady, i)
		}
		length := binary.BigEndian.Uint32(rest[:4])
		rest = rest[4:]
		if uint64(length) > uint64(len(rest)) {
			return nil, errf("%s: %w: entry %d claims %d bytes and has %d",
				op, ErrNotReady, i, length, len(rest))
		}
		entries = append(entries, append([]byte(nil), rest[:length]...))
		rest = rest[length:]
	}
	if len(rest) != 0 {
		return nil, errf("%s: %w: %s carries %d trailing bytes",
			op, ErrNotReady, what, len(rest))
	}
	return entries, nil
}

// decodeMLSMemberIdentities parses the member list the crypto core writes.
func decodeMLSMemberIdentities(op string, encoded []byte) ([][]byte, error) {
	return decodeMLSEntryList(op, "the member list", encoded)
}

// GroupIDs implements MLSDevice.
//
// The list is a pure read, so a call that reports a too small buffer is
// retried once with the capacity the crypto core reports.
func (d *nativeMLSDevice) GroupIDs() ([][]byte, error) {
	const op = "native mls group ids"
	d.mu.RLock()
	defer d.mu.RUnlock()
	if d.closed {
		return nil, errMLSHandle(op)
	}
	out := make([]byte, mlsGroupListInitialCap)
	for attempt := 0; attempt < 2; attempt++ {
		var outLen C.size_t
		code := int32(C.e2ee_core_mls_group_ids(
			d.handle,
			(*C.uint8_t)(unsafe.Pointer(&out[0])), C.size_t(len(out)), &outLen))
		if code == ffiBufferTooSmall {
			required := int(outLen)
			if required <= 0 || required > mlsGroupListMaxLen {
				return nil, errf("%s: %w: the library reported %d bytes", op, ErrNotReady, required)
			}
			out = make([]byte, required)
			continue
		}
		if err := mlsFFIError(op, code); err != nil {
			return nil, err
		}
		if int(outLen) > len(out) {
			return nil, errf("%s: %w: library reported %d bytes for a %d byte buffer",
				op, ErrNotReady, int(outLen), len(out))
		}
		return decodeMLSEntryList(op, "the group list", out[:int(outLen)])
	}
	return nil, errf("%s: %w: the group list buffer could not be sized in two calls", op, ErrNotReady)
}

// ExportState implements MLSDevice.
//
// The returned bytes contain the MLS signature private key, every group secret
// and every KeyPackage private record. The caller owns them, must place them
// in protected storage and must never log them or send them anywhere.
//
// The call is a pure read, so a too-small buffer may be retried: the crypto
// core reports the required length and consumes no state.
func (d *nativeMLSDevice) ExportState() ([]byte, error) {
	const op = "native mls state export"
	d.mu.RLock()
	defer d.mu.RUnlock()
	if d.closed {
		return nil, errMLSHandle(op)
	}
	out := make([]byte, mlsStateInitialCap)
	for attempt := 0; attempt < 2; attempt++ {
		var outLen C.size_t
		code := int32(C.e2ee_core_mls_state_export(
			d.handle,
			(*C.uint8_t)(unsafe.Pointer(&out[0])), C.size_t(len(out)),
			&outLen))
		if code == ffiBufferTooSmall {
			required := int(outLen)
			if required <= 0 || required > mlsStateMaxLen {
				Wipe(out)
				return nil, errf("%s: %w: the library reported %d bytes", op, ErrNotReady, required)
			}
			out = make([]byte, required)
			continue
		}
		if err := mlsFFIError(op, code); err != nil {
			Wipe(out)
			return nil, err
		}
		if int(outLen) > len(out) {
			Wipe(out)
			return nil, errf("%s: %w: library reported %d bytes for a %d byte buffer",
				op, ErrNotReady, int(outLen), len(out))
		}
		return out[:int(outLen)], nil
	}
	Wipe(out)
	return nil, errf("%s: %w: the state buffer could not be sized in two calls", op, ErrNotReady)
}

// Close implements MLSDevice. It is idempotent.
func (d *nativeMLSDevice) Close() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed {
		return nil
	}
	d.closed = true
	code := int32(C.e2ee_core_mls_device_release(d.handle))
	return mlsFFIError("native mls device release", code)
}
