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
	"fmt"
	"sync"
	"unsafe"
)

// signalIdentityKeyCap is the output buffer size for the serialized public
// identity key. libsignal serializes a Curve25519 identity key into 33 bytes;
// 64 leaves room for the type prefix without ever being tight.
const signalIdentityKeyCap = 64

// signalStateInitialCap is the first buffer size offered when the protocol
// state is exported. signalStateMaxLen is the largest blob the crypto core
// will produce or accept (16 MiB).
//
// Exporting is a pure read, so a sizing call followed by one retry is safe
// here, unlike the stateful seal and bundle calls.
const (
	signalStateInitialCap = 1024 * 1024
	signalStateMaxLen     = 16 * 1024 * 1024
)

// nativeSignalDevice is the cgo binding to a Signal device held by the crypto
// core. The handle is an opaque positive integer; the identity private key and
// the session secrets never cross into Go.
type nativeSignalDevice struct {
	mu     sync.RWMutex
	handle C.uint64_t
	closed bool
}

// NewSignalDevice creates a Signal device with a freshly generated identity
// key and a library-generated registration id.
//
// The registration id is deliberately not a parameter: the crypto core
// generates it from the operating system CSPRNG, so a caller neither supplies
// nor needs one.
func NewSignalDevice(account string, deviceID uint32) (SignalDevice, error) {
	const op = "native signal device new"
	if err := validateSignalAccount(op, account); err != nil {
		return nil, err
	}
	if err := validateSignalDeviceID(op, deviceID); err != nil {
		return nil, err
	}
	if err := checkNativeABI(); err != nil {
		return nil, err
	}
	accountBytes := []byte(account)
	var handle C.uint64_t
	code := int32(C.e2ee_core_signal_device_new(
		slicePtr(accountBytes), C.size_t(len(accountBytes)),
		C.uint32_t(deviceID), &handle))
	if err := signalFFIError(op, code); err != nil {
		return nil, err
	}
	return &nativeSignalDevice{handle: handle}, nil
}

// NewSignalDeviceFromState recreates a device from a blob produced by
// SignalStateDevice.ExportState.
//
// The blob carries the identity key pair, the registration id, every session,
// every pre-key record, the identities of the peers and the Kyber base-key
// replay gate, so a restored device continues a conversation exactly where it
// stopped and keeps the identity it already published.
//
// A blob bound to another account or device, of another version, truncated or
// carrying trailing bytes is refused with ErrSignalState and no device is
// created.
func NewSignalDeviceFromState(account string, deviceID uint32, state []byte) (SignalDevice, error) {
	const op = "native signal device from state"
	if err := validateSignalAccount(op, account); err != nil {
		return nil, err
	}
	if err := validateSignalDeviceID(op, deviceID); err != nil {
		return nil, err
	}
	if err := checkNativeABI(); err != nil {
		return nil, err
	}
	accountBytes := []byte(account)
	var handle C.uint64_t
	code := int32(C.e2ee_core_signal_device_create_from_state(
		slicePtr(accountBytes), C.size_t(len(accountBytes)),
		C.uint32_t(deviceID),
		slicePtr(state), C.size_t(len(state)),
		&handle))
	if err := signalFFIError(op, code); err != nil {
		return nil, err
	}
	return &nativeSignalDevice{handle: handle}, nil
}

// ExportState implements SignalStateDevice.
//
// The returned bytes contain the identity private key, every session secret
// and every pre-key private record. The caller owns them, must place them in
// protected storage and must never log them or send them anywhere.
//
// The call is a pure read, so a too-small buffer may be retried: the crypto
// core reports the required length and consumes no state.
func (d *nativeSignalDevice) ExportState() ([]byte, error) {
	const op = "native signal state export"
	d.mu.RLock()
	defer d.mu.RUnlock()
	if d.closed {
		return nil, errSignalHandle(op)
	}
	out := make([]byte, signalStateInitialCap)
	for attempt := 0; attempt < 2; attempt++ {
		var outLen C.size_t
		code := int32(C.e2ee_core_signal_state_export(
			d.handle,
			(*C.uint8_t)(unsafe.Pointer(&out[0])), C.size_t(len(out)),
			&outLen))
		if code == ffiBufferTooSmall {
			required := int(outLen)
			if required <= 0 || required > signalStateMaxLen {
				Wipe(out)
				return nil, errf("%s: %w: the library reported %d bytes", op, ErrNotReady, required)
			}
			out = make([]byte, required)
			continue
		}
		if err := signalFFIError(op, code); err != nil {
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

// IdentityPublicKey implements SignalDevice.
func (d *nativeSignalDevice) IdentityPublicKey() ([]byte, error) {
	const op = "native signal identity public key"
	d.mu.RLock()
	defer d.mu.RUnlock()
	if d.closed {
		return nil, errSignalHandle(op)
	}
	out := make([]byte, signalIdentityKeyCap)
	var outLen C.size_t
	code := int32(C.e2ee_core_signal_identity_public_key(
		d.handle,
		(*C.uint8_t)(unsafe.Pointer(&out[0])), C.size_t(len(out)),
		&outLen))
	if err := signalFFIError(op, code); err != nil {
		return nil, err
	}
	if int(outLen) > len(out) {
		return nil, errf("%s: %w: library reported %d bytes for a %d byte buffer",
			op, ErrNotReady, int(outLen), len(out))
	}
	return out[:int(outLen)], nil
}

// PreKeyBundleGenerate implements SignalDevice.
//
// The output capacity is the fixed bundle upper bound, supplied in one call.
// A sizing call followed by a retry is forbidden: the core has already
// generated and stored fresh pre-keys when it reports a too-small buffer, and
// only the regenerated bundle matches the stored records.
func (d *nativeSignalDevice) PreKeyBundleGenerate(nowMs int64, preKeyID, signedPreKeyID, kyberPreKeyID uint32) ([]byte, error) {
	const op = "native signal pre key bundle generate"
	if err := validateSignalTimestamp(op, nowMs); err != nil {
		return nil, err
	}
	d.mu.RLock()
	defer d.mu.RUnlock()
	if d.closed {
		return nil, errSignalHandle(op)
	}
	out := make([]byte, SignalPreKeyBundleMaxLen)
	var outLen C.size_t
	code := int32(C.e2ee_core_signal_pre_key_bundle_generate(
		d.handle, C.int64_t(nowMs),
		C.uint32_t(preKeyID), C.uint32_t(signedPreKeyID), C.uint32_t(kyberPreKeyID),
		(*C.uint8_t)(unsafe.Pointer(&out[0])), C.size_t(len(out)),
		&outLen))
	if code == ffiBufferTooSmall {
		return nil, errf("%s: %w: the crypto core refused the %d byte bundle buffer; supply the whole upper bound in one call, no retry is attempted",
			op, ErrBufferTooSmall, len(out))
	}
	if err := signalFFIError(op, code); err != nil {
		return nil, err
	}
	if int(outLen) > len(out) {
		return nil, errf("%s: %w: library reported %d bytes for a %d byte buffer",
			op, ErrNotReady, int(outLen), len(out))
	}
	return out[:int(outLen)], nil
}

// HasSession implements SignalDevice.
func (d *nativeSignalDevice) HasSession(remoteAccount string, remoteDeviceID uint32) (bool, error) {
	const op = "native signal session exists"
	if err := validateSignalAccount(op, remoteAccount); err != nil {
		return false, err
	}
	if err := validateSignalDeviceID(op, remoteDeviceID); err != nil {
		return false, err
	}
	d.mu.RLock()
	defer d.mu.RUnlock()
	if d.closed {
		return false, errSignalHandle(op)
	}
	accountBytes := []byte(remoteAccount)
	var exists C.uint8_t
	code := int32(C.e2ee_core_signal_session_exists(
		d.handle,
		slicePtr(accountBytes), C.size_t(len(accountBytes)),
		C.uint32_t(remoteDeviceID),
		&exists))
	if err := signalFFIError(op, code); err != nil {
		return false, err
	}
	switch uint8(exists) {
	case 0:
		return false, nil
	case 1:
		return true, nil
	default:
		return false, errf("%s: %w: library reported an unknown session state", op, ErrNotReady)
	}
}

// SignalBundleIdentity returns the identity public key and the numeric device
// id a pre-key bundle blob carries.
//
// The blob is validated exactly as it is for session initiation and nothing is
// consumed, so a caller can bind the bundled identity to the identity an
// already verified directory entry published before spending key material.
func SignalBundleIdentity(bundle []byte) ([]byte, uint32, error) {
	const op = "native signal bundle identity"
	if len(bundle) == 0 {
		return nil, 0, fmt.Errorf("%s: %w: empty bundle", op, ErrSignalProtocol)
	}
	if err := checkNativeABI(); err != nil {
		return nil, 0, err
	}
	out := make([]byte, signalIdentityKeyCap)
	var outLen C.size_t
	var deviceID C.uint8_t
	code := int32(C.e2ee_core_signal_bundle_identity(
		slicePtr(bundle), C.size_t(len(bundle)),
		(*C.uint8_t)(unsafe.Pointer(&out[0])), C.size_t(len(out)),
		&outLen, &deviceID))
	if err := signalFFIError(op, code); err != nil {
		return nil, 0, err
	}
	if int(outLen) > len(out) {
		return nil, 0, errf("%s: %w: library reported %d bytes for a %d byte buffer",
			op, ErrNotReady, int(outLen), len(out))
	}
	return out[:int(outLen)], uint32(deviceID), nil
}

// InitiateSession implements SignalDevice.
func (d *nativeSignalDevice) InitiateSession(remoteAccount string, remoteDeviceID uint32, bundle []byte, nowMs int64) error {
	const op = "native signal session initiate"
	if err := validateSignalAccount(op, remoteAccount); err != nil {
		return err
	}
	if err := validateSignalDeviceID(op, remoteDeviceID); err != nil {
		return err
	}
	if err := validateSignalTimestamp(op, nowMs); err != nil {
		return err
	}
	d.mu.RLock()
	defer d.mu.RUnlock()
	if d.closed {
		return errSignalHandle(op)
	}
	accountBytes := []byte(remoteAccount)
	code := int32(C.e2ee_core_signal_session_initiate(
		d.handle,
		slicePtr(accountBytes), C.size_t(len(accountBytes)),
		C.uint32_t(remoteDeviceID),
		slicePtr(bundle), C.size_t(len(bundle)),
		C.int64_t(nowMs)))
	return signalFFIError(op, code)
}

// Seal implements SignalDevice.
//
// The output capacity is len(plaintext)+SignalPreKeyBundleMaxLen, supplied in
// one call. A sizing call followed by a retry is forbidden: the core has
// already advanced the ratchet when it reports a too-small buffer, so a retry
// would seal a different ciphertext. If the buffer is refused anyway the call
// fails and the caller must supply enough capacity in a single call.
func (d *nativeSignalDevice) Seal(remoteAccount string, remoteDeviceID uint32, plaintext []byte, nowMs int64) ([]byte, SignalMessageKind, error) {
	const op = "native signal seal"
	if err := validateSignalAccount(op, remoteAccount); err != nil {
		return nil, 0, err
	}
	if err := validateSignalDeviceID(op, remoteDeviceID); err != nil {
		return nil, 0, err
	}
	if err := validateSignalTimestamp(op, nowMs); err != nil {
		return nil, 0, err
	}
	d.mu.RLock()
	defer d.mu.RUnlock()
	if d.closed {
		return nil, 0, errSignalHandle(op)
	}
	accountBytes := []byte(remoteAccount)
	out := make([]byte, len(plaintext)+SignalPreKeyBundleMaxLen)
	var outLen C.size_t
	var outKind C.uint8_t
	code := int32(C.e2ee_core_signal_seal(
		d.handle,
		slicePtr(accountBytes), C.size_t(len(accountBytes)),
		C.uint32_t(remoteDeviceID),
		slicePtr(plaintext), C.size_t(len(plaintext)),
		C.int64_t(nowMs),
		(*C.uint8_t)(unsafe.Pointer(&out[0])), C.size_t(len(out)),
		&outLen, &outKind))
	if code == ffiBufferTooSmall {
		Wipe(out)
		return nil, 0, errf("%s: %w: the crypto core refused the %d byte ciphertext buffer after consuming ratchet state; the caller must supply enough capacity in one call and must not retry",
			op, ErrBufferTooSmall, len(out))
	}
	if err := signalFFIError(op, code); err != nil {
		Wipe(out)
		return nil, 0, err
	}
	if int(outLen) > len(out) {
		Wipe(out)
		return nil, 0, errf("%s: %w: library reported %d bytes for a %d byte buffer",
			op, ErrNotReady, int(outLen), len(out))
	}
	kind := SignalMessageKind(outKind)
	if err := validateSignalMessageKind(op+" result", kind); err != nil {
		Wipe(out)
		return nil, 0, err
	}
	return out[:int(outLen)], kind, nil
}

// Open implements SignalDevice.
//
// The output capacity is len(ciphertext): a decrypted plaintext can never be
// longer than the ciphertext, so the library can never answer
// E2EE_ERR_BUFFER_TOO_SMALL. That matters because open wipes the whole output
// buffer on every failure and consumes message state even when the buffer is
// too small, so a too-small buffer would lose the message permanently.
func (d *nativeSignalDevice) Open(remoteAccount string, remoteDeviceID uint32, kind SignalMessageKind, ciphertext []byte) ([]byte, error) {
	const op = "native signal open"
	if err := validateSignalAccount(op, remoteAccount); err != nil {
		return nil, err
	}
	if err := validateSignalDeviceID(op, remoteDeviceID); err != nil {
		return nil, err
	}
	if err := validateSignalMessageKind(op, kind); err != nil {
		return nil, err
	}
	if len(ciphertext) == 0 {
		return nil, fmt.Errorf("%s: %w: empty ciphertext", op, ErrSignalProtocol)
	}
	d.mu.RLock()
	defer d.mu.RUnlock()
	if d.closed {
		return nil, errSignalHandle(op)
	}
	accountBytes := []byte(remoteAccount)
	out := make([]byte, len(ciphertext))
	var outLen C.size_t
	code := int32(C.e2ee_core_signal_open(
		d.handle,
		slicePtr(accountBytes), C.size_t(len(accountBytes)),
		C.uint32_t(remoteDeviceID),
		C.uint8_t(kind),
		slicePtr(ciphertext), C.size_t(len(ciphertext)),
		(*C.uint8_t)(unsafe.Pointer(&out[0])), C.size_t(len(out)),
		&outLen))
	if err := signalFFIError(op, code); err != nil {
		// The library wipes the whole output buffer before returning and
		// writes plaintext only after a complete decryption; wipe again so a
		// failed call never leaves plaintext behind in Go memory either.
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

// Close implements SignalDevice. It is idempotent.
func (d *nativeSignalDevice) Close() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed {
		return nil
	}
	d.closed = true
	code := int32(C.e2ee_core_signal_device_release(d.handle))
	return signalFFIError("native signal device release", code)
}

// signalFFIError maps a native status code for a Signal operation.
//
// It differs from ffiError only for the shared invalid-handle status, which
// must read as a Signal device handle rather than an Ed25519 key handle.
func signalFFIError(op string, code int32) error {
	if code == ffiInvalidHandle {
		return errSignalHandle(op)
	}
	return ffiError(op, code)
}
