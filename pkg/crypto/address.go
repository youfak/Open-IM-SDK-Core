package crypto

import (
	"fmt"
	"strconv"
	"unicode/utf8"
)

// Internal composite device addressing (ADR 0034 A3, DEC-96 and DEC-97).
//
// Every device keeps its own Signal state, so every device needs its own
// libsignal protocol address. libsignal's numeric device id is fixed to
// [SignalLibDeviceID] for every device, and the device is told apart by the
// account name alone.
//
// The composite address is an internal encoding of the two identifiers the
// SDK already holds. It is never a public identity, never an authorization
// basis and never a new device identity: nothing outside the crypto adapter
// may parse it, store it as an identity or accept it as proof of anything.

// SignalLibDeviceID is the numeric device id every device uses inside
// libsignal. It is inside libsignal's accepted range 1..=127.
const SignalLibDeviceID uint32 = 1

// SignalAddressVersion is the version of the composite address encoding. A
// future encoding must use a new version prefix so an address of an older
// version can never be mistaken for one of a newer version.
const SignalAddressVersion = "openim.a3.v1"

// SignalAddress is the internal composite address of one device: the account
// it belongs to and the logical device identifier of the SDK.
type SignalAddress struct {
	UserID   string
	DeviceID string
}

// Validate refuses an address that cannot be encoded unambiguously.
//
// The error never echoes the rejected bytes.
func (a SignalAddress) Validate() error {
	if a.UserID == "" {
		return fmt.Errorf("signal address: %w: the account is empty", ErrSignalProtocol)
	}
	if !utf8.ValidString(a.UserID) {
		return fmt.Errorf("signal address: %w: the account is not valid UTF-8", ErrSignalProtocol)
	}
	if a.DeviceID == "" {
		return fmt.Errorf("signal address: %w: the device identifier is empty", ErrSignalProtocol)
	}
	if !utf8.ValidString(a.DeviceID) {
		return fmt.Errorf("signal address: %w: the device identifier is not valid UTF-8", ErrSignalProtocol)
	}
	return nil
}

// Account returns the versioned, unambiguous libsignal account name of this
// device.
//
// The account part is length prefixed, so no character of the account can be
// moved into the device part by a separator inside either value: two different
// (account, device) pairs never produce the same name.
func (a SignalAddress) Account() string {
	return SignalAddressVersion + "|" + strconv.Itoa(len(a.UserID)) + "|" + a.UserID + "|" + a.DeviceID
}
