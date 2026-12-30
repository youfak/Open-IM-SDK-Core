package identity

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
)

// DeviceID is the logical identifier of one device installation.
//
// It is a canonical lowercase UUIDv4 (RFC 4122) generated from the operating
// system CSPRNG. It is never derived from a hardware identifier, a MAC address,
// an IMEI, an Android ID or the OpenIM platformID, and it carries no business
// meaning beyond "this installation".
//
// A DeviceID is an identifier, not a credential: nothing is ever authorized
// because of its value. It is bound to a device signing key by the record that
// stores both, and only a signature by that key says anything about the
// device.
type DeviceID string

// deviceIDLen is the length of the canonical textual form.
const deviceIDLen = 36

// NewDeviceID returns a fresh UUIDv4 from the operating system CSPRNG.
func NewDeviceID() (DeviceID, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("identity: device id: %w: %v", ErrRandomnessUnavailable, err)
	}
	// Version 4 and the RFC 4122 variant. The remaining 122 bits are random.
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80

	var buf [deviceIDLen]byte
	hex.Encode(buf[0:8], b[0:4])
	buf[8] = '-'
	hex.Encode(buf[9:13], b[4:6])
	buf[13] = '-'
	hex.Encode(buf[14:18], b[6:8])
	buf[18] = '-'
	hex.Encode(buf[19:23], b[8:10])
	buf[23] = '-'
	hex.Encode(buf[24:36], b[10:16])
	return DeviceID(buf[:]), nil
}

// ParseDeviceID validates the canonical form and returns the DeviceID.
//
// Only the canonical lowercase form is accepted: an uppercase id, a different
// length or a version other than 4 is refused instead of being normalised, so
// that one device can never appear under two spellings.
func ParseDeviceID(s string) (DeviceID, error) {
	if len(s) != deviceIDLen {
		return "", fmt.Errorf("%w: length %d", ErrInvalidDeviceID, len(s))
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch i {
		case 8, 13, 18, 23:
			if c != '-' {
				return "", fmt.Errorf("%w: expected a dash at offset %d", ErrInvalidDeviceID, i)
			}
		default:
			if !(c >= '0' && c <= '9') && !(c >= 'a' && c <= 'f') {
				return "", fmt.Errorf("%w: offset %d is not a lowercase hex digit", ErrInvalidDeviceID, i)
			}
		}
	}
	if s[14] != '4' {
		return "", fmt.Errorf("%w: version nibble is not 4", ErrInvalidDeviceID)
	}
	switch s[19] {
	case '8', '9', 'a', 'b':
	default:
		return "", fmt.Errorf("%w: variant nibble is not RFC 4122", ErrInvalidDeviceID)
	}
	return DeviceID(s), nil
}

// String returns the canonical textual form.
func (d DeviceID) String() string { return string(d) }

// Valid reports whether d is a canonical UUIDv4.
func (d DeviceID) Valid() bool {
	_, err := ParseDeviceID(string(d))
	return err == nil
}
