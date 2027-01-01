package e2eemls

import (
	"encoding/binary"
	"errors"
	"fmt"
)

// The MLS credential identity of a device and the MLS group id of a
// conversation are derived here, so that every caller of this package binds
// the same bytes to the same device and the same conversation.
//
// Both encodings are domain separated and length prefixed: a plain
// concatenation would let ("ab", "c") and ("a", "bc") produce the same bytes,
// which would bind a KeyPackage of one device to another device.

const (
	deviceIdentityDomain = "openim.mls.device.v1"
	groupIDDomain        = "openim.mls.group.v1"

	// maxIdentityLen and maxGroupIDLen are the bounds the crypto core
	// enforces.
	maxIdentityLen = 1024
	maxGroupIDLen  = 1024
)

// ErrInvalidIdentifier means an account, a device or a conversation cannot
// identify anything this package can bind.
var ErrInvalidIdentifier = errors.New("e2eemls: the identifier is not valid")

func appendField(out []byte, value string) []byte {
	var length [4]byte
	binary.BigEndian.PutUint32(length[:], uint32(len(value)))
	out = append(out, length[:]...)
	return append(out, value...)
}

func readField(in []byte) (string, []byte, error) {
	if len(in) < 4 {
		return "", nil, fmt.Errorf("e2eemls: %w: a field is truncated", ErrInvalidIdentifier)
	}
	length := binary.BigEndian.Uint32(in[:4])
	in = in[4:]
	if uint64(length) > uint64(len(in)) {
		return "", nil, fmt.Errorf("e2eemls: %w: a field claims more bytes than it has", ErrInvalidIdentifier)
	}
	return string(in[:length]), in[length:], nil
}

// DeviceIdentity returns the MLS credential identity of one device.
//
// The identity is what a KeyPackage carries, so a caller can bind a KeyPackage
// to the device the directory names before any key material is spent on it.
func DeviceIdentity(userID, deviceID string) ([]byte, error) {
	if userID == "" || deviceID == "" {
		return nil, fmt.Errorf("e2eemls: %w: the account and the device are required", ErrInvalidIdentifier)
	}
	out := make([]byte, 0, len(deviceIdentityDomain)+1+8+len(userID)+len(deviceID))
	out = append(out, deviceIdentityDomain...)
	out = append(out, 0)
	out = appendField(out, userID)
	out = appendField(out, deviceID)
	if len(out) > maxIdentityLen {
		return nil, fmt.Errorf("e2eemls: %w: the identity is longer than %d bytes", ErrInvalidIdentifier, maxIdentityLen)
	}
	return out, nil
}

// ParseDeviceIdentity returns the account and the device an MLS credential
// identity was derived from.
//
// It is the exact inverse of [DeviceIdentity]: an identity this package did
// not derive, a truncated one, one that carries trailing bytes and one that
// names no account or no device are all refused.
func ParseDeviceIdentity(identity []byte) (string, string, error) {
	if len(identity) <= len(deviceIdentityDomain)+1 {
		return "", "", fmt.Errorf("e2eemls: %w: the identity is too short", ErrInvalidIdentifier)
	}
	if string(identity[:len(deviceIdentityDomain)]) != deviceIdentityDomain ||
		identity[len(deviceIdentityDomain)] != 0 {
		return "", "", fmt.Errorf("e2eemls: %w: the identity was not derived by this package", ErrInvalidIdentifier)
	}
	userID, rest, err := readField(identity[len(deviceIdentityDomain)+1:])
	if err != nil {
		return "", "", err
	}
	deviceID, rest, err := readField(rest)
	if err != nil {
		return "", "", err
	}
	if len(rest) != 0 {
		return "", "", fmt.Errorf("e2eemls: %w: the identity carries trailing bytes", ErrInvalidIdentifier)
	}
	if userID == "" || deviceID == "" {
		return "", "", fmt.Errorf("e2eemls: %w: the identity names no account or no device", ErrInvalidIdentifier)
	}
	return userID, deviceID, nil
}

// GroupID returns the MLS group id of one conversation.
func GroupID(conversationID string) ([]byte, error) {
	if conversationID == "" {
		return nil, fmt.Errorf("e2eemls: %w: the conversation is required", ErrInvalidIdentifier)
	}
	out := make([]byte, 0, len(groupIDDomain)+1+4+len(conversationID))
	out = append(out, groupIDDomain...)
	out = append(out, 0)
	out = appendField(out, conversationID)
	if len(out) > maxGroupIDLen {
		return nil, fmt.Errorf("e2eemls: %w: the group id is longer than %d bytes", ErrInvalidIdentifier, maxGroupIDLen)
	}
	return out, nil
}

// ConversationIDOf returns the conversation a group id was derived from.
//
// A group id this package did not derive, a truncated one and one that
// carries trailing bytes are all refused.
func ConversationIDOf(groupID []byte) (string, error) {
	if len(groupID) <= len(groupIDDomain)+1 {
		return "", fmt.Errorf("e2eemls: %w: the group id is too short", ErrInvalidIdentifier)
	}
	if string(groupID[:len(groupIDDomain)]) != groupIDDomain || groupID[len(groupIDDomain)] != 0 {
		return "", fmt.Errorf("e2eemls: %w: the group id was not derived by this package", ErrInvalidIdentifier)
	}
	conversationID, rest, err := readField(groupID[len(groupIDDomain)+1:])
	if err != nil {
		return "", err
	}
	if len(rest) != 0 {
		return "", fmt.Errorf("e2eemls: %w: the group id carries trailing bytes", ErrInvalidIdentifier)
	}
	if conversationID == "" {
		return "", fmt.Errorf("e2eemls: %w: the group id names no conversation", ErrInvalidIdentifier)
	}
	return conversationID, nil
}
