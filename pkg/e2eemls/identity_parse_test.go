package e2eemls

import (
	"errors"
	"testing"
)

// rawIdentity builds a credential identity by hand, so that a test can put an
// identity where DeviceIdentity would have refused to build one.
func rawIdentity(userID, deviceID string) []byte {
	out := append([]byte(nil), deviceIdentityDomain...)
	out = append(out, 0)
	out = appendField(out, userID)
	return appendField(out, deviceID)
}

func TestParseDeviceIdentityIsTheInverseOfDeviceIdentity(t *testing.T) {
	for _, tc := range []struct {
		userID   string
		deviceID string
	}{
		{"alice", "device-a"},
		{"ab", "c"},
		{"a", "bc"},
		{"user-with-unicode-用户", "device/with:punctuation"},
	} {
		identity, err := DeviceIdentity(tc.userID, tc.deviceID)
		if err != nil {
			t.Fatalf("DeviceIdentity(%q, %q): %v", tc.userID, tc.deviceID, err)
		}
		userID, deviceID, err := ParseDeviceIdentity(identity)
		if err != nil {
			t.Fatalf("ParseDeviceIdentity(%q): %v", identity, err)
		}
		if userID != tc.userID || deviceID != tc.deviceID {
			t.Fatalf("ParseDeviceIdentity = (%q, %q), want (%q, %q)",
				userID, deviceID, tc.userID, tc.deviceID)
		}
	}
}

// Two identities that a plain concatenation would confuse stay apart.
func TestParseDeviceIdentityKeepsAmbiguousPairsApart(t *testing.T) {
	first, err := DeviceIdentity("ab", "c")
	if err != nil {
		t.Fatalf("DeviceIdentity: %v", err)
	}
	second, err := DeviceIdentity("a", "bc")
	if err != nil {
		t.Fatalf("DeviceIdentity: %v", err)
	}
	firstUser, firstDevice, err := ParseDeviceIdentity(first)
	if err != nil {
		t.Fatalf("ParseDeviceIdentity(first): %v", err)
	}
	secondUser, secondDevice, err := ParseDeviceIdentity(second)
	if err != nil {
		t.Fatalf("ParseDeviceIdentity(second): %v", err)
	}
	if firstUser != "ab" || firstDevice != "c" {
		t.Fatalf("first = (%q, %q), want (ab, c)", firstUser, firstDevice)
	}
	if secondUser != "a" || secondDevice != "bc" {
		t.Fatalf("second = (%q, %q), want (a, bc)", secondUser, secondDevice)
	}
}

func TestParseDeviceIdentityRefusesAnIdentityItDidNotDerive(t *testing.T) {
	valid, err := DeviceIdentity("alice", "device-a")
	if err != nil {
		t.Fatalf("DeviceIdentity: %v", err)
	}
	truncatedField := append([]byte(nil), deviceIdentityDomain...)
	truncatedField = append(truncatedField, 0)
	truncatedField = append(truncatedField, 0, 0, 0, 9, 'a', 'l')

	for _, tc := range []struct {
		name     string
		identity []byte
	}{
		{"empty", nil},
		{"too short", []byte("openim")},
		{"another domain", append([]byte("other.domain.v1"), 0)},
		{"domain without separator", []byte(deviceIdentityDomain + "x")},
		{"truncated", valid[:len(valid)-1]},
		{"trailing bytes", append(append([]byte(nil), valid...), 0)},
		{"a field that claims more bytes than it has", truncatedField},
		{"no account", rawIdentity("", "device-a")},
		{"no device", rawIdentity("alice", "")},
		{"missing device field", rawIdentity("alice", "")[:len(rawIdentity("alice", ""))-4]},
	} {
		t.Run(tc.name, func(t *testing.T) {
			userID, deviceID, err := ParseDeviceIdentity(tc.identity)
			if !errors.Is(err, ErrInvalidIdentifier) {
				t.Fatalf("error = %v, want ErrInvalidIdentifier", err)
			}
			if userID != "" || deviceID != "" {
				t.Fatalf("a refused identity must name nothing, got (%q, %q)", userID, deviceID)
			}
		})
	}
}
