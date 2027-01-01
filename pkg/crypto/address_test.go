package crypto

import (
	"strings"
	"testing"
)

// TestSignalLibDeviceIDIsAlwaysOne pins ADR 0034 A3: every device uses the
// numeric device id 1 inside libsignal, and the device is told apart by the
// composite account name alone.
func TestSignalLibDeviceIDIsAlwaysOne(t *testing.T) {
	if SignalLibDeviceID != 1 {
		t.Fatalf("SignalLibDeviceID = %d, want 1", SignalLibDeviceID)
	}
	if SignalLibDeviceID < SignalDeviceIDMin || SignalLibDeviceID > SignalDeviceIDMax {
		t.Fatalf("SignalLibDeviceID %d is outside the libsignal range", SignalLibDeviceID)
	}
}

func TestCompositeAccountIsStableVersionedAndUnambiguous(t *testing.T) {
	a := SignalAddress{UserID: "alice", DeviceID: "11111111-1111-4111-8111-111111111111"}
	b := SignalAddress{UserID: "alice", DeviceID: "22222222-2222-4222-8222-222222222222"}

	if a.Account() != a.Account() {
		t.Fatal("the composite account name must be stable")
	}
	if !strings.HasPrefix(a.Account(), SignalAddressVersion+"|") {
		t.Fatalf("account %q must start with the version prefix %q", a.Account(), SignalAddressVersion)
	}
	if a.Account() == b.Account() {
		t.Fatal("two devices of one account must never share a composite address")
	}

	// The separator must not be able to move a character from one part into
	// the other: the encoding is length prefixed for exactly this reason.
	x := SignalAddress{UserID: "a|b", DeviceID: "c"}
	y := SignalAddress{UserID: "a", DeviceID: "b|c"}
	if x.Account() == y.Account() {
		t.Fatalf("ambiguous encoding: %q and %q collide", x.Account(), y.Account())
	}

	// An account of another user is a different address as well.
	other := SignalAddress{UserID: "bob", DeviceID: a.DeviceID}
	if a.Account() == other.Account() {
		t.Fatal("the same device id under another account must not collide")
	}
}

func TestSignalAddressValidation(t *testing.T) {
	invalidUTF8 := string([]byte{0xff, 0xfe})
	valid := SignalAddress{UserID: "alice", DeviceID: "device-1"}
	if err := valid.Validate(); err != nil {
		t.Fatalf("a well formed address must validate, got %v", err)
	}
	for _, tc := range []struct {
		name    string
		address SignalAddress
	}{
		{"empty user", SignalAddress{UserID: "", DeviceID: "device-1"}},
		{"empty device", SignalAddress{UserID: "alice", DeviceID: ""}},
		{"invalid utf-8 user", SignalAddress{UserID: invalidUTF8, DeviceID: "device-1"}},
		{"invalid utf-8 device", SignalAddress{UserID: "alice", DeviceID: invalidUTF8}},
	} {
		if err := tc.address.Validate(); err == nil {
			t.Fatalf("%s: Validate must refuse the address", tc.name)
		}
		if err := tc.address.Validate(); err != nil && strings.Contains(err.Error(), "0xff") {
			t.Fatalf("%s: the error must not echo the raw bytes", tc.name)
		}
	}
}
