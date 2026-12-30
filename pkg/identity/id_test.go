package identity_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/openimsdk/openim-sdk-core/v3/pkg/identity"
)

func TestNewDeviceIDIsACanonicalUUIDv4(t *testing.T) {
	seen := make(map[identity.DeviceID]bool, 256)
	for i := 0; i < 256; i++ {
		id, err := identity.NewDeviceID()
		if err != nil {
			t.Fatalf("NewDeviceID: %v", err)
		}
		if len(id) != 36 {
			t.Fatalf("device id %q has length %d, want 36", id, len(id))
		}
		if id[14] != '4' {
			t.Fatalf("device id %q does not carry version 4", id)
		}
		switch id[19] {
		case '8', '9', 'a', 'b':
		default:
			t.Fatalf("device id %q does not carry the RFC 4122 variant", id)
		}
		if !id.Valid() {
			t.Fatalf("device id %q does not validate", id)
		}
		if seen[id] {
			t.Fatalf("device id %q was generated twice", id)
		}
		seen[id] = true
		if strings.ToLower(string(id)) != string(id) {
			t.Fatalf("device id %q is not lowercase", id)
		}
	}
}

func TestParseDeviceIDRejectsEverythingButTheCanonicalForm(t *testing.T) {
	valid, err := identity.NewDeviceID()
	if err != nil {
		t.Fatal(err)
	}
	if got, err := identity.ParseDeviceID(string(valid)); err != nil || got != valid {
		t.Fatalf("ParseDeviceID(%q) = %q, %v", valid, got, err)
	}

	cases := map[string]string{
		"empty":                   "",
		"too short":               string(valid[:35]),
		"too long":                string(valid) + "0",
		"uppercase":               strings.ToUpper(string(valid)),
		"no dashes":               strings.ReplaceAll(string(valid), "-", ""),
		"version 1":               string(valid[:14]) + "1" + string(valid[15:]),
		"bad variant":             string(valid[:19]) + "0" + string(valid[20:]),
		"non hex digit":           string(valid[:10]) + "z" + string(valid[11:]),
		"dash in the wrong place": string(valid[:8]) + "0" + string(valid[9:]),
	}
	for name, raw := range cases {
		if _, err := identity.ParseDeviceID(raw); !errors.Is(err, identity.ErrInvalidDeviceID) {
			t.Fatalf("%s: err = %v, want ErrInvalidDeviceID", name, err)
		}
	}
}

func TestDeviceIDValidIsConsistentWithParse(t *testing.T) {
	if identity.DeviceID("not-a-uuid").Valid() {
		t.Fatal("an invalid device id must not report Valid")
	}
	id, err := identity.NewDeviceID()
	if err != nil {
		t.Fatal(err)
	}
	if !id.Valid() {
		t.Fatal("a generated device id must report Valid")
	}
	if id.String() != string(id) {
		t.Fatal("String must return the canonical form")
	}
}
