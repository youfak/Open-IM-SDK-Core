//go:build e2ee_cgo && e2ee_live

package e2eelive

import "testing"

// A device list that is read wrongly would build a group that holds fewer
// devices than the caller asked for, and the run would report a success for
// a group that is not the one it was told to build. A malformed entry is
// therefore refused, never dropped.
func TestSplitGroupAdd(t *testing.T) {
	for _, tc := range []struct {
		name  string
		value string
		want  []groupAddEntry
	}{
		{
			name:  "nothing configured",
			value: "",
			want:  []groupAddEntry{},
		},
		{
			name:  "one device",
			value: "live_alice:device-1",
			want:  []groupAddEntry{{userID: "live_alice", deviceID: "device-1"}},
		},
		{
			name:  "two devices keep their order",
			value: "live_alice:device-1|live_bob:device-2",
			want: []groupAddEntry{
				{userID: "live_alice", deviceID: "device-1"},
				{userID: "live_bob", deviceID: "device-2"},
			},
		},
		{
			name:  "surrounding blanks are trimmed",
			value: "  live_alice:device-1 | live_bob:device-2  ",
			want: []groupAddEntry{
				{userID: "live_alice", deviceID: "device-1"},
				{userID: "live_bob", deviceID: "device-2"},
			},
		},
		{
			name:  "an empty separator does not add a device",
			value: "live_alice:device-1||live_bob:device-2",
			want: []groupAddEntry{
				{userID: "live_alice", deviceID: "device-1"},
				{userID: "live_bob", deviceID: "device-2"},
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := splitGroupAdd(tc.value)
			if err != nil {
				t.Fatalf("splitGroupAdd(%q) refused the list: %v", tc.value, err)
			}
			if len(got) != len(tc.want) {
				t.Fatalf("splitGroupAdd(%q) read %d devices, want %d", tc.value, len(got), len(tc.want))
			}
			for i := range tc.want {
				if got[i] != tc.want[i] {
					t.Fatalf("splitGroupAdd(%q) device %d is %v, want %v", tc.value, i, got[i], tc.want[i])
				}
			}
		})
	}
}

func TestSplitGroupAddRefusesMalformedEntries(t *testing.T) {
	for _, value := range []string{
		"live_alice",
		"live_alice:",
		":device-1",
		"live_alice:device-1|live_bob",
	} {
		if _, err := splitGroupAdd(value); err == nil {
			t.Fatalf("splitGroupAdd(%q) accepted a list that names no device", value)
		}
	}
}
