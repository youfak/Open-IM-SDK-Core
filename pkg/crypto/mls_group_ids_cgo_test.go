//go:build e2ee_cgo && !js

package crypto

import (
	"bytes"
	"context"
	"errors"
	"sort"
	"strings"
	"testing"
)

// A device reports every group it holds state for, sorted, and a device that
// holds no group reports an empty list rather than an error.

func mlsAssertGroupIDs(t *testing.T, got [][]byte, want ...string) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("got %d group ids, want %d (%q)", len(got), len(want), got)
	}
	for i := range want {
		if !bytes.Equal(got[i], []byte(want[i])) {
			t.Fatalf("group id %d = %q, want %q", i, got[i], want[i])
		}
	}
}

func TestMLSDeviceListsTheGroupsItHolds(t *testing.T) {
	alice := mlsNewDevice(t, "alice")

	ids, err := alice.GroupIDs()
	if err != nil {
		t.Fatalf("group ids: %v", err)
	}
	mlsAssertGroupIDs(t, ids)

	if err := alice.GroupCreate([]byte("group-b")); err != nil {
		t.Fatalf("group create b: %v", err)
	}
	if err := alice.GroupCreate([]byte("group-a")); err != nil {
		t.Fatalf("group create a: %v", err)
	}

	ids, err = alice.GroupIDs()
	if err != nil {
		t.Fatalf("group ids: %v", err)
	}
	mlsAssertGroupIDs(t, ids, "group-a", "group-b")
}

func TestMLSDeviceGroupIDsFollowAJoinedGroup(t *testing.T) {
	alice, bob := mlsPair(t)

	ids, err := bob.GroupIDs()
	if err != nil {
		t.Fatalf("group ids: %v", err)
	}
	mlsAssertGroupIDs(t, ids, string(mlsGroupID))

	ids, err = alice.GroupIDs()
	if err != nil {
		t.Fatalf("group ids: %v", err)
	}
	mlsAssertGroupIDs(t, ids, string(mlsGroupID))
}

// A list that does not fit the first buffer the binding offers is read with
// the capacity the crypto core reports.
func TestMLSDeviceGroupIDsReadAListLargerThanTheFirstBuffer(t *testing.T) {
	alice := mlsNewDevice(t, "alice")

	want := make([]string, 0, 12)
	for i := 0; i < 12; i++ {
		id := []byte(strings.Repeat(string(rune('a'+i)), 120))
		if err := alice.GroupCreate(id); err != nil {
			t.Fatalf("group create %d: %v", i, err)
		}
		want = append(want, string(id))
	}
	sort.Strings(want)

	ids, err := alice.GroupIDs()
	if err != nil {
		t.Fatalf("group ids: %v", err)
	}
	mlsAssertGroupIDs(t, ids, want...)
}

func TestMLSDeviceGroupIDsOfAClosedDeviceAreRefused(t *testing.T) {
	alice := mlsNewDevice(t, "alice")
	if err := alice.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	if _, err := alice.GroupIDs(); !errors.Is(err, ErrMLSDeviceHandle) {
		t.Fatalf("error = %v, want ErrMLSDeviceHandle", err)
	}
}

// Reading the group list consumes nothing and persists nothing.
func TestMLSGroupIDsThroughTheStateDeviceDoNotPersist(t *testing.T) {
	ctx := context.Background()
	store := newFakeMLSStateStore()

	alice, err := OpenMLSDevice(ctx, []byte("alice"), store)
	if err != nil {
		t.Fatalf("open alice: %v", err)
	}
	t.Cleanup(func() { _ = alice.Close() })

	if err := alice.GroupCreate(ctx, mlsGroupID); err != nil {
		t.Fatalf("group create: %v", err)
	}
	before := store.saveCount()

	ids, err := alice.GroupIDs()
	if err != nil {
		t.Fatalf("group ids: %v", err)
	}
	mlsAssertGroupIDs(t, ids, string(mlsGroupID))
	if after := store.saveCount(); after != before {
		t.Fatalf("reading the group list persisted %d times", after-before)
	}
}
