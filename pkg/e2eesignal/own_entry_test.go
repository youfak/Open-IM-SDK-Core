package e2eesignal

import (
	"context"
	"errors"
	"testing"

	pbdevice "github.com/openimsdk/protocol/device"
)

// A device may only renew what its own account still publishes for it, so the
// engine reports its own entry and nothing else.
func TestOwnEntryReturnsOnlyTheEntryOfThisDevice(t *testing.T) {
	provider := newFakeProvider()
	dir := &fakeDirectory{entries: map[string][]*pbdevice.PublicKeyDirectoryEntry{
		"alice": {
			entry("alice", "alice-2", []byte("identity-alice-2"), testNowMs+60_000),
			entry("alice", "alice-1", []byte("local-identity"), testNowMs+90_000),
		},
		"bob": {entry("bob", "bob-1", []byte("identity-bob-1"), testNowMs+60_000)},
	}}
	engine := newTestEngine(t, provider, dir)

	own, err := engine.OwnEntry(context.Background())
	if err != nil {
		t.Fatalf("OwnEntry: %v", err)
	}
	if own == nil {
		t.Fatal("the entry of this device must be reported")
	}
	if own.GetUserID() != "alice" || own.GetDeviceID() != "alice-1" {
		t.Fatalf("own entry names %q/%q, want alice/alice-1", own.GetUserID(), own.GetDeviceID())
	}
	if own.GetExpiresAt() != testNowMs+90_000 {
		t.Fatalf("expiresAt = %d, want %d", own.GetExpiresAt(), testNowMs+90_000)
	}

	// An account that no longer publishes this device has no entry of its own.
	dir.entries["alice"] = []*pbdevice.PublicKeyDirectoryEntry{
		entry("alice", "alice-2", []byte("identity-alice-2"), testNowMs+60_000),
	}
	own, err = engine.OwnEntry(context.Background())
	if err != nil {
		t.Fatalf("OwnEntry: %v", err)
	}
	if own != nil {
		t.Fatalf("a device that is not published has no entry, got %q", own.GetDeviceID())
	}

	// A directory that cannot be read is a failure, never "no entry": a
	// renewer must not conclude from a failed read that nothing is published.
	dir.dirErr = errors.New("directory unavailable")
	if _, err := engine.OwnEntry(context.Background()); err == nil {
		t.Fatal("an unreadable directory must be reported as an error")
	}
}
