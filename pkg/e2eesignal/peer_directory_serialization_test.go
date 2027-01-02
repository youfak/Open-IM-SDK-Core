package e2eesignal

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	pbdevice "github.com/openimsdk/protocol/device"
)

// TestTwoObservationsOfOnePeerNeverInterleave pins that one engine compares
// and records one account at a time.
//
// Reading what was recorded, comparing it with the directory and writing the
// new view back is one step. Two observations that interleave would each read
// the same record and each write their own view, so the view of the later read
// would be silently replaced by the view of the earlier one, and a device that
// appeared or disappeared in between would never be reported.
func TestTwoObservationsOfOnePeerNeverInterleave(t *testing.T) {
	firstEntered := make(chan struct{})
	secondEntered := make(chan struct{})
	release := make(chan struct{})
	var reads int32

	dir := bobDirectory()
	dir.pageFn = func(targetUserID string, sinceSequence int64) (*pbdevice.GetDirectoryEntriesResp, error) {
		n := atomic.AddInt32(&reads, 1)
		switch n {
		case 1:
			close(firstEntered)
			<-release
		case 2:
			close(secondEntered)
		}
		// The first read publishes one device and the second one publishes two,
		// so the view the engine ends up recording tells which observation wrote
		// last.
		entries := []*pbdevice.PublicKeyDirectoryEntry{
			entry(targetUserID, "bob-1", []byte("identity-bob-1"), testNowMs+60_000),
		}
		if n > 1 {
			entries = append(entries, entry(targetUserID, "bob-2", []byte("identity-bob-2"), testNowMs+60_000))
		}
		return &pbdevice.GetDirectoryEntriesResp{
			Entries:          entries,
			DirectoryVersion: 1,
			Checkpoint: &pbdevice.DirectoryCheckpoint{
				DirectoryVersion: 1,
				Sequence:         lastSequenceOf(entries),
			},
		}, nil
	}

	store := newMemoryPeerDeviceStore()
	engine := newPeerEngine(t, dir, store)

	type result struct {
		change *PeerDirectoryChange
		err    error
	}
	first := make(chan result, 1)
	go func() {
		change, err := engine.ObservePeerDirectory(context.Background(), "bob")
		first <- result{change: change, err: err}
	}()
	<-firstEntered

	second := make(chan result, 1)
	go func() {
		change, err := engine.ObservePeerDirectory(context.Background(), "bob")
		second <- result{change: change, err: err}
	}()

	select {
	case <-secondEntered:
		close(release)
		t.Fatal("a second observation read the directory while the first one was still running")
	case <-time.After(250 * time.Millisecond):
	}
	close(release)

	firstResult := <-first
	secondResult := <-second
	if firstResult.err != nil || secondResult.err != nil {
		t.Fatalf("both observations must succeed: first %v, second %v", firstResult.err, secondResult.err)
	}

	recorded := store.recorded("bob")
	if len(recorded) != 2 || recorded["bob-2"] == "" {
		t.Fatalf("the view of the last read must survive, got %+v", recorded)
	}
}
