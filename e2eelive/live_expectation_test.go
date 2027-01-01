//go:build e2ee_cgo && e2ee_live

package e2eelive

import "testing"

// A run that names no digest counts every peer message it has not seen yet.
func TestExpectationCountsEveryPeerMessageOnce(t *testing.T) {
	e := newExpectation(2, nil)
	if !e.accepts("m-1", "sum-1") {
		t.Fatal("the first peer message must count")
	}
	if !e.accepts("m-2", "sum-2") {
		t.Fatal("the second peer message must count")
	}
	if e.receivedCount() != 2 {
		t.Fatalf("received %d, want 2", e.receivedCount())
	}
	if !e.satisfied() {
		t.Fatal("two of two messages must satisfy the run")
	}
}

// The same message delivered twice counts once.
func TestExpectationIgnoresARepeatedClientMsgID(t *testing.T) {
	e := newExpectation(2, nil)
	if !e.accepts("m-1", "sum-1") {
		t.Fatal("the first delivery must count")
	}
	if e.accepts("m-1", "sum-1") {
		t.Fatal("a repeated client message id must not count twice")
	}
	if e.satisfied() {
		t.Fatal("one message must not satisfy a run that waits for two")
	}
}

// A message without a client message id cannot be told apart from its own
// duplicate, so it never counts.
func TestExpectationIgnoresAMessageWithoutAClientMsgID(t *testing.T) {
	e := newExpectation(1, nil)
	if e.accepts("", "sum-1") {
		t.Fatal("a message without a client message id must not count")
	}
	if e.satisfied() {
		t.Fatal("nothing was counted, so the run must not be satisfied")
	}
}
