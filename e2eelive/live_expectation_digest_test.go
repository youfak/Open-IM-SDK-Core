//go:build e2ee_cgo && e2ee_live

package e2eelive

import (
	"strings"
	"testing"
)

const (
	backlogSum = "1111111111111111111111111111111111111111111111111111111111111111"
	wantedSum  = "2222222222222222222222222222222222222222222222222222222222222222"
)

// A message that was already waiting in the account must not satisfy a run
// that waits for another one: only the digest the caller named counts.
func TestExpectationIgnoresABacklogMessageItWasNotAskedFor(t *testing.T) {
	e := newExpectation(0, []string{wantedSum})
	if e.accepts("backlog-1", backlogSum) {
		t.Fatal("a message whose digest was not asked for must not count")
	}
	if e.receivedCount() != 0 {
		t.Fatalf("received %d, want 0", e.receivedCount())
	}
	if e.satisfied() {
		t.Fatal("a backlog message must not satisfy a run that waits for another digest")
	}
	if !strings.Contains(e.describe(), wantedSum) {
		t.Fatalf("describe() = %q, want it to name the missing digest %s", e.describe(), wantedSum)
	}
}

// The digest the caller named counts, and it ends the run.
func TestExpectationCountsTheDigestItWasAskedFor(t *testing.T) {
	e := newExpectation(0, []string{wantedSum})
	if !e.accepts("new-1", wantedSum) {
		t.Fatal("the asked for digest must count")
	}
	if !e.satisfied() {
		t.Fatal("the only asked for digest arrived, so the run must be satisfied")
	}
}

// The count argument does not apply when digests are named: the digests are
// what the run waits for.
func TestExpectationTakesItsCountFromTheDigests(t *testing.T) {
	e := newExpectation(0, []string{wantedSum, backlogSum})
	if e.satisfied() {
		t.Fatal("nothing arrived yet, so the run must not be satisfied")
	}
	if !e.accepts("new-1", wantedSum) {
		t.Fatal("the first asked for digest must count")
	}
	if e.satisfied() {
		t.Fatal("one of two asked for digests must not satisfy the run")
	}
	if !e.accepts("new-2", backlogSum) {
		t.Fatal("the second asked for digest must count")
	}
	if !e.satisfied() {
		t.Fatal("both asked for digests arrived, so the run must be satisfied")
	}
}

// The same digest asked for twice is satisfied by two distinct deliveries and
// by no more.
func TestExpectationCountsARepeatedDigestAsOftenAsItWasAsked(t *testing.T) {
	e := newExpectation(0, []string{wantedSum, wantedSum})
	if !e.accepts("new-1", wantedSum) {
		t.Fatal("the first delivery of the digest must count")
	}
	if e.satisfied() {
		t.Fatal("one delivery must not satisfy a digest that was asked for twice")
	}
	if !e.accepts("new-2", wantedSum) {
		t.Fatal("the second delivery of the digest must count")
	}
	if !e.satisfied() {
		t.Fatal("two deliveries must satisfy a digest that was asked for twice")
	}
	if e.accepts("new-3", wantedSum) {
		t.Fatal("a third delivery must not count once the digest is satisfied")
	}
}

// A delivery that repeats a client message id never counts, whatever it
// carries.
func TestExpectationStillIgnoresARepeatedClientMsgIDWithDigests(t *testing.T) {
	e := newExpectation(0, []string{wantedSum, wantedSum})
	if !e.accepts("new-1", wantedSum) {
		t.Fatal("the first delivery must count")
	}
	if e.accepts("new-1", wantedSum) {
		t.Fatal("a repeated client message id must not count twice")
	}
	if e.satisfied() {
		t.Fatal("one distinct delivery must not satisfy a digest asked for twice")
	}
}
