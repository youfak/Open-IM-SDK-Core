//go:build e2ee_cgo && e2ee_live

package e2eelive

import (
	"fmt"
	"sort"
	"strings"
)

// expectation decides which peer messages count as the ones a run waits for.
//
// A run that only counts messages is satisfied by any message of the peer, so a
// message that was already waiting in the account satisfies a run that was
// meant to observe a new one. A run that names the digests it waits for counts
// only the messages that carry one of them, and reports the ones still missing
// when it times out.
type expectation struct {
	wantCount int
	byDigest  bool
	remaining map[string]int
	seen      map[string]bool
	received  int
}

// newExpectation builds the expectation of a run that waits for wantCount peer
// messages, or for the given digests when the caller names them. The digests
// are what the run waits for then, so wantCount does not apply.
func newExpectation(wantCount int, digests []string) *expectation {
	e := &expectation{
		wantCount: wantCount,
		remaining: make(map[string]int, len(digests)),
		seen:      make(map[string]bool),
	}
	for _, sum := range digests {
		e.remaining[sum]++
	}
	if len(digests) > 0 {
		e.byDigest = true
		e.wantCount = len(digests)
	}
	return e
}

// accepts reports whether one delivered message counts. A message that was
// already counted never counts twice, and a message without a client message
// id never counts: it cannot be told apart from its own duplicate. When the
// run named digests, a message that carries none of the ones still missing
// does not count either.
func (e *expectation) accepts(clientMsgID, sum string) bool {
	if clientMsgID == "" || e.seen[clientMsgID] {
		return false
	}
	e.seen[clientMsgID] = true
	if e.byDigest {
		if e.remaining[sum] == 0 {
			return false
		}
		e.remaining[sum]--
		if e.remaining[sum] == 0 {
			delete(e.remaining, sum)
		}
	}
	e.received++
	return true
}

// satisfied reports whether the run may stop listening.
func (e *expectation) satisfied() bool { return e.received >= e.wantCount }

// receivedCount is the number of peer messages that counted.
func (e *expectation) receivedCount() int { return e.received }

// describe tells what a run was still waiting for when it stopped.
func (e *expectation) describe() string {
	if !e.byDigest {
		return fmt.Sprintf("received %d of %d peer messages", e.received, e.wantCount)
	}
	missing := make([]string, 0, len(e.remaining))
	for sum, n := range e.remaining {
		missing = append(missing, fmt.Sprintf("%s x%d", sum, n))
	}
	sort.Strings(missing)
	return fmt.Sprintf("received %d of %d expected digests, missing: %s",
		e.received, e.wantCount, strings.Join(missing, ", "))
}
