//go:build !(js && wasm)

package file

import (
	"errors"
	"fmt"
	"net/url"
	"testing"
)

// TestRedactSignedURLErrorDropsAURLWithoutAnInnerCause covers the branch no
// transport canary can reach: a *url.Error whose inner cause is nil still
// carries the whole signed url, so the redaction must replace it with a cause
// that carries no url and must leave no *url.Error anywhere in the unwrap
// chain (DEC-81 B4).
func TestRedactSignedURLErrorDropsAURLWithoutAnInnerCause(t *testing.T) {
	raw := &url.Error{Op: "Put", URL: "http://127.0.0.1/put/1" + canarySignQuery, Err: nil}

	err := redactSignedURLError("signed part upload request", raw)
	if err == nil {
		t.Fatal("a url error without an inner cause must still produce a redacted error")
	}
	assertNoCanaryMarkers(t, "url error without a cause", err.Error())
	assertNoURL(t, "url error without a cause", err.Error())
	assertNoCanaryMarkers(t, "url error without a cause %+v", fmt.Sprintf("%+v", err))
	assertNoURL(t, "url error without a cause %+v", fmt.Sprintf("%+v", err))
	for e := err; e != nil; e = errors.Unwrap(e) {
		assertNoCanaryMarkers(t, "unwrap chain", e.Error())
		assertNoURL(t, "unwrap chain", e.Error())
		var urlErr *url.Error
		if errors.As(e, &urlErr) {
			t.Fatalf("the unwrap chain still exposes a *url.Error carrying %q", urlErr.URL)
		}
	}
}

// TestRedactURLsInTextRemovesTheWholeURL covers the first line of defence of
// the free text redaction: a complete url must not survive, even when its
// signature bearing query parameters are scrubbed separately.
func TestRedactURLsInTextRemovesTheWholeURL(t *testing.T) {
	for _, in := range []string{
		"Put \"http://127.0.0.1/put/1" + canarySignQuery + "\": boom",
		"dial https://storage.example.com/put/1" + canarySignQuery + ": connection refused",
	} {
		out := redactURLsInText(in)
		assertNoCanaryMarkers(t, "redacted free text", out)
		assertNoURL(t, "redacted free text", out)
	}
}
