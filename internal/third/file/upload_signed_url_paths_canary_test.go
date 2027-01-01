//go:build !(js && wasm)

package file

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/openimsdk/protocol/third"
	"github.com/openimsdk/tools/log"
)

// TestSignedURLNeverReachesTheRequestBuildOrTheBodyReadExits covers the two
// doPut exits the transport canary cannot reach: a signed url that
// http.NewRequestWithContext rejects, and a response whose body fails to read
// after the headers were accepted. Both must keep the signature out of the
// error text, out of every link of the unwrap chain and out of the platform
// callback text (DEC-81 B4).
func TestSignedURLNeverReachesTheRequestBuildOrTheBodyReadExits(t *testing.T) {
	buildURL := &url.URL{
		Scheme:   "http",
		Host:     "127.0.0.1:1",
		Path:     "/put/1",
		RawQuery: strings.TrimPrefix(canarySignQuery, "?") + "\x7f",
	}
	buildErr := NewFile().doPut(context.Background(), http.DefaultClient, buildURL, nil, strings.NewReader("part"), 4)
	if buildErr == nil {
		t.Fatal("the request build branch produced no error, so the canary did not exercise it")
	}
	if !strings.Contains(buildErr.Error(), "build signed part upload request") {
		t.Fatalf("the request build branch was not the one exercised: %v", buildErr)
	}
	assertNoCanaryMarkers(t, "request build error", buildErr.Error())
	assertNoURL(t, "request build error", buildErr.Error())
	assertNoCanaryMarkers(t, "request build %+v", fmt.Sprintf("%+v", buildErr))
	for e := buildErr; e != nil; e = errors.Unwrap(e) {
		assertNoCanaryMarkers(t, "request build unwrap chain", e.Error())
		assertNoURL(t, "request build unwrap chain", e.Error())
	}

	truncated := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		conn, _, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		// The declared body is longer than the bytes actually written, so the
		// client read fails after the response headers were accepted.
		_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Length: 64\r\n\r\nshort")
	}))
	defer truncated.Close()
	readErr := NewFile().doPut(context.Background(), truncated.Client(), canarySignedURL(t, truncated.URL), nil, strings.NewReader("part"), 4)
	if readErr == nil {
		t.Fatal("the body read branch produced no error, so the canary did not exercise it")
	}
	if !strings.Contains(readErr.Error(), "read signed part upload response") {
		t.Fatalf("the body read branch was not the one exercised: %v", readErr)
	}
	assertNoCanaryMarkers(t, "body read error", readErr.Error())
	assertNoURL(t, "body read error", readErr.Error())
	assertNoCanaryMarkers(t, "body read %+v", fmt.Sprintf("%+v", readErr))
	for e := readErr; e != nil; e = errors.Unwrap(e) {
		assertNoCanaryMarkers(t, "body read unwrap chain", e.Error())
		assertNoURL(t, "body read unwrap chain", e.Error())
	}
}

// TestSignedURLNeverReachesThePartSignErrorPath covers the part sign path: a
// signed part url rejected by url.Parse must not reach the error text, the log
// or the platform callback, because uploadPart returns the error verbatim.
func TestSignedURLNeverReachesThePartSignErrorPath(t *testing.T) {
	info := &UploadInfo{
		PartNum:    1,
		CreateTime: time.Now(),
		Resp: &third.InitiateMultipartUploadResp{Upload: &third.UploadInfo{Sign: &third.AuthSignParts{
			Url: "http://127.0.0.1:1/put/1" + canarySignQuery,
			Parts: []*third.SignPart{{
				PartNumber: 1,
				Url:        "http://127.0.0.1:1/put/1" + canarySignQuery + "\x7f",
			}},
		}}},
	}

	_, _, err := info.buildRequest(0)
	if err == nil {
		t.Fatal("buildRequest accepted a signed url that url.Parse must reject, so the canary did not exercise the branch")
	}
	assertNoCanaryMarkers(t, "part sign build error", err.Error())
	assertNoURL(t, "part sign build error", err.Error())
	for e := err; e != nil; e = errors.Unwrap(e) {
		assertNoCanaryMarkers(t, "part sign build unwrap chain", e.Error())
		assertNoURL(t, "part sign build unwrap chain", e.Error())
	}

	_, _, signErr := info.GetPartSign(context.Background(), 1)
	if signErr == nil {
		t.Fatal("GetPartSign accepted a signed url that url.Parse must reject, so the canary did not exercise the branch")
	}
	assertNoCanaryMarkers(t, "part sign error (platform callback text)", signErr.Error())
	assertNoURL(t, "part sign error (platform callback text)", signErr.Error())
	for e := signErr; e != nil; e = errors.Unwrap(e) {
		assertNoCanaryMarkers(t, "part sign unwrap chain", e.Error())
		assertNoURL(t, "part sign unwrap chain", e.Error())
	}
}

// TestSignedURLNeverReachesTheUploadLogOnAMalformedSignURL drives the whole
// UploadFile path with a signed part url that url.Parse rejects, then asserts
// that neither the returned error (the text open_im_sdk/caller.go forwards to
// the platform OnError callback) nor any log record carries the signature, and
// that the upload really wrote log records.
func TestSignedURLNeverReachesTheUploadLogOnAMalformedSignURL(t *testing.T) {
	dir, err := os.MkdirTemp("", "sdk-upload-sign-canary")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	// The logger keeps the log file open for the rest of the process, so the
	// directory cannot be removed reliably on Windows. The removal is best effort.
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	if err := log.InitLoggerFromConfig("canary", "canary", "", "", log.LevelDebug, false, false, dir, 1, 24, "test", false); err != nil {
		t.Fatalf("InitLoggerFromConfig: %v", err)
	}

	f := newMultipartFixture(t, 8192, 3*8192+17)
	f.signQuery = canarySignQuery
	f.signURLSuffix = "\x7f" // a control character makes url.Parse reject the signed part url
	if _, err := f.uploader.UploadFile(f.ctx, f.request, nil); err == nil {
		t.Fatal("the malformed sign url branch returned no error, so the canary did not exercise it")
	} else {
		assertNoCanaryMarkers(t, "malformed sign url error (platform callback text)", err.Error())
		assertNoURL(t, "malformed sign url error (platform callback text)", err.Error())
	}

	log.Flush()
	checked := 0
	sawUploadRecord := false
	var leak string
	walkErr := filepath.Walk(dir, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if info.IsDir() {
			return nil
		}
		data, readErr := os.ReadFile(path)
		if readErr != nil {
			return readErr
		}
		checked++
		text := string(data)
		if strings.Contains(strings.ToLower(text), "upload") {
			sawUploadRecord = true
		}
		for _, marker := range canaryMarkers {
			if strings.Contains(text, marker) {
				leak = filepath.Base(path) + " contains " + marker
			}
		}
		return nil
	})
	if walkErr != nil {
		t.Fatalf("walk: %v", walkErr)
	}
	if leak != "" {
		t.Fatalf("log file %s", leak)
	}
	if checked == 0 {
		t.Fatal("no log file was produced, so the canary proved nothing")
	}
	if !sawUploadRecord {
		t.Fatal("no upload log record was written, so the canary proved nothing about the upload log")
	}
}

// TestRedactURLsInTextScrubsSignatureParametersOnItsOwn covers the free text
// redaction itself: a url cut short by an unencoded space, and a url without a
// scheme, both leave signature bearing query parameters behind the url match.
func TestRedactURLsInTextScrubsSignatureParametersOnItsOwn(t *testing.T) {
	for _, in := range []string{
		"Put \"http://127.0.0.1/put/1 ?X-Amz-Signature=" + canarySignature + "\": boom",
		"parse \"//127.0.0.1/put/1?X-Amz-Signature=" + canarySignature + "&X-Amz-Credential=" + canaryCredential + "\": invalid",
		"upload failed for ?X-Amz-Security-Token=" + canarySecToken,
	} {
		out := redactURLsInText(in)
		assertNoCanaryMarkers(t, "redacted free text", out)
	}
}
