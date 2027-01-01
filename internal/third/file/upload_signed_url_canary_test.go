//go:build !(js && wasm)

package file

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/openimsdk/tools/log"
)

// The markers below are synthetic. They are never real credentials and exist
// only so the canaries can assert that no error text, no log record and no
// platform callback text produced by a part upload carries the signature.
const (
	canarySignature  = "SYNTHETIC-CANARY-SIGNATURE-DO-NOT-USE-0003"
	canaryCredential = "SYNTHETIC-CANARY-CREDENTIAL-DO-NOT-USE-0004"
	canarySecToken   = "SYNTHETIC-CANARY-SECURITY-TOKEN-DO-NOT-USE-0005"
)

var canaryMarkers = []string{
	canarySignature,
	canaryCredential,
	canarySecToken,
	"X-Amz-Signature",
	"X-Amz-Credential",
	"X-Amz-Security-Token",
}

const canarySignQuery = "?X-Amz-Signature=" + canarySignature +
	"&X-Amz-Credential=" + canaryCredential +
	"&X-Amz-Security-Token=" + canarySecToken

func assertNoCanaryMarkers(t *testing.T, what, text string) {
	t.Helper()
	for _, marker := range canaryMarkers {
		if strings.Contains(text, marker) {
			t.Fatalf("%s still carries %q: %s", what, marker, text)
		}
	}
}

func assertNoURL(t *testing.T, what, text string) {
	t.Helper()
	if strings.Contains(text, "://") {
		t.Fatalf("%s still carries a URL: %s", what, text)
	}
}

func canarySignedURL(t *testing.T, base string) *url.URL {
	t.Helper()
	u, err := url.Parse(base + "/put/1" + canarySignQuery)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

// TestSignedURLNeverReachesThePartUploadErrorChain drives every branch of
// doPut that can fail and asserts that neither the returned error, nor its
// %+v rendering, nor any link of the unwrap chain carries the signed URL.
func TestSignedURLNeverReachesThePartUploadErrorChain(t *testing.T) {
	ok := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer ok.Close()
	if err := NewFile().doPut(context.Background(), ok.Client(), canarySignedURL(t, ok.URL), nil, strings.NewReader("part"), 4); err != nil {
		t.Fatalf("the success branch returned an error, so the canary did not exercise it: %v", err)
	}

	for _, status := range []int{http.StatusBadRequest, http.StatusForbidden, http.StatusInternalServerError} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Error(w, "rejected-"+canarySignature, status)
		}))
		err := NewFile().doPut(context.Background(), srv.Client(), canarySignedURL(t, srv.URL), nil, strings.NewReader("part"), 4)
		if err == nil {
			srv.Close()
			t.Fatalf("status %d produced no error, so the canary did not exercise the branch", status)
		}
		assertNoCanaryMarkers(t, fmt.Sprintf("status %d error", status), err.Error())
		assertNoURL(t, fmt.Sprintf("status %d error", status), err.Error())
		assertNoCanaryMarkers(t, fmt.Sprintf("status %d %%+v", status), fmt.Sprintf("%+v", err))
		srv.Close()
	}

	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(2 * time.Second)
	}))
	defer slow.Close()

	timeoutCtx, cancelTimeout := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancelTimeout()
	timeoutErr := NewFile().doPut(timeoutCtx, slow.Client(), canarySignedURL(t, slow.URL), nil, strings.NewReader("part"), 4)
	if timeoutErr == nil {
		t.Fatal("the timeout branch produced no error, so the canary did not exercise it")
	}
	assertNoCanaryMarkers(t, "timeout error", timeoutErr.Error())
	assertNoURL(t, "timeout error", timeoutErr.Error())
	assertNoCanaryMarkers(t, "timeout %+v", fmt.Sprintf("%+v", timeoutErr))
	for e := timeoutErr; e != nil; e = errors.Unwrap(e) {
		assertNoCanaryMarkers(t, "timeout unwrap chain", e.Error())
		assertNoURL(t, "timeout unwrap chain", e.Error())
	}

	cancelCtx, cancelNow := context.WithCancel(context.Background())
	cancelNow()
	cancelErr := NewFile().doPut(cancelCtx, slow.Client(), canarySignedURL(t, slow.URL), nil, strings.NewReader("part"), 4)
	if cancelErr == nil {
		t.Fatal("the cancel branch produced no error, so the canary did not exercise it")
	}
	assertNoCanaryMarkers(t, "cancel error", cancelErr.Error())
	assertNoURL(t, "cancel error", cancelErr.Error())

	closed := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	closedURL := canarySignedURL(t, closed.URL)
	closed.Close()
	refusedErr := NewFile().doPut(context.Background(), http.DefaultClient, closedURL, nil, strings.NewReader("part"), 4)
	if refusedErr == nil {
		t.Fatal("the refused branch produced no error, so the canary did not exercise it")
	}
	assertNoCanaryMarkers(t, "refused error", refusedErr.Error())
	assertNoURL(t, "refused error", refusedErr.Error())
}

// TestSignedURLNeverReachesTheUploadLogOrTheReturnedError drives the whole
// UploadFile path with signature bearing part URLs, once on the success branch
// and once on the failure branch, then asserts that neither the returned error
// (the text open_im_sdk/caller.go forwards to the platform OnError callback)
// nor any log record at any level carries the signature.
func TestSignedURLNeverReachesTheUploadLogOrTheReturnedError(t *testing.T) {
	dir, err := os.MkdirTemp("", "sdk-upload-canary")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	// The logger keeps the log file open for the rest of the process, so the
	// directory cannot be removed reliably on Windows. The removal is best effort.
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	if err := log.InitLoggerFromConfig("canary", "canary", "", "", log.LevelDebug, false, false, dir, 1, 24, "test", false); err != nil {
		t.Fatalf("InitLoggerFromConfig: %v", err)
	}

	success := newMultipartFixture(t, 8192, 3*8192+17)
	success.signQuery = canarySignQuery
	for range len(success.sizes) {
		success.release <- struct{}{}
	}
	if _, err := success.uploader.UploadFile(success.ctx, success.request, nil); err != nil {
		t.Fatalf("the success branch failed, so the canary did not exercise it: %v", err)
	}

	failure := newMultipartFixture(t, 8192, 3*8192+17)
	failure.signQuery = canarySignQuery
	failure.failPart = 1
	failure.release <- struct{}{}
	if _, err := failure.uploader.UploadFile(failure.ctx, failure.request, nil); err == nil {
		t.Fatal("the failure branch returned no error, so the canary did not exercise it")
	} else {
		assertNoCanaryMarkers(t, "returned upload error (platform callback text)", err.Error())
	}

	log.Flush()
	checked := 0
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
		for _, marker := range canaryMarkers {
			if strings.Contains(string(data), marker) {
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
}
