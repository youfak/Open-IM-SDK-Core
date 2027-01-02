// Copyright © 2023 OpenIM SDK. All rights reserved.
//
// Licensed under the GNU Affero General Public License, version 3.

package e2eeattachment

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// canarySignature stands in for the object storage signature a signed
// destination carries. No error of this package may ever contain it.
const canarySignature = "CANARY-SIGNATURE-VALUE"

func assertNoSignedDestination(t *testing.T, err error) {
	t.Helper()
	if err == nil {
		t.Fatal("the call reported success, so no error could be inspected")
	}
	text := err.Error()
	if strings.Contains(text, canarySignature) {
		t.Fatalf("the error carries the signature: %v", err)
	}
	if strings.Contains(text, "http://") || strings.Contains(text, "https://") {
		t.Fatalf("the error carries a url: %v", err)
	}
}

// TestHTTPPartTransferSendsTheSignedPartAndReturnsItsIdentifier checks the
// request a signed destination produces: the method, the path, the query the
// server added, the headers it signed and exactly the bytes of the part.
func TestHTTPPartTransferSendsTheSignedPartAndReturnsItsIdentifier(t *testing.T) {
	var (
		gotMethod string
		gotPath   string
		gotQuery  string
		gotHeader string
		gotBody   []byte
	)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotMethod = r.Method
		gotPath = r.URL.Path
		gotQuery = r.URL.Query().Get("uploadId")
		gotHeader = r.Header.Get("X-Amz-Meta-Part")
		gotBody, _ = io.ReadAll(r.Body)
		w.Header().Set("ETag", "\"etag-1\"")
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	transfer := HTTPPartTransfer{Client: server.Client()}
	etag, err := transfer.PutPart(context.Background(), SignedPart{
		PartNumber: 1,
		URL:        server.URL + "/put/1?X-Amz-Signature=" + canarySignature,
		Query:      []KeyValue{{Key: "uploadId", Values: []string{"upload-1"}}},
		Header:     []KeyValue{{Key: "X-Amz-Meta-Part", Values: []string{"1"}}},
	}, strings.NewReader("sealed-part"), int64(len("sealed-part")))
	if err != nil {
		t.Fatalf("PutPart: %v", err)
	}
	if gotMethod != http.MethodPut {
		t.Fatalf("the method is %q, want PUT", gotMethod)
	}
	if gotPath != "/put/1" {
		t.Fatalf("the path is %q", gotPath)
	}
	if gotQuery != "upload-1" {
		t.Fatalf("the signed query did not reach the destination: %q", gotQuery)
	}
	if gotHeader != "1" {
		t.Fatalf("the signed header did not reach the destination: %q", gotHeader)
	}
	if string(gotBody) != "sealed-part" {
		t.Fatalf("the destination received %d bytes of an unexpected body", len(gotBody))
	}
	if etag != "\"etag-1\"" {
		t.Fatalf("the part identifier is %q", etag)
	}
}

// TestHTTPPartTransferNeverLeaksTheSignedDestinationOnARefusal checks that a
// refusal of the object storage reaches the caller without the signature, the
// URL or the response body.
func TestHTTPPartTransferNeverLeaksTheSignedDestinationOnARefusal(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "rejected "+canarySignature, http.StatusForbidden)
	}))
	defer server.Close()

	transfer := HTTPPartTransfer{Client: server.Client()}
	_, err := transfer.PutPart(context.Background(), SignedPart{
		PartNumber: 1,
		URL:        server.URL + "/put/1?X-Amz-Signature=" + canarySignature,
	}, strings.NewReader("part"), 4)
	assertNoSignedDestination(t, err)
	if !strings.Contains(err.Error(), "403") {
		t.Fatalf("the refusal lost the status: %v", err)
	}
}

// TestHTTPPartTransferNeverLeaksTheSignedDestinationOnATransportFailure
// checks the errors net/http builds itself, which embed the whole URL.
func TestHTTPPartTransferNeverLeaksTheSignedDestinationOnATransportFailure(t *testing.T) {
	closed := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	destination := closed.URL + "/put/1?X-Amz-Signature=" + canarySignature
	client := closed.Client()
	closed.Close()

	_, err := HTTPPartTransfer{Client: client}.PutPart(context.Background(), SignedPart{
		PartNumber: 1,
		URL:        destination,
	}, strings.NewReader("part"), 4)
	assertNoSignedDestination(t, err)
}

// TestHTTPPartTransferRefusesAnAnswerWithoutAPartIdentifier checks that a
// success without an identifier is never reported as a completed part.
func TestHTTPPartTransferRefusesAnAnswerWithoutAPartIdentifier(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	_, err := HTTPPartTransfer{Client: server.Client()}.PutPart(context.Background(), SignedPart{
		PartNumber: 1,
		URL:        server.URL + "/put/1",
	}, strings.NewReader("part"), 4)
	if err == nil {
		t.Fatal("an answer without a part identifier must never be accepted")
	}
}

// TestFileScratchKeepsAContainerUntilItIsDiscarded checks the round trip a
// resume depends on: a container written by one handle is read back by
// another, and it is gone once it is discarded.
func TestFileScratchKeepsAContainerUntilItIsDiscarded(t *testing.T) {
	scratch, err := NewFileScratch(t.TempDir())
	if err != nil {
		t.Fatalf("NewFileScratch: %v", err)
	}
	handle, container, err := scratch.Create(context.Background())
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if handle == "" {
		t.Fatal("a container must come with a handle")
	}
	if _, err := container.Write([]byte("sealed-bytes")); err != nil {
		t.Fatalf("Write: %v", err)
	}
	if err := container.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	opened, err := scratch.Open(context.Background(), handle)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	size, err := opened.Size()
	if err != nil {
		t.Fatalf("Size: %v", err)
	}
	if size != int64(len("sealed-bytes")) {
		t.Fatalf("the container holds %d bytes, want %d", size, len("sealed-bytes"))
	}
	buf := make([]byte, 6)
	if _, err := opened.ReadAt(buf, 0); err != nil {
		t.Fatalf("ReadAt: %v", err)
	}
	if string(buf) != "sealed" {
		t.Fatalf("the container read back %q", buf)
	}
	if err := opened.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	if err := scratch.Discard(context.Background(), handle); err != nil {
		t.Fatalf("Discard: %v", err)
	}
	if _, err := scratch.Open(context.Background(), handle); !errors.Is(err, ErrContainerLost) {
		t.Fatalf("a discarded container must be reported as lost, got %v", err)
	}
	if err := scratch.Discard(context.Background(), handle); err != nil {
		t.Fatalf("a repeated discard must succeed: %v", err)
	}
}

// TestFileScratchRefusesAHandleThatIsNotOneOfItsOwn checks that a handle can
// never reach outside the scratch directory.
func TestFileScratchRefusesAHandleThatIsNotOneOfItsOwn(t *testing.T) {
	scratch, err := NewFileScratch(t.TempDir())
	if err != nil {
		t.Fatalf("NewFileScratch: %v", err)
	}
	for _, handle := range []string{"", "..", "../escape", "sub/file", "a\\b"} {
		if _, err := scratch.Open(context.Background(), handle); !errors.Is(err, ErrContainerLost) {
			t.Fatalf("the handle %q must be refused, got %v", handle, err)
		}
		if err := scratch.Discard(context.Background(), handle); err != nil {
			t.Fatalf("discarding the handle %q must succeed: %v", handle, err)
		}
	}
}
