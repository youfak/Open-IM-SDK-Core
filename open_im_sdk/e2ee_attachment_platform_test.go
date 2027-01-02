// Copyright © 2023 OpenIM SDK. All rights reserved.
//
// Licensed under the GNU Affero General Public License, version 3.

package open_im_sdk

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/openimsdk/openim-sdk-core/v3/pkg/sdkerrs"
)

// The platform entry points of an encrypted attachment speak in paths and
// JSON, because that is all a binding can carry. They refuse a call they
// cannot honour, and a download publishes its destination only when the whole
// object was opened and verified.

func TestGetE2EEAttachmentCapabilityNamesWhatThisBuildCanDo(t *testing.T) {
	previous := IMUserContext
	IMUserContext = nil
	defer func() { IMUserContext = previous }()

	var capability E2EEAttachmentCapability
	if err := json.Unmarshal([]byte(GetE2EEAttachmentCapability()), &capability); err != nil {
		t.Fatalf("the capability is not readable: %v", err)
	}
	if !capability.Supported {
		t.Fatalf("this build reports that it cannot carry an encrypted attachment")
	}
	if capability.EngineInstalled {
		t.Fatalf("an engine was reported without an installation")
	}
	if capability.MaxAttachmentsPerMessage != MaxE2EEAttachmentsPerMessage {
		t.Fatalf("maxAttachmentsPerMessage = %d, want %d",
			capability.MaxAttachmentsPerMessage, MaxE2EEAttachmentsPerMessage)
	}
	if capability.ContainerVersion == 0 {
		t.Fatalf("the capability names no container version")
	}
}

// filesOf names one file in the shape a platform sends. A path is written
// with forward slashes: a backslash is an escape inside JSON, and a list that
// does not parse would be refused for the wrong reason.
func filesOf(path string) string {
	return `[{"path":"` + filepath.ToSlash(path) + `"}]`
}

func TestSendE2EEAttachmentFromFilesRefusesAnUnusableRequest(t *testing.T) {
	previous := IMUserContext
	IMUserContext = nil
	defer func() { IMUserContext = previous }()

	dir := t.TempDir()
	file := filepath.Join(dir, "photo.jpg")
	if err := os.WriteFile(file, []byte("plaintext"), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	many := make([]string, 0, MaxE2EEAttachmentsPerMessage+1)
	for i := 0; i <= MaxE2EEAttachmentsPerMessage; i++ {
		many = append(many, `{"path":"`+filepath.ToSlash(file)+`"}`)
	}

	// Every description this build cannot read is refused as an argument,
	// and never as something else: a caller must be able to tell a malformed
	// request from a file it cannot open.
	for _, tc := range []struct {
		name  string
		files string
	}{
		{"an empty description", ""},
		{"a description that is not json", "this is not json"},
		{"a description that is not a list", `{"path":"` + filepath.ToSlash(file) + `"}`},
		{"a list without a file", `[]`},
		{"a field this build does not read", `[{"path":"` + filepath.ToSlash(file) + `","key":"secret"}]`},
		{"a file without a path", `[{"path":""}]`},
		{"more files than one message carries", "[" + strings.Join(many, ",") + "]"},
		{"two lists", filesOf(file) + filesOf(file)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := SendE2EEAttachmentFromFiles(nil, "op", "user-b", "", "text", tc.files)
			if err == nil {
				t.Fatalf("the request was accepted")
			}
			if !errors.Is(err, sdkerrs.ErrArgs) {
				t.Fatalf("err = %v, want ErrArgs", err)
			}
		})
	}

	if _, err := SendE2EEAttachmentFromFiles(nil, "", "user-b", "", "text", filesOf(file)); !errors.Is(err, sdkerrs.ErrArgs) {
		t.Fatalf("an empty operation id: err = %v, want ErrArgs", err)
	}
	if _, err := SendE2EEAttachmentFromFiles(nil, "op", "", "", "text", filesOf(file)); !errors.Is(err, sdkerrs.ErrArgs) {
		t.Fatalf("a message without a peer and without a group: err = %v, want ErrArgs", err)
	}
}

// The refusals above must come from the rule each case names, and never from
// a description this build could not read.
func TestSendE2EEAttachmentFromFilesRefusesForTheStatedReason(t *testing.T) {
	previous := IMUserContext
	IMUserContext = nil
	defer func() { IMUserContext = previous }()

	dir := t.TempDir()
	file := filepath.Join(dir, "photo.jpg")
	if err := os.WriteFile(file, []byte("plaintext"), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	// A readable description of a file this process can read is refused for
	// the only reason left: no installation encrypts the message.
	if _, err := SendE2EEAttachmentFromFiles(nil, "op", "user-b", "", "text", filesOf(file)); !errors.Is(err, sdkerrs.ErrSDKNotInit) {
		t.Fatalf("err = %v, want ErrSDKNotInit", err)
	}
	// A file that is absent and a directory are both refused, and each is
	// refused by the rule it names: the description was read, and it was the
	// file this build could not use.
	for _, tc := range []struct {
		path string
		want string
	}{
		{filepath.Join(dir, "absent.jpg"), "cannot be read"},
		{dir, "not a regular file"},
	} {
		_, err := SendE2EEAttachmentFromFiles(nil, "op", "user-b", "", "text", filesOf(tc.path))
		if err == nil {
			t.Fatalf("%q was accepted", tc.path)
		}
		if !strings.Contains(err.Error(), tc.want) {
			t.Fatalf("%q: err = %v, want a refusal that names %q", tc.path, err, tc.want)
		}
	}
}

func TestSendE2EEAttachmentFromFilesRefusesWithoutAnInstallation(t *testing.T) {
	previous := IMUserContext
	IMUserContext = nil
	defer func() { IMUserContext = previous }()

	dir := t.TempDir()
	file := filepath.Join(dir, "photo.jpg")
	if err := os.WriteFile(file, []byte("plaintext"), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	// A request this build can read still needs an installation that can
	// encrypt the message that carries the key.
	if _, err := SendE2EEAttachmentFromFiles(nil, "op", "user-b", "", "text",
		filesOf(file)); !errors.Is(err, sdkerrs.ErrSDKNotInit) {
		t.Fatalf("err = %v, want ErrSDKNotInit", err)
	}
}

func TestListE2EEAttachmentsJSONRefusesWithoutAnInstallation(t *testing.T) {
	previous := IMUserContext
	IMUserContext = nil
	defer func() { IMUserContext = previous }()

	if _, err := ListE2EEAttachmentsJSON("op", "si_user-a_user-b", "client-msg-1"); !errors.Is(err, sdkerrs.ErrSDKNotInit) {
		t.Fatalf("err = %v, want ErrSDKNotInit", err)
	}
}

func TestEncodeE2EEAttachmentsCarriesTheNamesAPlatformReads(t *testing.T) {
	empty, err := encodeE2EEAttachments(nil)
	if err != nil {
		t.Fatalf("encodeE2EEAttachments: %v", err)
	}
	if empty != "[]" {
		t.Fatalf("a message without an attachment is carried as %q, want an empty list", empty)
	}

	raw, err := encodeE2EEAttachments([]E2EEAttachment{{
		ObjectID:         "object-1",
		FileName:         "photo.jpg",
		MIMEType:         "image/jpeg",
		Index:            1,
		ContainerVersion: 1,
		ChunkSize:        65536,
		CiphertextLength: 100,
		PlaintextLength:  90,
	}})
	if err != nil {
		t.Fatalf("encodeE2EEAttachments: %v", err)
	}
	var carried []map[string]any
	if err := json.Unmarshal([]byte(raw), &carried); err != nil {
		t.Fatalf("the carried list is not readable: %v", err)
	}
	if len(carried) != 1 {
		t.Fatalf("the carried list holds %d entries, want 1", len(carried))
	}
	for _, name := range []string{"objectID", "fileName", "mimeType", "index",
		"containerVersion", "chunkSize", "ciphertextLength", "plaintextLength"} {
		if _, ok := carried[0][name]; !ok {
			t.Fatalf("the carried attachment has no %q", name)
		}
	}
	// The key of an attachment never leaves the protected storage of this
	// device, so it has no name in the list a platform reads.
	if _, ok := carried[0]["key"]; ok {
		t.Fatalf("the carried attachment names a key")
	}
}

func TestDownloadE2EEAttachmentToFileRefusesAnUnusableDestination(t *testing.T) {
	previous := IMUserContext
	IMUserContext = nil
	defer func() { IMUserContext = previous }()

	dir := t.TempDir()
	taken := filepath.Join(dir, "taken.jpg")
	if err := os.WriteFile(taken, []byte("an earlier object"), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	for _, tc := range []struct {
		name        string
		destination string
	}{
		{"an empty destination", ""},
		{"a destination that exists", taken},
		{"a directory that does not exist", filepath.Join(dir, "absent", "photo.jpg")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := DownloadE2EEAttachmentToFile("op", "si_user-a_user-b", "client-msg-1",
				"object", tc.destination); !errors.Is(err, sdkerrs.ErrArgs) {
				t.Fatalf("err = %v, want ErrArgs", err)
			}
		})
	}

	if _, err := DownloadE2EEAttachmentToFile("", "si_user-a_user-b", "client-msg-1",
		"object", filepath.Join(dir, "photo.jpg")); !errors.Is(err, sdkerrs.ErrArgs) {
		t.Fatalf("an empty operation id: err = %v, want ErrArgs", err)
	}
}

func TestDownloadE2EEAttachmentToFileRefusesWithoutAnInstallation(t *testing.T) {
	previous := IMUserContext
	IMUserContext = nil
	defer func() { IMUserContext = previous }()

	dir := t.TempDir()
	if _, err := DownloadE2EEAttachmentToFile("op", "si_user-a_user-b", "client-msg-1",
		"object", filepath.Join(dir, "photo.jpg")); !errors.Is(err, sdkerrs.ErrSDKNotInit) {
		t.Fatalf("err = %v, want ErrSDKNotInit", err)
	}
	// Nothing may be left behind by a call that never downloaded anything.
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	if len(entries) != 0 {
		t.Fatalf("the directory holds %d entries, want none", len(entries))
	}
}

func TestPublishAtomicallyKeepsNothingBehindAFailedDownload(t *testing.T) {
	dir := t.TempDir()
	destination := filepath.Join(dir, "photo.jpg")

	_, err := publishAtomically(destination, func(w io.Writer) (uint64, error) {
		if _, writeErr := w.Write([]byte("half of the plaintext")); writeErr != nil {
			return 0, writeErr
		}
		return 0, errors.New("the object could not be opened")
	})
	if err == nil {
		t.Fatalf("a failed download was published")
	}
	if _, statErr := os.Lstat(destination); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("a partial destination was published: %v", statErr)
	}
	entries, readErr := os.ReadDir(dir)
	if readErr != nil {
		t.Fatalf("ReadDir: %v", readErr)
	}
	if len(entries) != 0 {
		t.Fatalf("the directory holds %d leftovers, want none", len(entries))
	}
}

func TestPublishAtomicallyPublishesACompletedDownload(t *testing.T) {
	dir := t.TempDir()
	destination := filepath.Join(dir, "photo.jpg")
	want := []byte("the whole plaintext")

	n, err := publishAtomically(destination, func(w io.Writer) (uint64, error) {
		if _, writeErr := w.Write(want); writeErr != nil {
			return 0, writeErr
		}
		return uint64(len(want)), nil
	})
	if err != nil {
		t.Fatalf("publishAtomically: %v", err)
	}
	if n != uint64(len(want)) {
		t.Fatalf("length = %d, want %d", n, len(want))
	}
	got, readErr := os.ReadFile(destination)
	if readErr != nil {
		t.Fatalf("ReadFile: %v", readErr)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("the published bytes differ")
	}
	entries, readErr := os.ReadDir(dir)
	if readErr != nil {
		t.Fatalf("ReadDir: %v", readErr)
	}
	if len(entries) != 1 {
		t.Fatalf("the directory holds %d entries, want 1", len(entries))
	}
}

func TestPublishAtomicallyRefusesAnExistingDestination(t *testing.T) {
	dir := t.TempDir()
	destination := filepath.Join(dir, "photo.jpg")
	if err := os.WriteFile(destination, []byte("an earlier object"), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	called := false
	if _, err := publishAtomically(destination, func(io.Writer) (uint64, error) {
		called = true
		return 0, nil
	}); err == nil {
		t.Fatalf("an existing destination was overwritten")
	}
	if called {
		t.Fatalf("the download ran although the destination exists")
	}
	got, readErr := os.ReadFile(destination)
	if readErr != nil {
		t.Fatalf("ReadFile: %v", readErr)
	}
	if !bytes.Equal(got, []byte("an earlier object")) {
		t.Fatalf("the existing destination was changed")
	}
}
