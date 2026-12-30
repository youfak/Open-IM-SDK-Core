// Copyright © 2023 OpenIM SDK. All rights reserved.
//
// Licensed under the GNU Affero General Public License, version 3.

package identity

import (
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"strings"
	"testing"
)

// TestNoGoEd25519ImplementationAnywhere pins a decision of the maintainer:
// the device signing key is generated, held and used by the Rust crypto core,
// and no Go implementation of Ed25519 may enter this repository, not even as
// a test double.
//
// A Go signing implementation would be technical debt: it would create a
// second place where key material lives, a second set of rules about
// zeroization and storage, and a second code path that could silently drift
// from the one the server verifies against. A test double is not exempt: a
// test that signs with a Go key proves nothing about the product, and it is
// exactly the shape a future implementation would take.
//
// Every test that needs a key therefore runs against the crypto core of the
// build it is compiled for: -tags e2ee_cgo natively and js/wasm on the Web.
// The tests that need no key stay in every build.
//
// The server verifies device signatures with the Go standard library; that is
// a different repository and a different role, and is not affected by this
// guard.
func TestNoGoEd25519ImplementationAnywhere(t *testing.T) {
	// The packages that own key material or signed declarations, with every
	// file in them and in their subdirectories, tests included.
	dirs := []string{".", filepath.Join("..", "crypto"), filepath.Join("..", "capability")}
	for _, dir := range dirs {
		err := filepath.WalkDir(dir, func(path string, entry fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".go") {
				return nil
			}
			file, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.ImportsOnly)
			if err != nil {
				t.Fatalf("parse %s: %v", path, err)
			}
			for _, imported := range file.Imports {
				if strings.Trim(imported.Path.Value, `"`) == "crypto/ed25519" {
					t.Errorf("%s imports crypto/ed25519: the device signing key belongs to the Rust crypto core, and no Go implementation may be added, not even in a test", path)
				}
			}
			return nil
		})
		if err != nil {
			if directoryListingUnavailable(err) {
				// The js/wasm test runtime cannot walk a directory on this host.
				// The native builds read the same sources and enforce this guard,
				// so this mode reports the gap instead of pretending to pass.
				t.Skipf("directory listing is unavailable in this environment (%v); the native builds enforce this guard", err)
			}
			t.Fatalf("walk %s: %v", dir, err)
		}
	}
}

// directoryListingUnavailable reports whether the environment cannot list a
// directory at all, which is the case for the js/wasm test runtime on Windows.
func directoryListingUnavailable(err error) bool {
	message := err.Error()
	return strings.Contains(message, "O_DIRECTORY") || strings.Contains(message, "not supported")
}
