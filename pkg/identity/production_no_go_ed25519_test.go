// Copyright © 2023 OpenIM SDK. All rights reserved.
//
// Licensed under the GNU Affero General Public License, version 3.

package identity

import (
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestProductionCodeDoesNotUseTheGoEd25519Implementation pins a decision of the
// maintainer: the device signing key is generated, held and used by the Rust
// crypto core, and no Go implementation of Ed25519 may enter the product.
//
// A Go signing implementation would be technical debt: it would create a second
// place where key material lives, a second set of rules about zeroization and
// storage, and a second code path that could silently drift from the one the
// server verifies against.
//
// The test doubles in this repository deliberately use the Go standard library
// so the lifecycle rules can be exercised without a crypto backend. They live
// in _test.go files only, so they are never linked into a production build, and
// the same suite runs against the real Rust backend under the e2ee_cgo and
// js/wasm build tags.
//
// The server verifies device signatures with the Go standard library; that is a
// different repository and a different role, and is not affected by this guard.
// directoryListingUnavailable reports whether the environment cannot list a
// directory at all, which is the case for the js/wasm test runtime on Windows.
func directoryListingUnavailable(err error) bool {
	message := err.Error()
	return strings.Contains(message, "O_DIRECTORY") || strings.Contains(message, "not supported")
}

func TestProductionCodeDoesNotUseTheGoEd25519Implementation(t *testing.T) {
	// The packages that own key material or signed declarations.
	dirs := []string{".", filepath.Join("..", "crypto"), filepath.Join("..", "capability")}
	for _, dir := range dirs {
		entries, err := os.ReadDir(dir)
		if err != nil {
			if directoryListingUnavailable(err) {
				// The js/wasm test runtime cannot list a directory on this host.
				// The native builds read the same sources and enforce this guard,
				// so this mode reports the gap instead of pretending to pass.
				t.Skipf("directory listing is unavailable in this environment (%v); the native builds enforce this guard", err)
			}
			t.Fatalf("read %s: %v", dir, err)
		}
		for _, entry := range entries {
			name := entry.Name()
			if entry.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
				continue
			}
			path := filepath.Join(dir, name)
			file, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.ImportsOnly)
			if err != nil {
				t.Fatalf("parse %s: %v", path, err)
			}
			for _, imported := range file.Imports {
				if strings.Trim(imported.Path.Value, `"`) == "crypto/ed25519" {
					t.Errorf("%s imports crypto/ed25519: the device signing key belongs to the Rust crypto core, and no production Go implementation may be added", path)
				}
			}
		}
	}
}
