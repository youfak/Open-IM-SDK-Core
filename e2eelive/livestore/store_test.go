//go:build e2ee_live

package livestore

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// writeKeyFile writes one fresh 32 byte key, base64 encoded, the way the
// workflow generates it for a single run.
func writeKeyFile(t *testing.T, path string) string {
	t.Helper()
	key := make([]byte, keyLen)
	if _, err := rand.Read(key); err != nil {
		t.Fatalf("generate a key: %v", err)
	}
	encoded := base64.StdEncoding.EncodeToString(key)
	if err := os.WriteFile(path, []byte(encoded), 0o600); err != nil {
		t.Fatalf("write the key file: %v", err)
	}
	return path
}

func openTestStore(t *testing.T, dir, keyFile string) *Store {
	t.Helper()
	store, err := Open(dir, keyFile)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	return store
}

func entries(t *testing.T, dir string) []string {
	t.Helper()
	items, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read the store directory: %v", err)
	}
	names := make([]string, 0, len(items))
	for _, item := range items {
		names = append(names, item.Name())
	}
	return names
}

func TestPutGetRoundTrip(t *testing.T) {
	dir := t.TempDir()
	store := openTestStore(t, filepath.Join(dir, "store"), writeKeyFile(t, filepath.Join(dir, "key")))

	value := []byte("device identity seed and signal state")
	if err := store.Put("e2ee.seal.v1.key", value); err != nil {
		t.Fatalf("Put: %v", err)
	}
	got, err := store.Get("e2ee.seal.v1.key")
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if !bytes.Equal(got, value) {
		t.Fatalf("Get returned %q, want %q", got, value)
	}
	exists, err := store.Exists("e2ee.seal.v1.key")
	if err != nil || !exists {
		t.Fatalf("Exists = (%v, %v), want (true, nil)", exists, err)
	}
}

func TestMissingKeyIsNotFoundAndNeverAnEmptyValue(t *testing.T) {
	dir := t.TempDir()
	store := openTestStore(t, filepath.Join(dir, "store"), writeKeyFile(t, filepath.Join(dir, "key")))

	exists, err := store.Exists("absent")
	if err != nil {
		t.Fatalf("Exists: %v", err)
	}
	if exists {
		t.Fatal("Exists reported a key that was never written")
	}
	if _, err := store.Get("absent"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Get of a missing key = %v, want ErrNotFound", err)
	}
	if err := store.Delete("absent"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Delete of a missing key = %v, want ErrNotFound", err)
	}
}

func TestDeleteRemovesTheValue(t *testing.T) {
	dir := t.TempDir()
	store := openTestStore(t, filepath.Join(dir, "store"), writeKeyFile(t, filepath.Join(dir, "key")))

	if err := store.Put("gone", []byte("value")); err != nil {
		t.Fatalf("Put: %v", err)
	}
	if err := store.Delete("gone"); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if _, err := store.Get("gone"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Get after Delete = %v, want ErrNotFound", err)
	}
}

func TestValueIsNeverWrittenInTheClear(t *testing.T) {
	dir := t.TempDir()
	storeDir := filepath.Join(dir, "store")
	store := openTestStore(t, storeDir, writeKeyFile(t, filepath.Join(dir, "key")))

	secret := []byte("this must never appear on disk in the clear")
	if err := store.Put("secret", secret); err != nil {
		t.Fatalf("Put: %v", err)
	}
	for _, name := range entries(t, storeDir) {
		body, err := os.ReadFile(filepath.Join(storeDir, name))
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		if bytes.Contains(body, secret) {
			t.Fatalf("%s holds the value in the clear", name)
		}
	}
}

func TestFileNameDoesNotRevealTheStorageKey(t *testing.T) {
	dir := t.TempDir()
	storeDir := filepath.Join(dir, "store")
	store := openTestStore(t, storeDir, writeKeyFile(t, filepath.Join(dir, "key")))

	const key = "e2ee.seal.v1.key"
	if err := store.Put(key, []byte("value")); err != nil {
		t.Fatalf("Put: %v", err)
	}
	for _, name := range entries(t, storeDir) {
		if strings.Contains(name, "seal") || strings.Contains(name, "e2ee") {
			t.Fatalf("the file name %q reveals the storage key", name)
		}
	}
}

func TestTamperedValueIsRefused(t *testing.T) {
	dir := t.TempDir()
	storeDir := filepath.Join(dir, "store")
	store := openTestStore(t, storeDir, writeKeyFile(t, filepath.Join(dir, "key")))

	if err := store.Put("key", []byte("value")); err != nil {
		t.Fatalf("Put: %v", err)
	}
	names := entries(t, storeDir)
	if len(names) != 1 {
		t.Fatalf("the store holds %d files, want 1", len(names))
	}
	path := filepath.Join(storeDir, names[0])
	body, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read the entry: %v", err)
	}
	body[len(body)-1] ^= 0xff
	if err := os.WriteFile(path, body, 0o600); err != nil {
		t.Fatalf("write the tampered entry: %v", err)
	}
	if _, err := store.Get("key"); err == nil {
		t.Fatal("Get accepted a tampered value")
	} else if errors.Is(err, ErrNotFound) {
		t.Fatal("a tampered value was reported as a missing key")
	}
}

func TestEntryOfOneKeyIsRefusedUnderAnother(t *testing.T) {
	dir := t.TempDir()
	storeDir := filepath.Join(dir, "store")
	store := openTestStore(t, storeDir, writeKeyFile(t, filepath.Join(dir, "key")))

	if err := store.Put("first", []byte("first value")); err != nil {
		t.Fatalf("Put first: %v", err)
	}
	if err := store.Put("second", []byte("second value")); err != nil {
		t.Fatalf("Put second: %v", err)
	}
	first, err := store.Get("first")
	if err != nil {
		t.Fatalf("Get first: %v", err)
	}
	second, err := store.Get("second")
	if err != nil {
		t.Fatalf("Get second: %v", err)
	}
	if bytes.Equal(first, second) {
		t.Fatal("two keys returned the same value")
	}
	// Move the entry of the second key over the file of the first key.
	firstPath := filepath.Join(storeDir, entryName("first"))
	secondPath := filepath.Join(storeDir, entryName("second"))
	body, err := os.ReadFile(secondPath)
	if err != nil {
		t.Fatalf("read the second entry: %v", err)
	}
	if err := os.WriteFile(firstPath, body, 0o600); err != nil {
		t.Fatalf("replace the first entry: %v", err)
	}
	if _, err := store.Get("first"); err == nil {
		t.Fatal("Get accepted the entry of another key")
	}
}

func TestAnotherKeyFileCannotOpenAValue(t *testing.T) {
	dir := t.TempDir()
	storeDir := filepath.Join(dir, "store")
	store := openTestStore(t, storeDir, writeKeyFile(t, filepath.Join(dir, "key")))

	if err := store.Put("key", []byte("value")); err != nil {
		t.Fatalf("Put: %v", err)
	}
	other := openTestStore(t, storeDir, writeKeyFile(t, filepath.Join(dir, "other-key")))
	if _, err := other.Get("key"); err == nil {
		t.Fatal("a store with another key opened a value")
	}
}

func TestValuesSurviveReopeningWithTheSameKey(t *testing.T) {
	dir := t.TempDir()
	storeDir := filepath.Join(dir, "store")
	keyFile := writeKeyFile(t, filepath.Join(dir, "key"))

	first, err := Open(storeDir, keyFile)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	value := []byte("state written by an earlier process")
	if err := first.Put("state", value); err != nil {
		t.Fatalf("Put: %v", err)
	}
	if err := first.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	second, err := Open(storeDir, keyFile)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer func() { _ = second.Close() }()
	got, err := second.Get("state")
	if err != nil {
		t.Fatalf("Get after reopening: %v", err)
	}
	if !bytes.Equal(got, value) {
		t.Fatalf("Get after reopening returned %q, want %q", got, value)
	}
}

func TestPutReplacesAnExistingValue(t *testing.T) {
	dir := t.TempDir()
	store := openTestStore(t, filepath.Join(dir, "store"), writeKeyFile(t, filepath.Join(dir, "key")))

	if err := store.Put("key", []byte("old")); err != nil {
		t.Fatalf("Put old: %v", err)
	}
	if err := store.Put("key", []byte("new")); err != nil {
		t.Fatalf("Put new: %v", err)
	}
	got, err := store.Get("key")
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if string(got) != "new" {
		t.Fatalf("Get returned %q, want %q", got, "new")
	}
}

func TestEmptyKeyAndEmptyValueAreRefused(t *testing.T) {
	dir := t.TempDir()
	store := openTestStore(t, filepath.Join(dir, "store"), writeKeyFile(t, filepath.Join(dir, "key")))

	if err := store.Put("", []byte("value")); err == nil {
		t.Fatal("Put accepted an empty key")
	}
	if err := store.Put("key", nil); err == nil {
		t.Fatal("Put accepted an empty value")
	}
	if _, err := store.Get(""); err == nil {
		t.Fatal("Get accepted an empty key")
	}
}

func TestKeyFileMustHoldExactlyOneKey(t *testing.T) {
	dir := t.TempDir()
	storeDir := filepath.Join(dir, "store")

	short := filepath.Join(dir, "short")
	if err := os.WriteFile(short, []byte(base64.StdEncoding.EncodeToString(make([]byte, 16))), 0o600); err != nil {
		t.Fatalf("write a short key: %v", err)
	}
	if _, err := Open(storeDir, short); err == nil {
		t.Fatal("Open accepted a 16 byte key")
	}

	long := filepath.Join(dir, "long")
	if err := os.WriteFile(long, []byte(base64.StdEncoding.EncodeToString(make([]byte, 64))), 0o600); err != nil {
		t.Fatalf("write a long key: %v", err)
	}
	if _, err := Open(storeDir, long); err == nil {
		t.Fatal("Open accepted a 64 byte key")
	}

	garbage := filepath.Join(dir, "garbage")
	if err := os.WriteFile(garbage, []byte("not base64 at all"), 0o600); err != nil {
		t.Fatalf("write a garbage key: %v", err)
	}
	if _, err := Open(storeDir, garbage); err == nil {
		t.Fatal("Open accepted a key file that is not base64")
	}

	missing := filepath.Join(dir, "missing")
	if _, err := Open(storeDir, missing); err == nil {
		t.Fatal("Open accepted a key file that does not exist")
	}
}

func TestOpenRefusesAnEmptyDirectory(t *testing.T) {
	dir := t.TempDir()
	keyFile := writeKeyFile(t, filepath.Join(dir, "key"))
	if _, err := Open("", keyFile); err == nil {
		t.Fatal("Open accepted an empty store directory")
	}
}

func TestClosedStoreRefusesEveryCall(t *testing.T) {
	dir := t.TempDir()
	store, err := Open(filepath.Join(dir, "store"), writeKeyFile(t, filepath.Join(dir, "key")))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if err := store.Put("key", []byte("value")); err != nil {
		t.Fatalf("Put: %v", err)
	}
	if err := store.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if _, err := store.Get("key"); err == nil {
		t.Fatal("a closed store returned a value")
	}
	if err := store.Put("key", []byte("value")); err == nil {
		t.Fatal("a closed store accepted a value")
	}
	if _, err := store.Exists("key"); err == nil {
		t.Fatal("a closed store answered Exists")
	}
	if err := store.Delete("key"); err == nil {
		t.Fatal("a closed store deleted a value")
	}
}

func TestStoreDirectoryAndEntriesArePrivate(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("permission bits are not enforced the same way on Windows")
	}
	dir := t.TempDir()
	storeDir := filepath.Join(dir, "store")
	store := openTestStore(t, storeDir, writeKeyFile(t, filepath.Join(dir, "key")))
	if err := store.Put("key", []byte("value")); err != nil {
		t.Fatalf("Put: %v", err)
	}
	info, err := os.Stat(storeDir)
	if err != nil {
		t.Fatalf("stat the store directory: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o700 {
		t.Fatalf("the store directory mode is %o, want 700", perm)
	}
	entry, err := os.Stat(filepath.Join(storeDir, entryName("key")))
	if err != nil {
		t.Fatalf("stat the entry: %v", err)
	}
	if perm := entry.Mode().Perm(); perm != 0o600 {
		t.Fatalf("the entry mode is %o, want 600", perm)
	}
}

func TestNoTemporaryFileIsLeftBehind(t *testing.T) {
	dir := t.TempDir()
	storeDir := filepath.Join(dir, "store")
	store := openTestStore(t, storeDir, writeKeyFile(t, filepath.Join(dir, "key")))
	if err := store.Put("key", []byte("value")); err != nil {
		t.Fatalf("Put: %v", err)
	}
	if err := store.Put("key", []byte("another value")); err != nil {
		t.Fatalf("Put again: %v", err)
	}
	names := entries(t, storeDir)
	if len(names) != 1 {
		t.Fatalf("the store holds %v, want exactly one entry", names)
	}
}
