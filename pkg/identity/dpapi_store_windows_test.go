//go:build windows

package identity

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"golang.org/x/sys/windows"
)

const dpapiTestKey = "e2ee.identity.v1.7f83b1657ff1fc53b92dc18148a1d65dfc2d4b1fa3d677284addd200126d9069.current"

func mustDPAPIStore(t *testing.T) (*dpapiStore, string) {
	t.Helper()
	dir := t.TempDir()
	store, err := NewDPAPIStore(dir)
	if err != nil {
		t.Fatalf("NewDPAPIStore: %v", err)
	}
	concrete, ok := store.(*dpapiStore)
	if !ok {
		t.Fatalf("NewDPAPIStore returned %T, want *dpapiStore", store)
	}
	return concrete, dir
}

func dpapiStoreFiles(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	out := make([]string, 0, len(entries))
	for _, entry := range entries {
		out = append(out, filepath.Join(dir, entry.Name()))
	}
	return out
}

func TestDPAPIStoreRoundTrip(t *testing.T) {
	store, dir := mustDPAPIStore(t)
	if got := store.Name(); got != dpapiStoreName {
		t.Fatalf("Name() = %q, want %q", got, dpapiStoreName)
	}
	ctx := context.Background()

	if ok, err := store.Exists(ctx, dpapiTestKey); err != nil || ok {
		t.Fatalf("Exists before Put = (%v, %v), want (false, nil)", ok, err)
	}
	if _, err := store.Get(ctx, dpapiTestKey); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Get before Put = %v, want ErrNotFound", err)
	}

	first := []byte("device identity seed material 0123456789")
	if err := store.Put(ctx, dpapiTestKey, first); err != nil {
		t.Fatalf("Put: %v", err)
	}
	if ok, err := store.Exists(ctx, dpapiTestKey); err != nil || !ok {
		t.Fatalf("Exists after Put = (%v, %v), want (true, nil)", ok, err)
	}
	got, err := store.Get(ctx, dpapiTestKey)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if !bytes.Equal(got, first) {
		t.Fatalf("Get = %q, want %q", got, first)
	}
	if files := dpapiStoreFiles(t, dir); len(files) != 1 {
		t.Fatalf("after Put files = %v, want exactly one final file (no temp files)", files)
	}

	second := bytes.Repeat([]byte{0xA5}, 4096)
	if err := store.Put(ctx, dpapiTestKey, second); err != nil {
		t.Fatalf("Put replace: %v", err)
	}
	got, err = store.Get(ctx, dpapiTestKey)
	if err != nil {
		t.Fatalf("Get after replace: %v", err)
	}
	if !bytes.Equal(got, second) {
		t.Fatal("Put did not replace the previous value")
	}
	if files := dpapiStoreFiles(t, dir); len(files) != 1 {
		t.Fatalf("after replace files = %v, want exactly one final file", files)
	}

	if err := store.Delete(ctx, dpapiTestKey); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if _, err := store.Get(ctx, dpapiTestKey); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Get after Delete = %v, want ErrNotFound", err)
	}
	if err := store.Delete(ctx, dpapiTestKey); !errors.Is(err, ErrNotFound) {
		t.Fatalf("second Delete = %v, want ErrNotFound", err)
	}
	if ok, err := store.Exists(ctx, dpapiTestKey); err != nil || ok {
		t.Fatalf("Exists after Delete = (%v, %v), want (false, nil)", ok, err)
	}
}

func TestDPAPIStoreNeverWritesPlaintext(t *testing.T) {
	store, dir := mustDPAPIStore(t)
	ctx := context.Background()
	marker := []byte("TOP-SECRET-SEED-MARKER-5f2d1b9c-DO-NOT-LEAK")
	secret := append(bytes.Repeat(marker, 4), []byte("tail")...)

	if err := store.Put(ctx, dpapiTestKey, secret); err != nil {
		t.Fatalf("Put: %v", err)
	}
	files := dpapiStoreFiles(t, dir)
	if len(files) != 1 {
		t.Fatalf("files = %v, want exactly one", files)
	}
	raw, err := os.ReadFile(files[0])
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	if bytes.Contains(raw, marker) {
		t.Fatal("stored file contains the plaintext marker")
	}
	if bytes.Contains(raw, secret[:24]) {
		t.Fatal("stored file contains a plaintext prefix")
	}
	if bytes.Contains(raw, []byte(dpapiTestKey)) {
		t.Fatal("stored file contains the storage key")
	}
	name := filepath.Base(files[0])
	if strings.Contains(name, "current") || strings.Contains(name, "user") {
		t.Fatalf("stored file name %q leaks key material", name)
	}
	sum := sha256.Sum256([]byte(dpapiTestKey))
	wantName := hex.EncodeToString(sum[:]) + ".dpapi"
	if name != wantName {
		t.Fatalf("stored file name = %q, want %q (SHA-256 of the storage key)", name, wantName)
	}
	if strings.Contains(name, dpapiTestKey) {
		t.Fatalf("stored file name %q contains the storage key", name)
	}
	if !bytes.HasPrefix(raw, dpapiMagicBytes) {
		t.Fatal("stored file does not start with the DPAPI frame magic")
	}
	if raw[len(dpapiMagicBytes)] != dpapiFrameVersion {
		t.Fatalf("frame version = %d, want %d", raw[len(dpapiMagicBytes)], dpapiFrameVersion)
	}
	if len(raw) <= dpapiFrameHeaderLen {
		t.Fatalf("stored file has no ciphertext (%d bytes)", len(raw))
	}
	entropy := append([]byte(nil), raw[len(dpapiMagicBytes)+1:dpapiFrameHeaderLen]...)
	if len(entropy) != dpapiEntropyLen {
		t.Fatalf("entropy length = %d, want %d", len(entropy), dpapiEntropyLen)
	}
	allZero := true
	for _, b := range entropy {
		if b != 0 {
			allZero = false
			break
		}
	}
	if allZero {
		t.Fatal("entropy is all zero; a fresh CSPRNG value is required")
	}

	// A second write must not reuse the entropy.
	if err := store.Put(ctx, dpapiTestKey, secret); err != nil {
		t.Fatalf("second Put: %v", err)
	}
	raw2, err := os.ReadFile(files[0])
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	entropy2 := raw2[len(dpapiMagicBytes)+1 : dpapiFrameHeaderLen]
	if bytes.Equal(entropy, entropy2) {
		t.Fatal("entropy was reused across writes")
	}
}

func TestDPAPIStoreRefusesTamperedCiphertext(t *testing.T) {
	ctx := context.Background()
	type frameCase struct {
		name   string
		mutate func([]byte) []byte
	}
	cases := []frameCase{
		{
			name: "flip last ciphertext byte",
			mutate: func(raw []byte) []byte {
				out := append([]byte(nil), raw...)
				out[len(out)-1] ^= 0x01
				return out
			},
		},
		{
			name: "flip first ciphertext byte",
			mutate: func(raw []byte) []byte {
				out := append([]byte(nil), raw...)
				out[dpapiFrameHeaderLen] ^= 0x80
				return out
			},
		},
		{
			name: "truncate ciphertext",
			mutate: func(raw []byte) []byte {
				return append([]byte(nil), raw[:dpapiFrameHeaderLen+2]...)
			},
		},
		{
			name:   "truncate header",
			mutate: func([]byte) []byte { return []byte("short") },
		},
		{
			name: "broken magic",
			mutate: func(raw []byte) []byte {
				out := append([]byte(nil), raw...)
				out[0] = 'X'
				return out
			},
		},
		{
			name: "unknown version",
			mutate: func(raw []byte) []byte {
				out := append([]byte(nil), raw...)
				out[len(dpapiMagicBytes)] = dpapiFrameVersion + 1
				return out
			},
		},
		{
			name:   "empty file",
			mutate: func([]byte) []byte { return nil },
		},
	}
	if dpapiFrameVersion > 1 {
		cases = append(cases, frameCase{
			name: fmt.Sprintf("old frame version %d", dpapiFrameVersion-1),
			mutate: func(raw []byte) []byte {
				out := append([]byte(nil), raw...)
				out[len(dpapiMagicBytes)] = dpapiFrameVersion - 1
				return out
			},
		})
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			store, _ := mustDPAPIStore(t)
			if err := store.Put(ctx, dpapiTestKey, []byte("tamper target plaintext")); err != nil {
				t.Fatalf("Put: %v", err)
			}
			path := store.path(dpapiTestKey)
			raw, err := os.ReadFile(path)
			if err != nil {
				t.Fatalf("ReadFile: %v", err)
			}
			if err := os.WriteFile(path, tc.mutate(raw), 0o600); err != nil {
				t.Fatalf("WriteFile: %v", err)
			}
			got, err := store.Get(ctx, dpapiTestKey)
			if err == nil {
				t.Fatalf("Get accepted tampered data: %q", got)
			}
			if got != nil {
				t.Fatalf("Get returned %d bytes together with an error, want nil", len(got))
			}
			if !errors.Is(err, ErrStorageCorrupted) {
				t.Fatalf("err = %v, want ErrStorageCorrupted", err)
			}
		})
	}
}

func TestDPAPIEntropyMismatchIsRefused(t *testing.T) {
	ctx := context.Background()
	store, _ := mustDPAPIStore(t)
	if err := store.Put(ctx, dpapiTestKey, []byte("entropy bound secret")); err != nil {
		t.Fatalf("Put: %v", err)
	}
	path := store.path(dpapiTestKey)
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	tampered := append([]byte(nil), raw...)
	// Flip only the stored entropy; the DPAPI blob stays intact.
	tampered[len(dpapiMagicBytes)+1] ^= 0xFF
	if err := os.WriteFile(path, tampered, 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	got, err := store.Get(ctx, dpapiTestKey)
	if err == nil {
		t.Fatalf("Get accepted a mismatching entropy: %q", got)
	}
	if got != nil {
		t.Fatalf("Get returned %d bytes together with an error, want nil", len(got))
	}
	if !errors.Is(err, ErrStorageCorrupted) {
		t.Fatalf("err = %v, want ErrStorageCorrupted", err)
	}

	// Direct check of the primitive: the same blob must not decrypt with a
	// different entropy. The primitive only accepts the bound entropy length
	// (salt + storage key fingerprint).
	entropy := make([]byte, dpapiOptionalEntropyLen)
	if _, err := rand.Read(entropy); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}
	blob, err := dpapiProtect([]byte("primitive secret"), entropy)
	if err != nil {
		t.Fatalf("dpapiProtect: %v", err)
	}
	plain, err := dpapiUnprotect(blob, entropy)
	if err != nil {
		t.Fatalf("dpapiUnprotect: %v", err)
	}
	if !bytes.Equal(plain, []byte("primitive secret")) {
		t.Fatalf("dpapiUnprotect = %q", plain)
	}
	other := append([]byte(nil), entropy...)
	other[0] ^= 0x01
	if got, err := dpapiUnprotect(blob, other); err == nil {
		t.Fatalf("dpapiUnprotect with a different entropy succeeded: %q", got)
	}
}

// TestDPAPIStoreBindsCiphertextToStorageKey verifies that a stored frame is
// bound to its storage key. An attacker able to write into the storage
// directory may copy the frame of key A to the file name of key B; Get(B)
// must then fail closed instead of returning A's value.
func TestDPAPIStoreBindsCiphertextToStorageKey(t *testing.T) {
	ctx := context.Background()
	store, dir := mustDPAPIStore(t)
	keyA := dpapiTestKey
	keyB := dpapiTestKey + ".copied-target"
	secretA := []byte("secret bound to storage key A")

	if err := store.Put(ctx, keyA, secretA); err != nil {
		t.Fatalf("Put(A): %v", err)
	}
	raw, err := os.ReadFile(store.path(keyA))
	if err != nil {
		t.Fatalf("ReadFile(A): %v", err)
	}
	// Copy A's frame byte for byte to B's file name.
	if err := os.WriteFile(store.path(keyB), raw, 0o600); err != nil {
		t.Fatalf("WriteFile(B): %v", err)
	}
	if files := dpapiStoreFiles(t, dir); len(files) != 2 {
		t.Fatalf("files = %v, want two entries", files)
	}

	got, err := store.Get(ctx, keyB)
	if err == nil {
		t.Fatalf("Get(B) decrypted a frame copied from A: %q", got)
	}
	if got != nil {
		t.Fatalf("Get(B) returned %d bytes together with an error, want nil", len(got))
	}
	if !errors.Is(err, ErrStorageCorrupted) {
		t.Fatalf("Get(B) err = %v, want ErrStorageCorrupted", err)
	}

	// The original entry must still decrypt.
	gotA, err := store.Get(ctx, keyA)
	if err != nil {
		t.Fatalf("Get(A) after copy: %v", err)
	}
	if !bytes.Equal(gotA, secretA) {
		t.Fatalf("Get(A) = %q, want %q", gotA, secretA)
	}
}

func TestDPAPIStoreRejectsInvalidInputs(t *testing.T) {
	store, dir := mustDPAPIStore(t)
	ctx := context.Background()

	longKey := strings.Repeat("k", maxDPAPIKeyLen+1)
	for _, key := range []string{"", longKey} {
		if err := store.Put(ctx, key, []byte("v")); !errors.Is(err, ErrInvalidStorageKey) {
			t.Fatalf("Put key len %d = %v, want ErrInvalidStorageKey", len(key), err)
		}
		if _, err := store.Get(ctx, key); !errors.Is(err, ErrInvalidStorageKey) {
			t.Fatalf("Get key len %d = %v, want ErrInvalidStorageKey", len(key), err)
		}
		if err := store.Delete(ctx, key); !errors.Is(err, ErrInvalidStorageKey) {
			t.Fatalf("Delete key len %d = %v, want ErrInvalidStorageKey", len(key), err)
		}
		if _, err := store.Exists(ctx, key); !errors.Is(err, ErrInvalidStorageKey) {
			t.Fatalf("Exists key len %d = %v, want ErrInvalidStorageKey", len(key), err)
		}
	}

	for _, value := range [][]byte{nil, {}, make([]byte, maxDPAPIValueSize+1)} {
		if err := store.Put(ctx, dpapiTestKey, value); !errors.Is(err, ErrInvalidStorageValue) {
			t.Fatalf("Put value len %d = %v, want ErrInvalidStorageValue", len(value), err)
		}
	}
	if files := dpapiStoreFiles(t, dir); len(files) != 0 {
		t.Fatalf("invalid input wrote files: %v", files)
	}

	var nilCtx context.Context
	if _, err := store.Get(nilCtx, dpapiTestKey); !errors.Is(err, ErrStorageFailure) {
		t.Fatalf("Get with a nil context = %v, want ErrStorageFailure", err)
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if err := store.Put(canceled, dpapiTestKey, []byte("v")); !errors.Is(err, ErrStorageFailure) {
		t.Fatalf("Put with a canceled context = %v, want ErrStorageFailure", err)
	}

	if s, err := NewDPAPIStore(""); s != nil || !errors.Is(err, ErrInvalidStorageDir) {
		t.Fatalf("NewDPAPIStore(\"\") = (%v, %v), want (nil, ErrInvalidStorageDir)", s, err)
	}
	file := filepath.Join(t.TempDir(), "not-a-dir")
	if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	if s, err := NewDPAPIStore(file); s != nil || !errors.Is(err, ErrInvalidStorageDir) {
		t.Fatalf("NewDPAPIStore(file) = (%v, %v), want (nil, ErrInvalidStorageDir)", s, err)
	}
}

func TestDPAPIStoreFailsClosedWhenUnavailable(t *testing.T) {
	ctx := context.Background()
	unavailable := func([]byte, []byte) ([]byte, error) {
		return nil, fmt.Errorf("crypt32 unavailable: %w", ErrSecureStorageUnavailable)
	}

	dir := t.TempDir()
	store, err := newDPAPIStore(dir, unavailable, unavailable)
	if err != nil {
		t.Fatalf("newDPAPIStore: %v", err)
	}
	err = store.Put(ctx, dpapiTestKey, []byte("must never reach disk"))
	if !errors.Is(err, ErrSecureStorageUnavailable) {
		t.Fatalf("Put err = %v, want ErrSecureStorageUnavailable", err)
	}
	if !errors.Is(err, ErrStorageFailure) {
		t.Fatalf("Put err = %v, want ErrStorageFailure", err)
	}
	if files := dpapiStoreFiles(t, dir); len(files) != 0 {
		t.Fatalf("nothing may be written when DPAPI is unavailable, got %v", files)
	}

	// A stored ciphertext must not be handed back as plaintext when DPAPI is
	// unavailable.
	realStore, realDir := mustDPAPIStore(t)
	if err := realStore.Put(ctx, dpapiTestKey, []byte("secret")); err != nil {
		t.Fatalf("real Put: %v", err)
	}
	offline, err := newDPAPIStore(realDir, unavailable, unavailable)
	if err != nil {
		t.Fatalf("newDPAPIStore offline: %v", err)
	}
	got, err := offline.Get(ctx, dpapiTestKey)
	if !errors.Is(err, ErrSecureStorageUnavailable) {
		t.Fatalf("Get err = %v, want ErrSecureStorageUnavailable", err)
	}
	if got != nil {
		t.Fatalf("Get returned %d bytes with an error, want nil", len(got))
	}

	// Any protector failure fails closed: no plaintext file is written.
	dir2 := t.TempDir()
	boom := func([]byte, []byte) ([]byte, error) { return nil, errors.New("dpapi failed") }
	failing, err := newDPAPIStore(dir2, boom, boom)
	if err != nil {
		t.Fatalf("newDPAPIStore failing: %v", err)
	}
	if err := failing.Put(ctx, dpapiTestKey, []byte("secret")); !errors.Is(err, ErrStorageFailure) {
		t.Fatalf("Put with failing protector = %v, want ErrStorageFailure", err)
	}
	if files := dpapiStoreFiles(t, dir2); len(files) != 0 {
		t.Fatalf("nothing may be written when protection fails, got %v", files)
	}

	// An empty protection result is a failure, never an empty stored value.
	dir3 := t.TempDir()
	empty := func([]byte, []byte) ([]byte, error) { return nil, nil }
	weak, err := newDPAPIStore(dir3, empty, empty)
	if err != nil {
		t.Fatalf("newDPAPIStore empty: %v", err)
	}
	if err := weak.Put(ctx, dpapiTestKey, []byte("secret")); err == nil {
		t.Fatal("Put accepted an empty protection result")
	} else if !errors.Is(err, ErrStorageFailure) {
		t.Fatalf("Put with empty protector = %v, want ErrStorageFailure", err)
	}
	if files := dpapiStoreFiles(t, dir3); len(files) != 0 {
		t.Fatalf("nothing may be written when protection returns nothing, got %v", files)
	}

	// A store built without a protector is refused.
	if s, err := newDPAPIStore(dir, nil, nil); s != nil || !errors.Is(err, ErrSecureStorageUnavailable) {
		t.Fatalf("newDPAPIStore(nil) = (%v, %v), want (nil, ErrSecureStorageUnavailable)", s, err)
	}
}

func TestDPAPIProtectFlagsAreCurrentUserScoped(t *testing.T) {
	if dpapiProtectFlags&windows.CRYPTPROTECT_LOCAL_MACHINE != 0 {
		t.Fatalf("dpapiProtectFlags = %#x must not request LocalMachine scope", dpapiProtectFlags)
	}
	if dpapiProtectFlags&windows.CRYPTPROTECT_UI_FORBIDDEN == 0 {
		t.Fatalf("dpapiProtectFlags = %#x must forbid UI prompts", dpapiProtectFlags)
	}
}

func TestDPAPIStoreIsConcurrencySafe(t *testing.T) {
	store, _ := mustDPAPIStore(t)
	ctx := context.Background()
	const workers = 8
	const iterations = 10

	allowedShared := make(map[string]bool)
	for w := 0; w < workers; w++ {
		for i := 1; i < iterations; i += 2 {
			allowedShared[fmt.Sprintf("value-%d-%d", w, i)] = true
		}
	}

	var wg sync.WaitGroup
	errCh := make(chan error, workers*iterations)
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for i := 0; i < iterations; i++ {
				key := dpapiTestKey
				if i%2 == 0 {
					key = fmt.Sprintf("e2ee.identity.v1.concurrent.%d", w)
				}
				value := []byte(fmt.Sprintf("value-%d-%d", w, i))
				if err := store.Put(ctx, key, value); err != nil {
					errCh <- err
					return
				}
				got, err := store.Get(ctx, key)
				if err != nil {
					errCh <- err
					return
				}
				if len(got) == 0 {
					errCh <- errors.New("empty value")
					return
				}
				if i%2 == 0 {
					// Every worker owns its own key, so the value must match
					// the one this goroutine just wrote.
					if !bytes.Equal(got, value) {
						errCh <- fmt.Errorf("key %s value = %q, want %q", key, got, value)
						return
					}
				} else if !allowedShared[string(got)] {
					// The shared key is written by every worker; the value
					// must be one that some worker actually wrote.
					errCh <- fmt.Errorf("shared key value %q was never written", got)
					return
				}
				if _, err := store.Exists(ctx, key); err != nil {
					errCh <- err
					return
				}
			}
		}(w)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("concurrent error: %v", err)
	}
}
