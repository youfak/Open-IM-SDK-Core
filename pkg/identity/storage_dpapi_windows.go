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
	"runtime"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Windows DPAPI secure storage.
//
// Every value is encrypted by Windows DPAPI (CryptProtectData) in CurrentUser
// scope, so only the Windows account that stored it can decrypt it. This file
// implements no cryptography itself: the plaintext is handed to DPAPI and the
// returned blob is what is written to disk. There is no unprotected fallback:
// if DPAPI fails, the operation fails with a typed error.
//
// On-disk layout of one entry:
//
//	[0:8]    magic "OIMDPAPI"
//	[8]      frame version (1)
//	[9:41]   32 byte per-write optional entropy from the OS CSPRNG
//	[41:]    the DPAPI blob returned by CryptProtectData
//
// The entropy is not a secret; it is additional binding data handed to DPAPI
// as pOptionalEntropy, so a blob only decrypts together with the exact entropy
// recorded in its frame. Confidentiality comes from DPAPI and the user logon
// credentials. Files are named by the SHA-256 of the storage key so the key
// itself never appears on disk.

const (
	dpapiStoreName = "windows-dpapi"

	dpapiMagicStr       = "OIMDPAPI"
	dpapiFrameVersion   = 1
	dpapiEntropyLen     = 32
	dpapiFrameHeaderLen = len(dpapiMagicStr) + 1 + dpapiEntropyLen
)

const (
	// maxDPAPIKeyLen bounds a storage key. KeyStore keys are about 90 bytes.
	maxDPAPIKeyLen = 1024
	// maxDPAPIValueSize bounds a value (1 MiB). Identity records and trust
	// lists are far smaller; the limit only stops unbounded allocations.
	maxDPAPIValueSize = 1 << 20
)

// dpapiProtectFlags keeps DPAPI in the current user's scope and forbids any
// UI prompt. CRYPTPROTECT_LOCAL_MACHINE is deliberately never set: a
// machine-scoped blob can be decrypted by every account on the host.
const dpapiProtectFlags uint32 = windows.CRYPTPROTECT_UI_FORBIDDEN

var dpapiMagicBytes = []byte(dpapiMagicStr)

type dpapiProtectFunc func(plaintext, entropy []byte) ([]byte, error)
type dpapiUnprotectFunc func(blob, entropy []byte) ([]byte, error)

type dpapiStore struct {
	dir       string
	mu        sync.Mutex
	protect   dpapiProtectFunc
	unprotect dpapiUnprotectFunc
}

// NewDPAPIStore returns a SecureStorage that keeps every value encrypted with
// Windows DPAPI inside dir.
//
// The directory is created if missing. Every entry is encrypted in the
// current user's DPAPI scope, so another Windows account on the same machine
// cannot decrypt it. When DPAPI or the storage directory is unusable,
// NewDPAPIStore returns an error and never an unprotected store.
func NewDPAPIStore(dir string) (SecureStorage, error) {
	store, err := newDPAPIStore(dir, dpapiProtect, dpapiUnprotect)
	if err != nil {
		// Return an untyped nil: a typed nil *dpapiStore would be a non-nil
		// SecureStorage interface and NewManager would accept it.
		return nil, err
	}
	return store, nil
}

func newDPAPIStore(dir string, protect dpapiProtectFunc, unprotect dpapiUnprotectFunc) (*dpapiStore, error) {
	if dir == "" {
		return nil, fmt.Errorf("identity: dpapi: storage directory must not be empty: %w", ErrInvalidStorageDir)
	}
	if protect == nil || unprotect == nil {
		return nil, fmt.Errorf("identity: dpapi: no protector: %w", ErrSecureStorageUnavailable)
	}
	info, err := os.Stat(dir)
	switch {
	case err == nil:
		if !info.IsDir() {
			return nil, fmt.Errorf("identity: dpapi: storage path is not a directory: %w", ErrInvalidStorageDir)
		}
	case os.IsNotExist(err):
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, fmt.Errorf("identity: dpapi: create storage directory: %w: %v", ErrStorageFailure, err)
		}
	default:
		return nil, fmt.Errorf("identity: dpapi: inspect storage directory: %w: %v", ErrStorageFailure, err)
	}
	return &dpapiStore{dir: dir, protect: protect, unprotect: unprotect}, nil
}

// Name identifies the implementation for diagnostics.
func (s *dpapiStore) Name() string { return dpapiStoreName }

func (s *dpapiStore) checkContext(ctx context.Context) error {
	if ctx == nil {
		return fmt.Errorf("identity: dpapi: context must not be nil: %w", ErrStorageFailure)
	}
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("identity: dpapi: %w: %v", ErrStorageFailure, err)
	}
	return nil
}

func validateDPAPIKey(key string) error {
	if key == "" || len(key) > maxDPAPIKeyLen {
		return fmt.Errorf("identity: dpapi: key length %d: %w", len(key), ErrInvalidStorageKey)
	}
	return nil
}

func validateDPAPIValue(value []byte) error {
	if len(value) == 0 || len(value) > maxDPAPIValueSize {
		return fmt.Errorf("identity: dpapi: value length %d: %w", len(value), ErrInvalidStorageValue)
	}
	return nil
}

// path maps a storage key to a file name. The key is hashed, so it never
// appears on disk and cannot escape the directory.
func (s *dpapiStore) path(key string) string {
	sum := sha256.Sum256([]byte(key))
	return filepath.Join(s.dir, hex.EncodeToString(sum[:])+".dpapi")
}

func encodeDPAPIFrame(entropy, blob []byte) []byte {
	frame := make([]byte, 0, dpapiFrameHeaderLen+len(blob))
	frame = append(frame, dpapiMagicBytes...)
	frame = append(frame, dpapiFrameVersion)
	frame = append(frame, entropy...)
	frame = append(frame, blob...)
	return frame
}

func decodeDPAPIFrame(raw []byte) (entropy, blob []byte, err error) {
	if len(raw) <= dpapiFrameHeaderLen {
		return nil, nil, fmt.Errorf("identity: dpapi: frame is truncated (%d bytes): %w", len(raw), ErrStorageCorrupted)
	}
	if !bytes.Equal(raw[:len(dpapiMagicBytes)], dpapiMagicBytes) {
		return nil, nil, fmt.Errorf("identity: dpapi: frame magic mismatch: %w", ErrStorageCorrupted)
	}
	if raw[len(dpapiMagicBytes)] != dpapiFrameVersion {
		return nil, nil, fmt.Errorf("identity: dpapi: frame version %d: %w", raw[len(dpapiMagicBytes)], ErrStorageCorrupted)
	}
	entropy = raw[len(dpapiMagicBytes)+1 : dpapiFrameHeaderLen]
	blob = raw[dpapiFrameHeaderLen:]
	if len(blob) == 0 {
		return nil, nil, fmt.Errorf("identity: dpapi: frame has no ciphertext: %w", ErrStorageCorrupted)
	}
	return entropy, blob, nil
}

// Get returns the decrypted value of key, or ErrNotFound.
func (s *dpapiStore) Get(ctx context.Context, key string) ([]byte, error) {
	if err := s.checkContext(ctx); err != nil {
		return nil, err
	}
	if err := validateDPAPIKey(key); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	raw, err := os.ReadFile(s.path(key))
	if err != nil {
		if os.IsNotExist(err) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("identity: dpapi: read: %w: %v", ErrStorageFailure, err)
	}
	entropy, blob, err := decodeDPAPIFrame(raw)
	if err != nil {
		return nil, err
	}
	plain, err := s.unprotect(blob, entropy)
	if err != nil {
		if errors.Is(err, ErrSecureStorageUnavailable) {
			return nil, fmt.Errorf("identity: dpapi: decrypt: %w: %w", ErrStorageFailure, err)
		}
		return nil, fmt.Errorf("identity: dpapi: decrypt: %w: %w", ErrStorageCorrupted, err)
	}
	if len(plain) == 0 {
		return nil, fmt.Errorf("identity: dpapi: decrypt: empty plaintext: %w", ErrStorageCorrupted)
	}
	return plain, nil
}

// Put encrypts value with DPAPI and atomically replaces the entry of key.
func (s *dpapiStore) Put(ctx context.Context, key string, value []byte) error {
	if err := s.checkContext(ctx); err != nil {
		return err
	}
	if err := validateDPAPIKey(key); err != nil {
		return err
	}
	if err := validateDPAPIValue(value); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	entropy := make([]byte, dpapiEntropyLen)
	if _, err := rand.Read(entropy); err != nil {
		return fmt.Errorf("identity: dpapi: entropy: %w: %w", ErrRandomnessUnavailable, err)
	}
	blob, err := s.protect(value, entropy)
	if err != nil {
		return fmt.Errorf("identity: dpapi: protect: %w: %w", ErrStorageFailure, err)
	}
	if len(blob) == 0 {
		return fmt.Errorf("identity: dpapi: protect returned an empty blob: %w", ErrStorageFailure)
	}
	return s.writeAtomic(key, encodeDPAPIFrame(entropy, blob))
}

func (s *dpapiStore) writeAtomic(key string, frame []byte) error {
	tmp, err := os.CreateTemp(s.dir, ".dpapi-*.tmp")
	if err != nil {
		return fmt.Errorf("identity: dpapi: create temporary file: %w: %v", ErrStorageFailure, err)
	}
	tmpName := tmp.Name()
	if _, err := tmp.Write(frame); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return fmt.Errorf("identity: dpapi: write temporary file: %w: %v", ErrStorageFailure, err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return fmt.Errorf("identity: dpapi: sync temporary file: %w: %v", ErrStorageFailure, err)
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return fmt.Errorf("identity: dpapi: close temporary file: %w: %v", ErrStorageFailure, err)
	}
	if err := os.Rename(tmpName, s.path(key)); err != nil {
		_ = os.Remove(tmpName)
		return fmt.Errorf("identity: dpapi: replace entry: %w: %v", ErrStorageFailure, err)
	}
	return nil
}

// Delete removes key, or returns ErrNotFound.
func (s *dpapiStore) Delete(ctx context.Context, key string) error {
	if err := s.checkContext(ctx); err != nil {
		return err
	}
	if err := validateDPAPIKey(key); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	if err := os.Remove(s.path(key)); err != nil {
		if os.IsNotExist(err) {
			return ErrNotFound
		}
		return fmt.Errorf("identity: dpapi: delete: %w: %v", ErrStorageFailure, err)
	}
	return nil
}

// Exists reports whether key is present without decrypting its value.
func (s *dpapiStore) Exists(ctx context.Context, key string) (bool, error) {
	if err := s.checkContext(ctx); err != nil {
		return false, err
	}
	if err := validateDPAPIKey(key); err != nil {
		return false, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	if _, err := os.Stat(s.path(key)); err != nil {
		if os.IsNotExist(err) {
			return false, nil
		}
		return false, fmt.Errorf("identity: dpapi: inspect: %w: %v", ErrStorageFailure, err)
	}
	return true, nil
}

// dpapiProtect encrypts plaintext with Windows DPAPI in CurrentUser scope.
// It returns the opaque DPAPI blob; no algorithm is implemented here.
func dpapiProtect(plaintext, entropy []byte) ([]byte, error) {
	if err := validateDPAPIProtectInput(plaintext, entropy); err != nil {
		return nil, err
	}
	in := windows.DataBlob{Size: uint32(len(plaintext)), Data: &plaintext[0]}
	ent := windows.DataBlob{Size: uint32(len(entropy)), Data: &entropy[0]}
	var out windows.DataBlob
	if err := windows.CryptProtectData(&in, nil, &ent, 0, nil, dpapiProtectFlags, &out); err != nil {
		return nil, err
	}
	if out.Data == nil || out.Size == 0 {
		if out.Data != nil {
			windows.LocalFree(windows.Handle(unsafe.Pointer(out.Data)))
		}
		return nil, errors.New("identity: dpapi: CryptProtectData returned an empty blob")
	}
	blob := append([]byte(nil), unsafe.Slice(out.Data, int(out.Size))...)
	windows.LocalFree(windows.Handle(unsafe.Pointer(out.Data)))
	return blob, nil
}

// dpapiUnprotect decrypts a DPAPI blob in CurrentUser scope. Any failure,
// including a tampered blob or a mismatching entropy, is an error; no partial
// or fallback plaintext is returned.
func dpapiUnprotect(blob, entropy []byte) ([]byte, error) {
	if err := validateDPAPIUnprotectInput(blob, entropy); err != nil {
		return nil, err
	}
	in := windows.DataBlob{Size: uint32(len(blob)), Data: &blob[0]}
	ent := windows.DataBlob{Size: uint32(len(entropy)), Data: &entropy[0]}
	var out windows.DataBlob
	if err := windows.CryptUnprotectData(&in, nil, &ent, 0, nil, dpapiProtectFlags, &out); err != nil {
		return nil, err
	}
	if out.Data == nil || out.Size == 0 {
		if out.Data != nil {
			windows.LocalFree(windows.Handle(unsafe.Pointer(out.Data)))
		}
		return nil, errors.New("identity: dpapi: CryptUnprotectData returned an empty plaintext")
	}
	buf := unsafe.Slice(out.Data, int(out.Size))
	plain := append([]byte(nil), buf...)
	zeroDPAPIBuffer(buf)
	windows.LocalFree(windows.Handle(unsafe.Pointer(out.Data)))
	return plain, nil
}

func validateDPAPIProtectInput(plaintext, entropy []byte) error {
	if len(plaintext) == 0 || len(plaintext) > maxDPAPIValueSize {
		return fmt.Errorf("identity: dpapi: plaintext length %d: %w", len(plaintext), ErrInvalidStorageValue)
	}
	if len(entropy) != dpapiEntropyLen {
		return fmt.Errorf("identity: dpapi: entropy length %d: %w", len(entropy), ErrInvalidStorageValue)
	}
	return nil
}

func validateDPAPIUnprotectInput(blob, entropy []byte) error {
	if len(blob) == 0 || uint64(len(blob)) > uint64(^uint32(0)) {
		return fmt.Errorf("identity: dpapi: ciphertext length %d: %w", len(blob), ErrStorageCorrupted)
	}
	if len(entropy) != dpapiEntropyLen {
		return fmt.Errorf("identity: dpapi: entropy length %d: %w", len(entropy), ErrStorageCorrupted)
	}
	return nil
}

// zeroDPAPIBuffer overwrites the plaintext that DPAPI allocated before it is
// freed, so it does not linger in process memory.
func zeroDPAPIBuffer(buf []byte) {
	for i := range buf {
		buf[i] = 0
	}
	runtime.KeepAlive(buf)
}
