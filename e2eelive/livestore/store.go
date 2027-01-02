//go:build e2ee_live

// Package livestore provides the platform secure store of the live end-to-end
// encryption harness, and nothing else.
//
// # Why it exists
//
// The SDK refuses to create a device identity unless the platform supplied a
// protected store: on a platform without one it refuses rather than writing
// key material in the clear. Windows has DPAPI, Android has the Keystore, iOS
// has the Keychain, and a Linux container has none of them, so the live gate
// that runs the real device registration, the real Signal session and the real
// MLS group against a real deployment cannot start there at all.
//
// This package supplies a store for that gate and only for that gate. It is
// compiled behind the e2ee_live build tag, it lives under e2eelive, and no
// production package imports it, so it can never reach a shipped binary. The
// SDK keeps refusing on a platform without a real store; this package changes
// nothing about that.
//
// # What it is not
//
// It is not a Linux secure storage implementation and it does not make one
// unnecessary. The key is a file on the same machine as the values, so it
// protects nothing against an attacker who can read that machine: it exists so
// that the integration chain can be exercised where no operating system store
// is available. A passing live run proves that the chain works, not that
// device key material is protected on Linux.
//
// # What it guarantees
//
//   - No value is ever written in the clear. Every value is encrypted with
//     AES-256-GCM from the Go standard library, and no algorithm is
//     implemented here.
//   - The nonce of every write comes from crypto/rand, the system source.
//   - The storage key is bound into the authenticated data, so an entry of one
//     key is refused under another key and a modified entry is refused rather
//     than reported as a missing key.
//   - A write replaces a value atomically and leaves no temporary file behind.
//   - The entry file name is a digest of the storage key, so it reveals
//     nothing and cannot be steered outside the store directory.
//   - Values survive a restart of the process, which is what the live gate
//     needs: enrollment, the token binding proof and the encrypted session run
//     in separate processes.
//   - It never logs a value, a key or the encryption key.
package livestore

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

// keyLen is the length of the AES-256 key the store is opened with.
const keyLen = 32

// entryMagic prefixes every entry so a file that is not an entry of this
// version is refused instead of being fed to the AEAD.
const entryMagic = "OIMLIVS1"

// ErrNotFound reports a key that is not present. A value that cannot be
// decrypted is never reported as ErrNotFound.
var ErrNotFound = errors.New("livestore: key not found")

// errClosed reports a call on a store whose key was destroyed.
var errClosed = errors.New("livestore: the store is closed")

// Store is an open_im_sdk.PlatformSecureStore backed by AES-256-GCM encrypted
// files. It is safe for concurrent use.
type Store struct {
	mu     sync.Mutex
	dir    string
	key    []byte
	aead   cipher.AEAD
	closed bool
}

// Open returns the store that keeps its entries in dir, encrypted with the key
// held in keyFile.
//
// keyFile holds one base64 encoded 32 byte key, the way a single run generates
// it. It is read once and never written, logged or returned.
func Open(dir, keyFile string) (*Store, error) {
	if dir == "" {
		return nil, errors.New("livestore: the store directory is required")
	}
	if keyFile == "" {
		return nil, errors.New("livestore: the key file is required")
	}
	encoded, err := os.ReadFile(keyFile)
	if err != nil {
		return nil, fmt.Errorf("livestore: read the key file: %w", err)
	}
	key, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(encoded)))
	if err != nil {
		return nil, fmt.Errorf("livestore: the key file is not base64: %w", err)
	}
	if len(key) != keyLen {
		return nil, fmt.Errorf("livestore: the key is %d bytes, want %d", len(key), keyLen)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("livestore: cipher: %w", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("livestore: aead: %w", err)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("livestore: create the store directory: %w", err)
	}
	return &Store{dir: dir, key: key, aead: aead}, nil
}

// Name identifies the implementation for diagnostics.
func (s *Store) Name() string { return "e2ee-live-aes256gcm" }

// entryName is the file that holds the entry of key. The name is a digest, so
// it neither reveals the key nor can it address anything outside the store.
func entryName(key string) string {
	sum := sha256.Sum256([]byte(key))
	return hex.EncodeToString(sum[:]) + ".entry"
}

func (s *Store) path(key string) string {
	return filepath.Join(s.dir, entryName(key))
}

// Get returns the stored value. A key that is not present is ErrNotFound.
func (s *Store) Get(key string) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.usable(key); err != nil {
		return nil, err
	}
	body, err := os.ReadFile(s.path(key))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("livestore: read the entry: %w", err)
	}
	header := len(entryMagic) + s.aead.NonceSize()
	if len(body) < header+s.aead.Overhead() {
		return nil, errors.New("livestore: the entry is truncated")
	}
	if string(body[:len(entryMagic)]) != entryMagic {
		return nil, errors.New("livestore: the entry is not a live store entry")
	}
	nonce := body[len(entryMagic):header]
	value, err := s.aead.Open(nil, nonce, body[header:], []byte(key))
	if err != nil {
		return nil, fmt.Errorf("livestore: the entry does not authenticate: %w", err)
	}
	return value, nil
}

// Put atomically replaces the value of key.
func (s *Store) Put(key string, value []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.usable(key); err != nil {
		return err
	}
	if len(value) == 0 {
		return errors.New("livestore: an empty value is refused")
	}
	nonce := make([]byte, s.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return fmt.Errorf("livestore: nonce: %w", err)
	}
	body := make([]byte, 0, len(entryMagic)+len(nonce)+len(value)+s.aead.Overhead())
	body = append(body, entryMagic...)
	body = append(body, nonce...)
	body = s.aead.Seal(body, nonce, value, []byte(key))
	return s.writeFile(s.path(key), body)
}

// writeFile replaces path with body through a temporary file in the same
// directory, so a reader sees the old value or the new one and never a part of
// either, and no temporary file survives a completed write.
func (s *Store) writeFile(path string, body []byte) error {
	tmp, err := os.CreateTemp(s.dir, ".tmp-*")
	if err != nil {
		return fmt.Errorf("livestore: create a temporary entry: %w", err)
	}
	name := tmp.Name()
	ok := false
	defer func() {
		if !ok {
			_ = os.Remove(name)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("livestore: temporary entry mode: %w", err)
	}
	if _, err := tmp.Write(body); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("livestore: write the temporary entry: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("livestore: sync the temporary entry: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("livestore: close the temporary entry: %w", err)
	}
	if err := os.Rename(name, path); err != nil {
		return fmt.Errorf("livestore: replace the entry: %w", err)
	}
	ok = true
	return nil
}

// Delete removes key, or returns ErrNotFound.
func (s *Store) Delete(key string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.usable(key); err != nil {
		return err
	}
	if err := os.Remove(s.path(key)); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return ErrNotFound
		}
		return fmt.Errorf("livestore: remove the entry: %w", err)
	}
	return nil
}

// Exists reports whether key is present, without returning its value.
func (s *Store) Exists(key string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.usable(key); err != nil {
		return false, err
	}
	if _, err := os.Stat(s.path(key)); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, fmt.Errorf("livestore: stat the entry: %w", err)
	}
	return true, nil
}

// usable refuses a call on a closed store and a key no store can be asked
// about. The caller holds the lock.
func (s *Store) usable(key string) error {
	if s.closed {
		return errClosed
	}
	if key == "" {
		return errors.New("livestore: an empty key is refused")
	}
	return nil
}

// Close destroys the key material this store holds. The entries stay on disk
// and can only be opened again with the same key file.
func (s *Store) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	for i := range s.key {
		s.key[i] = 0
	}
	s.key = nil
	s.aead = nil
	s.closed = true
	return nil
}

// compile time proof that the store satisfies the interface the SDK asks a
// platform for. It is repeated in e2eelive against the SDK type itself.
var _ interface {
	Name() string
	Get(key string) ([]byte, error)
	Put(key string, value []byte) error
	Delete(key string) error
	Exists(key string) (bool, error)
} = (*Store)(nil)
