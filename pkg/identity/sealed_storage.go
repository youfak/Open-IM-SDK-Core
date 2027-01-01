package identity

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"sync"
)

// Sealed storage: an authenticated, key-bound and rollback-aware layer over a
// platform SecureStorage.
//
// # Why it exists
//
// A SecureStorage implementation is trusted to protect values, but a value
// handed to it carries no proof of where it came from. On its own that means
// three things this package must not accept:
//
//   - an entry can be modified or replaced by anything that can write the
//     store, and the reader cannot tell;
//   - an entry of one key can be replayed under another key;
//   - an older entry can be put back in place of a newer one, which for a
//     Signal state blob means resurrecting a ratchet that already advanced.
//
// The sealed layer closes those three gaps on top of whatever the platform
// store does:
//
//   - every value is sealed with an AEAD, so a modified, truncated or foreign
//     entry fails to authenticate and is reported as damaged, never as a
//     missing value;
//   - the storage key is bound into the authenticated data, so an entry of
//     one key is refused under another key;
//   - every write carries a generation that only ever grows, and the highest
//     generation seen is recorded next to the value, so an entry that is
//     older than the recorded generation is refused as a rollback.
//
// # What it does not do
//
// It implements no cryptography: the AEAD comes from a mature library, either
// the Go standard library (NewStdAEAD) or an injected one such as the crypto
// core of this project.
//
// Confidentiality is defence in depth, not a second boundary: the wrapping key
// lives in the same platform store as the values, so an attacker who can read
// that store in the clear can read both. What the layer adds on top of the
// store is authentication, key binding and rollback detection.
//
// A rollback of the whole store, value and recorded generation together, is
// not detectable here; that needs state outside the store, such as a
// monotonic counter the server keeps.
//
// # Crash consistency
//
// A write puts the value first and the recorded generation second. A crash
// between the two leaves the newest value with the previous generation, which
// is accepted: the newest state is present. The states that are refused are
// the ones no crash can produce: a value older than the recorded generation,
// a value without a recorded generation, and a recorded generation without a
// value.
const (
	sealedMagic            = "OIMSEAL"
	sealedEnvelopeVersion  = 1
	sealedKeyLen           = 32
	sealedNonceLen         = 12
	sealedGenerationLen    = 8
	sealedGenerationPrefix = len(sealedMagic) + 1 + sealedGenerationLen
	sealedHeaderLen        = sealedGenerationPrefix + sealedNonceLen

	// sealedWrappingKeyKey is the storage key of the wrapping key. It is
	// stored unsealed, because it is what seals everything else, and it is
	// protected by the platform store alone.
	sealedWrappingKeyKey = "e2ee.seal.v1.key"
	// sealedGenerationSuffix names the entry that records the highest
	// generation written for a key.
	sealedGenerationSuffix = ".sealgen"

	// maxSealedKeyLen and maxSealedValueLen bound what this layer hands to
	// the platform store. The bounds match the Windows DPAPI adapter.
	maxSealedKeyLen   = 1024
	maxSealedValueLen = 1 << 20
)

// AEAD is the authenticated encryption this layer seals with.
//
// The shape matches the AEAD of package crypto, so the native and the Web
// binding of the crypto core can be injected directly.
type AEAD interface {
	// Seal encrypts plaintext and returns the ciphertext with its tag.
	Seal(key, nonce, aad, plaintext []byte) ([]byte, error)
	// Open decrypts ciphertext. It fails when the ciphertext, the nonce, the
	// key or the associated data do not match the ones used to seal.
	Open(key, nonce, aad, ciphertext []byte) ([]byte, error)
}

// stdAEAD is AES-256-GCM from the Go standard library.
//
// This package implements no primitive: it only calls crypto/aes and
// crypto/cipher. The nonce is supplied by the caller and must never repeat
// under one key.
type stdAEAD struct{}

// NewStdAEAD returns the AEAD of the Go standard library.
//
// It is available in every build, which is why it is the default: the sealed
// layer must protect stored state in a build that has no crypto core binding
// as well.
func NewStdAEAD() AEAD { return stdAEAD{} }

func newStdGCM(key []byte) (cipher.AEAD, error) {
	if len(key) != sealedKeyLen {
		return nil, fmt.Errorf("identity: sealed storage: key length %d: %w", len(key), ErrInvalidRecord)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("identity: sealed storage: %w: %v", ErrInvalidRecord, err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("identity: sealed storage: %w: %v", ErrInvalidRecord, err)
	}
	return gcm, nil
}

// Seal encrypts plaintext with AES-256-GCM.
func (stdAEAD) Seal(key, nonce, aad, plaintext []byte) ([]byte, error) {
	gcm, err := newStdGCM(key)
	if err != nil {
		return nil, err
	}
	if len(nonce) != gcm.NonceSize() {
		return nil, fmt.Errorf("identity: sealed storage: nonce length %d: %w", len(nonce), ErrInvalidRecord)
	}
	return gcm.Seal(nil, nonce, plaintext, aad), nil
}

// Open decrypts ciphertext with AES-256-GCM. A ciphertext that does not
// authenticate returns an error and never a partial plaintext.
func (stdAEAD) Open(key, nonce, aad, ciphertext []byte) ([]byte, error) {
	gcm, err := newStdGCM(key)
	if err != nil {
		return nil, err
	}
	if len(nonce) != gcm.NonceSize() {
		return nil, fmt.Errorf("identity: sealed storage: nonce length %d: %w", len(nonce), ErrInvalidRecord)
	}
	return gcm.Open(nil, nonce, ciphertext, aad)
}

// sealedStorage is a SecureStorage that seals every value it stores.
type sealedStorage struct {
	inner SecureStorage
	aead  AEAD
	key   []byte
	mu    sync.Mutex
}

// NewSealedStorage returns a SecureStorage that seals every value before it
// reaches inner.
//
// The wrapping key is read from inner, and created on first use. A nil inner
// store and a nil AEAD are both refused: there is no unsealed fallback.
//
// A value inner already holds that this layer did not seal is never
// interpreted; it is reported as damaged, so a caller must decide explicitly
// what to do with it.
func NewSealedStorage(ctx context.Context, inner SecureStorage, aead AEAD) (SecureStorage, error) {
	if inner == nil {
		return nil, fmt.Errorf("identity: sealed storage: %w", ErrSecureStorageUnavailable)
	}
	if aead == nil {
		return nil, fmt.Errorf("identity: sealed storage: no aead: %w", ErrSecureStorageUnavailable)
	}
	key, err := loadOrCreateWrappingKey(ctx, inner)
	if err != nil {
		return nil, err
	}
	return &sealedStorage{inner: inner, aead: aead, key: key}, nil
}

// loadOrCreateWrappingKey returns the wrapping key of this store.
func loadOrCreateWrappingKey(ctx context.Context, inner SecureStorage) ([]byte, error) {
	raw, err := inner.Get(ctx, sealedWrappingKeyKey)
	switch {
	case err == nil:
		if len(raw) != sealedKeyLen {
			return nil, fmt.Errorf("identity: sealed storage: the wrapping key has %d bytes: %w",
				len(raw), ErrStorageCorrupted)
		}
		return raw, nil
	case errors.Is(err, ErrNotFound):
		key := make([]byte, sealedKeyLen)
		if _, err := rand.Read(key); err != nil {
			return nil, fmt.Errorf("identity: sealed storage: %w: %v", ErrRandomnessUnavailable, err)
		}
		if err := inner.Put(ctx, sealedWrappingKeyKey, key); err != nil {
			return nil, fmt.Errorf("identity: sealed storage: write the wrapping key: %w: %w",
				ErrStorageFailure, err)
		}
		return key, nil
	default:
		return nil, fmt.Errorf("identity: sealed storage: read the wrapping key: %w: %w",
			ErrStorageFailure, err)
	}
}

// Name reports the platform store this layer writes to. It does not change
// the reported name, so a caller that already diagnoses by platform store
// keeps working.
func (s *sealedStorage) Name() string { return s.inner.Name() }

func sealedGenerationKey(key string) string { return key + sealedGenerationSuffix }

func validateSealedKey(key string) error {
	if key == "" || len(key) > maxSealedKeyLen {
		return fmt.Errorf("identity: sealed storage: key length %d: %w", len(key), ErrInvalidStorageKey)
	}
	return nil
}

func generationBytes(generation uint64) []byte {
	out := make([]byte, sealedGenerationLen)
	binary.BigEndian.PutUint64(out, generation)
	return out
}

// aad binds an envelope to its magic, its version, its generation and the
// storage key it was written for.
func (s *sealedStorage) aad(key string, header []byte) []byte {
	fingerprint := sha256.Sum256([]byte(key))
	aad := make([]byte, 0, len(header)+len(fingerprint))
	aad = append(aad, header...)
	aad = append(aad, fingerprint[:]...)
	return aad
}

// seal builds one envelope:
//
//	magic | version | generation | nonce | ciphertext
//
// The first three fields are authenticated through the associated data, the
// nonce is a fresh value from the operating system CSPRNG.
func (s *sealedStorage) seal(key string, generation uint64, plaintext []byte) ([]byte, error) {
	nonce := make([]byte, sealedNonceLen)
	if _, err := rand.Read(nonce); err != nil {
		return nil, fmt.Errorf("identity: sealed storage: %w: %v", ErrRandomnessUnavailable, err)
	}
	header := make([]byte, 0, sealedGenerationPrefix)
	header = append(header, sealedMagic...)
	header = append(header, sealedEnvelopeVersion)
	header = append(header, generationBytes(generation)...)

	ciphertext, err := s.aead.Seal(s.key, nonce, s.aad(key, header), plaintext)
	if err != nil {
		return nil, fmt.Errorf("identity: sealed storage: seal: %w: %v", ErrStorageFailure, err)
	}
	envelope := make([]byte, 0, sealedHeaderLen+len(ciphertext))
	envelope = append(envelope, header...)
	envelope = append(envelope, nonce...)
	envelope = append(envelope, ciphertext...)
	return envelope, nil
}

// open authenticates one envelope and returns its generation and plaintext.
//
// Every failure is reported as a damaged record: an entry that does not
// authenticate must never be reported as a missing value, because a caller
// that reads "not found" would create a fresh identity or a fresh policy.
func (s *sealedStorage) open(key string, raw []byte) (uint64, []byte, error) {
	corrupted := func(reason string) (uint64, []byte, error) {
		return 0, nil, fmt.Errorf("identity: sealed storage: %s: %w: %s", key, ErrStorageCorrupted, reason)
	}
	if len(raw) <= sealedHeaderLen {
		return corrupted("the entry is truncated")
	}
	if string(raw[:len(sealedMagic)]) != sealedMagic {
		return corrupted("the entry was not written by this layer")
	}
	if raw[len(sealedMagic)] != sealedEnvelopeVersion {
		return corrupted("the entry has another envelope version")
	}
	generation := binary.BigEndian.Uint64(raw[len(sealedMagic)+1 : sealedGenerationPrefix])
	if generation == 0 {
		return corrupted("the entry has generation 0")
	}
	header := raw[:sealedGenerationPrefix]
	nonce := raw[sealedGenerationPrefix:sealedHeaderLen]
	ciphertext := raw[sealedHeaderLen:]
	if len(ciphertext) == 0 {
		return corrupted("the entry has no ciphertext")
	}
	plaintext, err := s.aead.Open(s.key, nonce, s.aad(key, header), ciphertext)
	if err != nil {
		return corrupted("the entry does not authenticate")
	}
	if len(plaintext) == 0 {
		return corrupted("the entry opens to an empty value")
	}
	return generation, plaintext, nil
}

// read returns the generation and the value of key, after checking the pair
// against the recorded generation.
func (s *sealedStorage) read(ctx context.Context, key string) (uint64, []byte, error) {
	valueRaw, valueErr := s.inner.Get(ctx, key)
	if valueErr != nil && !errors.Is(valueErr, ErrNotFound) {
		return 0, nil, fmt.Errorf("identity: sealed storage: read %s: %w: %w", key, ErrStorageFailure, valueErr)
	}
	generationRaw, generationErr := s.inner.Get(ctx, sealedGenerationKey(key))
	if generationErr != nil && !errors.Is(generationErr, ErrNotFound) {
		return 0, nil, fmt.Errorf("identity: sealed storage: read the generation of %s: %w: %w",
			key, ErrStorageFailure, generationErr)
	}
	valueMissing := errors.Is(valueErr, ErrNotFound)
	generationMissing := errors.Is(generationErr, ErrNotFound)

	switch {
	case valueMissing && generationMissing:
		return 0, nil, ErrNotFound
	case valueMissing:
		return 0, nil, fmt.Errorf("identity: sealed storage: %s: %w: the value is gone while a generation is recorded",
			key, ErrStorageCorrupted)
	case generationMissing:
		return 0, nil, fmt.Errorf("identity: sealed storage: %s: %w: no generation is recorded",
			key, ErrStorageCorrupted)
	}

	generation, plaintext, err := s.open(key, valueRaw)
	if err != nil {
		return 0, nil, err
	}
	recordedEnvelope, recordedRaw, err := s.open(sealedGenerationKey(key), generationRaw)
	if err != nil {
		return 0, nil, err
	}
	if len(recordedRaw) != sealedGenerationLen {
		return 0, nil, fmt.Errorf("identity: sealed storage: %s: %w: the recorded generation has %d bytes",
			key, ErrStorageCorrupted, len(recordedRaw))
	}
	recorded := binary.BigEndian.Uint64(recordedRaw)
	if recorded != recordedEnvelope {
		return 0, nil, fmt.Errorf("identity: sealed storage: %s: %w: the recorded generation disagrees with its envelope",
			key, ErrStorageCorrupted)
	}
	if generation < recorded {
		return 0, nil, fmt.Errorf("identity: sealed storage: %s: %w: generation %d is older than the recorded %d",
			key, ErrStorageRollback, generation, recorded)
	}
	return generation, plaintext, nil
}

// Get returns the value of key, or ErrNotFound.
//
// A value that exists but cannot be confirmed returns ErrStorageCorrupted or
// ErrStorageRollback, never ErrNotFound.
func (s *sealedStorage) Get(ctx context.Context, key string) ([]byte, error) {
	if err := validateSealedKey(key); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	_, plaintext, err := s.read(ctx, key)
	if err != nil {
		return nil, err
	}
	return plaintext, nil
}

// Put seals value and replaces the entry of key.
//
// It refuses to overwrite a state it cannot confirm: a damaged value, a value
// that was rolled back, or a value whose generation entry is missing or
// unreadable. Removing such a state is an explicit Delete.
func (s *sealedStorage) Put(ctx context.Context, key string, value []byte) error {
	if err := validateSealedKey(key); err != nil {
		return err
	}
	if len(value) == 0 || len(value) > maxSealedValueLen {
		return fmt.Errorf("identity: sealed storage: value length %d: %w", len(value), ErrInvalidStorageValue)
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	current, _, err := s.read(ctx, key)
	if err != nil && !errors.Is(err, ErrNotFound) {
		return err
	}
	next := current + 1
	if next == 0 {
		return fmt.Errorf("identity: sealed storage: %s: %w: the generation counter is exhausted",
			key, ErrStorageFailure)
	}

	sealedValue, err := s.seal(key, next, value)
	if err != nil {
		return err
	}
	if err := s.inner.Put(ctx, key, sealedValue); err != nil {
		return fmt.Errorf("identity: sealed storage: write %s: %w: %w", key, ErrStorageFailure, err)
	}
	sealedGeneration, err := s.seal(sealedGenerationKey(key), next, generationBytes(next))
	if err != nil {
		return err
	}
	if err := s.inner.Put(ctx, sealedGenerationKey(key), sealedGeneration); err != nil {
		return fmt.Errorf("identity: sealed storage: write the generation of %s: %w: %w",
			key, ErrStorageFailure, err)
	}
	return nil
}

// Delete removes the value of key and the generation recorded for it.
//
// It returns ErrNotFound only when neither entry exists.
func (s *sealedStorage) Delete(ctx context.Context, key string) error {
	if err := validateSealedKey(key); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	valueErr := s.inner.Delete(ctx, key)
	generationErr := s.inner.Delete(ctx, sealedGenerationKey(key))
	valueMissing := errors.Is(valueErr, ErrNotFound)
	generationMissing := errors.Is(generationErr, ErrNotFound)
	if valueMissing && generationMissing {
		return ErrNotFound
	}
	if valueErr != nil && !valueMissing {
		return fmt.Errorf("identity: sealed storage: delete %s: %w: %w", key, ErrStorageFailure, valueErr)
	}
	if generationErr != nil && !generationMissing {
		return fmt.Errorf("identity: sealed storage: delete the generation of %s: %w: %w",
			key, ErrStorageFailure, generationErr)
	}
	return nil
}

// Exists reports whether key holds a value this layer can confirm.
//
// It does not decrypt anything, so it cannot detect a rollback; it does report
// an error when the value and its generation entry disagree, because that
// state is neither a confirmed value nor an absent one.
func (s *sealedStorage) Exists(ctx context.Context, key string) (bool, error) {
	if err := validateSealedKey(key); err != nil {
		return false, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	valueExists, err := s.inner.Exists(ctx, key)
	if err != nil {
		return false, fmt.Errorf("identity: sealed storage: inspect %s: %w: %w", key, ErrStorageFailure, err)
	}
	generationExists, err := s.inner.Exists(ctx, sealedGenerationKey(key))
	if err != nil {
		return false, fmt.Errorf("identity: sealed storage: inspect the generation of %s: %w: %w",
			key, ErrStorageFailure, err)
	}
	switch {
	case !valueExists && !generationExists:
		return false, nil
	case valueExists && generationExists:
		return true, nil
	default:
		return false, fmt.Errorf("identity: sealed storage: %s: %w: the value and its generation disagree",
			key, ErrStorageCorrupted)
	}
}
