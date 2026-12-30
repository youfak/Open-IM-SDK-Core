package identity

import (
	"sync"
	"time"

	"github.com/openimsdk/openim-sdk-core/v3/pkg/crypto"
)

// Identity is one device identity of one account on this installation.
//
// It deliberately exposes no seed: the signing key stays inside the crypto core
// behind an opaque handle, and the only way to reach the seed is the secure
// storage adapter inside this package.
type Identity struct {
	accountID  string
	deviceID   DeviceID
	keyVersion uint32
	algorithm  string
	publicKey  []byte
	createdAt  time.Time

	mu     sync.RWMutex
	signer crypto.Signer
	closed bool
}

func newIdentity(accountID string, rec Record, signer crypto.Signer) *Identity {
	return &Identity{
		accountID:  accountID,
		deviceID:   rec.DeviceID,
		keyVersion: rec.KeyVersion,
		algorithm:  rec.Algorithm,
		publicKey:  append([]byte(nil), rec.PublicKey...),
		createdAt:  time.UnixMilli(rec.CreatedAtMs),
		signer:     signer,
	}
}

// AccountID returns the account this identity belongs to.
func (i *Identity) AccountID() string { return i.accountID }

// DeviceID returns the logical device identifier.
func (i *Identity) DeviceID() DeviceID { return i.deviceID }

// KeyVersion returns the version of the current signing key.
func (i *Identity) KeyVersion() uint32 { return i.keyVersion }

// Algorithm returns the signature algorithm, always AlgorithmEd25519.
func (i *Identity) Algorithm() string { return i.algorithm }

// CreatedAt returns when this key version was created.
func (i *Identity) CreatedAt() time.Time { return i.createdAt }

// PublicKey returns a copy of the 32 byte device signing public key.
func (i *Identity) PublicKey() []byte {
	return append([]byte(nil), i.publicKey...)
}

// Record returns the public record of this identity.
func (i *Identity) Record() Record {
	return Record{
		FormatVersion: formatVersion,
		AccountID:     i.accountID,
		DeviceID:      i.deviceID,
		KeyVersion:    i.keyVersion,
		Algorithm:     i.algorithm,
		PublicKey:     i.PublicKey(),
		CreatedAtMs:   i.createdAt.UnixMilli(),
	}
}

// Sign signs message with the device signing key.
func (i *Identity) Sign(message []byte) ([]byte, error) {
	i.mu.RLock()
	defer i.mu.RUnlock()
	if i.closed {
		return nil, ErrIdentityClosed
	}
	return i.signer.Sign(message)
}

// Close releases the signing key. The stored record is untouched, so a later
// Initialize restores the same identity. Close is idempotent.
func (i *Identity) Close() error {
	i.mu.Lock()
	defer i.mu.Unlock()
	if i.closed {
		return nil
	}
	i.closed = true
	return i.signer.Close()
}
