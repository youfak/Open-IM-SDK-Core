// Copyright © 2023 OpenIM SDK. All rights reserved.
//
// Licensed under the GNU Affero General Public License, version 3.

package open_im_sdk

import (
	"context"
	"errors"
	"fmt"
	"sync"

	"github.com/openimsdk/openim-sdk-core/v3/pkg/identity"
)

// PlatformSecureStore is the protected store of the platform, supplied by the
// application.
//
// identity.SecureStorage takes a context.Context in every method and no mobile
// binding can carry one: gomobile binds only what the Java and the Swift side
// are able to implement. This interface is what the platform implements, and
// the SDK adapts it to identity.SecureStorage, so a platform store only has to
// keep opaque bytes.
//
// The requirements are those of identity.SecureStorage: the operating system
// protects the values (Android Keystore, the iOS Keychain), Put replaces a
// value atomically, values survive a restart and an application upgrade, calls
// are safe from several threads, and a value is never logged and never written
// to an unprotected place.
//
// Exists is what tells a key that is absent from a key that could not be read,
// so a store must answer it truthfully and must never report an absent key as
// an empty value.
type PlatformSecureStore interface {
	// Name identifies the implementation for diagnostics.
	Name() string
	// Get returns the stored value. It must fail for a key that does not exist.
	Get(key string) ([]byte, error)
	// Put atomically replaces the value of key.
	Put(key string, value []byte) error
	// Delete removes key, or fails when the key does not exist.
	Delete(key string) error
	// Exists reports whether key is present, without returning its value.
	Exists(key string) (bool, error)
}

// errPlatformSecureStoreRequired is returned when a caller tries to hand the
// SDK no platform store at all.
var errPlatformSecureStoreRequired = errors.New("open_im_sdk: a platform secure store is required")

var (
	platformStoreMu sync.RWMutex
	platformStore   PlatformSecureStore
)

// SetPlatformSecureStore hands the SDK the protected store of the platform.
//
// It must be called before Login: the device identity of an account is
// enrolled while the login runs, and it is enrolled into this store. Replacing
// the store afterwards does not move an identity that is already open.
//
// A nil store is refused and leaves the store that was already set in place.
// There is no unprotected fallback: on a platform whose store was never
// supplied, the device identity is refused rather than written in the clear.
func SetPlatformSecureStore(store PlatformSecureStore) error {
	if store == nil {
		return errPlatformSecureStoreRequired
	}
	platformStoreMu.Lock()
	platformStore = store
	platformStoreMu.Unlock()
	return nil
}

// platformSecureStorage returns the adapter over the platform store, or nil
// when the application supplied none.
func platformSecureStorage() identity.SecureStorage {
	platformStoreMu.RLock()
	store := platformStore
	platformStoreMu.RUnlock()
	if store == nil {
		return nil
	}
	return &platformStorageAdapter{store: store}
}

// platformStorageAdapter adapts a PlatformSecureStore to identity.SecureStorage.
//
// It serialises every call, so a platform store that is not safe to use from
// several threads still satisfies the contract of identity.SecureStorage. It
// decides nothing itself: a missing key is identity.ErrNotFound, a value that
// cannot be read is reported as it came back, and an empty value for a key
// that exists is a damaged store rather than a value.
type platformStorageAdapter struct {
	store PlatformSecureStore
	mu    sync.Mutex
}

func (p *platformStorageAdapter) Name() string { return p.store.Name() }

func (p *platformStorageAdapter) Get(_ context.Context, key string) ([]byte, error) {
	if err := checkPlatformStorageKey(key); err != nil {
		return nil, err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	exists, err := p.store.Exists(key)
	if err != nil {
		return nil, fmt.Errorf("open_im_sdk: platform secure store: exists %q: %w", key, err)
	}
	if !exists {
		return nil, identity.ErrNotFound
	}
	value, err := p.store.Get(key)
	if err != nil {
		return nil, fmt.Errorf("open_im_sdk: platform secure store: get %q: %w", key, err)
	}
	if len(value) == 0 {
		return nil, fmt.Errorf("open_im_sdk: platform secure store: get %q: %w", key, identity.ErrStorageCorrupted)
	}
	return value, nil
}

func (p *platformStorageAdapter) Put(_ context.Context, key string, value []byte) error {
	if err := checkPlatformStorageKey(key); err != nil {
		return err
	}
	if len(value) == 0 {
		return fmt.Errorf("open_im_sdk: platform secure store: put %q: %w", key, identity.ErrInvalidStorageValue)
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if err := p.store.Put(key, value); err != nil {
		return fmt.Errorf("open_im_sdk: platform secure store: put %q: %w", key, err)
	}
	return nil
}

func (p *platformStorageAdapter) Delete(_ context.Context, key string) error {
	if err := checkPlatformStorageKey(key); err != nil {
		return err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	exists, err := p.store.Exists(key)
	if err != nil {
		return fmt.Errorf("open_im_sdk: platform secure store: exists %q: %w", key, err)
	}
	if !exists {
		return identity.ErrNotFound
	}
	if err := p.store.Delete(key); err != nil {
		return fmt.Errorf("open_im_sdk: platform secure store: delete %q: %w", key, err)
	}
	return nil
}

func (p *platformStorageAdapter) Exists(_ context.Context, key string) (bool, error) {
	if err := checkPlatformStorageKey(key); err != nil {
		return false, err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	exists, err := p.store.Exists(key)
	if err != nil {
		return false, fmt.Errorf("open_im_sdk: platform secure store: exists %q: %w", key, err)
	}
	return exists, nil
}

// checkPlatformStorageKey refuses a key no store can be asked about.
func checkPlatformStorageKey(key string) error {
	if key == "" {
		return fmt.Errorf("open_im_sdk: platform secure store: %w", identity.ErrInvalidStorageKey)
	}
	return nil
}
