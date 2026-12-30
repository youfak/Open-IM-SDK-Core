package identity

import "context"

// SecureStorage is the platform protected store for device key material.
//
// An implementation must satisfy all of the following; a store that cannot is
// not a SecureStorage and must not be passed to NewManager.
//
//  1. Values are protected by the operating system: Android Keystore, the iOS
//     and macOS Keychain, Windows DPAPI or the system credential store, the
//     Linux Secret Service, WebCrypto with IndexedDB on the Web, HUKS on
//     HarmonyOS. A hardware module that cannot hold an Ed25519 private key may
//     wrap the key material with a system protected key instead.
//  2. Put replaces a value atomically. A crash may lose the new value or keep
//     the old one, but it must never leave a partially written value.
//  3. Values survive an application restart and an application upgrade.
//  4. Concurrent calls from several goroutines are safe.
//  5. On the Web the same value must be visible to every tab of one origin, so
//     that two tabs cannot create two identities for one account.
//  6. It never logs a value, and it never writes one to an unprotected file,
//     an ordinary database, a configuration file or an environment variable.
//
// A missing key is reported as ErrNotFound, never as an empty value.
type SecureStorage interface {
	// Name identifies the implementation for diagnostics.
	Name() string
	// Get returns the stored value, or ErrNotFound.
	Get(ctx context.Context, key string) ([]byte, error)
	// Put atomically replaces the value of key.
	Put(ctx context.Context, key string, value []byte) error
	// Delete removes key, or returns ErrNotFound.
	Delete(ctx context.Context, key string) error
	// Exists reports whether key is present, without returning its value.
	Exists(ctx context.Context, key string) (bool, error)
}
