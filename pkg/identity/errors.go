package identity

import "errors"

// Errors of this package. None of them ever carries key material, a seed or a
// signature.
var (
	// ErrSecureStorageUnavailable means no protected storage was supplied.
	// The caller must stop; there is no unprotected fallback.
	ErrSecureStorageUnavailable = errors.New("identity: no secure storage is configured")
	// ErrNotFound means the requested key does not exist in storage.
	ErrNotFound = errors.New("identity: key not found")
	// ErrStorageCorrupted means a stored record exists but cannot be trusted:
	// it does not parse, it belongs to another account, or its fields are
	// inconsistent with the key material next to it.
	ErrStorageCorrupted = errors.New("identity: stored record is corrupted")
	// ErrStorageFailure means the storage itself failed.
	ErrStorageFailure = errors.New("identity: secure storage operation failed")
	// ErrInvalidStorageKey means a secure storage key is empty or longer than
	// the adapter accepts.
	ErrInvalidStorageKey = errors.New("identity: storage key is invalid")
	// ErrInvalidStorageValue means a secure storage value is empty or larger
	// than the adapter accepts.
	ErrInvalidStorageValue = errors.New("identity: storage value is invalid")
	// ErrInvalidStorageDir means the storage directory is empty or is not a
	// directory.
	ErrInvalidStorageDir = errors.New("identity: storage directory is invalid")
	// ErrInvalidAccount means the account id is empty.
	ErrInvalidAccount = errors.New("identity: account id must not be empty")
	// ErrInvalidDeviceID means a device id is not a canonical UUIDv4.
	ErrInvalidDeviceID = errors.New("identity: device id is not a canonical uuid v4")
	// ErrInvalidRecord means a caller supplied a record this package refuses.
	ErrInvalidRecord = errors.New("identity: record is not valid")
	// ErrKeyLost means an identity existed for this account and its key is
	// gone. A new identity is never created implicitly; Reset does that
	// explicitly.
	ErrKeyLost = errors.New("identity: the signing key of this identity is missing")
	// ErrRevoked means the local identity of this account was revoked. It
	// stays revoked until an explicit Reset.
	ErrRevoked = errors.New("identity: this device identity is revoked")
	// ErrIdentityClosed means the identity was closed and cannot sign.
	ErrIdentityClosed = errors.New("identity: this device identity is closed")
	// ErrClosed means the manager was closed.
	ErrClosed = errors.New("identity: manager is closed")
	// ErrIllegalTransition means a trust record change the state machine
	// forbids.
	ErrIllegalTransition = errors.New("identity: illegal trust state transition")
	// ErrDirectoryRollback means a trust update carries an older directory
	// version than the one already recorded.
	ErrDirectoryRollback = errors.New("identity: directory version moved backwards")
	// ErrRotationPending means a prepared rotation exists and has not been
	// resolved. The outgoing key is not handed out until it is.
	ErrRotationPending = errors.New("identity: a key rotation is pending and must be resolved")
	// ErrNoPendingRotation means no prepared rotation exists.
	ErrNoPendingRotation = errors.New("identity: no key rotation is pending")
	// ErrRotationMismatch means the rotation a caller supplied is not the
	// pending record of this account.
	ErrRotationMismatch = errors.New("identity: the prepared rotation does not match the pending record")
	// ErrRotationStateMismatch means the key state the server reports matches
	// neither the current key nor the prepared one, so the pending rotation
	// cannot be resolved without guessing.
	ErrRotationStateMismatch = errors.New("identity: the reported key state matches neither the current nor the prepared key")
	// ErrRandomnessUnavailable means the operating system CSPRNG failed.
	ErrRandomnessUnavailable = errors.New("identity: no secure randomness available")
	// ErrStorageRollback means a stored value is older than the generation
	// this installation already recorded for it. The value is refused: an
	// older state of a ratchet or of an identity must never be loaded again.
	ErrStorageRollback = errors.New("identity: stored record is older than the recorded generation")
)
