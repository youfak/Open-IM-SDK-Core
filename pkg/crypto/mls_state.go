package crypto

import (
	"context"
	"errors"
	"fmt"
	"sync"
)

// Errors of the MLS state layer. None of them ever carries key material,
// plaintext or ciphertext.
var (
	// ErrMLSStateNotFound means the protected storage holds no state for this
	// device. It is the only condition under which a fresh device may be
	// created.
	ErrMLSStateNotFound = errors.New("mls: no persisted state for this device")

	// ErrMLSStateNotPersisted means the protocol state could not be written to
	// protected storage. The device stops: its in-memory group state is ahead
	// of what a restart would restore, and continuing risks reusing a key or
	// forking a group. Recovery is deliberately not automatic: the caller must
	// reopen the device, and reopening restores the last persisted snapshot.
	ErrMLSStateNotPersisted = errors.New("mls: the protocol state could not be persisted")
)

// MLSStateStore is the protected storage of the MLS protocol state of one
// device.
//
// An implementation must satisfy the same rules as a platform secure store:
// values are protected by the operating system, a write is atomic, values
// survive a restart, concurrent calls are safe, and nothing is ever logged or
// written to an unprotected place. A missing value is reported as
// ErrMLSStateNotFound and never as an empty value.
//
// SaveMLSState must not keep a reference to the state slice: the wrapper
// zeroes it as soon as the call returns.
type MLSStateStore interface {
	// LoadMLSState returns the stored snapshot of one device.
	LoadMLSState(ctx context.Context, identity []byte) ([]byte, error)
	// SaveMLSState atomically replaces the stored snapshot of one device.
	SaveMLSState(ctx context.Context, identity []byte, state []byte) error
	// DeleteMLSState removes the stored snapshot of one device.
	DeleteMLSState(ctx context.Context, identity []byte) error
}

// MLSStateDevice is an MLS device whose protocol state is written to protected
// storage before any result is returned to the caller.
//
// The context of a mutating call governs the storage write of that call. A
// mutating call that cannot persist its result returns
// ErrMLSStateNotPersisted and no output at all: a KeyPackage that is not
// persisted must never be published, a Commit that is not persisted must never
// be delivered and a message whose processing is not persisted must never be
// handed to the application. The device stays stopped afterwards, even when
// storage recovers, until it is reopened.
type MLSStateDevice interface {
	// SignaturePublicKey returns the MLS signature public key of the device.
	SignaturePublicKey() ([]byte, error)
	// KeyPackageGenerate generates a fresh KeyPackage, persists the device and
	// only then returns the KeyPackage.
	KeyPackageGenerate(ctx context.Context) ([]byte, error)
	// GroupCreate creates a group and persists the device.
	GroupCreate(ctx context.Context, groupID []byte) error
	// GroupJoin joins a group from a Welcome, persists the device and only
	// then returns the group id.
	GroupJoin(ctx context.Context, welcome []byte) ([]byte, error)
	// AddMember adds a member, persists the device and only then returns the
	// Commit and the Welcome.
	AddMember(ctx context.Context, groupID, keyPackage []byte) (commit []byte, welcome []byte, err error)
	// RemoveMember removes a member, persists the device and only then
	// returns the Commit.
	RemoveMember(ctx context.Context, groupID, identity []byte) ([]byte, error)
	// Seal encrypts an application message, persists the device and only then
	// returns the ciphertext.
	Seal(ctx context.Context, groupID, plaintext []byte) ([]byte, error)
	// Receive processes an incoming message, persists the device and only
	// then returns the result.
	Receive(ctx context.Context, groupID, message []byte) (MLSReceived, error)
	// Epoch returns the current epoch of the local group state.
	Epoch(groupID []byte) (uint64, error)
	// MemberCount returns the number of members currently in the group.
	MemberCount(groupID []byte) (int, error)
	// MemberIdentities returns the credential identities of the members
	// currently in the group, sorted. It is a pure read and exposes no key
	// material.
	MemberIdentities(groupID []byte) ([][]byte, error)
	// GroupIDs returns the ids of the groups this device currently holds state
	// for, sorted. A device that holds no group returns an empty list. It is a
	// pure read and exposes no key material.
	GroupIDs() ([][]byte, error)
	// ExportState returns the opaque device snapshot.
	ExportState() ([]byte, error)
	// Close releases the device. It is idempotent.
	Close() error
}

// mlsStateDevice wraps a native MLS device and persists it.
//
// One mutex covers a mutating call and the storage write that follows it, so
// two concurrent callers can never persist snapshots out of order.
type mlsStateDevice struct {
	mu       sync.Mutex
	device   MLSDevice
	store    MLSStateStore
	identity []byte
	stopped  bool
	closed   bool
}

// OpenMLSDevice returns the MLS device of one identity.
//
// When a store is configured the device is taken from it, so the identity a
// device already published, its groups and the private init keys of the
// KeyPackages it already handed out survive a restart. A fresh device is
// created only when the store reports that it holds nothing, and it is written
// at once: a device that could not be persisted must not be handed out.
//
// A snapshot that exists but cannot be loaded is never replaced by a fresh
// device: that would change the identity a peer has already bound and would
// orphan every KeyPackage already published.
//
// A nil context is treated as context.Background.
func OpenMLSDevice(ctx context.Context, identity []byte, store MLSStateStore) (MLSStateDevice, error) {
	if len(identity) == 0 {
		return nil, fmt.Errorf("mls device: %w: empty identity", ErrMLSProtocol)
	}
	if store == nil {
		return nil, fmt.Errorf("mls device: %w: no state store", ErrMLSStateNotPersisted)
	}
	if ctx == nil {
		ctx = context.Background()
	}

	state, err := store.LoadMLSState(ctx, identity)
	switch {
	case err == nil:
		device, restoreErr := NewMLSDeviceFromState(state)
		Wipe(state)
		if restoreErr != nil {
			return nil, fmt.Errorf("mls device: the persisted state was refused: %w", restoreErr)
		}
		return &mlsStateDevice{
			device:   device,
			store:    store,
			identity: append([]byte(nil), identity...),
		}, nil

	case errors.Is(err, ErrMLSStateNotFound):
		device, createErr := NewMLSDevice(identity)
		if createErr != nil {
			return nil, createErr
		}
		device2 := &mlsStateDevice{
			device:   device,
			store:    store,
			identity: append([]byte(nil), identity...),
		}
		if persistErr := device2.persist(ctx); persistErr != nil {
			_ = device.Close()
			return nil, fmt.Errorf("mls device: %w: %v", ErrMLSStateNotPersisted, persistErr)
		}
		return device2, nil

	default:
		return nil, fmt.Errorf("mls device: reading the persisted state: %w", err)
	}
}

// unusable reports why the device must not be used. The caller holds the lock.
func (d *mlsStateDevice) unusable() error {
	switch {
	case d.closed:
		return fmt.Errorf("mls device: %w", ErrMLSDeviceHandle)
	case d.stopped:
		return fmt.Errorf("mls device: %w: the device stopped after a failed write", ErrMLSStateNotPersisted)
	default:
		return nil
	}
}

// persist writes the current snapshot to protected storage. The caller holds
// the lock.
func (d *mlsStateDevice) persist(ctx context.Context) error {
	state, err := d.device.ExportState()
	if err != nil {
		return err
	}
	defer Wipe(state)
	return d.store.SaveMLSState(ctx, d.identity, state)
}

// mutate runs one state-changing operation and persists the device before the
// caller may return anything.
//
// An operation the crypto core rejects leaves the device usable: no result was
// produced that could escape. A storage write that fails stops the device,
// because the in-memory state is then ahead of what a restart would restore.
func (d *mlsStateDevice) mutate(ctx context.Context, op func() error) error {
	d.mu.Lock()
	defer d.mu.Unlock()

	if err := d.unusable(); err != nil {
		return err
	}
	if err := op(); err != nil {
		return err
	}
	if err := d.persist(ctx); err != nil {
		d.stopped = true
		return fmt.Errorf("mls device: %w: %v", ErrMLSStateNotPersisted, err)
	}
	return nil
}

// read runs one operation that does not change the state.
func (d *mlsStateDevice) read(op func() error) error {
	d.mu.Lock()
	defer d.mu.Unlock()

	if err := d.unusable(); err != nil {
		return err
	}
	return op()
}

// SignaturePublicKey implements MLSStateDevice.
func (d *mlsStateDevice) SignaturePublicKey() ([]byte, error) {
	var key []byte
	err := d.read(func() error {
		var innerErr error
		key, innerErr = d.device.SignaturePublicKey()
		return innerErr
	})
	if err != nil {
		return nil, err
	}
	return key, nil
}

// KeyPackageGenerate implements MLSStateDevice.
func (d *mlsStateDevice) KeyPackageGenerate(ctx context.Context) ([]byte, error) {
	var keyPackage []byte
	err := d.mutate(ctx, func() error {
		var innerErr error
		keyPackage, innerErr = d.device.KeyPackageGenerate()
		return innerErr
	})
	if err != nil {
		return nil, err
	}
	return keyPackage, nil
}

// GroupCreate implements MLSStateDevice.
func (d *mlsStateDevice) GroupCreate(ctx context.Context, groupID []byte) error {
	return d.mutate(ctx, func() error { return d.device.GroupCreate(groupID) })
}

// GroupJoin implements MLSStateDevice.
func (d *mlsStateDevice) GroupJoin(ctx context.Context, welcome []byte) ([]byte, error) {
	var groupID []byte
	err := d.mutate(ctx, func() error {
		var innerErr error
		groupID, innerErr = d.device.GroupJoin(welcome)
		return innerErr
	})
	if err != nil {
		return nil, err
	}
	return groupID, nil
}

// AddMember implements MLSStateDevice.
func (d *mlsStateDevice) AddMember(ctx context.Context, groupID, keyPackage []byte) ([]byte, []byte, error) {
	var commit, welcome []byte
	err := d.mutate(ctx, func() error {
		var innerErr error
		commit, welcome, innerErr = d.device.AddMember(groupID, keyPackage)
		return innerErr
	})
	if err != nil {
		return nil, nil, err
	}
	return commit, welcome, nil
}

// RemoveMember implements MLSStateDevice.
func (d *mlsStateDevice) RemoveMember(ctx context.Context, groupID, identity []byte) ([]byte, error) {
	var commit []byte
	err := d.mutate(ctx, func() error {
		var innerErr error
		commit, innerErr = d.device.RemoveMember(groupID, identity)
		return innerErr
	})
	if err != nil {
		return nil, err
	}
	return commit, nil
}

// Seal implements MLSStateDevice.
func (d *mlsStateDevice) Seal(ctx context.Context, groupID, plaintext []byte) ([]byte, error) {
	var ciphertext []byte
	err := d.mutate(ctx, func() error {
		var innerErr error
		ciphertext, innerErr = d.device.Seal(groupID, plaintext)
		return innerErr
	})
	if err != nil {
		return nil, err
	}
	return ciphertext, nil
}

// Receive implements MLSStateDevice.
//
// A result that could not be persisted yields no plaintext: the buffer the
// crypto core produced is zeroed before the error is returned.
func (d *mlsStateDevice) Receive(ctx context.Context, groupID, message []byte) (MLSReceived, error) {
	var received MLSReceived
	err := d.mutate(ctx, func() error {
		var innerErr error
		received, innerErr = d.device.Receive(groupID, message)
		return innerErr
	})
	if err != nil {
		Wipe(received.Plaintext)
		return MLSReceived{}, err
	}
	return received, nil
}

// Epoch implements MLSStateDevice.
func (d *mlsStateDevice) Epoch(groupID []byte) (uint64, error) {
	var epoch uint64
	err := d.read(func() error {
		var innerErr error
		epoch, innerErr = d.device.Epoch(groupID)
		return innerErr
	})
	if err != nil {
		return 0, err
	}
	return epoch, nil
}

// MemberCount implements MLSStateDevice.
func (d *mlsStateDevice) MemberCount(groupID []byte) (int, error) {
	var count int
	err := d.read(func() error {
		var innerErr error
		count, innerErr = d.device.MemberCount(groupID)
		return innerErr
	})
	if err != nil {
		return 0, err
	}
	return count, nil
}

// MemberIdentities implements MLSStateDevice.
//
// It is a pure read: nothing is persisted, and a failure leaves the device
// usable.
func (d *mlsStateDevice) MemberIdentities(groupID []byte) ([][]byte, error) {
	var identities [][]byte
	err := d.read(func() error {
		var innerErr error
		identities, innerErr = d.device.MemberIdentities(groupID)
		return innerErr
	})
	if err != nil {
		return nil, err
	}
	return identities, nil
}

// GroupIDs implements MLSStateDevice.
//
// It is a pure read: nothing is persisted, and a failure leaves the device
// usable.
func (d *mlsStateDevice) GroupIDs() ([][]byte, error) {
	var ids [][]byte
	err := d.read(func() error {
		var innerErr error
		ids, innerErr = d.device.GroupIDs()
		return innerErr
	})
	if err != nil {
		return nil, err
	}
	return ids, nil
}

// ExportState implements MLSStateDevice.
//
// It returns the snapshot of the state that is already in protected storage,
// so a stopped device refuses it rather than hand out state no restart would
// restore.
func (d *mlsStateDevice) ExportState() ([]byte, error) {
	var state []byte
	err := d.read(func() error {
		var innerErr error
		state, innerErr = d.device.ExportState()
		return innerErr
	})
	if err != nil {
		return nil, err
	}
	return state, nil
}

// Close implements MLSStateDevice.
func (d *mlsStateDevice) Close() error {
	d.mu.Lock()
	defer d.mu.Unlock()

	if d.closed {
		return nil
	}
	d.closed = true
	err := d.device.Close()
	d.identity = nil
	return err
}
