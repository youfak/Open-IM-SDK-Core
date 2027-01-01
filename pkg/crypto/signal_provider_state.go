package crypto

import (
	"context"
	"errors"
	"fmt"
)

// openSignalDevice returns the Signal device of one account.
//
// When a store is configured the device is taken from it, so the identity a
// device already published and every session it holds survive a restart. A
// fresh device is created only when the store reports that it holds nothing,
// and it is written at once: a device that could not be persisted must not be
// handed out, because a crash right after it published its identity would
// silently change that identity.
//
// A blob that exists but cannot be loaded is never replaced by a fresh
// device: that would change the identity a peer has already bound.
func openSignalDevice(
	ctx context.Context,
	account string,
	deviceID uint32,
	store SignalStateStore,
	create func() (SignalDevice, error),
	restore func(state []byte) (SignalDevice, error),
) (SignalDevice, error) {
	if store == nil {
		return create()
	}

	state, err := store.LoadSignalState(ctx, account, deviceID)
	switch {
	case err == nil:
		device, restoreErr := restore(state)
		Wipe(state)
		if restoreErr != nil {
			return nil, fmt.Errorf("signal provider: the persisted state was refused: %w", restoreErr)
		}
		if device == nil {
			return nil, fmt.Errorf("signal provider: %w: the persisted state produced no device", ErrSignalState)
		}
		return device, nil

	case errors.Is(err, ErrSignalStateNotFound):
		device, createErr := create()
		if createErr != nil {
			return nil, createErr
		}
		stateful, ok := device.(SignalStateDevice)
		if !ok {
			_ = device.Close()
			return nil, fmt.Errorf("signal provider: %w: this crypto core device cannot export its state",
				ErrSignalStateNotPersisted)
		}
		blob, exportErr := stateful.ExportState()
		if exportErr != nil {
			_ = device.Close()
			return nil, fmt.Errorf("signal provider: %w: %v", ErrSignalStateNotPersisted, exportErr)
		}
		saveErr := store.SaveSignalState(ctx, account, deviceID, blob)
		Wipe(blob)
		if saveErr != nil {
			_ = device.Close()
			return nil, fmt.Errorf("signal provider: %w: %v", ErrSignalStateNotPersisted, saveErr)
		}
		return device, nil

	default:
		return nil, fmt.Errorf("signal provider: reading the persisted state: %w", err)
	}
}

// persist writes the protocol state of this device to the protected storage.
//
// A failure stops the device: see ErrSignalStateNotPersisted.
func (p *signalProviderV2) persist(ctx context.Context, op string) error {
	if p.stateStore == nil {
		return nil
	}
	stateful, ok := p.device.(SignalStateDevice)
	if !ok {
		p.stateErr = ErrSignalStateNotPersisted
		return fmt.Errorf("signal provider: %s: %w: this crypto core device cannot export its state",
			op, ErrSignalStateNotPersisted)
	}
	blob, err := stateful.ExportState()
	if err != nil {
		p.stateErr = err
		return fmt.Errorf("signal provider: %s: %w: %v", op, ErrSignalStateNotPersisted, err)
	}
	saveErr := p.stateStore.SaveSignalState(ctx, p.local.Account(), SignalLibDeviceID, blob)
	Wipe(blob)
	if saveErr != nil {
		p.stateErr = saveErr
		return fmt.Errorf("signal provider: %s: %w: %v", op, ErrSignalStateNotPersisted, saveErr)
	}
	return nil
}

// refuseWhenStateUnpersisted reports that this device is stopped because its
// protocol state could not be written. A stopped device performs no mutation
// at all; read-only queries still work so a caller can report what it holds.
func (p *signalProviderV2) refuseWhenStateUnpersisted(op string) error {
	if p.stateErr == nil {
		return nil
	}
	return fmt.Errorf("signal provider: %s: %w: this device is stopped until it is recreated from the last persisted state",
		op, ErrSignalStateNotPersisted)
}
