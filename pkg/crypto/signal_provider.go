package crypto

import (
	"bytes"
	"context"
	cryptorand "crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"sync"
)

// signalProviderV2 is the Signal implementation of [ProviderV2].
//
// It owns no cryptography: every key agreement, ratchet step and encryption is
// performed by the crypto core behind [SignalDevice]. This type only decides
// in which order the approved operations are called.
//
// # Multi-device policy (DEC-97)
//
// A send is prepared for every target device before anything is encrypted:
//
//	phase 0  every target either already has a session or carries a bundle
//	         whose identity matches the verified identity of that device;
//	phase 1  the missing sessions are established;
//	phase 2  only then is one ciphertext produced per target device.
//
// A device that cannot be prepared fails the whole request with
// [ErrNoSessionMaterial] before any key material is consumed and before any
// ciphertext exists. An offline device is never silently dropped, a device
// whose bundle was already consumed is never re-initiated, and a partially
// sealed request never returns ciphertext.
type signalProviderV2 struct {
	mu sync.Mutex

	local  SignalAddress
	device SignalDevice

	// bundleIdentity decodes the identity a bundle carries. It is a pure
	// function of the blob and consumes nothing.
	bundleIdentity func(bundle []byte) (identityPublicKey []byte, deviceID uint32, err error)
	// newKeyID produces the non-secret identifier a fresh bundle is published
	// under.
	newKeyID func() (string, error)

	// preKeyCounter is the last pre-key identifier this device issued.
	preKeyCounter uint32
	// counterStore keeps the pre-key identifiers this device already issued
	// across restarts. It is nil only when the provider holds no state store
	// at all.
	counterStore SignalPreKeyCounterStore
	// preKeyCounterLoaded records that the counter was read from the store.
	preKeyCounterLoaded bool

	// stateStore is the protected storage of the protocol state. When it is
	// nil nothing is persisted, which is the behaviour of a provider that was
	// built without one.
	stateStore SignalStateStore
	// stateErr records a state that could not be written. While it is set the
	// device performs no mutation: its in-memory ratchet is ahead of what a
	// restart would restore.
	stateErr error
}

// NewSignalProviderV2 returns the Signal provider of one local device.
//
// The local device is created inside the crypto core with the composite
// account name of the local address and the fixed numeric device id
// [SignalLibDeviceID]. A build without a native Signal backend refuses the
// call with ErrUnimplemented; it never returns a provider that could appear
// to work.
func NewSignalProviderV2(local SignalAddress) (ProviderV2, error) {
	if err := local.Validate(); err != nil {
		return nil, err
	}
	device, err := NewSignalDevice(local.Account(), SignalLibDeviceID)
	if err != nil {
		return nil, err
	}
	return newSignalProviderV2(local, device, SignalBundleIdentity, randomKeyIDSuffix)
}

// newSignalProviderV2 builds a provider over an existing device. The device and
// the two function values exist so tests can assert the ordering rules without
// a native crypto core.
func newSignalProviderV2(
	local SignalAddress,
	device SignalDevice,
	bundleIdentity func([]byte) ([]byte, uint32, error),
	newKeyID func() (string, error),
) (ProviderV2, error) {
	return buildSignalProviderV2(local, device, bundleIdentity, newKeyID, nil)
}

// newSignalProviderV2WithStore builds a provider that writes its protocol
// state to store after every mutation.
func newSignalProviderV2WithStore(
	local SignalAddress,
	device SignalDevice,
	store SignalStateStore,
) (ProviderV2, error) {
	return buildSignalProviderV2(local, device, nil, nil, store)
}

func buildSignalProviderV2(
	local SignalAddress,
	device SignalDevice,
	bundleIdentity func([]byte) ([]byte, uint32, error),
	newKeyID func() (string, error),
	store SignalStateStore,
) (ProviderV2, error) {
	if err := local.Validate(); err != nil {
		return nil, err
	}
	if device == nil {
		return nil, fmt.Errorf("signal provider: %w: no crypto core device", ErrNotReady)
	}
	if bundleIdentity == nil {
		bundleIdentity = SignalBundleIdentity
	}
	if newKeyID == nil {
		newKeyID = randomKeyIDSuffix
	}
	var counterStore SignalPreKeyCounterStore
	if store != nil {
		if counters, ok := store.(SignalPreKeyCounterStore); ok {
			counterStore = counters
		}
	}
	return &signalProviderV2{
		local:          local,
		device:         device,
		bundleIdentity: bundleIdentity,
		newKeyID:       newKeyID,
		stateStore:     store,
		counterStore:   counterStore,
	}, nil
}

// NewSignalProviderV2WithState returns the Signal provider of one local
// device whose protocol state lives in store.
//
// The device is taken from the store when it holds one, so the identity this
// device already published and every session it holds survive a restart. A
// fresh device is created only when the store holds nothing, and it is written
// before it is handed out.
func NewSignalProviderV2WithState(
	ctx context.Context,
	local SignalAddress,
	store SignalStateStore,
) (ProviderV2, error) {
	if err := local.Validate(); err != nil {
		return nil, err
	}
	// A provider asked to persist must not silently degrade to a device whose
	// sessions are lost on the next restart.
	if store == nil {
		return nil, fmt.Errorf("signal provider: %w: no protected storage for the protocol state",
			ErrSignalStateNotPersisted)
	}

	device, err := openSignalDevice(
		ctx,
		local.Account(),
		SignalLibDeviceID,
		store,
		func() (SignalDevice, error) { return NewSignalDevice(local.Account(), SignalLibDeviceID) },
		func(state []byte) (SignalDevice, error) {
			return NewSignalDeviceFromState(local.Account(), SignalLibDeviceID, state)
		},
	)
	if err != nil {
		return nil, err
	}
	return newSignalProviderV2WithStore(local, device, store)
}

// randomKeyIDSuffix returns a non-secret random identifier suffix.
//
// It is an idempotency identifier for a published bundle, never a key and
// never a secret: it comes from the operating system CSPRNG so two
// installations of one account cannot collide, and it carries no meaning.
func randomKeyIDSuffix() (string, error) {
	buf := make([]byte, 8)
	if _, err := cryptorand.Read(buf); err != nil {
		return "", fmt.Errorf("signal provider: %w: no random source for a key package identifier", ErrNotReady)
	}
	return hex.EncodeToString(buf), nil
}

// Kind implements [ProviderV2].
func (p *signalProviderV2) Kind() Kind { return KindSignal }

// Ready implements [ProviderV2].
func (p *signalProviderV2) Ready() error {
	if p.device == nil {
		return fmt.Errorf("signal provider: %w: no crypto core device", ErrNotReady)
	}
	return nil
}

// IdentityPublicKey implements [ProviderV2].
func (p *signalProviderV2) IdentityPublicKey() ([]byte, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.device.IdentityPublicKey()
}

// PreKeyBundle implements [ProviderV2].
func (p *signalProviderV2) PreKeyBundle(nowMs int64) ([]byte, string, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if nowMs < 0 {
		return nil, "", fmt.Errorf("signal provider: %w: the timestamp must not be negative", ErrSignalProtocol)
	}
	if err := p.refuseWhenStateUnpersisted("pre key bundle"); err != nil {
		return nil, "", err
	}
	id, err := p.reservePreKeyID(context.Background())
	if err != nil {
		return nil, "", err
	}
	bundle, err := p.device.PreKeyBundleGenerate(nowMs, id, id, id)
	if err != nil {
		return nil, "", err
	}
	// The private records behind this bundle now exist only here until they
	// are written; a peer may already be using the bundle.
	if err := p.persist(context.Background(), "pre key bundle"); err != nil {
		return nil, "", err
	}
	suffix, err := p.newKeyID()
	if err != nil {
		return nil, "", err
	}
	return bundle, fmt.Sprintf("signal-prekey-%d-%s", id, suffix), nil
}

// maxPreKeyID is the largest pre-key identifier this provider issues.
const maxPreKeyID uint32 = 0x7fffffff

// randomPreKeyBase draws the identifier a device starts from when its store
// holds no counter.
//
// An installation that issued identifiers before the counter existed cannot
// be asked which ones it issued, so it starts from a random position instead
// of from the beginning: an identifier a peer already holds must not be
// handed out again.
func randomPreKeyBase() (uint32, error) {
	buf := make([]byte, 3)
	if _, err := cryptorand.Read(buf); err != nil {
		return 0, fmt.Errorf("signal provider: %w: no random source for a pre-key identifier", ErrNotReady)
	}
	return (uint32(buf[0])<<16 | uint32(buf[1])<<8 | uint32(buf[2])) + 1, nil
}

// reservePreKeyID returns an identifier no bundle of this device used yet.
//
// The identifier is written to the protected storage before its bundle
// exists, so a crash between the two leaves a gap and never an identifier
// that is issued twice: a second record under an identifier a peer already
// fetched replaces the private half of that bundle, and the message the peer
// sealed with it can no longer be opened.
func (p *signalProviderV2) reservePreKeyID(ctx context.Context) (uint32, error) {
	if p.counterStore == nil {
		if p.stateStore != nil {
			// A device that persists its protocol state but not the
			// identifiers it issued cannot know what a restart would repeat.
			return 0, fmt.Errorf("signal provider: pre key bundle: %w: the state store keeps no pre-key identifier counter",
				ErrSignalStateNotPersisted)
		}
		if p.preKeyCounter >= maxPreKeyID {
			return 0, fmt.Errorf("signal provider: pre key bundle: %w: the pre-key identifiers are exhausted", ErrSignalProtocol)
		}
		p.preKeyCounter++
		return p.preKeyCounter, nil
	}

	if !p.preKeyCounterLoaded {
		last, err := p.counterStore.LoadPreKeyCounter(ctx, p.local.Account(), SignalLibDeviceID)
		switch {
		case err == nil:
			p.preKeyCounter = last
		case errors.Is(err, ErrSignalStateNotFound):
			base, baseErr := randomPreKeyBase()
			if baseErr != nil {
				return 0, baseErr
			}
			p.preKeyCounter = base
		default:
			return 0, fmt.Errorf("signal provider: reading the pre-key identifier counter: %w", err)
		}
		p.preKeyCounterLoaded = true
	}
	if p.preKeyCounter >= maxPreKeyID {
		return 0, fmt.Errorf("signal provider: pre key bundle: %w: the pre-key identifiers are exhausted", ErrSignalProtocol)
	}
	id := p.preKeyCounter + 1
	if err := p.counterStore.SavePreKeyCounter(ctx, p.local.Account(), SignalLibDeviceID, id); err != nil {
		return 0, fmt.Errorf("signal provider: reserving a pre-key identifier: %w", err)
	}
	p.preKeyCounter = id
	return id, nil
}

// HasSession implements [ProviderV2].
func (p *signalProviderV2) HasSession(remote SignalAddress) (bool, error) {
	if err := remote.Validate(); err != nil {
		return false, err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.device.HasSession(remote.Account(), SignalLibDeviceID)
}

// SealV2 implements [ProviderV2].
func (p *signalProviderV2) SealV2(ctx context.Context, req *SealV2Request) (result *SealV2Result, err error) {
	if err := validateSealV2(req); err != nil {
		return nil, err
	}
	if req.Local.Address() != p.local {
		return nil, errf("seal: %w", ErrLocalDeviceMismatch)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	p.mu.Lock()
	defer p.mu.Unlock()
	if err := p.refuseWhenStateUnpersisted("seal"); err != nil {
		return nil, err
	}

	// Once the first session is established or the first ciphertext is
	// produced, this device holds state a restart must not lose. A failure
	// after that point does not mean the state was rolled back, so the state
	// is written on every exit path from here on.
	mutated := false
	defer func() {
		if !mutated {
			return
		}
		if persistErr := p.persist(ctx, "seal"); persistErr != nil {
			result = nil
			err = persistErr
		}
	}()

	// Phase 0: every target must be preparable, and every bundle must match
	// the identity the caller verified. Nothing here mutates any state.
	initiate := make([]bool, len(req.Targets))
	for i, target := range req.Targets {
		exists, err := p.device.HasSession(target.Address.Account(), SignalLibDeviceID)
		if err != nil {
			return nil, err
		}
		if exists {
			continue
		}
		if len(target.Bundle) == 0 {
			return nil, errf("seal: %w: device %q", ErrNoSessionMaterial, target.Address.DeviceID)
		}
		identity, deviceID, err := p.bundleIdentity(target.Bundle)
		if err != nil {
			return nil, err
		}
		if deviceID != SignalLibDeviceID {
			return nil, errf("seal: %w: the bundle names libsignal device %d", ErrBundleIdentityMismatch, deviceID)
		}
		if !bytes.Equal(identity, target.IdentityPublicKey) {
			return nil, errf("seal: %w", ErrBundleIdentityMismatch)
		}
		initiate[i] = true
	}

	// Phase 1: establish the missing sessions. A bundle is used exactly once.
	mutated = true
	for i, target := range req.Targets {
		if !initiate[i] {
			continue
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if err := p.device.InitiateSession(target.Address.Account(), SignalLibDeviceID, target.Bundle, req.NowMs); err != nil {
			return nil, err
		}
	}

	// Phase 2: one ciphertext per target. A failure returns no ciphertext at
	// all, so a partially sealed message can never be sent.
	devices := make([]SealedDevice, 0, len(req.Targets))
	for i, target := range req.Targets {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		ciphertext, kind, err := p.device.Seal(target.Address.Account(), SignalLibDeviceID, req.Plaintext, req.NowMs)
		if err != nil {
			return nil, err
		}
		keyID := ""
		if initiate[i] {
			keyID = target.KeyID
		}
		devices = append(devices, SealedDevice{
			TargetDeviceID: target.Address.DeviceID,
			Ciphertext:     ciphertext,
			Kind:           kind,
			KeyID:          keyID,
		})
	}
	return &SealV2Result{Devices: devices}, nil
}

// OpenV2 implements [ProviderV2].
func (p *signalProviderV2) OpenV2(ctx context.Context, req *OpenV2Request) (result *OpenV2Result, err error) {
	if err := validateOpenV2(req); err != nil {
		return nil, err
	}
	if req.Local.Address() != p.local {
		return nil, errf("open: %w", ErrLocalDeviceMismatch)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	p.mu.Lock()
	defer p.mu.Unlock()
	if err := p.refuseWhenStateUnpersisted("open"); err != nil {
		return nil, err
	}

	// Decryption commits ratchet, session and pre-key state, so the new state
	// is written on every exit path, including a failure.
	defer func() {
		if persistErr := p.persist(ctx, "open"); persistErr != nil {
			result = nil
			err = persistErr
		}
	}()

	plaintext, err := p.device.Open(req.Sender.Account(), SignalLibDeviceID, req.MessageKind, req.Ciphertext)
	if err != nil {
		return nil, err
	}
	return &OpenV2Result{Plaintext: plaintext}, nil
}

// Close implements [ProviderV2].
func (p *signalProviderV2) Close() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.device.Close()
}
