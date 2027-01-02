// Copyright © 2023 OpenIM SDK. All rights reserved.
// Licensed under the GNU Affero General Public License, version 3.

package open_im_sdk

import (
	"context"
	"errors"
	"fmt"
	"time"

	conv "github.com/openimsdk/openim-sdk-core/v3/internal/conversation_msg"
	"github.com/openimsdk/openim-sdk-core/v3/pkg/ccontext"
	"github.com/openimsdk/openim-sdk-core/v3/pkg/crypto"
	"github.com/openimsdk/openim-sdk-core/v3/pkg/deviceapi"
	"github.com/openimsdk/openim-sdk-core/v3/pkg/e2eesignal"
	"github.com/openimsdk/openim-sdk-core/v3/pkg/sdkerrs"
	pbdevice "github.com/openimsdk/protocol/device"
	"github.com/openimsdk/tools/log"
)

// Signal end-to-end encryption of the message path.
//
// The engine is built from the device identity this installation already holds
// and from the crypto core of this build. It is installed into the message path
// of package conversation_msg, which owns every rule about what may be sent and
// what may be delivered.
//
// # Rules
//
//   - Asking for encryption is enough to forbid plaintext. The message path is
//     switched to "refuse plaintext" before anything else happens, so a call
//     that fails later, a build without the crypto core and a missing device
//     identity all leave a client that refuses to send in the clear instead of
//     one that silently keeps sending plaintext.
//   - The cipher suite is named by the caller and never guessed.
//   - Nothing here creates or publishes key material for the directory: the
//     device must already be registered and authorized, and the directory entry
//     must already be published, before key packages can be uploaded.
var errNoSignalEngine = errors.New("open_im_sdk: no signal engine is installed")

// EnableSignalE2EE installs the Signal engine of this device into the message
// path.
func EnableSignalE2EE(operationID, cipherSuite string) error {
	if IMUserContext == nil {
		return sdkerrs.ErrSDKNotInit.WrapMsg("EnableSignalE2EE")
	}
	IMUserContext.refusePlaintext()
	if operationID == "" {
		return sdkerrs.ErrArgs.WrapMsg("EnableSignalE2EE operationID is empty")
	}
	return IMUserContext.EnableSignalE2EE(
		ccontext.WithOperationID(context.Background(), operationID), cipherSuite)
}

// PublishSignalKeyPackages uploads count fresh one-time key packages of this
// device, so that a peer can start a session with it.
func PublishSignalKeyPackages(operationID string, count int) error {
	if IMUserContext == nil {
		return sdkerrs.ErrSDKNotInit.WrapMsg("PublishSignalKeyPackages")
	}
	if operationID == "" {
		return sdkerrs.ErrArgs.WrapMsg("PublishSignalKeyPackages operationID is empty")
	}
	return IMUserContext.PublishSignalKeyPackages(
		ccontext.WithOperationID(context.Background(), operationID), count)
}

// refusePlaintext switches the message path to "no plaintext". Every path
// that asks for encryption starts here.
//
// It never takes an engine out of the message path: a message that arrives
// while encryption is being enabled again would otherwise be refused and lost
// for good. Dropping an engine belongs to a refusal, which is what
// refuseE2EE does.
func (u *UserContext) refusePlaintext() {
	if u == nil || u.conversation == nil {
		return
	}
	installed := u.conversation.E2EEPolicy()
	u.conversation.SetE2EEPolicy(conv.E2EEPolicy{
		Engine:    installed.Engine,
		MLSEngine: installed.MLSEngine,
		Required:  true,
	})
}

// EnableSignalE2EE records that end-to-end encryption is enabled for this
// account and this device, and installs the Signal engine it names.
//
// The record is written before the engine is built: a device that cannot
// record its policy must never end up with an engine whose policy is lost on
// the next run.
func (u *UserContext) EnableSignalE2EE(ctx context.Context, cipherSuite string) error {
	// Whatever happens below, this client no longer sends or delivers
	// plaintext.
	u.refusePlaintext()

	// An encrypted session may only exist on a token that belongs to this
	// device: on any other token the server cannot tell this session apart
	// from the rest of the account, so a revocation could not reach it.
	if err := u.requireTokenDeviceBinding(ctx); err != nil {
		u.refuseE2EE(err)
		return err
	}

	if err := u.enableSignalE2EE(ctx, cipherSuite); err != nil {
		u.refuseE2EE(err)
		return err
	}
	u.setE2EEStatus(E2EEStatus{State: E2EEStateActive, CipherSuite: cipherSuite})
	return nil
}

func (u *UserContext) enableSignalE2EE(ctx context.Context, cipherSuite string) error {
	if cipherSuite == "" {
		return sdkerrs.ErrArgs.WrapMsg("EnableSignalE2EE cipherSuite is empty")
	}
	if err := CheckResourceLoad(u, "EnableSignalE2EE"); err != nil {
		return err
	}
	reqCtx, err := u.deviceRequestContext(ctx, "EnableSignalE2EE")
	if err != nil {
		return err
	}
	session, err := u.deviceSessionOrError()
	if err != nil {
		return err
	}
	if err := session.E2EEPolicyStore().Enable(reqCtx, u.info.UserID, session.DeviceID(),
		cipherSuite, time.Now().UnixMilli()); err != nil {
		return fmt.Errorf("open_im_sdk: recording the end-to-end encryption policy: %w", err)
	}
	return u.installSignalEngine(reqCtx, cipherSuite)
}

// installSignalEngine builds the Signal engine of this device and installs it
// into the message path.
//
// The provider takes its device from the protected storage of this
// installation, so the identity this device already published and every
// session it holds survive a restart. A device that cannot be persisted is
// never handed out.
func (u *UserContext) installSignalEngine(reqCtx context.Context, cipherSuite string) error {
	session, err := u.deviceSessionOrError()
	if err != nil {
		return err
	}
	// The secrets of the attachments of this device are kept in the same
	// protected storage, and they are installed before an engine serves the
	// message path: a session that cannot keep them must refuse every message
	// that carries an attachment.
	if err := u.installAttachmentSecretStore(session); err != nil {
		return err
	}
	if engine := u.installedSignalEngineFor(cipherSuite); engine != nil {
		// A second device must never be opened over one protocol state while
		// the first one still serves the message path.
		u.conversation.SetE2EEPolicy(conv.E2EEPolicy{
			Engine:    engine,
			MLSEngine: u.conversation.E2EEPolicy().MLSEngine,
			Required:  true,
		})
		log.ZDebug(reqCtx, "the installed signal engine already serves this cipher suite",
			"cipherSuite", cipherSuite)
		return nil
	}
	local := crypto.SignalAddress{UserID: u.info.UserID, DeviceID: session.DeviceID()}
	provider, err := crypto.NewSignalProviderV2WithState(reqCtx, local, session.SignalStateStore())
	if err != nil {
		return fmt.Errorf("open_im_sdk: signal provider: %w", err)
	}
	engine, err := e2eesignal.NewEngine(provider, session.Client(), e2eesignal.Config{
		Local:       crypto.LocalContext{UserID: local.UserID, DeviceID: local.DeviceID},
		CipherSuite: cipherSuite,
		// What this device last saw a peer publish is kept in the protected
		// storage of this installation, so a change it already knew about is
		// still known after a restart.
		PeerDevices: session.PeerDeviceStore(),
	})
	if err != nil {
		_ = provider.Close()
		return fmt.Errorf("open_im_sdk: signal engine: %w", err)
	}

	u.setSignalEngine(engine, provider, cipherSuite)
	u.conversation.SetE2EEPolicy(conv.E2EEPolicy{
		Engine:    engine,
		MLSEngine: u.conversation.E2EEPolicy().MLSEngine,
		Required:  true,
	})
	log.ZDebug(reqCtx, "signal end-to-end encryption enabled",
		"deviceID", local.DeviceID, "cipherSuite", cipherSuite)
	return nil
}

// PublishSignalKeyPackages uploads count fresh one-time key packages of this
// device.
func (u *UserContext) PublishSignalKeyPackages(ctx context.Context, count int) error {
	if count <= 0 {
		return sdkerrs.ErrArgs.WrapMsg("PublishSignalKeyPackages count must be positive")
	}
	engine := u.signalEngineOrNil()
	if engine == nil {
		return errNoSignalEngine
	}
	reqCtx, err := u.deviceRequestContext(ctx, "PublishSignalKeyPackages")
	if err != nil {
		return err
	}
	return engine.PublishPreKeys(reqCtx, count)
}

// RegisterSignalDevice registers this device with the device trust service.
//
// The protocol identity it publishes is the Signal identity public key of this
// device: the server stores that key and compares it with every directory entry
// this device publishes later, and a peer binds a session to the identity its
// key package carries. Registering any other key would make every session
// initiation fail.
func RegisterSignalDevice(operationID string, platform pbdevice.DevicePlatform, deviceName string) error {
	if IMUserContext == nil {
		return sdkerrs.ErrSDKNotInit.WrapMsg("RegisterSignalDevice")
	}
	if operationID == "" {
		return sdkerrs.ErrArgs.WrapMsg("RegisterSignalDevice operationID is empty")
	}
	return IMUserContext.RegisterSignalDevice(
		ccontext.WithOperationID(context.Background(), operationID), platform, deviceName)
}

// PublishSignalDirectoryEntry publishes the public key directory entry of this
// device with its Signal identity public key.
func PublishSignalDirectoryEntry(operationID string) error {
	if IMUserContext == nil {
		return sdkerrs.ErrSDKNotInit.WrapMsg("PublishSignalDirectoryEntry")
	}
	if operationID == "" {
		return sdkerrs.ErrArgs.WrapMsg("PublishSignalDirectoryEntry operationID is empty")
	}
	return IMUserContext.PublishSignalDirectoryEntry(
		ccontext.WithOperationID(context.Background(), operationID))
}

// signalIdentityPublicKey returns the Signal identity public key of the
// installed engine, or the reason why none is installed.
func (u *UserContext) signalIdentityPublicKey() ([]byte, error) {
	u.signalMu.Lock()
	provider := u.signalProvider
	u.signalMu.Unlock()
	if provider == nil {
		return nil, errNoSignalEngine
	}
	identity, err := provider.IdentityPublicKey()
	if err != nil {
		return nil, fmt.Errorf("open_im_sdk: signal identity public key: %w", err)
	}
	if len(identity) == 0 {
		return nil, fmt.Errorf("open_im_sdk: the signal identity public key is empty")
	}
	return identity, nil
}

// RegisterSignalDevice registers this device with its Signal identity public
// key.
func (u *UserContext) RegisterSignalDevice(ctx context.Context, platform pbdevice.DevicePlatform, deviceName string) error {
	identity, err := u.signalIdentityPublicKey()
	if err != nil {
		return err
	}
	reqCtx, err := u.deviceRequestContext(ctx, "RegisterSignalDevice")
	if err != nil {
		return err
	}
	session, err := u.deviceSessionOrError()
	if err != nil {
		return err
	}
	if _, err := session.Client().Register(reqCtx, deviceapi.RegisterRequest{
		Platform:          platform,
		DeviceName:        deviceName,
		IdentityPublicKey: identity,
	}); err != nil {
		return fmt.Errorf("open_im_sdk: device registration: %w", err)
	}
	log.ZDebug(reqCtx, "device registered with its signal identity", "deviceID", session.DeviceID())
	return nil
}

// PublishSignalDirectoryEntry publishes the directory entry of this device with
// its Signal identity public key.
func (u *UserContext) PublishSignalDirectoryEntry(ctx context.Context) error {
	return u.publishSignalDirectoryEntry(ctx)
}

// publishSignalDirectoryEntry publishes the directory entry of this device
// with the lifetime of the entry itself.
//
// An entry that inherits the validity window of the request signature lapses
// minutes after it is published, and a peer then refuses to send to this
// device until it republishes, so the lifetime is always stated explicitly.
func (u *UserContext) publishSignalDirectoryEntry(ctx context.Context) error {
	identity, err := u.signalIdentityPublicKey()
	if err != nil {
		return err
	}
	reqCtx, err := u.deviceRequestContext(ctx, "PublishSignalDirectoryEntry")
	if err != nil {
		return err
	}
	session, err := u.deviceSessionOrError()
	if err != nil {
		return err
	}
	expiresAt := time.Now().UnixMilli() + signalDirectoryEntryTTL.Milliseconds()
	request := deviceapi.DirectoryEntryRequest{
		IdentityPublicKey: identity,
		ExpiresAt:         expiresAt,
	}
	// A device that serves groups binds its KeyPackages to the MLS signature
	// key the directory publishes, so the renewal must keep that key in the
	// entry. A device without a group engine publishes what it published
	// before, and a device whose key cannot be read fails the renewal instead
	// of publishing an entry that would make every group refuse it.
	if u.mlsEngineOrNil() != nil {
		mlsKey, err := u.mlsSignaturePublicKey()
		if err != nil {
			return err
		}
		request.MLSSignaturePublicKey = mlsKey
	}
	if _, err := session.Client().PublishDirectoryEntry(reqCtx, request); err != nil {
		return fmt.Errorf("open_im_sdk: directory entry: %w", err)
	}
	log.ZDebug(reqCtx, "directory entry published with the signal identity", "deviceID", session.DeviceID())
	// A device that just published its entry may be added to a group, so the
	// inventory it offers is brought up now.
	u.triggerMLSKeyPackageUpkeep()
	return nil
}

// setSignalEngine installs the engine and releases the provider it replaces.
//
// The renewal of the directory entry of this device belongs to the engine: it
// runs for as long as the engine is installed and it ends when the engine is
// closed.
func (u *UserContext) setSignalEngine(engine *e2eesignal.Engine, provider crypto.ProviderV2, cipherSuite string) {
	u.signalMu.Lock()
	previous := u.signalProvider
	u.signalEngine, u.signalProvider, u.signalSuite = engine, provider, cipherSuite
	u.signalMu.Unlock()
	if previous != nil {
		_ = previous.Close()
	}
	u.startSignalDirectoryRenewal()
}

// installedSignalEngineFor returns the installed engine when it already
// serves cipherSuite and its device is still usable, or nil.
//
// An engine that is not returned here is replaced: the caller builds a new
// one from the protected storage of this installation.
func (u *UserContext) installedSignalEngineFor(cipherSuite string) *e2eesignal.Engine {
	if u == nil {
		return nil
	}
	u.signalMu.Lock()
	engine, provider, suite := u.signalEngine, u.signalProvider, u.signalSuite
	u.signalMu.Unlock()
	if engine == nil || provider == nil || suite != cipherSuite {
		return nil
	}
	if err := provider.Ready(); err != nil {
		return nil
	}
	return engine
}

// signalEngineOrNil returns the installed engine, or nil when none is
// installed.
func (u *UserContext) signalEngineOrNil() *e2eesignal.Engine {
	u.signalMu.Lock()
	defer u.signalMu.Unlock()
	return u.signalEngine
}

// closeSignalEngine releases the crypto core device of this account. The
// message path keeps refusing plaintext until a new engine is installed.
func (u *UserContext) closeSignalEngine(ctx context.Context) {
	u.stopSignalDirectoryRenewal()
	u.signalMu.Lock()
	provider := u.signalProvider
	u.signalEngine, u.signalProvider, u.signalSuite = nil, nil, ""
	u.signalMu.Unlock()
	if provider != nil {
		if err := provider.Close(); err != nil {
			log.ZWarn(ctx, "closing the signal device failed", err)
		}
	}
}
