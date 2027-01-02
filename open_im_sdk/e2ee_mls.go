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
	"github.com/openimsdk/openim-sdk-core/v3/pkg/deviceenroll"
	"github.com/openimsdk/openim-sdk-core/v3/pkg/e2eemls"
	"github.com/openimsdk/openim-sdk-core/v3/pkg/identity"
	"github.com/openimsdk/openim-sdk-core/v3/pkg/sdkerrs"
	"github.com/openimsdk/tools/log"
)

// MLS end-to-end encryption of the group message path.
//
// The engine is built from the device identity this installation already holds
// and from the crypto core of this build, and it is installed into the message
// path of package conversation_msg next to the Signal engine, which keeps
// serving single chats.
//
// # Rules
//
//   - Asking for group encryption is enough to forbid plaintext: the message
//     path refuses plaintext before anything else happens, so a call that
//     fails later leaves a client that refuses to send in the clear.
//   - The cipher suite is the one the crypto core fixes. It is never guessed
//     and never downgraded.
//   - A group engine that cannot be built never replaces the single chat
//     engine, and a group message is refused while no group engine is
//     installed.
//   - The device takes its protocol state from the protected storage of this
//     installation, so the identity this device already published and the
//     groups it holds survive a restart. A device that cannot be persisted is
//     never handed out.
//   - The group policy of this account and this device is recorded before the
//     engine serves the message path, and a later run restores the engine from
//     that record without being asked again. A record that cannot be written
//     leaves no engine, and a record that cannot be honoured leaves a session
//     that refuses to send.
//
// # Known limits of this slice
//
//   - The caller decides who may be added to a group or removed from it: this
//     package performs a change it is asked for and delivers what that change
//     produced, and it never reconciles a group with the membership of the
//     server on its own.

// errNoMLSEngine means no MLS engine is installed, so no group may be
// encrypted or opened.
var errNoMLSEngine = errors.New("open_im_sdk: no mls engine is installed")

// EnableMLSE2EE installs the MLS engine of this device into the message path.
func EnableMLSE2EE(operationID string) error {
	if IMUserContext == nil {
		return sdkerrs.ErrSDKNotInit.WrapMsg("EnableMLSE2EE")
	}
	if operationID == "" {
		return sdkerrs.ErrArgs.WrapMsg("EnableMLSE2EE operationID is empty")
	}
	return IMUserContext.EnableMLSE2EE(ccontext.WithOperationID(context.Background(), operationID))
}

// EnableMLSE2EE installs the MLS engine of this device into the message path.
func (u *UserContext) EnableMLSE2EE(ctx context.Context) error {
	// Whatever happens below, this client no longer sends or delivers
	// plaintext.
	u.refusePlaintext()

	// An encrypted session may only exist on a token that belongs to this
	// device: on any other token the server cannot tell this session apart
	// from the rest of the account, so a revocation could not reach it.
	if err := u.requireTokenDeviceBinding(ctx); err != nil {
		u.closeMLSEngine(ctx)
		return err
	}
	if err := CheckResourceLoad(u, "EnableMLSE2EE"); err != nil {
		return err
	}
	reqCtx, err := u.deviceRequestContext(ctx, "EnableMLSE2EE")
	if err != nil {
		return err
	}
	session, err := u.deviceSessionOrError()
	if err != nil {
		return err
	}
	// The undelivered changes of the members of a group are restored before
	// any group engine serves the message path: a group this device already
	// changed must stay blocked until that change was delivered, and a record
	// that cannot be read leaves a session that refuses to send.
	// The secrets of the attachments of this device are kept in the same
	// protected storage, and they are installed before an engine serves the
	// message path.
	if err := u.installAttachmentSecretStore(session); err != nil {
		u.refuseE2EE(err)
		return err
	}
	if err := u.installGroupChangeStore(reqCtx, session); err != nil {
		u.refuseE2EE(err)
		return err
	}
	if engine := u.mlsEngineOrNil(); engine != nil {
		// A second device must never be opened over one protocol state while
		// the first one still serves the message path. The record is written
		// again, so an engine an earlier build installed without recording it
		// is restored by the next run.
		if err := u.recordMLSGroupPolicy(reqCtx, session); err != nil {
			u.closeMLSEngine(ctx)
			return err
		}
		u.installMLSEngine(engine)
		u.startMLSKeyPackageUpkeep()
		u.startMLSReconciliation()
		return nil
	}

	engine, device, err := u.buildMLSEngine(reqCtx, session)
	if err != nil {
		return err
	}
	// The record is written before the engine serves the message path: an
	// engine whose policy is lost on the next run would serve a group the
	// client cannot account for.
	if err := u.recordMLSGroupPolicy(reqCtx, session); err != nil {
		_ = engine.Close()
		return err
	}

	u.mlsMu.Lock()
	u.mlsEngine, u.mlsDevice = engine, device
	u.mlsMu.Unlock()

	u.installMLSEngine(engine)
	u.startMLSKeyPackageUpkeep()
	u.startMLSReconciliation()
	log.ZDebug(reqCtx, "mls end-to-end encryption enabled",
		"deviceID", session.DeviceID(), "cipherSuite", e2eemls.CipherSuite)
	return nil
}

// buildMLSEngine opens the MLS device of this account and this device and
// returns the engine over it. It installs nothing.
func (u *UserContext) buildMLSEngine(reqCtx context.Context, session *deviceenroll.Session) (*e2eemls.Engine, crypto.MLSStateDevice, error) {
	deviceIdentity, err := e2eemls.DeviceIdentity(u.info.UserID, session.DeviceID())
	if err != nil {
		return nil, nil, err
	}
	device, err := crypto.OpenMLSDevice(reqCtx, deviceIdentity, session.MLSStateStore())
	if err != nil {
		return nil, nil, fmt.Errorf("open_im_sdk: mls device: %w", err)
	}
	engine, err := e2eemls.NewEngine(device, session.Client(), e2eemls.Config{
		Local:          crypto.LocalContext{UserID: u.info.UserID, DeviceID: session.DeviceID()},
		CipherSuite:    e2eemls.CipherSuite,
		GroupAuthority: mlsGroupAuthority{user: u},
	})
	if err != nil {
		_ = device.Close()
		return nil, nil, fmt.Errorf("open_im_sdk: mls engine: %w", err)
	}
	return engine, device, nil
}

// recordMLSGroupPolicy records that group encryption is enabled for this
// account and this device, with the cipher suite the crypto core fixes.
func (u *UserContext) recordMLSGroupPolicy(reqCtx context.Context, session *deviceenroll.Session) error {
	if err := session.E2EEPolicyStore().EnableGroup(reqCtx, u.info.UserID, session.DeviceID(),
		e2eemls.CipherSuite, time.Now().UnixMilli()); err != nil {
		return fmt.Errorf("open_im_sdk: recording the group end-to-end encryption policy: %w", err)
	}
	return nil
}

// restoreMLSEngine reinstalls the group engine the recorded group policy
// names.
//
// No record is the one state that means group encryption was never enabled
// for this account and device: the session then serves single chats and keeps
// refusing every group message. Every other outcome that is not a restored
// engine is a policy this session cannot honour, and the caller must refuse to
// send.
func (u *UserContext) restoreMLSEngine(reqCtx context.Context) error {
	session, err := u.deviceSessionOrError()
	if err != nil {
		return err
	}
	rec, err := session.E2EEPolicyStore().LoadGroup(reqCtx, u.info.UserID, session.DeviceID())
	switch {
	case errors.Is(err, identity.ErrNotFound):
		return nil
	case err != nil:
		return fmt.Errorf("open_im_sdk: the recorded group policy cannot be read: %w", err)
	}
	if rec.CipherSuite != e2eemls.CipherSuite {
		return fmt.Errorf("open_im_sdk: the recorded group policy names %q, and this build speaks %q",
			rec.CipherSuite, e2eemls.CipherSuite)
	}
	engine, device, err := u.buildMLSEngine(reqCtx, session)
	if err != nil {
		return err
	}
	// A restored engine serves the message path only after the undelivered
	// changes were read: a group this device already changed must stay
	// blocked, and a record that cannot be read leaves no engine at all.
	if err := u.installGroupChangeStore(reqCtx, session); err != nil {
		if closeErr := engine.Close(); closeErr != nil {
			log.ZWarn(reqCtx, "closing the mls device failed", closeErr)
		}
		return err
	}
	u.mlsMu.Lock()
	u.mlsEngine, u.mlsDevice = engine, device
	u.mlsMu.Unlock()
	u.installMLSEngine(engine)
	u.startMLSKeyPackageUpkeep()
	u.startMLSReconciliation()
	log.ZDebug(reqCtx, "mls end-to-end encryption restored",
		"deviceID", session.DeviceID(), "cipherSuite", e2eemls.CipherSuite)
	return nil
}

// installMLSEngine puts the group engine into the message path and leaves the
// single chat engine exactly as it is.
func (u *UserContext) installMLSEngine(engine *e2eemls.Engine) {
	if u == nil || u.conversation == nil {
		return
	}
	installed := u.conversation.E2EEPolicy()
	u.conversation.SetE2EEPolicy(conv.E2EEPolicy{
		Engine:    installed.Engine,
		MLSEngine: engine,
		Required:  true,
	})
}

// PublishMLSKeyPackages uploads count fresh MLS KeyPackages of this device, so
// that a peer can add this device to a group.
func PublishMLSKeyPackages(operationID string, count int) error {
	if IMUserContext == nil {
		return sdkerrs.ErrSDKNotInit.WrapMsg("PublishMLSKeyPackages")
	}
	if operationID == "" {
		return sdkerrs.ErrArgs.WrapMsg("PublishMLSKeyPackages operationID is empty")
	}
	return IMUserContext.PublishMLSKeyPackages(
		ccontext.WithOperationID(context.Background(), operationID), count)
}

// PublishMLSKeyPackages uploads count fresh MLS KeyPackages of this device.
//
// Every KeyPackage is persisted before it leaves this process.
func (u *UserContext) PublishMLSKeyPackages(ctx context.Context, count int) error {
	if count <= 0 {
		return sdkerrs.ErrArgs.WrapMsg("PublishMLSKeyPackages count must be positive")
	}
	engine := u.mlsEngineOrNil()
	if engine == nil {
		return errNoMLSEngine
	}
	reqCtx, err := u.deviceRequestContext(ctx, "PublishMLSKeyPackages")
	if err != nil {
		return err
	}
	return engine.PublishKeyPackages(reqCtx, count)
}

// PublishMLSDirectoryEntry publishes the directory entry of this device with
// the MLS signature public key it binds.
//
// A peer binds a KeyPackage to the MLS signature key the directory publishes,
// so an entry without that key makes every group this device takes part in
// refuse to add it.
func PublishMLSDirectoryEntry(operationID string) error {
	if IMUserContext == nil {
		return sdkerrs.ErrSDKNotInit.WrapMsg("PublishMLSDirectoryEntry")
	}
	if operationID == "" {
		return sdkerrs.ErrArgs.WrapMsg("PublishMLSDirectoryEntry operationID is empty")
	}
	return IMUserContext.PublishMLSDirectoryEntry(
		ccontext.WithOperationID(context.Background(), operationID))
}

// PublishMLSDirectoryEntry publishes the directory entry of this device with
// the MLS signature public key it binds.
func (u *UserContext) PublishMLSDirectoryEntry(ctx context.Context) error {
	if u.mlsEngineOrNil() == nil {
		return errNoMLSEngine
	}
	reqCtx, err := u.deviceRequestContext(ctx, "PublishMLSDirectoryEntry")
	if err != nil {
		return err
	}
	session, err := u.deviceSessionOrError()
	if err != nil {
		return err
	}
	identity, err := u.signalIdentityPublicKey()
	if err != nil {
		return err
	}
	mlsKey, err := u.mlsSignaturePublicKey()
	if err != nil {
		return err
	}
	expiresAt := time.Now().UnixMilli() + signalDirectoryEntryTTL.Milliseconds()
	if _, err := session.Client().PublishDirectoryEntry(reqCtx, deviceapi.DirectoryEntryRequest{
		IdentityPublicKey:     identity,
		MLSSignaturePublicKey: mlsKey,
		ExpiresAt:             expiresAt,
	}); err != nil {
		return fmt.Errorf("open_im_sdk: directory entry: %w", err)
	}
	log.ZDebug(reqCtx, "directory entry published with the mls signature key",
		"deviceID", session.DeviceID())
	// A device that just published its entry may be added to a group, so the
	// inventory it offers is brought up now.
	u.triggerMLSKeyPackageUpkeep()
	return nil
}

// mlsSignaturePublicKey returns the MLS signature public key of the installed
// engine, or the reason why none is installed.
func (u *UserContext) mlsSignaturePublicKey() ([]byte, error) {
	u.mlsMu.Lock()
	device := u.mlsDevice
	u.mlsMu.Unlock()
	if device == nil {
		return nil, errNoMLSEngine
	}
	key, err := device.SignaturePublicKey()
	if err != nil {
		return nil, fmt.Errorf("open_im_sdk: mls signature public key: %w", err)
	}
	if len(key) == 0 {
		return nil, fmt.Errorf("open_im_sdk: the mls signature public key is empty")
	}
	return key, nil
}

// mlsEngineOrNil returns the installed MLS engine, or nil when none is
// installed.
func (u *UserContext) mlsEngineOrNil() *e2eemls.Engine {
	if u == nil {
		return nil
	}
	u.mlsMu.Lock()
	defer u.mlsMu.Unlock()
	return u.mlsEngine
}

// closeMLSEngine releases the MLS device of this account. The message path
// loses the engine first, so nothing can reach a device that is being closed,
// and it keeps refusing group messages until a new engine is installed.
func (u *UserContext) closeMLSEngine(ctx context.Context) {
	// The upkeep ends before the device is closed, so that no run can reach
	// a device that is being closed.
	u.stopMLSKeyPackageUpkeep()
	u.stopMLSReconciliation()
	u.mlsMu.Lock()
	engine := u.mlsEngine
	u.mlsEngine, u.mlsDevice = nil, nil
	u.mlsMu.Unlock()
	if u != nil && u.conversation != nil {
		installed := u.conversation.E2EEPolicy()
		u.conversation.SetE2EEPolicy(conv.E2EEPolicy{Engine: installed.Engine, Required: true})
	}
	if engine != nil {
		if err := engine.Close(); err != nil {
			log.ZWarn(ctx, "closing the mls device failed", err)
		}
	}
}
