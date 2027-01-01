// Copyright © 2023 OpenIM SDK. All rights reserved.
// Licensed under the GNU Affero General Public License, version 3.

package open_im_sdk

import (
	"context"
	"errors"
	"fmt"

	conv "github.com/openimsdk/openim-sdk-core/v3/internal/conversation_msg"
	"github.com/openimsdk/openim-sdk-core/v3/pkg/ccontext"
	"github.com/openimsdk/openim-sdk-core/v3/pkg/identity"
	"github.com/openimsdk/tools/log"
	"github.com/openimsdk/tools/mcontext"
)

// The recorded end-to-end encryption policy of one account on one device.
//
// The record lives in the same protected storage as the device identity and
// the Signal protocol state, and it is what survives a logout, a new login, an
// application restart and an application upgrade. Nothing in this package ever
// removes it, and nothing in this package ever concludes from a record it
// cannot read that encryption was never enabled: a missing, damaged or
// unconfirmable policy all end in the same state, which refuses to send and
// to deliver plaintext until encryption is enabled again.

// E2EEState is the state of end-to-end encryption of one session.
type E2EEState string

const (
	// E2EEStateActive means the policy of this account and device is recorded
	// and the engine it names is installed.
	E2EEStateActive E2EEState = "active"
	// E2EEStateRecovery means this client refuses to send and to deliver
	// plaintext and holds no engine. The only way out is to enable encryption.
	E2EEStateRecovery E2EEState = "recovery"
)

// E2EEStatus is what a caller may observe about end-to-end encryption. It
// carries no key material, no body and no ciphertext.
type E2EEStatus struct {
	// State is the state of this session.
	State E2EEState
	// CipherSuite is the suite the recorded policy names, when one is known.
	CipherSuite string
	// Reason is why this session is in a recovery state. It is nil while
	// encryption is active.
	Reason error
	// MLSActive reports whether the group protocol engine of this device is
	// installed. A session without it refuses every group message instead of
	// sending or delivering one in the clear.
	MLSActive bool
}

var (
	// ErrE2EEPolicyMissing means no policy is recorded for this account and
	// device, so nothing may be sent until encryption is enabled.
	ErrE2EEPolicyMissing = errors.New("open_im_sdk: no end-to-end encryption policy is recorded for this account and device")
	// ErrE2EEPolicyUnconfirmed means a policy exists but this session cannot
	// confirm it.
	ErrE2EEPolicyUnconfirmed = errors.New("open_im_sdk: the end-to-end encryption policy of this account and device cannot be confirmed")
	// ErrE2EENotRestored means no session has restored a policy yet.
	ErrE2EENotRestored = errors.New("open_im_sdk: end-to-end encryption is not active in this session")
)

// GetE2EEStatus returns the end-to-end encryption state of the global user
// context.
func GetE2EEStatus() E2EEStatus {
	if IMUserContext == nil {
		return E2EEStatus{State: E2EEStateRecovery, Reason: ErrE2EENotRestored}
	}
	return IMUserContext.E2EEStatus()
}

// E2EEStatus returns the end-to-end encryption state of this session.
func (u *UserContext) E2EEStatus() E2EEStatus {
	u.e2eeMu.Lock()
	status := u.e2eeStatus
	u.e2eeMu.Unlock()
	status.MLSActive = u.mlsEngineOrNil() != nil
	return status
}

func (u *UserContext) setE2EEStatus(status E2EEStatus) {
	u.e2eeMu.Lock()
	u.e2eeStatus = status
	u.e2eeMu.Unlock()
}

// refuseE2EE moves this session into the recovery state. It is the only way
// this package enters that state, so a refusal and an observable state can
// never disagree.
func (u *UserContext) refuseE2EE(reason error) {
	// A session in recovery holds no engine at all: it may neither send nor
	// deliver, and it must not keep a device open over the protocol state.
	// The message path loses the engine first, so nothing can reach a device
	// that is being closed.
	if u != nil && u.conversation != nil {
		u.conversation.SetE2EEPolicy(conv.E2EEPolicy{Required: true})
	}
	u.closeSignalEngine(context.Background())
	u.closeMLSEngine(context.Background())
	u.setE2EEStatus(E2EEStatus{State: E2EEStateRecovery, Reason: reason})
}

// restoreE2EEPolicy decides whether this session may send, from the policy
// recorded for this account and this device.
//
// It never fails a login and it never throws: a policy it cannot confirm ends
// in the recovery state, which refuses to send and to deliver plaintext. A
// recorded policy reinstalls the engine it names, so a logout, a new login, an
// application restart and an application upgrade never fall back to
// plaintext.
func (u *UserContext) restoreE2EEPolicy(ctx context.Context) {
	// Whatever happens below, this client does not send or deliver plaintext.
	u.refusePlaintext()

	operationID := mcontext.GetOperationID(ctx)
	if operationID == "" {
		operationID = "e2ee-policy-restore"
	}
	reqCtx := ccontext.WithOperationID(u.Context(), operationID)

	session := u.DeviceSession()
	if session == nil {
		reason := error(ErrE2EEPolicyUnconfirmed)
		if err := u.DeviceEnrollmentError(); err != nil {
			reason = fmt.Errorf("%w: %w", ErrE2EEPolicyUnconfirmed, err)
		}
		u.refuseE2EE(reason)
		log.ZWarn(reqCtx, "the end-to-end encryption policy cannot be confirmed", reason)
		return
	}

	rec, err := session.E2EEPolicyStore().Load(reqCtx, u.info.UserID, session.DeviceID())
	switch {
	case errors.Is(err, identity.ErrNotFound):
		u.refuseE2EE(ErrE2EEPolicyMissing)
		log.ZWarn(reqCtx, "no end-to-end encryption policy is recorded", ErrE2EEPolicyMissing)
	case err != nil:
		reason := fmt.Errorf("%w: %w", ErrE2EEPolicyUnconfirmed, err)
		u.refuseE2EE(reason)
		log.ZWarn(reqCtx, "the recorded end-to-end encryption policy cannot be read", reason)
	default:
		// The group engine is restored before the single chat engine, so the
		// renewal of the directory entry of this device, which starts with
		// the single chat engine, already publishes the MLS signature key.
		if err := u.restoreMLSEngine(reqCtx); err != nil {
			reason := fmt.Errorf("%w: %w", ErrE2EEPolicyUnconfirmed, err)
			u.refuseE2EE(reason)
			log.ZWarn(reqCtx, "the recorded group end-to-end encryption policy could not be restored", reason)
			return
		}
		if err := u.installSignalEngine(reqCtx, rec.CipherSuite); err != nil {
			u.refuseE2EE(fmt.Errorf("%w: %w", ErrE2EEPolicyUnconfirmed, err))
			log.ZWarn(reqCtx, "the recorded end-to-end encryption policy could not be restored", err)
			return
		}
		u.setE2EEStatus(E2EEStatus{State: E2EEStateActive, CipherSuite: rec.CipherSuite})
	}
}
