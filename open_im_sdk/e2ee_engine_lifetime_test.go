// Copyright © 2023 OpenIM SDK. All rights reserved.
// Licensed under the GNU Affero General Public License, version 3.

package open_im_sdk

import (
	"context"
	"errors"
	"testing"

	conv "github.com/openimsdk/openim-sdk-core/v3/internal/conversation_msg"
	"github.com/openimsdk/openim-sdk-core/v3/pkg/crypto"
	"github.com/openimsdk/openim-sdk-core/v3/pkg/deviceapi"
	"github.com/openimsdk/openim-sdk-core/v3/pkg/e2eesignal"
	pbdevice "github.com/openimsdk/protocol/device"
	pbe2ee "github.com/openimsdk/protocol/e2ee"
)

const engineLifetimeSuite = "signal/pqxdh-triple-ratchet/v1"

// stubPolicyEngine stands for an engine that is installed in the message
// path. It performs nothing: these tests are about the lifetime of an
// installed engine, not about cryptography.
type stubPolicyEngine struct{}

func (stubPolicyEngine) Encrypt(context.Context, e2eesignal.Message) (*pbe2ee.EncryptedEnvelope, error) {
	return nil, errors.New("not used")
}

func (stubPolicyEngine) Decrypt(context.Context, *pbe2ee.EncryptedEnvelope) (*e2eesignal.Opened, error) {
	return nil, errors.New("not used")
}

// stubSignalProvider records whether its device was closed and whether it is
// still usable.
type stubSignalProvider struct {
	ready  error
	closed bool
}

func (s *stubSignalProvider) Kind() crypto.Kind { return crypto.KindSignal }

func (s *stubSignalProvider) Ready() error { return s.ready }

func (s *stubSignalProvider) IdentityPublicKey() ([]byte, error) { return []byte("identity"), nil }

func (s *stubSignalProvider) PreKeyBundle(int64) ([]byte, string, error) {
	return nil, "", errors.New("not used")
}

func (s *stubSignalProvider) HasSession(crypto.SignalAddress) (bool, error) { return false, nil }

func (s *stubSignalProvider) SealV2(context.Context, *crypto.SealV2Request) (*crypto.SealV2Result, error) {
	return nil, errors.New("not used")
}

func (s *stubSignalProvider) OpenV2(context.Context, *crypto.OpenV2Request) (*crypto.OpenV2Result, error) {
	return nil, errors.New("not used")
}

func (s *stubSignalProvider) Close() error {
	s.closed = true
	return nil
}

// stubSignalDirectory stands for the device trust service. No test here
// reaches it.
type stubSignalDirectory struct{}

func (stubSignalDirectory) VerifiedDirectoryEntries(context.Context, string, int64, int32) (*pbdevice.GetDirectoryEntriesResp, error) {
	return nil, errors.New("not used")
}

func (stubSignalDirectory) FetchVerifiedKeyPackage(context.Context, deviceapi.KeyPackageFetch, []byte) (*pbdevice.FetchKeyPackageResp, error) {
	return nil, errors.New("not used")
}

func (stubSignalDirectory) UploadKeyPackages(context.Context, []deviceapi.KeyPackageUpload) (*pbdevice.UploadKeyPackagesResp, error) {
	return nil, errors.New("not used")
}

// Forbidding plaintext must never take a working engine out of the message
// path: a message that arrives while encryption is being enabled again would
// then be refused and lost for good.
func TestRefusingPlaintextKeepsAnInstalledEngineInTheMessagePath(t *testing.T) {
	u := newE2EEContext()
	u.conversation.SetE2EEPolicy(conv.E2EEPolicy{Engine: stubPolicyEngine{}, Required: true})

	u.refusePlaintext()

	policy := u.conversation.E2EEPolicy()
	if policy.Engine == nil {
		t.Fatal("forbidding plaintext must not remove an installed engine from the message path")
	}
	if !policy.Required {
		t.Fatal("the message path must keep refusing plaintext")
	}
}

// A session that refuses encryption holds no engine at all: it may neither
// send nor deliver, and it must not keep a device open over the protocol
// state.
func TestARefusalDropsTheEngineAndClosesItsDevice(t *testing.T) {
	u := newE2EEContext()
	provider := &stubSignalProvider{}
	u.signalMu.Lock()
	u.signalProvider = provider
	u.signalSuite = engineLifetimeSuite
	u.signalMu.Unlock()
	u.conversation.SetE2EEPolicy(conv.E2EEPolicy{Engine: stubPolicyEngine{}, Required: true})

	u.refuseE2EE(errors.New("refused for this test"))

	policy := u.conversation.E2EEPolicy()
	if policy.Engine != nil {
		t.Fatal("a session in recovery must hold no engine in the message path")
	}
	if !policy.Required {
		t.Fatal("a session in recovery must keep refusing plaintext")
	}
	if !provider.closed {
		t.Fatal("a session in recovery must close the device it held")
	}
	if u.signalEngineOrNil() != nil {
		t.Fatal("a session in recovery must hold no engine")
	}
	if u.installedSignalEngineFor(engineLifetimeSuite) != nil {
		t.Fatal("a session in recovery must not offer an engine for reuse")
	}
	if status := u.E2EEStatus(); status.State != E2EEStateRecovery {
		t.Fatalf("state = %q, want %q", status.State, E2EEStateRecovery)
	}
}

// An installed engine is reused only while it serves the suite that is asked
// for and its device is still usable.
func TestAnInstalledEngineIsReusedOnlyForItsOwnSuiteAndAUsableDevice(t *testing.T) {
	u := newE2EEContext()
	provider := &stubSignalProvider{}
	engine, err := e2eesignal.NewEngine(provider, stubSignalDirectory{}, e2eesignal.Config{
		Local:       crypto.LocalContext{UserID: "user-1", DeviceID: "device-1"},
		CipherSuite: engineLifetimeSuite,
	})
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	u.signalMu.Lock()
	u.signalEngine, u.signalProvider, u.signalSuite = engine, provider, engineLifetimeSuite
	u.signalMu.Unlock()

	if got := u.installedSignalEngineFor(engineLifetimeSuite); got != engine {
		t.Fatal("an installed engine that serves this suite must be reused")
	}
	if got := u.installedSignalEngineFor("another/suite/v1"); got != nil {
		t.Fatal("an engine of another cipher suite must not be reused")
	}

	provider.ready = errors.New("the device is closed")
	if got := u.installedSignalEngineFor(engineLifetimeSuite); got != nil {
		t.Fatal("an engine whose device is no longer usable must not be reused")
	}
}
