//go:build e2ee_cgo && !js

package conversation_msg

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/openimsdk/openim-sdk-core/v3/pkg/constant"
	"github.com/openimsdk/openim-sdk-core/v3/pkg/crypto"
	"github.com/openimsdk/openim-sdk-core/v3/pkg/deviceapi"
	"github.com/openimsdk/openim-sdk-core/v3/pkg/e2eesignal"
	pbdevice "github.com/openimsdk/protocol/device"
	"github.com/openimsdk/protocol/sdkws"
)

// This test drives the real pinned libsignal through the conversation wiring:
// two real engines, the real envelope, and the real wire message. The device
// directory is a test double that serves material the real providers produced;
// signature verification against a running server is covered elsewhere and is
// not claimed here.

const (
	wiringNowMs  int64 = 1_735_689_600_000
	wiringSuite        = "signal/pqxdh-triple-ratchet/v1"
	wiringConvID       = "si_alice_bob"
)

type wiringDirectory struct {
	entries  map[string][]*pbdevice.PublicKeyDirectoryEntry
	packages map[string]*pbdevice.KeyPackage
}

func (d *wiringDirectory) VerifiedDirectoryEntries(_ context.Context, targetUserID string, _ int64, _ int32) (*pbdevice.GetDirectoryEntriesResp, error) {
	entries := d.entries[targetUserID]
	return &pbdevice.GetDirectoryEntriesResp{
		Entries:          entries,
		DirectoryVersion: 1,
		Checkpoint:       &pbdevice.DirectoryCheckpoint{DirectoryVersion: 1},
	}, nil
}

func (d *wiringDirectory) FetchVerifiedKeyPackage(_ context.Context, req deviceapi.KeyPackageFetch, _ []byte) (*pbdevice.FetchKeyPackageResp, error) {
	pkg, ok := d.packages[req.TargetDeviceID]
	if !ok {
		return nil, deviceapi.ErrKeyPackagesExhausted
	}
	return &pbdevice.FetchKeyPackageResp{KeyPackage: pkg}, nil
}

func (d *wiringDirectory) UploadKeyPackages(_ context.Context, _ []deviceapi.KeyPackageUpload) (*pbdevice.UploadKeyPackagesResp, error) {
	return &pbdevice.UploadKeyPackagesResp{}, nil
}

func newWiringProvider(t *testing.T, user, device string) crypto.ProviderV2 {
	t.Helper()
	provider, err := crypto.NewSignalProviderV2(crypto.SignalAddress{UserID: user, DeviceID: device})
	if err != nil {
		t.Fatalf("NewSignalProviderV2(%q, %q): %v", user, device, err)
	}
	t.Cleanup(func() { _ = provider.Close() })
	return provider
}

// newWiringEngine builds the engine of one device over the provider that owns
// that device. A second provider for the same device would be a second
// identity with its own ratchet state and could never open what the first one
// produced.
func newWiringEngine(t *testing.T, provider crypto.ProviderV2, user, device string, dir e2eesignal.Directory) *e2eesignal.Engine {
	t.Helper()
	engine, err := e2eesignal.NewEngine(provider, dir, e2eesignal.Config{
		Local:       crypto.LocalContext{UserID: user, DeviceID: device},
		CipherSuite: wiringSuite,
		Now:         func() time.Time { return time.UnixMilli(wiringNowMs) },
	})
	if err != nil {
		t.Fatalf("NewEngine(%q, %q): %v", user, device, err)
	}
	return engine
}

func TestWiringCarriesRealSignalMessagesBothWays(t *testing.T) {
	ctx := context.Background()

	aliceProvider := newWiringProvider(t, "alice", "alice-device")
	bobProvider := newWiringProvider(t, "bob", "bob-device")

	aliceIdentity, err := aliceProvider.IdentityPublicKey()
	if err != nil {
		t.Fatalf("alice identity: %v", err)
	}
	bobIdentity, err := bobProvider.IdentityPublicKey()
	if err != nil {
		t.Fatalf("bob identity: %v", err)
	}
	bobBundle, bobKeyID, err := bobProvider.PreKeyBundle(wiringNowMs)
	if err != nil {
		t.Fatalf("bob bundle: %v", err)
	}

	dir := &wiringDirectory{
		entries: map[string][]*pbdevice.PublicKeyDirectoryEntry{
			"alice": {{
				UserID: "alice", DeviceID: "alice-device",
				IdentityPublicKey: aliceIdentity,
				SigningPublicKey:  []byte("alice-signing-key"),
				ExpiresAt:         wiringNowMs + 3600_000,
			}},
			"bob": {{
				UserID: "bob", DeviceID: "bob-device",
				IdentityPublicKey: bobIdentity,
				SigningPublicKey:  []byte("bob-signing-key"),
				ExpiresAt:         wiringNowMs + 3600_000,
			}},
		},
		packages: map[string]*pbdevice.KeyPackage{
			"bob-device": {
				DeviceID:     "bob-device",
				KeyPackage:   bobBundle,
				KeyPackageID: bobKeyID,
				Protocol:     e2eesignal.ProtocolSignal,
				CipherSuite:  wiringSuite,
				OneTime:      true,
				ExpiresAt:    wiringNowMs + 3600_000,
			},
		},
	}

	aliceEngine := newWiringEngine(t, aliceProvider, "alice", "alice-device", dir)
	bobEngine := newWiringEngine(t, bobProvider, "bob", "bob-device", dir)

	alice := &Conversation{}
	alice.SetE2EEPolicy(E2EEPolicy{Engine: aliceEngine, Required: true})
	bob := &Conversation{}
	bob.SetE2EEPolicy(E2EEPolicy{Engine: bobEngine, Required: true})

	// Alice encrypts.
	out := &sdkws.MsgData{
		ClientMsgID: "msg-1",
		SendID:      "alice",
		RecvID:      "bob",
		SessionType: constant.SingleChatType,
		ContentType: constant.Text,
		Content:     []byte(`{"text":"hello bob"}`),
	}
	if err := alice.sealOutbound(ctx, out, wiringConvID); err != nil {
		t.Fatalf("alice sealOutbound: %v", err)
	}
	if len(out.Content) != 0 {
		t.Fatalf("the wire message still carries a body: %q", out.Content)
	}
	env := out.GetE2EeEnvelope()
	if env == nil {
		t.Fatal("the wire message carries no envelope")
	}
	if len(env.DeviceCiphertexts) != 1 {
		t.Fatalf("got %d device ciphertexts, want 1", len(env.DeviceCiphertexts))
	}
	if strings.Contains(string(env.DeviceCiphertexts[0].Ciphertext), "hello bob") {
		t.Fatal("the ciphertext carries the plaintext")
	}

	// The server forwards the envelope without touching it.
	inbound := &sdkws.MsgData{
		ClientMsgID:  "msg-1",
		ServerMsgID:  "server-1",
		SendID:       "alice",
		RecvID:       "bob",
		SessionType:  constant.SingleChatType,
		ContentType:  constant.Text,
		E2EeEnvelope: env,
	}
	got := bob.openInbound(ctx, wiringConvID, inbound)
	if got.Skip || got.Err != nil {
		t.Fatalf("bob openInbound: Skip=%v Err=%v", got.Skip, got.Err)
	}
	if !got.Decrypted {
		t.Fatal("bob did not report a decrypted message")
	}
	if string(inbound.Content) != `{"text":"hello bob"}` {
		t.Fatalf("bob decrypted %q", inbound.Content)
	}
	if inbound.GetE2EeEnvelope() != nil {
		t.Fatal("the envelope survived decryption")
	}

	// Bob replies on the established session.
	reply := &sdkws.MsgData{
		ClientMsgID: "msg-2",
		SendID:      "bob",
		RecvID:      "alice",
		SessionType: constant.SingleChatType,
		ContentType: constant.Text,
		Content:     []byte(`{"text":"hello alice"}`),
	}
	if err := bob.sealOutbound(ctx, reply, wiringConvID); err != nil {
		t.Fatalf("bob sealOutbound: %v", err)
	}
	if len(reply.Content) != 0 {
		t.Fatalf("the reply still carries a body: %q", reply.Content)
	}
	back := &sdkws.MsgData{
		ClientMsgID:  "msg-2",
		ServerMsgID:  "server-2",
		SendID:       "bob",
		RecvID:       "alice",
		SessionType:  constant.SingleChatType,
		ContentType:  constant.Text,
		E2EeEnvelope: reply.GetE2EeEnvelope(),
	}
	gotBack := alice.openInbound(ctx, wiringConvID, back)
	if gotBack.Skip || gotBack.Err != nil {
		t.Fatalf("alice openInbound: Skip=%v Err=%v", gotBack.Skip, gotBack.Err)
	}
	if string(back.Content) != `{"text":"hello alice"}` {
		t.Fatalf("alice decrypted %q", back.Content)
	}
}

// TestWiringRefusesToSendWhenAPeerDeviceIsNotReady proves that a device that
// cannot be prepared stops the send instead of producing a partial envelope or
// a plaintext message.
func TestWiringRefusesToSendWhenAPeerDeviceIsNotReady(t *testing.T) {
	ctx := context.Background()

	aliceProvider := newWiringProvider(t, "alice", "alice-device")

	dir := &wiringDirectory{
		entries: map[string][]*pbdevice.PublicKeyDirectoryEntry{
			"bob": {{
				UserID: "bob", DeviceID: "bob-device",
				IdentityPublicKey: []byte("unknown-identity"),
				SigningPublicKey:  []byte("bob-signing-key"),
				ExpiresAt:         wiringNowMs + 3600_000,
			}},
			"alice": {{
				UserID: "alice", DeviceID: "alice-device",
				IdentityPublicKey: []byte("alice-identity"),
				SigningPublicKey:  []byte("alice-signing-key"),
				ExpiresAt:         wiringNowMs + 3600_000,
			}},
		},
		packages: map[string]*pbdevice.KeyPackage{},
	}
	aliceEngine := newWiringEngine(t, aliceProvider, "alice", "alice-device", dir)
	alice := &Conversation{}
	alice.SetE2EEPolicy(E2EEPolicy{Engine: aliceEngine, Required: true})

	out := &sdkws.MsgData{
		ClientMsgID: "msg-1",
		SendID:      "alice",
		RecvID:      "bob",
		SessionType: constant.SingleChatType,
		ContentType: constant.Text,
		Content:     []byte(`{"text":"hello"}`),
	}
	if err := alice.sealOutbound(ctx, out, wiringConvID); err == nil {
		t.Fatal("a send without usable key material must be refused")
	}
	if out.GetE2EeEnvelope() != nil {
		t.Fatal("a refused send must not attach an envelope")
	}
}
