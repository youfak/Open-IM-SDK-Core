//go:build e2ee_cgo && !js

package conversation_msg

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/openimsdk/openim-sdk-core/v3/pkg/constant"
	"github.com/openimsdk/openim-sdk-core/v3/pkg/crypto"
	"github.com/openimsdk/openim-sdk-core/v3/pkg/deviceapi"
	"github.com/openimsdk/openim-sdk-core/v3/pkg/e2eemls"
	pbdevice "github.com/openimsdk/protocol/device"
	"github.com/openimsdk/protocol/sdkws"
)

// This test drives the real pinned openmls through the conversation wiring:
// two real engines, the real envelope and the real wire message. The device
// directory is a test double that serves material the real devices produced;
// signature verification against a running server is covered elsewhere and is
// not claimed here.

const (
	mlsWiringNowMs  int64 = 1_735_689_600_000
	mlsWiringConvID       = "g_group-1"
)

type mlsWiringDirectory struct {
	mu       sync.Mutex
	entries  map[string][]*pbdevice.PublicKeyDirectoryEntry
	packages map[string][]*pbdevice.KeyPackage
	uploads  []deviceapi.KeyPackageUpload
}

func (d *mlsWiringDirectory) VerifiedDirectoryEntries(_ context.Context, targetUserID string, _ int64, _ int32) (*pbdevice.GetDirectoryEntriesResp, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return &pbdevice.GetDirectoryEntriesResp{
		Entries:          d.entries[targetUserID],
		DirectoryVersion: 1,
		Checkpoint:       &pbdevice.DirectoryCheckpoint{DirectoryVersion: 1},
	}, nil
}

func (d *mlsWiringDirectory) FetchVerifiedKeyPackage(_ context.Context, req deviceapi.KeyPackageFetch, _ []byte) (*pbdevice.FetchKeyPackageResp, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	key := fmt.Sprintf("%s|%s|%s", req.TargetUserID, req.TargetDeviceID, req.Protocol)
	list := d.packages[key]
	if len(list) == 0 {
		return &pbdevice.FetchKeyPackageResp{Exhausted: true}, nil
	}
	pkg := list[0]
	d.packages[key] = list[1:]
	return &pbdevice.FetchKeyPackageResp{KeyPackage: pkg}, nil
}

func (d *mlsWiringDirectory) UploadKeyPackages(_ context.Context, packages []deviceapi.KeyPackageUpload) (*pbdevice.UploadKeyPackagesResp, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.uploads = append(d.uploads, packages...)
	return &pbdevice.UploadKeyPackagesResp{Accepted: int32(len(packages))}, nil
}

// This directory serves no revocation evidence: a control message that
// removes a device is refused here, exactly as it is when the evidence of an
// account cannot be read.
func (d *mlsWiringDirectory) ListRevocations(_ context.Context, _ string, _ int64, _ int32) (*pbdevice.ListDeviceRevocationsResp, error) {
	return &pbdevice.ListDeviceRevocationsResp{
		DirectoryVersion: 1,
		Checkpoint:       &pbdevice.DirectoryCheckpoint{DirectoryVersion: 1},
	}, nil
}

func (d *mlsWiringDirectory) VerifyRevocationNotice(*pbdevice.DeviceRevocationNotice, []byte) error {
	return fmt.Errorf("test: this directory serves no revocation evidence")
}

// assign places every uploaded package under the device that uploaded it.
func (d *mlsWiringDirectory) assign(userID, deviceID string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, pkg := range d.uploads {
		key := fmt.Sprintf("%s|%s|%s", userID, deviceID, pkg.Protocol)
		d.packages[key] = append(d.packages[key], &pbdevice.KeyPackage{
			DeviceID:     deviceID,
			KeyPackage:   append([]byte(nil), pkg.Material...),
			KeyPackageID: pkg.KeyPackageID,
			Protocol:     pkg.Protocol,
			CipherSuite:  pkg.CipherSuite,
			OneTime:      pkg.OneTime,
			ExpiresAt:    pkg.ExpiresAt,
		})
	}
	d.uploads = nil
}

func (d *mlsWiringDirectory) publish(userID, deviceID string, mlsSignaturePublicKey []byte) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.entries[userID] = append(d.entries[userID], &pbdevice.PublicKeyDirectoryEntry{
		UserID:                userID,
		DeviceID:              deviceID,
		IdentityPublicKey:     []byte("signal-identity-" + deviceID),
		SigningPublicKey:      []byte("device-signing-" + deviceID),
		MlsSignaturePublicKey: append([]byte(nil), mlsSignaturePublicKey...),
		ExpiresAt:             mlsWiringNowMs + 3600_000,
	})
}

// mlsWiringStore is an in-memory protected store for the protocol state.
type mlsWiringStore struct {
	mu    sync.Mutex
	blobs map[string][]byte
}

func newMLSWiringStore() *mlsWiringStore {
	return &mlsWiringStore{blobs: make(map[string][]byte)}
}

func (s *mlsWiringStore) LoadMLSState(_ context.Context, identity []byte) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	blob, ok := s.blobs[string(identity)]
	if !ok {
		return nil, crypto.ErrMLSStateNotFound
	}
	return append([]byte(nil), blob...), nil
}

func (s *mlsWiringStore) SaveMLSState(_ context.Context, identity []byte, state []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.blobs[string(identity)] = append([]byte(nil), state...)
	return nil
}

func (s *mlsWiringStore) DeleteMLSState(_ context.Context, identity []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.blobs, string(identity))
	return nil
}

// mlsWiringAuthority lists every account it is asked about, as a server
// that holds both accounts in the group would.
type mlsWiringAuthority struct{}

func (mlsWiringAuthority) AccountsInGroup(_ context.Context, _ string, accounts []string) ([]string, error) {
	return append([]string(nil), accounts...), nil
}

func (mlsWiringAuthority) GroupMembers(_ context.Context, _ string) ([]string, error) {
	return nil, fmt.Errorf("test: this authority serves no membership list")
}

func newMLSWiringEngine(t *testing.T, dir *mlsWiringDirectory, user, device string) *e2eemls.Engine {
	t.Helper()
	ctx := context.Background()
	identity, err := e2eemls.DeviceIdentity(user, device)
	if err != nil {
		t.Fatalf("DeviceIdentity(%q, %q): %v", user, device, err)
	}
	stateDevice, err := crypto.OpenMLSDevice(ctx, identity, newMLSWiringStore())
	if err != nil {
		t.Fatalf("OpenMLSDevice(%q, %q): %v", user, device, err)
	}
	engine, err := e2eemls.NewEngine(stateDevice, dir, e2eemls.Config{
		Local:          crypto.LocalContext{UserID: user, DeviceID: device},
		CipherSuite:    e2eemls.CipherSuite,
		GroupAuthority: mlsWiringAuthority{},
		Now:            func() time.Time { return time.UnixMilli(mlsWiringNowMs) },
	})
	if err != nil {
		t.Fatalf("NewEngine(%q, %q): %v", user, device, err)
	}
	t.Cleanup(func() { _ = engine.Close() })

	signatureKey, err := stateDevice.SignaturePublicKey()
	if err != nil {
		t.Fatalf("SignaturePublicKey(%q, %q): %v", user, device, err)
	}
	dir.publish(user, device, signatureKey)
	return engine
}

func TestWiringCarriesRealMLSGroupMessages(t *testing.T) {
	ctx := context.Background()
	dir := &mlsWiringDirectory{
		entries:  make(map[string][]*pbdevice.PublicKeyDirectoryEntry),
		packages: make(map[string][]*pbdevice.KeyPackage),
	}
	aliceEngine := newMLSWiringEngine(t, dir, "alice", "alice-device")
	bobEngine := newMLSWiringEngine(t, dir, "bob", "bob-device")

	if err := aliceEngine.CreateGroup(ctx, mlsWiringConvID); err != nil {
		t.Fatalf("CreateGroup: %v", err)
	}
	if err := bobEngine.PublishKeyPackages(ctx, 1); err != nil {
		t.Fatalf("bob PublishKeyPackages: %v", err)
	}
	dir.assign("bob", "bob-device")
	commit, welcome, err := aliceEngine.AddMember(ctx, mlsWiringConvID, "bob", "bob-device")
	if err != nil {
		t.Fatalf("AddMember: %v", err)
	}
	if len(commit) == 0 || len(welcome) == 0 {
		t.Fatal("AddMember must return a commit and a welcome")
	}
	if conversation, err := bobEngine.JoinGroup(ctx, welcome); err != nil {
		t.Fatalf("JoinGroup: %v", err)
	} else if conversation != mlsWiringConvID {
		t.Fatalf("joined conversation = %q, want %q", conversation, mlsWiringConvID)
	}

	alice := &Conversation{}
	alice.SetE2EEPolicy(E2EEPolicy{MLSEngine: aliceEngine, Required: true})
	bob := &Conversation{}
	bob.SetE2EEPolicy(E2EEPolicy{MLSEngine: bobEngine, Required: true})

	out := &sdkws.MsgData{
		ClientMsgID: "msg-1",
		SendID:      "alice",
		GroupID:     "group-1",
		SessionType: constant.ReadGroupChatType,
		ContentType: constant.Text,
		Content:     []byte(`{"text":"hello group"}`),
	}
	if err := alice.sealOutbound(ctx, out, mlsWiringConvID); err != nil {
		t.Fatalf("alice sealOutbound: %v", err)
	}
	if len(out.Content) != 0 {
		t.Fatalf("the wire message still carries a body: %q", out.Content)
	}
	env := out.GetE2EeEnvelope()
	if env == nil || env.Mls == nil || len(env.Mls.Message) == 0 {
		t.Fatal("the wire message carries no MLS message")
	}
	if strings.Contains(string(env.Mls.Message), "hello group") {
		t.Fatal("the ciphertext carries the plaintext")
	}

	// The server forwards the envelope without touching it.
	inbound := &sdkws.MsgData{
		ClientMsgID:  "msg-1",
		ServerMsgID:  "server-1",
		SendID:       "alice",
		GroupID:      "group-1",
		SessionType:  constant.ReadGroupChatType,
		ContentType:  constant.Text,
		E2EeEnvelope: env,
	}
	got := bob.openInbound(ctx, mlsWiringConvID, inbound)
	if got.Skip || got.Err != nil || !got.Decrypted {
		t.Fatalf("bob openInbound: Skip=%v Err=%v Decrypted=%v", got.Skip, got.Err, got.Decrypted)
	}
	if string(inbound.Content) != `{"text":"hello group"}` {
		t.Fatalf("bob decrypted %q", inbound.Content)
	}
	if inbound.GetE2EeEnvelope() != nil {
		t.Fatal("the envelope survived decryption")
	}

	// Bob replies in the same epoch.
	reply := &sdkws.MsgData{
		ClientMsgID: "msg-2",
		SendID:      "bob",
		GroupID:     "group-1",
		SessionType: constant.ReadGroupChatType,
		ContentType: constant.Text,
		Content:     []byte(`{"text":"hello alice"}`),
	}
	if err := bob.sealOutbound(ctx, reply, mlsWiringConvID); err != nil {
		t.Fatalf("bob sealOutbound: %v", err)
	}
	back := &sdkws.MsgData{
		ClientMsgID:  "msg-2",
		ServerMsgID:  "server-2",
		SendID:       "bob",
		GroupID:      "group-1",
		SessionType:  constant.ReadGroupChatType,
		ContentType:  constant.Text,
		E2EeEnvelope: reply.GetE2EeEnvelope(),
	}
	gotBack := alice.openInbound(ctx, mlsWiringConvID, back)
	if gotBack.Skip || gotBack.Err != nil {
		t.Fatalf("alice openInbound: Skip=%v Err=%v", gotBack.Skip, gotBack.Err)
	}
	if string(back.Content) != `{"text":"hello alice"}` {
		t.Fatalf("alice decrypted %q", back.Content)
	}
}

// A group message must never be sent in the clear while encryption is
// required and no MLS engine is installed.
func TestWiringRefusesAGroupMessageWithoutAnMLSEngine(t *testing.T) {
	ctx := context.Background()
	c := &Conversation{}
	c.SetE2EEPolicy(E2EEPolicy{Required: true})

	out := &sdkws.MsgData{
		ClientMsgID: "msg-1",
		SendID:      "alice",
		GroupID:     "group-1",
		SessionType: constant.ReadGroupChatType,
		ContentType: constant.Text,
		Content:     []byte(`{"text":"hello"}`),
	}
	if err := c.sealOutbound(ctx, out, mlsWiringConvID); err == nil {
		t.Fatal("a group message without an MLS engine must be refused")
	}
	if out.GetE2EeEnvelope() != nil || len(out.Content) == 0 {
		t.Fatal("a refused message must be left untouched")
	}
}
