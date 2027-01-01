//go:build e2ee_cgo

package e2eemls

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/openimsdk/openim-sdk-core/v3/pkg/crypto"
	"github.com/openimsdk/openim-sdk-core/v3/pkg/deviceapi"
	pbdevice "github.com/openimsdk/protocol/device"
	pbe2ee "github.com/openimsdk/protocol/e2ee"
)

const testConversation = "g_group-1"

// memStateStore is an in-memory crypto.MLSStateStore for tests only.
type memStateStore struct {
	mu    sync.Mutex
	blobs map[string][]byte
}

func newMemStateStore() *memStateStore {
	return &memStateStore{blobs: make(map[string][]byte)}
}

func (s *memStateStore) LoadMLSState(_ context.Context, identity []byte) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	blob, ok := s.blobs[string(identity)]
	if !ok {
		return nil, crypto.ErrMLSStateNotFound
	}
	return append([]byte(nil), blob...), nil
}

func (s *memStateStore) SaveMLSState(_ context.Context, identity []byte, state []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.blobs[string(identity)] = append([]byte(nil), state...)
	return nil
}

func (s *memStateStore) DeleteMLSState(_ context.Context, identity []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.blobs, string(identity))
	return nil
}

// fakeDirectory is a device directory that verifies nothing: it stands in for
// the verified surface of package deviceapi.
type fakeDirectory struct {
	mu       sync.Mutex
	entries  map[string]map[string]*pbdevice.PublicKeyDirectoryEntry
	packages map[string][]*pbdevice.KeyPackage
	uploads  []deviceapi.KeyPackageUpload
	nowMs    int64
}

func newFakeDirectory() *fakeDirectory {
	return &fakeDirectory{
		entries:  make(map[string]map[string]*pbdevice.PublicKeyDirectoryEntry),
		packages: make(map[string][]*pbdevice.KeyPackage),
		nowMs:    1_700_000_000_000,
	}
}

func (d *fakeDirectory) publish(userID, deviceID string, mlsSignaturePublicKey []byte) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.entries[userID] == nil {
		d.entries[userID] = make(map[string]*pbdevice.PublicKeyDirectoryEntry)
	}
	d.entries[userID][deviceID] = &pbdevice.PublicKeyDirectoryEntry{
		UserID:                userID,
		DeviceID:              deviceID,
		IdentityPublicKey:     []byte("signal-identity-" + deviceID),
		SigningPublicKey:      []byte("device-signing-" + deviceID),
		MlsSignaturePublicKey: append([]byte(nil), mlsSignaturePublicKey...),
		ExpiresAt:             d.nowMs + 3_600_000,
		DirectoryVersion:      1,
		Sequence:              1,
	}
}

func (d *fakeDirectory) unpublish(userID, deviceID string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	delete(d.entries[userID], deviceID)
}

func (d *fakeDirectory) setMLSSignaturePublicKey(userID, deviceID string, key []byte) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if entry, ok := d.entries[userID][deviceID]; ok {
		entry.MlsSignaturePublicKey = append([]byte(nil), key...)
	}
}

func (d *fakeDirectory) VerifiedDirectoryEntries(_ context.Context, targetUserID string, _ int64, _ int32) (*pbdevice.GetDirectoryEntriesResp, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	entries := make([]*pbdevice.PublicKeyDirectoryEntry, 0, len(d.entries[targetUserID]))
	for _, entry := range d.entries[targetUserID] {
		entries = append(entries, entry)
	}
	return &pbdevice.GetDirectoryEntriesResp{
		Entries:          entries,
		DirectoryVersion: 1,
		HasMore:          false,
		Checkpoint:       &pbdevice.DirectoryCheckpoint{DirectoryVersion: 1, Sequence: 1},
	}, nil
}

func (d *fakeDirectory) FetchVerifiedKeyPackage(_ context.Context, req deviceapi.KeyPackageFetch, _ []byte) (*pbdevice.FetchKeyPackageResp, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	key := fmt.Sprintf("%s|%s|%s|%s", req.TargetUserID, req.TargetDeviceID, req.Protocol, req.CipherSuite)
	list := d.packages[key]
	if len(list) == 0 {
		return &pbdevice.FetchKeyPackageResp{Exhausted: true}, nil
	}
	pkg := list[0]
	d.packages[key] = list[1:]
	return &pbdevice.FetchKeyPackageResp{KeyPackage: pkg, Remaining: int32(len(d.packages[key]))}, nil
}

func (d *fakeDirectory) UploadKeyPackages(_ context.Context, packages []deviceapi.KeyPackageUpload) (*pbdevice.UploadKeyPackagesResp, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, pkg := range packages {
		d.uploads = append(d.uploads, pkg)
	}
	return &pbdevice.UploadKeyPackagesResp{Accepted: int32(len(packages)), Remaining: int32(len(packages))}, nil
}

// store records an uploaded package for the device that uploaded it.
func (d *fakeDirectory) store(userID, deviceID string, pkg deviceapi.KeyPackageUpload) {
	d.mu.Lock()
	defer d.mu.Unlock()
	key := fmt.Sprintf("%s|%s|%s|%s", userID, deviceID, pkg.Protocol, pkg.CipherSuite)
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

func (d *fakeDirectory) uploaded() []deviceapi.KeyPackageUpload {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]deviceapi.KeyPackageUpload(nil), d.uploads...)
}

// testEngine is one device with its engine and the directory entry it
// publishes.
type testEngine struct {
	engine   *Engine
	device   crypto.MLSStateDevice
	userID   string
	deviceID string
	dir      *fakeDirectory
}

func newTestEngine(t *testing.T, dir *fakeDirectory, userID, deviceID string) *testEngine {
	t.Helper()
	ctx := context.Background()
	identity, err := DeviceIdentity(userID, deviceID)
	if err != nil {
		t.Fatalf("DeviceIdentity: %v", err)
	}
	device, err := crypto.OpenMLSDevice(ctx, identity, newMemStateStore())
	if err != nil {
		t.Fatalf("OpenMLSDevice: %v", err)
	}
	engine, err := NewEngine(device, dir, Config{
		Local:       crypto.LocalContext{UserID: userID, DeviceID: deviceID},
		CipherSuite: CipherSuite,
		Now:         func() time.Time { return time.UnixMilli(dir.nowMs) },
	})
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	t.Cleanup(func() { _ = engine.Close() })

	signatureKey, err := device.SignaturePublicKey()
	if err != nil {
		t.Fatalf("SignaturePublicKey: %v", err)
	}
	dir.publish(userID, deviceID, signatureKey)
	return &testEngine{engine: engine, device: device, userID: userID, deviceID: deviceID, dir: dir}
}

// publishKeyPackages uploads count packages and records them in the directory
// under the uploading device.
func (e *testEngine) publishKeyPackages(t *testing.T, count int) {
	t.Helper()
	ctx := context.Background()
	before := len(e.dir.uploaded())
	if err := e.engine.PublishKeyPackages(ctx, count); err != nil {
		t.Fatalf("PublishKeyPackages: %v", err)
	}
	uploaded := e.dir.uploaded()
	if len(uploaded)-before != count {
		t.Fatalf("uploaded %d packages, want %d", len(uploaded)-before, count)
	}
	for _, pkg := range uploaded[before:] {
		e.dir.store(e.userID, e.deviceID, pkg)
	}
}

// addMember adds one device to the group of the test conversation and joins
// the new member from the Welcome.
func addMember(t *testing.T, adder, joiner *testEngine) {
	t.Helper()
	ctx := context.Background()
	commit, welcome, err := adder.engine.AddMember(ctx, testConversation, joiner.userID, joiner.deviceID)
	if err != nil {
		t.Fatalf("AddMember: %v", err)
	}
	if len(commit) == 0 || len(welcome) == 0 {
		t.Fatal("AddMember must return a commit and a welcome")
	}
	conversation, err := joiner.engine.JoinGroup(ctx, welcome)
	if err != nil {
		t.Fatalf("JoinGroup: %v", err)
	}
	if conversation != testConversation {
		t.Fatalf("JoinGroup conversation = %q, want %q", conversation, testConversation)
	}
}

func TestMLSTwoDevicesCompleteAGroupHandshake(t *testing.T) {
	dir := newFakeDirectory()
	alice := newTestEngine(t, dir, "alice", "device-a")
	bob := newTestEngine(t, dir, "bob", "device-b")
	ctx := context.Background()

	if err := alice.engine.CreateGroup(ctx, testConversation); err != nil {
		t.Fatalf("CreateGroup: %v", err)
	}
	bob.publishKeyPackages(t, 1)
	addMember(t, alice, bob)

	plaintext := []byte("the group message")
	env, err := alice.engine.Encrypt(ctx, Message{
		ConversationID: testConversation,
		MessageID:      "msg-1",
		Plaintext:      plaintext,
	})
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	if env.Protocol != pbe2ee.ProtocolKind_PROTOCOL_KIND_MLS {
		t.Fatalf("envelope protocol = %v, want MLS", env.Protocol)
	}
	if env.Mls == nil || len(env.Mls.Message) == 0 {
		t.Fatal("the envelope must carry an MLS message")
	}
	if env.Mls.Kind != pbe2ee.MLSMessageKind_MLS_MESSAGE_KIND_APPLICATION {
		t.Fatalf("envelope kind = %v, want APPLICATION", env.Mls.Kind)
	}

	opened, err := bob.engine.Decrypt(ctx, env)
	if err != nil {
		t.Fatalf("Decrypt: %v", err)
	}
	if !bytes.Equal(opened.Plaintext, plaintext) {
		t.Fatalf("plaintext = %q, want %q", opened.Plaintext, plaintext)
	}
	if opened.Sender.UserID != "alice" || opened.Sender.DeviceID != "device-a" {
		t.Fatalf("sender = %+v, want alice/device-a", opened.Sender)
	}
	if opened.ConversationID != testConversation {
		t.Fatalf("conversation = %q, want %q", opened.ConversationID, testConversation)
	}
}

func TestMLSEnvelopeOfAnotherProtocolOrSuiteIsRefused(t *testing.T) {
	dir := newFakeDirectory()
	alice := newTestEngine(t, dir, "alice", "device-a")
	bob := newTestEngine(t, dir, "bob", "device-b")
	ctx := context.Background()

	if err := alice.engine.CreateGroup(ctx, testConversation); err != nil {
		t.Fatalf("CreateGroup: %v", err)
	}
	bob.publishKeyPackages(t, 1)
	addMember(t, alice, bob)
	env, err := alice.engine.Encrypt(ctx, Message{
		ConversationID: testConversation,
		MessageID:      "msg-1",
		Plaintext:      []byte("body"),
	})
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}

	for name, mutate := range map[string]func(*pbe2ee.EncryptedEnvelope){
		"another protocol": func(e *pbe2ee.EncryptedEnvelope) {
			e.Protocol = pbe2ee.ProtocolKind_PROTOCOL_KIND_SIGNAL
		},
		"another cipher suite":     func(e *pbe2ee.EncryptedEnvelope) { e.CipherSuite = "another-suite" },
		"another envelope version": func(e *pbe2ee.EncryptedEnvelope) { e.EnvelopeVersion = 2 },
		"no mls message":           func(e *pbe2ee.EncryptedEnvelope) { e.Mls = nil },
		"a commit kind": func(e *pbe2ee.EncryptedEnvelope) {
			e.Mls.Kind = pbe2ee.MLSMessageKind_MLS_MESSAGE_KIND_COMMIT
		},
	} {
		tampered := &pbe2ee.EncryptedEnvelope{
			EnvelopeVersion: env.EnvelopeVersion,
			Protocol:        env.Protocol,
			CipherSuite:     env.CipherSuite,
			SenderUserID:    env.SenderUserID,
			SenderDeviceID:  env.SenderDeviceID,
			ConversationID:  env.ConversationID,
			Mls:             &pbe2ee.MLSMessage{Message: env.Mls.Message, GroupID: env.Mls.GroupID, Epoch: env.Mls.Epoch, Kind: env.Mls.Kind},
			SentAt:          env.SentAt,
		}
		mutate(tampered)
		if _, err := bob.engine.Decrypt(ctx, tampered); err == nil {
			t.Fatalf("%s must be refused", name)
		}
	}
}

func TestMLSEnvelopeForAnotherConversationIsRefused(t *testing.T) {
	dir := newFakeDirectory()
	alice := newTestEngine(t, dir, "alice", "device-a")
	bob := newTestEngine(t, dir, "bob", "device-b")
	ctx := context.Background()

	if err := alice.engine.CreateGroup(ctx, testConversation); err != nil {
		t.Fatalf("CreateGroup: %v", err)
	}
	bob.publishKeyPackages(t, 1)
	addMember(t, alice, bob)
	env, err := alice.engine.Encrypt(ctx, Message{
		ConversationID: testConversation,
		MessageID:      "msg-1",
		Plaintext:      []byte("body"),
	})
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}

	// The envelope names another conversation than the group it was sealed in.
	other, err := GroupID("g_group-2")
	if err != nil {
		t.Fatalf("GroupID: %v", err)
	}
	env.Mls.GroupID = string(other)
	if _, err := bob.engine.Decrypt(ctx, env); err == nil {
		t.Fatal("an envelope whose group does not belong to its conversation must be refused")
	}
}

func TestMLSSenderThatIsNoLongerPublishedIsRefused(t *testing.T) {
	dir := newFakeDirectory()
	alice := newTestEngine(t, dir, "alice", "device-a")
	bob := newTestEngine(t, dir, "bob", "device-b")
	ctx := context.Background()

	if err := alice.engine.CreateGroup(ctx, testConversation); err != nil {
		t.Fatalf("CreateGroup: %v", err)
	}
	bob.publishKeyPackages(t, 1)
	addMember(t, alice, bob)
	env, err := alice.engine.Encrypt(ctx, Message{
		ConversationID: testConversation,
		MessageID:      "msg-1",
		Plaintext:      []byte("body"),
	})
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}

	dir.unpublish("alice", "device-a")
	if _, err := bob.engine.Decrypt(ctx, env); !errors.Is(err, ErrSenderNotEligible) {
		t.Fatalf("Decrypt error = %v, want ErrSenderNotEligible", err)
	}
}

func TestMLSLocalDeviceThatIsNoLongerPublishedCannotSend(t *testing.T) {
	dir := newFakeDirectory()
	alice := newTestEngine(t, dir, "alice", "device-a")
	bob := newTestEngine(t, dir, "bob", "device-b")
	ctx := context.Background()

	if err := alice.engine.CreateGroup(ctx, testConversation); err != nil {
		t.Fatalf("CreateGroup: %v", err)
	}
	bob.publishKeyPackages(t, 1)
	addMember(t, alice, bob)

	dir.unpublish("alice", "device-a")
	if _, err := alice.engine.Encrypt(ctx, Message{
		ConversationID: testConversation,
		MessageID:      "msg-1",
		Plaintext:      []byte("body"),
	}); !errors.Is(err, ErrLocalDeviceNotEligible) {
		t.Fatalf("Encrypt error = %v, want ErrLocalDeviceNotEligible", err)
	}
}

func TestMLSKeyPackageOfAnotherDeviceIsRefused(t *testing.T) {
	dir := newFakeDirectory()
	alice := newTestEngine(t, dir, "alice", "device-a")
	bob := newTestEngine(t, dir, "bob", "device-b")
	ctx := context.Background()

	if err := alice.engine.CreateGroup(ctx, testConversation); err != nil {
		t.Fatalf("CreateGroup: %v", err)
	}
	bob.publishKeyPackages(t, 1)

	// The directory entry of bob now names another MLS signature key than the
	// one its KeyPackage carries.
	dir.setMLSSignaturePublicKey("bob", "device-b", []byte("another-signature-key"))
	if _, _, err := alice.engine.AddMember(ctx, testConversation, "bob", "device-b"); !errors.Is(err, ErrKeyPackageRejected) {
		t.Fatalf("AddMember error = %v, want ErrKeyPackageRejected", err)
	}
}

func TestMLSCommitAdvancesTheEpochOfEveryMember(t *testing.T) {
	dir := newFakeDirectory()
	alice := newTestEngine(t, dir, "alice", "device-a")
	bob := newTestEngine(t, dir, "bob", "device-b")
	charlie := newTestEngine(t, dir, "charlie", "device-c")
	ctx := context.Background()

	if err := alice.engine.CreateGroup(ctx, testConversation); err != nil {
		t.Fatalf("CreateGroup: %v", err)
	}
	bob.publishKeyPackages(t, 1)
	addMember(t, alice, bob)

	epochBefore, err := bob.engine.Epoch(testConversation)
	if err != nil {
		t.Fatalf("Epoch: %v", err)
	}

	charlie.publishKeyPackages(t, 1)
	commit, welcome, err := alice.engine.AddMember(ctx, testConversation, "charlie", "device-c")
	if err != nil {
		t.Fatalf("AddMember charlie: %v", err)
	}
	if _, err := charlie.engine.JoinGroup(ctx, welcome); err != nil {
		t.Fatalf("JoinGroup charlie: %v", err)
	}

	epochAfter, err := bob.engine.ProcessCommit(ctx, testConversation, commit)
	if err != nil {
		t.Fatalf("ProcessCommit: %v", err)
	}
	if epochAfter <= epochBefore {
		t.Fatalf("epoch after the commit = %d, want more than %d", epochAfter, epochBefore)
	}

	plaintext := []byte("after the commit")
	env, err := alice.engine.Encrypt(ctx, Message{
		ConversationID: testConversation,
		MessageID:      "msg-2",
		Plaintext:      plaintext,
	})
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	for name, engine := range map[string]*Engine{"bob": bob.engine, "charlie": charlie.engine} {
		opened, err := engine.Decrypt(ctx, env)
		if err != nil {
			t.Fatalf("%s Decrypt: %v", name, err)
		}
		if !bytes.Equal(opened.Plaintext, plaintext) {
			t.Fatalf("%s plaintext = %q, want %q", name, opened.Plaintext, plaintext)
		}
	}
}

func TestMLSPublishKeyPackagesUploadsMLSMaterial(t *testing.T) {
	dir := newFakeDirectory()
	alice := newTestEngine(t, dir, "alice", "device-a")
	ctx := context.Background()

	if err := alice.engine.PublishKeyPackages(ctx, 3); err != nil {
		t.Fatalf("PublishKeyPackages: %v", err)
	}
	uploaded := dir.uploaded()
	if len(uploaded) != 3 {
		t.Fatalf("uploaded %d packages, want 3", len(uploaded))
	}
	seen := make(map[string]bool, len(uploaded))
	for _, pkg := range uploaded {
		if pkg.Protocol != ProtocolMLS {
			t.Fatalf("package protocol = %q, want %q", pkg.Protocol, ProtocolMLS)
		}
		if pkg.CipherSuite != CipherSuite {
			t.Fatalf("package cipher suite = %q, want %q", pkg.CipherSuite, CipherSuite)
		}
		if !pkg.OneTime {
			t.Fatal("an MLS key package must be uploaded as one-time material")
		}
		if len(pkg.Material) == 0 || pkg.KeyPackageID == "" {
			t.Fatal("a package must carry material and an identifier")
		}
		if seen[pkg.KeyPackageID] {
			t.Fatalf("the identifier %q was uploaded twice", pkg.KeyPackageID)
		}
		seen[pkg.KeyPackageID] = true
	}
}

func TestMLSEngineRefusesAnUnknownCipherSuite(t *testing.T) {
	dir := newFakeDirectory()
	identity, err := DeviceIdentity("alice", "device-a")
	if err != nil {
		t.Fatalf("DeviceIdentity: %v", err)
	}
	device, err := crypto.OpenMLSDevice(context.Background(), identity, newMemStateStore())
	if err != nil {
		t.Fatalf("OpenMLSDevice: %v", err)
	}
	t.Cleanup(func() { _ = device.Close() })

	if _, err := NewEngine(device, dir, Config{
		Local:       crypto.LocalContext{UserID: "alice", DeviceID: "device-a"},
		CipherSuite: "another-suite",
	}); err == nil {
		t.Fatal("an unknown cipher suite must be refused")
	}
}

func TestMLSDeviceIdentityAndGroupIDAreUnambiguous(t *testing.T) {
	first, err := DeviceIdentity("ab", "c")
	if err != nil {
		t.Fatalf("DeviceIdentity: %v", err)
	}
	second, err := DeviceIdentity("a", "bc")
	if err != nil {
		t.Fatalf("DeviceIdentity: %v", err)
	}
	if bytes.Equal(first, second) {
		t.Fatal("two different (account, device) pairs must not share an identity")
	}
	if _, err := DeviceIdentity("", "device"); err == nil {
		t.Fatal("an empty account must be refused")
	}
	if _, err := DeviceIdentity("alice", ""); err == nil {
		t.Fatal("an empty device must be refused")
	}

	groupID, err := GroupID(testConversation)
	if err != nil {
		t.Fatalf("GroupID: %v", err)
	}
	conversation, err := ConversationIDOf(groupID)
	if err != nil {
		t.Fatalf("ConversationIDOf: %v", err)
	}
	if conversation != testConversation {
		t.Fatalf("conversation = %q, want %q", conversation, testConversation)
	}
	if _, err := GroupID(""); err == nil {
		t.Fatal("an empty conversation must be refused")
	}
	if _, err := ConversationIDOf([]byte("not a group id")); err == nil {
		t.Fatal("a foreign group id must be refused")
	}
}
