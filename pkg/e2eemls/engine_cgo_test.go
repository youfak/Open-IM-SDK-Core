//go:build e2ee_cgo

package e2eemls

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/openimsdk/openim-sdk-core/v3/pkg/crypto"
	"github.com/openimsdk/openim-sdk-core/v3/pkg/deviceapi"
	"github.com/openimsdk/openim-sdk-core/v3/pkg/devicesig"
	"github.com/openimsdk/openim-sdk-core/v3/pkg/identity"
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

	// The signed revocation evidence of the accounts this directory publishes.
	notices   map[string][]*pbdevice.DeviceRevocationNotice
	revokeErr error
	verifier  *deviceapi.Client

	// groups is the membership a server would list for a conversation.
	groups *fakeGroupAuthority
}

func newFakeDirectory() *fakeDirectory {
	d := &fakeDirectory{
		entries:  make(map[string]map[string]*pbdevice.PublicKeyDirectoryEntry),
		packages: make(map[string][]*pbdevice.KeyPackage),
		notices:  make(map[string][]*pbdevice.DeviceRevocationNotice),
		nowMs:    1_700_000_000_000,
		groups:   newFakeGroupAuthority(),
	}
	// The evidence of a test is verified by the production verifier, so a
	// test can never accept evidence the product would refuse.
	signer, err := newTestSigner()
	if err != nil {
		panic("e2eemls test: " + err.Error())
	}
	client, err := deviceapi.New(signer, deviceapi.Config{
		TenantID: testTenant,
		UserID:   "verifier",
		Verify:   testVerifyEd25519,
	})
	if err != nil {
		panic("e2eemls test: " + err.Error())
	}
	d.verifier = client
	return d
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

// testTenant is the tenant every signature of these tests is bound to.
const testTenant = "tenant-1"

// testSigner is the device signing capability of a directory entry the tests
// publish, so that revocation evidence can be signed and verified.
type testSigner struct {
	deviceID   identity.DeviceID
	keyVersion uint32
	pub        ed25519.PublicKey
	priv       ed25519.PrivateKey
}

func (s *testSigner) DeviceID() identity.DeviceID { return s.deviceID }
func (s *testSigner) KeyVersion() uint32          { return s.keyVersion }
func (s *testSigner) PublicKey() []byte           { return append([]byte(nil), s.pub...) }
func (s *testSigner) Sign(message []byte) ([]byte, error) {
	return ed25519.Sign(s.priv, message), nil
}

func newTestSigner() (*testSigner, error) {
	deviceID, err := identity.NewDeviceID()
	if err != nil {
		return nil, err
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	return &testSigner{deviceID: deviceID, keyVersion: 1, pub: pub, priv: priv}, nil
}

// testVerifyEd25519 checks one signature with the standard library, so that
// these tests do not depend on the crypto core of the build.
func testVerifyEd25519(publicKey, message, signature []byte) error {
	if len(publicKey) != ed25519.PublicKeySize || len(signature) != ed25519.SignatureSize {
		return errors.New("e2eemls test: wrong key or signature length")
	}
	if !ed25519.Verify(ed25519.PublicKey(publicKey), message, signature) {
		return errors.New("e2eemls test: the signature does not verify")
	}
	return nil
}

// publishSigningDevice publishes one more device of an account, with a real
// device signing key, and returns the signer of that device. An empty
// deviceID publishes the device under the identifier of the signer.
func (d *fakeDirectory) publishSigningDevice(t *testing.T, userID, deviceID string) *testSigner {
	t.Helper()
	signer, err := newTestSigner()
	if err != nil {
		t.Fatalf("newTestSigner: %v", err)
	}
	if deviceID == "" {
		deviceID = signer.deviceID.String()
	} else {
		signer.deviceID = identity.DeviceID(deviceID)
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.entries[userID] == nil {
		d.entries[userID] = make(map[string]*pbdevice.PublicKeyDirectoryEntry)
	}
	d.entries[userID][deviceID] = &pbdevice.PublicKeyDirectoryEntry{
		UserID:                userID,
		DeviceID:              deviceID,
		IdentityPublicKey:     []byte("signal-identity-" + deviceID),
		SigningPublicKey:      append([]byte(nil), signer.pub...),
		MlsSignaturePublicKey: []byte("mls-signature-" + deviceID),
		KeyVersion:            int64(signer.keyVersion),
		ExpiresAt:             d.nowMs + 3_600_000,
		DirectoryVersion:      1,
		Sequence:              1,
	}
	return signer
}

// signedRevocation builds the evidence of one revocation, signed by revoker,
// exactly as the server records it.
func signedRevocation(t *testing.T, userID, deviceID string, revoker *testSigner) *pbdevice.DeviceRevocationNotice {
	t.Helper()
	return signedRevocationBy(t, userID, deviceID, revoker, revoker.priv)
}

// signedRevocationBy builds the evidence of one revocation whose signature is
// produced by key, which is not necessarily the key of revoker.
func signedRevocationBy(t *testing.T, userID, deviceID string, revoker *testSigner, key ed25519.PrivateKey) *pbdevice.DeviceRevocationNotice {
	t.Helper()
	const issuedAt = int64(1_700_000_000_000)
	operationID := "op-revoke-" + deviceID
	expected := int64(1)
	input, err := devicesig.RevokeSigningInput(devicesig.Header{
		TenantID:    testTenant,
		UserID:      userID,
		OperationID: operationID,
		IssuedAt:    issuedAt,
		ExpiresAt:   issuedAt + 60000,
	}, revoker.DeviceID().String(), deviceID, expected, true, false, "lost")
	if err != nil {
		t.Fatalf("RevokeSigningInput: %v", err)
	}
	return &pbdevice.DeviceRevocationNotice{
		UserID:                   userID,
		DeviceID:                 deviceID,
		RevokedAt:                issuedAt,
		Reason:                   "lost",
		TrustVersion:             2,
		RevokesTrust:             true,
		DirectoryVersion:         2,
		RevokedByDeviceID:        revoker.DeviceID().String(),
		RevocationSignature:      ed25519.Sign(key, input),
		SignatureAlgorithm:       pbdevice.SignatureAlgorithm_SIGNATURE_ALGORITHM_ED25519,
		SignatureInputVersion:    devicesig.SignatureInputVersion,
		TenantID:                 testTenant,
		OperationID:              operationID,
		IssuedAt:                 issuedAt,
		ExpiresAt:                issuedAt + 60000,
		ExpectedDirectoryVersion: expected,
		AuthorizingKeyVersion:    int64(revoker.keyVersion),
		RevokedDeviceID:          deviceID,
	}
}

// appendNotice records one notice as the evidence of an account.
func (d *fakeDirectory) appendNotice(userID string, notice *pbdevice.DeviceRevocationNotice) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.notices[userID] = append(d.notices[userID], notice)
}

// setRevocationError makes every evidence read fail.
func (d *fakeDirectory) setRevocationError(err error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.revokeErr = err
}

// ListRevocations serves the recorded evidence of one account.
func (d *fakeDirectory) ListRevocations(_ context.Context, targetUserID string, sinceDirectoryVersion int64, limit int32) (*pbdevice.ListDeviceRevocationsResp, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.revokeErr != nil {
		return nil, d.revokeErr
	}
	if limit <= 0 {
		limit = 100
	}
	var page []*pbdevice.DeviceRevocationNotice
	var highest int64
	for _, notice := range d.notices[targetUserID] {
		if notice.DirectoryVersion <= sinceDirectoryVersion {
			continue
		}
		if int32(len(page)) >= limit {
			break
		}
		page = append(page, notice)
		if notice.DirectoryVersion > highest {
			highest = notice.DirectoryVersion
		}
	}
	hasMore := false
	for _, notice := range d.notices[targetUserID] {
		if notice.DirectoryVersion > sinceDirectoryVersion && notice.DirectoryVersion > highest {
			hasMore = true
			break
		}
	}
	version := highest
	if version == 0 {
		version = 1
	}
	return &pbdevice.ListDeviceRevocationsResp{
		Notices:          page,
		DirectoryVersion: version,
		HasMore:          hasMore,
		Checkpoint:       &pbdevice.DirectoryCheckpoint{DirectoryVersion: version, Sequence: 1},
	}, nil
}

// VerifyRevocationNotice verifies one notice with the production verifier.
func (d *fakeDirectory) VerifyRevocationNotice(notice *pbdevice.DeviceRevocationNotice, revokerSigningPublicKey []byte) error {
	return d.verifier.VerifyRevocationNotice(notice, revokerSigningPublicKey)
}

// fakeGroupAuthority is the membership a server would list for a group. Every
// account is a member until a test says otherwise, and a read that is made to
// fail reports the failure instead of an empty group. The whole membership of
// the group is served only when a test named it.
type fakeGroupAuthority struct {
	mu      sync.Mutex
	absent  map[string]bool
	members []string
	served  bool
	err     error
	queries int
}

func newFakeGroupAuthority() *fakeGroupAuthority {
	return &fakeGroupAuthority{absent: make(map[string]bool)}
}

// setMembers names the accounts the server lists as members of the group.
func (a *fakeGroupAuthority) setMembers(accounts ...string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.members = append([]string(nil), accounts...)
	a.served = true
}

// leave makes one account a member the server no longer lists.
func (a *fakeGroupAuthority) leave(account string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.absent[account] = true
	if a.served {
		kept := make([]string, 0, len(a.members))
		for _, member := range a.members {
			if member != account {
				kept = append(kept, member)
			}
		}
		a.members = kept
	}
}

// setError makes every membership read fail.
func (a *fakeGroupAuthority) setError(err error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.err = err
}

// read returns how many membership reads were answered.
func (a *fakeGroupAuthority) read() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.queries
}

// AccountsInGroup lists the accounts the server holds in the group.
func (a *fakeGroupAuthority) AccountsInGroup(_ context.Context, _ string, accounts []string) ([]string, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.queries++
	if a.err != nil {
		return nil, a.err
	}
	listed := make([]string, 0, len(accounts))
	for _, account := range accounts {
		if account == "" || a.absent[account] {
			continue
		}
		listed = append(listed, account)
	}
	return listed, nil
}

// GroupMembers lists every account the server holds in the group.
func (a *fakeGroupAuthority) GroupMembers(_ context.Context, _ string) ([]string, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.queries++
	if a.err != nil {
		return nil, a.err
	}
	if !a.served {
		return nil, errors.New("e2eemls test: this fake serves no membership list")
	}
	return append([]string(nil), a.members...), nil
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
		Local:          crypto.LocalContext{UserID: userID, DeviceID: deviceID},
		CipherSuite:    CipherSuite,
		GroupAuthority: dir.groups,
		Now:            func() time.Time { return time.UnixMilli(dir.nowMs) },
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
