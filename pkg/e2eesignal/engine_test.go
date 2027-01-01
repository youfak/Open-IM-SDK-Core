package e2eesignal

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/openimsdk/openim-sdk-core/v3/pkg/crypto"
	"github.com/openimsdk/openim-sdk-core/v3/pkg/deviceapi"
	pbdevice "github.com/openimsdk/protocol/device"
	pbe2ee "github.com/openimsdk/protocol/e2ee"
)

const (
	testNowMs      int64 = 1_735_689_600_000
	testSuite            = "signal/pqxdh-triple-ratchet/v1"
	testConversation     = "single:alice:bob"
)

// fakeProvider records what the engine asked for. It never performs
// cryptography: the real path is covered by the e2ee_cgo tests of pkg/crypto.
type fakeProvider struct {
	identity   []byte
	sessions   map[string]bool
	bundleID   int
	sealed     []crypto.SealedDevice
	sealErr    error
	openCalls  []crypto.OpenV2Request
	openResult []byte
	openErr    error
	closed     bool
}

func newFakeProvider() *fakeProvider {
	return &fakeProvider{
		identity:   []byte("local-identity"),
		sessions:   map[string]bool{},
		openResult: []byte("plaintext"),
	}
}

func (f *fakeProvider) Kind() crypto.Kind { return crypto.KindSignal }

func (f *fakeProvider) Ready() error { return nil }

func (f *fakeProvider) IdentityPublicKey() ([]byte, error) { return f.identity, nil }

func (f *fakeProvider) PreKeyBundle(nowMs int64) ([]byte, string, error) {
	f.bundleID++
	return []byte("bundle"), "keyid-" + string(rune('0'+f.bundleID)), nil
}

func (f *fakeProvider) HasSession(remote crypto.SignalAddress) (bool, error) {
	return f.sessions[remote.Account()], nil
}

func (f *fakeProvider) SealV2(ctx context.Context, req *crypto.SealV2Request) (*crypto.SealV2Result, error) {
	if f.sealErr != nil {
		return nil, f.sealErr
	}
	out := make([]crypto.SealedDevice, 0, len(req.Targets))
	for _, t := range req.Targets {
		kind := crypto.SignalMessageKindWhisper
		if !f.sessions[t.Address.Account()] {
			kind = crypto.SignalMessageKindPreKey
			f.sessions[t.Address.Account()] = true
		}
		out = append(out, crypto.SealedDevice{
			TargetDeviceID: t.Address.DeviceID,
			Ciphertext:     []byte("ct:" + t.Address.DeviceID),
			Kind:           kind,
			KeyID:          t.KeyID,
		})
	}
	f.sealed = out
	return &crypto.SealV2Result{Devices: out}, nil
}

func (f *fakeProvider) OpenV2(ctx context.Context, req *crypto.OpenV2Request) (*crypto.OpenV2Result, error) {
	f.openCalls = append(f.openCalls, *req)
	if f.openErr != nil {
		return nil, f.openErr
	}
	return &crypto.OpenV2Result{Plaintext: f.openResult}, nil
}

func (f *fakeProvider) Close() error { f.closed = true; return nil }

// fakeDirectory serves already verified directory entries and key packages.
type fakeDirectory struct {
	entries   map[string][]*pbdevice.PublicKeyDirectoryEntry
	packages  map[string]*pbdevice.KeyPackage
	fetchErr  map[string]error
	fetches   []string
	uploads   [][]deviceapi.KeyPackageUpload
	uploadErr error
	// dirErr makes every directory read fail.
	dirErr error
	// pageFn replaces the default single page answer when it is set.
	pageFn func(targetUserID string, sinceSequence int64) (*pbdevice.GetDirectoryEntriesResp, error)
}

func lastSequenceOf(entries []*pbdevice.PublicKeyDirectoryEntry) int64 {
	var last int64
	for _, e := range entries {
		if e.GetSequence() > last {
			last = e.GetSequence()
		}
	}
	return last
}

func (d *fakeDirectory) VerifiedDirectoryEntries(ctx context.Context, targetUserID string, sinceSequence int64, limit int32) (*pbdevice.GetDirectoryEntriesResp, error) {
	if d.dirErr != nil {
		return nil, d.dirErr
	}
	if d.pageFn != nil {
		return d.pageFn(targetUserID, sinceSequence)
	}
	entries := d.entries[targetUserID]
	return &pbdevice.GetDirectoryEntriesResp{
		Entries:          entries,
		DirectoryVersion: 1,
		Checkpoint: &pbdevice.DirectoryCheckpoint{
			DirectoryVersion: 1,
			Sequence:         lastSequenceOf(entries),
		},
	}, nil
}

func (d *fakeDirectory) FetchVerifiedKeyPackage(ctx context.Context, req deviceapi.KeyPackageFetch, targetSigningPublicKey []byte) (*pbdevice.FetchKeyPackageResp, error) {
	d.fetches = append(d.fetches, req.TargetDeviceID)
	if err := d.fetchErr[req.TargetDeviceID]; err != nil {
		return nil, err
	}
	pkg, ok := d.packages[req.TargetDeviceID]
	if !ok {
		return nil, deviceapi.ErrKeyPackagesExhausted
	}
	return &pbdevice.FetchKeyPackageResp{KeyPackage: pkg}, nil
}

func (d *fakeDirectory) UploadKeyPackages(ctx context.Context, packages []deviceapi.KeyPackageUpload) (*pbdevice.UploadKeyPackagesResp, error) {
	if d.uploadErr != nil {
		return nil, d.uploadErr
	}
	d.uploads = append(d.uploads, packages)
	return &pbdevice.UploadKeyPackagesResp{Accepted: int32(len(packages))}, nil
}

func entry(userID, deviceID string, identity []byte, expiresAt int64) *pbdevice.PublicKeyDirectoryEntry {
	return &pbdevice.PublicKeyDirectoryEntry{
		UserID:            userID,
		DeviceID:          deviceID,
		IdentityPublicKey: identity,
		SigningPublicKey:  []byte("signing-" + deviceID),
		ExpiresAt:         expiresAt,
	}
}

func keyPackage(deviceID string, material []byte) *pbdevice.KeyPackage {
	return &pbdevice.KeyPackage{
		DeviceID:     deviceID,
		KeyPackageID: "pkg-" + deviceID,
		KeyPackage:   material,
		Protocol:     ProtocolSignal,
		CipherSuite:  testSuite,
		OneTime:      true,
	}
}

func newTestEngine(t *testing.T, provider *fakeProvider, dir *fakeDirectory) *Engine {
	t.Helper()
	engine, err := NewEngine(provider, dir, Config{
		Local:       crypto.LocalContext{UserID: "alice", DeviceID: "alice-1"},
		CipherSuite: testSuite,
		Now:         func() time.Time { return time.UnixMilli(testNowMs) },
	})
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	return engine
}

func TestEncryptProducesOneCiphertextPerAuthorizedDevice(t *testing.T) {
	provider := newFakeProvider()
	provider.sessions[crypto.SignalAddress{UserID: "bob", DeviceID: "bob-1"}.Account()] = true

	dir := &fakeDirectory{
		entries: map[string][]*pbdevice.PublicKeyDirectoryEntry{
			"bob": {
				entry("bob", "bob-1", []byte("identity-bob-1"), testNowMs+60_000),
				entry("bob", "bob-2", []byte("identity-bob-2"), testNowMs+60_000),
			},
			"alice": {
				entry("alice", "alice-1", []byte("local-identity"), testNowMs+60_000),
				entry("alice", "alice-2", []byte("identity-alice-2"), testNowMs+60_000),
			},
		},
		packages: map[string]*pbdevice.KeyPackage{
			"bob-2":   keyPackage("bob-2", []byte("bundle-bob-2")),
			"alice-2": keyPackage("alice-2", []byte("bundle-alice-2")),
		},
	}
	engine := newTestEngine(t, provider, dir)

	env, err := engine.Encrypt(context.Background(), Message{
		ConversationID: testConversation,
		MessageID:      "msg-1",
		PeerUserID:     "bob",
		Plaintext:      []byte("hello"),
	})
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}

	if env.EnvelopeVersion != EnvelopeVersion {
		t.Fatalf("envelope version = %d, want %d", env.EnvelopeVersion, EnvelopeVersion)
	}
	if env.Protocol != pbe2ee.ProtocolKind_PROTOCOL_KIND_SIGNAL {
		t.Fatalf("protocol = %v, want signal", env.Protocol)
	}
	if env.CipherSuite != testSuite {
		t.Fatalf("cipher suite = %q", env.CipherSuite)
	}
	if env.SenderUserID != "alice" || env.SenderDeviceID != "alice-1" {
		t.Fatalf("sender = %q/%q", env.SenderUserID, env.SenderDeviceID)
	}
	if env.ConversationID != testConversation {
		t.Fatalf("conversation = %q", env.ConversationID)
	}
	if len(env.Aad) != 0 {
		t.Fatal("no outer authentication binding is approved, so the envelope must carry no AAD")
	}
	if env.SentAt != testNowMs {
		t.Fatalf("sentAt = %d, want %d", env.SentAt, testNowMs)
	}

	// bob-1 (session), bob-2 (new), alice-2 (own other device). The sending
	// device itself is never a target.
	if len(env.DeviceCiphertexts) != 3 {
		t.Fatalf("got %d device ciphertexts, want 3: %+v", len(env.DeviceCiphertexts), env.DeviceCiphertexts)
	}
	byDevice := map[string]*pbe2ee.DeviceCiphertext{}
	for _, dc := range env.DeviceCiphertexts {
		byDevice[dc.TargetDeviceID] = dc
	}
	for _, want := range []string{"bob-1", "bob-2", "alice-2"} {
		if byDevice[want] == nil {
			t.Fatalf("device %q is missing from the envelope", want)
		}
	}
	if byDevice["alice-1"] != nil {
		t.Fatal("the sending device must not seal to itself")
	}

	if byDevice["bob-1"].Kind != pbe2ee.SignalMessageKind_SIGNAL_MESSAGE_KIND_WHISPER {
		t.Fatalf("bob-1 kind = %v, want whisper", byDevice["bob-1"].Kind)
	}
	if byDevice["bob-1"].KeyID != "" {
		t.Fatalf("a device with a session must carry no handshake reference, got %q", byDevice["bob-1"].KeyID)
	}
	if byDevice["bob-2"].Kind != pbe2ee.SignalMessageKind_SIGNAL_MESSAGE_KIND_PREKEY {
		t.Fatalf("bob-2 kind = %v, want prekey", byDevice["bob-2"].Kind)
	}
	if byDevice["bob-2"].KeyID != "pkg-bob-2" {
		t.Fatalf("bob-2 must carry the key package it was initiated from, got %q", byDevice["bob-2"].KeyID)
	}
	if byDevice["bob-2"].Nonce != nil {
		t.Fatal("the Signal suite derives its nonce; the envelope must not carry one")
	}

	// A key package is fetched exactly once per device that needs one.
	if len(dir.fetches) != 2 {
		t.Fatalf("fetched %v, want exactly bob-2 and alice-2", dir.fetches)
	}
}

func TestEncryptRefusesWhenADeviceCannotBePrepared(t *testing.T) {
	provider := newFakeProvider()
	dir := &fakeDirectory{
		entries: map[string][]*pbdevice.PublicKeyDirectoryEntry{
			"bob": {
				entry("bob", "bob-1", []byte("identity-bob-1"), testNowMs+60_000),
				entry("bob", "bob-2", []byte("identity-bob-2"), testNowMs+60_000),
			},
			"alice": {
				entry("alice", "alice-1", []byte("local-identity"), testNowMs+60_000),
			},
		},
		packages: map[string]*pbdevice.KeyPackage{
			"bob-1": keyPackage("bob-1", []byte("bundle-bob-1")),
		},
	}
	engine := newTestEngine(t, provider, dir)

	env, err := engine.Encrypt(context.Background(), Message{
		ConversationID: testConversation,
		MessageID:      "msg-1",
		PeerUserID:     "bob",
		Plaintext:      []byte("hello"),
	})
	if !errors.Is(err, ErrDeviceNotReady) {
		t.Fatalf("err = %v, want ErrDeviceNotReady", err)
	}
	if env != nil {
		t.Fatal("a refused send must produce no envelope at all")
	}
	if len(provider.sealed) != 0 {
		t.Fatal("nothing may be sealed when a device cannot be prepared")
	}
}

// An expired directory entry is not an authoritative revocation, so the
// device must not be silently dropped: the send pauses until the device
// republishes its material.
func TestEncryptRefusesWhenADirectoryEntryIsExpired(t *testing.T) {
	provider := newFakeProvider()
	dir := &fakeDirectory{
		entries: map[string][]*pbdevice.PublicKeyDirectoryEntry{
			"bob": {
				entry("bob", "bob-1", []byte("identity-bob-1"), testNowMs+60_000),
				entry("bob", "bob-2", []byte("identity-bob-2"), testNowMs-1),
			},
			"alice": {
				entry("alice", "alice-1", []byte("local-identity"), testNowMs+60_000),
			},
		},
		packages: map[string]*pbdevice.KeyPackage{
			"bob-1": keyPackage("bob-1", []byte("bundle-bob-1")),
			// Material exists, so the only reason to refuse is the expiry of
			// the directory entry itself.
			"bob-2": keyPackage("bob-2", []byte("bundle-bob-2")),
		},
	}
	engine := newTestEngine(t, provider, dir)

	env, err := engine.Encrypt(context.Background(), Message{
		ConversationID: testConversation,
		MessageID:      "msg-1",
		PeerUserID:     "bob",
		Plaintext:      []byte("hello"),
	})
	if !errors.Is(err, ErrDeviceNotReady) {
		t.Fatalf("err = %v, want ErrDeviceNotReady", err)
	}
	if env != nil {
		t.Fatal("a refused send must produce no envelope at all")
	}
	if len(provider.sealed) != 0 {
		t.Fatal("nothing may be sealed when a device cannot be prepared")
	}
}

func TestEncryptRefusesAnEmptyPeerDirectory(t *testing.T) {
	provider := newFakeProvider()
	dir := &fakeDirectory{entries: map[string][]*pbdevice.PublicKeyDirectoryEntry{}}
	engine := newTestEngine(t, provider, dir)

	if _, err := engine.Encrypt(context.Background(), Message{
		ConversationID: testConversation,
		MessageID:      "msg-1",
		PeerUserID:     "bob",
		Plaintext:      []byte("hello"),
	}); !errors.Is(err, ErrNoAuthorizedDevice) {
		t.Fatalf("err = %v, want ErrNoAuthorizedDevice", err)
	}
}

func TestDecryptOpensTheCiphertextAddressedToThisDevice(t *testing.T) {
	provider := newFakeProvider()
	engine := newTestEngine(t, provider, &fakeDirectory{
		entries: map[string][]*pbdevice.PublicKeyDirectoryEntry{
			"bob": {entry("bob", "bob-1", []byte("identity-bob-1"), testNowMs+60_000)},
		},
	})

	opened, err := engine.Decrypt(context.Background(), &pbe2ee.EncryptedEnvelope{
		EnvelopeVersion: EnvelopeVersion,
		Protocol:        pbe2ee.ProtocolKind_PROTOCOL_KIND_SIGNAL,
		CipherSuite:     testSuite,
		SenderUserID:    "bob",
		SenderDeviceID:  "bob-1",
		ConversationID:  testConversation,
		SentAt:          testNowMs,
		DeviceCiphertexts: []*pbe2ee.DeviceCiphertext{
			{TargetDeviceID: "alice-2", Ciphertext: []byte("ct:alice-2"), Kind: pbe2ee.SignalMessageKind_SIGNAL_MESSAGE_KIND_WHISPER},
			{TargetDeviceID: "alice-1", Ciphertext: []byte("ct:alice-1"), Kind: pbe2ee.SignalMessageKind_SIGNAL_MESSAGE_KIND_PREKEY},
		},
	})
	if err != nil {
		t.Fatalf("Decrypt: %v", err)
	}
	if string(opened.Plaintext) != "plaintext" {
		t.Fatalf("plaintext = %q", opened.Plaintext)
	}
	if opened.Sender.UserID != "bob" || opened.Sender.DeviceID != "bob-1" {
		t.Fatalf("sender = %+v", opened.Sender)
	}
	if len(provider.openCalls) != 1 {
		t.Fatalf("the provider was called %d times, want 1", len(provider.openCalls))
	}
	if provider.openCalls[0].MessageKind != crypto.SignalMessageKindPreKey {
		t.Fatalf("kind = %v, want prekey", provider.openCalls[0].MessageKind)
	}
	if string(provider.openCalls[0].Ciphertext) != "ct:alice-1" {
		t.Fatalf("ciphertext = %q", provider.openCalls[0].Ciphertext)
	}
}

func TestDecryptRefusesAnEnvelopeThatIsNotForThisDevice(t *testing.T) {
	provider := newFakeProvider()
	engine := newTestEngine(t, provider, &fakeDirectory{})

	_, err := engine.Decrypt(context.Background(), &pbe2ee.EncryptedEnvelope{
		EnvelopeVersion: EnvelopeVersion,
		Protocol:        pbe2ee.ProtocolKind_PROTOCOL_KIND_SIGNAL,
		CipherSuite:     testSuite,
		SenderUserID:    "bob",
		SenderDeviceID:  "bob-1",
		ConversationID:  testConversation,
		DeviceCiphertexts: []*pbe2ee.DeviceCiphertext{
			{TargetDeviceID: "alice-2", Ciphertext: []byte("ct"), Kind: pbe2ee.SignalMessageKind_SIGNAL_MESSAGE_KIND_WHISPER},
		},
	})
	if !errors.Is(err, ErrNotAddressedToThisDevice) {
		t.Fatalf("err = %v, want ErrNotAddressedToThisDevice", err)
	}
	if len(provider.openCalls) != 0 {
		t.Fatal("an envelope for another device must not reach the crypto core")
	}
}

func TestDecryptRefusesAnUnknownVersionProtocolOrSuite(t *testing.T) {
	provider := newFakeProvider()
	engine := newTestEngine(t, provider, &fakeDirectory{})

	base := func() *pbe2ee.EncryptedEnvelope {
		return &pbe2ee.EncryptedEnvelope{
			EnvelopeVersion: EnvelopeVersion,
			Protocol:        pbe2ee.ProtocolKind_PROTOCOL_KIND_SIGNAL,
			CipherSuite:     testSuite,
			SenderUserID:    "bob",
			SenderDeviceID:  "bob-1",
			ConversationID:  testConversation,
			DeviceCiphertexts: []*pbe2ee.DeviceCiphertext{
				{TargetDeviceID: "alice-1", Ciphertext: []byte("ct"), Kind: pbe2ee.SignalMessageKind_SIGNAL_MESSAGE_KIND_WHISPER},
			},
		}
	}

	unknownVersion := base()
	unknownVersion.EnvelopeVersion = EnvelopeVersion + 1
	if _, err := engine.Decrypt(context.Background(), unknownVersion); !errors.Is(err, ErrEnvelopeRejected) {
		t.Fatalf("unknown version: err = %v, want ErrEnvelopeRejected", err)
	}

	wrongProtocol := base()
	wrongProtocol.Protocol = pbe2ee.ProtocolKind_PROTOCOL_KIND_MLS
	if _, err := engine.Decrypt(context.Background(), wrongProtocol); !errors.Is(err, ErrEnvelopeRejected) {
		t.Fatalf("wrong protocol: err = %v, want ErrEnvelopeRejected", err)
	}

	otherSuite := base()
	otherSuite.CipherSuite = "signal/legacy"
	if _, err := engine.Decrypt(context.Background(), otherSuite); !errors.Is(err, ErrEnvelopeRejected) {
		t.Fatalf("other suite: err = %v, want ErrEnvelopeRejected", err)
	}

	noSender := base()
	noSender.SenderDeviceID = ""
	if _, err := engine.Decrypt(context.Background(), noSender); !errors.Is(err, ErrEnvelopeRejected) {
		t.Fatalf("missing sender: err = %v, want ErrEnvelopeRejected", err)
	}

	if len(provider.openCalls) != 0 {
		t.Fatal("a rejected envelope must never reach the crypto core")
	}
}

func TestDecryptNeverGuessesTheMessageKind(t *testing.T) {
	provider := newFakeProvider()
	engine := newTestEngine(t, provider, &fakeDirectory{})

	base := func(kind pbe2ee.SignalMessageKind) *pbe2ee.EncryptedEnvelope {
		return &pbe2ee.EncryptedEnvelope{
			EnvelopeVersion: EnvelopeVersion,
			Protocol:        pbe2ee.ProtocolKind_PROTOCOL_KIND_SIGNAL,
			CipherSuite:     testSuite,
			SenderUserID:    "bob",
			SenderDeviceID:  "bob-1",
			ConversationID:  testConversation,
			DeviceCiphertexts: []*pbe2ee.DeviceCiphertext{
				{TargetDeviceID: "alice-1", Ciphertext: []byte("ct"), Kind: kind},
			},
		}
	}

	for _, kind := range []pbe2ee.SignalMessageKind{
		pbe2ee.SignalMessageKind_SIGNAL_MESSAGE_KIND_UNSPECIFIED,
		pbe2ee.SignalMessageKind(7),
	} {
		if _, err := engine.Decrypt(context.Background(), base(kind)); !errors.Is(err, ErrEnvelopeRejected) {
			t.Fatalf("kind %v: err = %v, want ErrEnvelopeRejected", kind, err)
		}
	}
	if len(provider.openCalls) != 0 {
		t.Fatal("an unknown kind must never be tried against the crypto core, and both kinds must never be tried")
	}
}

func TestDecryptRefusesTwoCiphertextsForTheSameDevice(t *testing.T) {
	provider := newFakeProvider()
	engine := newTestEngine(t, provider, &fakeDirectory{})

	_, err := engine.Decrypt(context.Background(), &pbe2ee.EncryptedEnvelope{
		EnvelopeVersion: EnvelopeVersion,
		Protocol:        pbe2ee.ProtocolKind_PROTOCOL_KIND_SIGNAL,
		CipherSuite:     testSuite,
		SenderUserID:    "bob",
		SenderDeviceID:  "bob-1",
		ConversationID:  testConversation,
		DeviceCiphertexts: []*pbe2ee.DeviceCiphertext{
			{TargetDeviceID: "alice-1", Ciphertext: []byte("a"), Kind: pbe2ee.SignalMessageKind_SIGNAL_MESSAGE_KIND_WHISPER},
			{TargetDeviceID: "alice-1", Ciphertext: []byte("b"), Kind: pbe2ee.SignalMessageKind_SIGNAL_MESSAGE_KIND_WHISPER},
		},
	})
	if !errors.Is(err, ErrEnvelopeRejected) {
		t.Fatalf("err = %v, want ErrEnvelopeRejected", err)
	}
	if len(provider.openCalls) != 0 {
		t.Fatal("an ambiguous envelope must never reach the crypto core")
	}
}

func TestPublishPreKeysUploadsOneTimeBundlesWithDistinctIdentifiers(t *testing.T) {
	provider := newFakeProvider()
	dir := &fakeDirectory{}
	engine := newTestEngine(t, provider, dir)

	if err := engine.PublishPreKeys(context.Background(), 3); err != nil {
		t.Fatalf("PublishPreKeys: %v", err)
	}
	if len(dir.uploads) != 1 {
		t.Fatalf("got %d upload calls, want 1", len(dir.uploads))
	}
	packages := dir.uploads[0]
	if len(packages) != 3 {
		t.Fatalf("uploaded %d packages, want 3", len(packages))
	}
	seen := map[string]bool{}
	for _, pkg := range packages {
		if pkg.Protocol != ProtocolSignal {
			t.Fatalf("protocol = %q", pkg.Protocol)
		}
		if pkg.CipherSuite != testSuite {
			t.Fatalf("cipher suite = %q", pkg.CipherSuite)
		}
		if !pkg.OneTime {
			t.Fatal("a bundle carries one-time material and must be published as one-time")
		}
		if len(pkg.Material) == 0 {
			t.Fatal("a package must carry material")
		}
		if pkg.ExpiresAt <= testNowMs {
			t.Fatalf("expiry %d must be in the future", pkg.ExpiresAt)
		}
		if seen[pkg.KeyPackageID] {
			t.Fatalf("identifier %q was reused", pkg.KeyPackageID)
		}
		seen[pkg.KeyPackageID] = true
	}
}

func TestEngineRefusesAnIncompleteConfiguration(t *testing.T) {
	provider := newFakeProvider()
	dir := &fakeDirectory{}
	local := crypto.LocalContext{UserID: "alice", DeviceID: "alice-1"}

	if _, err := NewEngine(nil, dir, Config{Local: local, CipherSuite: testSuite}); err == nil {
		t.Fatal("a nil provider must be refused")
	}
	if _, err := NewEngine(provider, nil, Config{Local: local, CipherSuite: testSuite}); err == nil {
		t.Fatal("a nil directory must be refused")
	}
	if _, err := NewEngine(provider, dir, Config{Local: local}); err == nil {
		t.Fatal("a missing cipher suite must be refused instead of guessed")
	}
	if _, err := NewEngine(provider, dir, Config{CipherSuite: testSuite}); err == nil {
		t.Fatal("a missing local context must be refused")
	}
	if _, err := NewEngine(provider, dir, Config{
		Local:       local,
		CipherSuite: testSuite,
		Now:         func() time.Time { return time.UnixMilli(testNowMs) },
	}); err != nil {
		t.Fatalf("a complete configuration must be accepted, got %v", err)
	}
}
