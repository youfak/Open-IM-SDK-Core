// Package e2eemls joins the MLS device of package crypto with the device trust
// service of package deviceapi.
//
// It owns no cryptography and no trust decision of its own: every TreeKEM
// step, key schedule and encryption is performed by the crypto core behind
// [crypto.MLSStateDevice], and every directory signature is verified by
// package deviceapi. This package only decides what is asked of them and in
// which order, and it builds and reads the encrypted envelope of the protocol.
//
// # Rules
//
//   - A group belongs to exactly one conversation: the group id is derived
//     from the conversation id, and an envelope whose group does not match its
//     conversation is refused before any key material is touched.
//   - A KeyPackage is bound to the device the directory names before it is
//     used: its credential identity and its MLS signature key must both match
//     the authenticated directory entry.
//   - A device its own account no longer publishes may not send, and nothing
//     sent by a device its account no longer publishes is delivered.
//   - The server owns who takes part in a group: a device of an account the
//     server no longer lists as a member of the group may be removed from it,
//     and a device may be added to it only while the server lists its account
//     as a member of the group.
//   - An envelope of an unknown version, of another protocol or of another
//     cipher suite is refused. Nothing is downgraded and nothing falls back to
//     plaintext.
//
// # Known limits of this slice
//
//   - The transport of the control messages is not wired: this package
//     produces and consumes a Commit and a Welcome, and the caller delivers
//     them. Group membership therefore changes only when a caller delivers
//     them.
//   - [Engine.Members] reports which devices are members and maps every leaf
//     back to the account and the device this package derived it from, and
//     [Engine.Reconcile] reports what must change so that the group holds the
//     eligible devices of the given accounts. Performing those changes and
//     delivering the Commit and the Welcome is still the caller's job.
//   - A message of an older epoch cannot be opened: the crypto core keeps no
//     past epoch secrets.
package e2eemls

import (
	"bytes"
	"context"
	cryptorand "crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"sync"
	"time"

	"github.com/openimsdk/openim-sdk-core/v3/pkg/crypto"
	"github.com/openimsdk/openim-sdk-core/v3/pkg/deviceapi"
	pbdevice "github.com/openimsdk/protocol/device"
	pbe2ee "github.com/openimsdk/protocol/e2ee"
	"github.com/openimsdk/tools/mcontext"
)

// EnvelopeVersion is the envelope format version this build writes and the
// only one it reads. A receiver that does not understand a version must
// reject the message and must never fall back to plaintext.
const EnvelopeVersion uint32 = 1

// ProtocolMLS is the protocol identifier of the key material this package
// publishes and consumes.
const ProtocolMLS = "mls"

// CipherSuite is the only MLS cipher suite this build speaks. The crypto core
// fixes it; it is never negotiated per message and never downgraded.
const CipherSuite = "MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519"

const (
	defaultPageLimit     int32 = 100
	maxDirectoryPages          = 20
	maxDirectoryRestarts       = 2
	defaultKeyPackageTTL       = 7 * 24 * time.Hour
)

// Errors of this package. None of them ever carries key material, plaintext
// or ciphertext.
var (
	// ErrDeviceNotReady means a required device cannot be prepared: it
	// publishes no usable directory entry, or its key material cannot be
	// fetched. The operation must pause and enter an explicit recovery state.
	ErrDeviceNotReady = errors.New("e2eemls: a required device cannot be prepared")
	// ErrNoAuthorizedDevice means an account publishes no device at all.
	ErrNoAuthorizedDevice = errors.New("e2eemls: the account publishes no authorized device")
	// ErrEnvelopeRejected means the envelope is refused before any key
	// material is touched.
	ErrEnvelopeRejected = errors.New("e2eemls: the envelope is refused")
	// ErrLocalDeviceNotEligible means this device is no longer published by
	// its own account, so it may not send.
	ErrLocalDeviceNotEligible = errors.New("e2eemls: this device is not published by its own account")
	// ErrSenderNotEligible means the sending device is no longer published by
	// its account, so nothing it sends may be delivered.
	ErrSenderNotEligible = errors.New("e2eemls: the sending device is not published by its account")
	// ErrKeyPackageRejected means a KeyPackage does not belong to the device
	// the directory names.
	ErrKeyPackageRejected = errors.New("e2eemls: the key package is refused")
	// ErrInvalidRequest means a caller supplied a request this package
	// refuses.
	ErrInvalidRequest = errors.New("e2eemls: the request is not valid")
	// ErrRemovalNotAuthorized means a control message removes a device whose
	// account never revoked it, so the removal is refused before the group is
	// touched.
	ErrRemovalNotAuthorized = errors.New("e2eemls: the control message removes a device that may not be removed")
	// ErrAdditionNotEligible means a control message adds a device its own
	// account does not publish, so the addition is refused before the group is
	// touched.
	ErrAdditionNotEligible = errors.New("e2eemls: the control message adds a device that may not take part")
)

// errDirectoryChanged marks a read whose pages did not describe one directory
// version. It never leaves this package.
var errDirectoryChanged = errors.New("e2eemls: the directory changed while it was read")

// Directory is the device trust surface this package needs.
//
// *deviceapi.Client satisfies it. Every method already verifies the material
// it returns: nothing unverified can reach this package through it.
type Directory interface {
	VerifiedDirectoryEntries(ctx context.Context, targetUserID string, sinceSequence int64, limit int32) (*pbdevice.GetDirectoryEntriesResp, error)
	FetchVerifiedKeyPackage(ctx context.Context, req deviceapi.KeyPackageFetch, targetSigningPublicKey []byte) (*pbdevice.FetchKeyPackageResp, error)
	UploadKeyPackages(ctx context.Context, packages []deviceapi.KeyPackageUpload) (*pbdevice.UploadKeyPackagesResp, error)
	// ListRevocations returns the signed revocation evidence of an account. A
	// notice is only a trigger signal: it proves nothing until it is verified.
	ListRevocations(ctx context.Context, targetUserID string, sinceDirectoryVersion int64, limit int32) (*pbdevice.ListDeviceRevocationsResp, error)
	// VerifyRevocationNotice verifies one notice against the signing key of
	// the device that signed it.
	VerifyRevocationNotice(notice *pbdevice.DeviceRevocationNotice, revokerSigningPublicKey []byte) error
}

// GroupAuthority reports which accounts the server lists as members of the
// group of a conversation.
//
// The server owns who takes part in a group: an account that is no longer a
// member of the group must leave it, and an account that is not a member of
// the group may not join it.
//
// An implementation must fail instead of reporting an empty group when the
// membership cannot be read: a membership that could not be read is never
// read as "no account is a member".
type GroupAuthority interface {
	// AccountsInGroup returns the accounts of accounts that the server
	// currently lists as members of the group of conversationID.
	AccountsInGroup(ctx context.Context, conversationID string, accounts []string) ([]string, error)
	// GroupMembers returns every account the server currently lists as a
	// member of the group of conversationID.
	GroupMembers(ctx context.Context, conversationID string) ([]string, error)
}

// Config configures an Engine.
type Config struct {
	// Local is the account and device this engine acts for.
	Local crypto.LocalContext
	// CipherSuite must be CipherSuite. Another suite is refused instead of
	// being accepted and downgraded later.
	CipherSuite string
	// KeyPackageTTL bounds the lifetime of the material this engine
	// publishes. Zero means defaultKeyPackageTTL.
	KeyPackageTTL time.Duration
	// PageLimit bounds one directory page. Zero means defaultPageLimit.
	PageLimit int32
	// GroupAuthority is the membership the server lists for a group. An
	// engine without one is refused: a membership this device cannot read
	// would let it accept a change the server never made.
	GroupAuthority GroupAuthority
	// Now is the clock. Tests replace it.
	Now func() time.Time
}

// Message is one message to encrypt.
type Message struct {
	// ConversationID scopes the conversation, and with it the group.
	ConversationID string
	// MessageID is the stable identity of this message.
	MessageID string
	// Plaintext is the message body. It never leaves this process in clear
	// form.
	Plaintext []byte
}

// Opened is one decrypted message.
type Opened struct {
	// Plaintext is the recovered body.
	Plaintext []byte
	// Sender is the device the envelope named. The MLS layer authenticated
	// the message; this is the account and device it was delivered as.
	Sender crypto.SignalAddress
	// ConversationID is the conversation the envelope named.
	ConversationID string
	// Epoch is the epoch the envelope claimed. It is reported for gap
	// detection; the crypto core already refused a message of another epoch.
	Epoch uint64
}

// Engine owns the orchestration of one local MLS device.
type Engine struct {
	device crypto.MLSStateDevice
	dir    Directory
	groups GroupAuthority

	local       crypto.LocalContext
	cipherSuite string
	ttl         time.Duration
	pageLimit   int32
	now         func() time.Time

	mu        sync.Mutex
	opCounter int64

	// replenishMu serialises the replenishment of the key package
	// inventory, so two callers cannot upload the same batch twice.
	replenishMu sync.Mutex
}

// NewEngine returns an Engine.
//
// It refuses an incomplete configuration instead of guessing one: a missing
// device, a missing directory, a cipher suite this build does not speak and a
// missing local context would each produce a request that cannot be honoured
// safely.
func NewEngine(device crypto.MLSStateDevice, dir Directory, cfg Config) (*Engine, error) {
	if device == nil {
		return nil, fmt.Errorf("e2eemls: %w: no mls device", crypto.ErrNotReady)
	}
	if dir == nil {
		return nil, fmt.Errorf("e2eemls: %w: no device directory", crypto.ErrNotReady)
	}
	if cfg.GroupAuthority == nil {
		return nil, fmt.Errorf("e2eemls: %w: no group authority", crypto.ErrNotReady)
	}
	if cfg.CipherSuite != CipherSuite {
		return nil, fmt.Errorf("e2eemls: %w: this build speaks %q only, not %q",
			crypto.ErrProtocolMismatch, CipherSuite, cfg.CipherSuite)
	}
	if err := cfg.Local.Address().Validate(); err != nil {
		return nil, fmt.Errorf("e2eemls: %w", err)
	}
	ttl := cfg.KeyPackageTTL
	if ttl == 0 {
		ttl = defaultKeyPackageTTL
	}
	if ttl < 0 {
		return nil, fmt.Errorf("e2eemls: %w: the key package lifetime must be positive", crypto.ErrProtocolMismatch)
	}
	pageLimit := cfg.PageLimit
	if pageLimit == 0 {
		pageLimit = defaultPageLimit
	}
	if pageLimit < 0 {
		return nil, fmt.Errorf("e2eemls: %w: the page limit must be positive", crypto.ErrProtocolMismatch)
	}
	now := cfg.Now
	if now == nil {
		now = time.Now
	}
	return &Engine{
		device:      device,
		dir:         dir,
		groups:      cfg.GroupAuthority,
		local:       cfg.Local,
		cipherSuite: cfg.CipherSuite,
		ttl:         ttl,
		pageLimit:   pageLimit,
		now:         now,
	}, nil
}

func (e *Engine) nowMs() int64 { return e.now().UnixMilli() }

// withOperationID gives one directory call its own operation identifier.
//
// The server binds an operation identifier to exactly one request, so reusing
// one identifier across two calls would make the second one a conflict.
func (e *Engine) withOperationID(ctx context.Context) context.Context {
	e.mu.Lock()
	e.opCounter++
	n := e.opCounter
	e.mu.Unlock()
	buf := make([]byte, 8)
	if _, err := cryptorand.Read(buf); err != nil {
		// Without a random suffix two engines on one installation could
		// collide, so the call is refused rather than issued with a weak
		// identifier.
		return mcontext.SetOperationID(ctx, "")
	}
	return mcontext.SetOperationID(ctx, fmt.Sprintf("e2ee-mls-%d-%s", n, hex.EncodeToString(buf)))
}

// directoryEntries returns every verified directory entry of one account.
//
// The whole directory is read as one view: every page must carry a checkpoint,
// the page and its checkpoint must name the same directory version, and all
// pages of one read must name the same version.
func (e *Engine) directoryEntries(ctx context.Context, userID string) ([]*pbdevice.PublicKeyDirectoryEntry, error) {
	var lastErr error
	for attempt := 0; attempt <= maxDirectoryRestarts; attempt++ {
		entries, err := e.readDirectoryPages(ctx, userID)
		if err == nil {
			return entries, nil
		}
		if !errors.Is(err, errDirectoryChanged) {
			return nil, err
		}
		lastErr = err
	}
	return nil, fmt.Errorf("e2eemls: %w: %v", ErrDeviceNotReady, lastErr)
}

// readDirectoryPages reads every page of one directory view.
func (e *Engine) readDirectoryPages(ctx context.Context, userID string) ([]*pbdevice.PublicKeyDirectoryEntry, error) {
	var all []*pbdevice.PublicKeyDirectoryEntry
	var since int64
	var version int64
	for page := 0; page < maxDirectoryPages; page++ {
		resp, err := e.dir.VerifiedDirectoryEntries(e.withOperationID(ctx), userID, since, e.pageLimit)
		if err != nil {
			return nil, err
		}
		if resp == nil {
			return nil, fmt.Errorf("e2eemls: %w: the directory returned nothing", ErrDeviceNotReady)
		}
		cp := resp.Checkpoint
		if cp == nil {
			return nil, fmt.Errorf("e2eemls: %w: the directory page carries no checkpoint", ErrDeviceNotReady)
		}
		if cp.DirectoryVersion != resp.DirectoryVersion {
			return nil, fmt.Errorf("e2eemls: %w: the page and its checkpoint name different directory versions",
				ErrDeviceNotReady)
		}
		if page == 0 {
			version = resp.DirectoryVersion
		} else if resp.DirectoryVersion != version {
			return nil, fmt.Errorf("%w: %d then %d", errDirectoryChanged, version, resp.DirectoryVersion)
		}
		all = append(all, resp.Entries...)
		if !resp.HasMore {
			return all, nil
		}
		if cp.Sequence <= since {
			return nil, fmt.Errorf("e2eemls: %w: the directory cursor does not advance", ErrDeviceNotReady)
		}
		since = cp.Sequence
	}
	return nil, fmt.Errorf("e2eemls: %w: the directory does not fit in %d pages", ErrDeviceNotReady, maxDirectoryPages)
}

// entryUsable reports why a directory entry cannot be used, or nil when it
// can.
//
// Every caller applies the same rules: an entry that lapsed is not a
// revocation, but a device that does not republish may not take part, and an
// entry without the keys a peer binds to cannot be used either.
func entryUsable(entry *pbdevice.PublicKeyDirectoryEntry, nowMs int64) error {
	if entry.ExpiresAt <= nowMs {
		return fmt.Errorf("%w: its directory entry expired", ErrDeviceNotReady)
	}
	if len(entry.SigningPublicKey) == 0 || len(entry.MlsSignaturePublicKey) == 0 {
		return fmt.Errorf("%w: its directory entry is incomplete", ErrDeviceNotReady)
	}
	return nil
}

// entryFor returns the directory entry one account publishes for one device.
//
// An account that publishes no device at all is reported as
// ErrNoAuthorizedDevice; an entry that exists but cannot be used is reported
// as ErrDeviceNotReady. Neither is ever read as "this device may act".
func (e *Engine) entryFor(ctx context.Context, userID, deviceID string) (*pbdevice.PublicKeyDirectoryEntry, error) {
	entries, err := e.directoryEntries(ctx, userID)
	if err != nil {
		return nil, err
	}
	if len(entries) == 0 {
		return nil, fmt.Errorf("e2eemls: %w: %q", ErrNoAuthorizedDevice, userID)
	}
	nowMs := e.nowMs()
	for _, entry := range entries {
		if entry == nil {
			return nil, fmt.Errorf("e2eemls: %w: the directory returned an empty entry", ErrDeviceNotReady)
		}
		if entry.GetUserID() != userID || entry.GetDeviceID() != deviceID {
			continue
		}
		if err := entryUsable(entry, nowMs); err != nil {
			return nil, fmt.Errorf("e2eemls: device %q of %q: %w", deviceID, userID, err)
		}
		return entry, nil
	}
	return nil, fmt.Errorf("e2eemls: device %q of %q: %w", deviceID, userID, ErrNoAuthorizedDevice)
}

// CreateGroup creates the group of one conversation with this device as its
// only member.
func (e *Engine) CreateGroup(ctx context.Context, conversationID string) error {
	groupID, err := GroupID(conversationID)
	if err != nil {
		return err
	}
	return e.device.GroupCreate(ctx, groupID)
}

// JoinGroup joins a group from a Welcome and returns the conversation it
// belongs to.
func (e *Engine) JoinGroup(ctx context.Context, welcome []byte) (string, error) {
	if len(welcome) == 0 {
		return "", fmt.Errorf("e2eemls: %w: the welcome is empty", ErrEnvelopeRejected)
	}
	groupID, err := e.device.GroupJoin(ctx, welcome)
	if err != nil {
		return "", err
	}
	return ConversationIDOf(groupID)
}

// AddMember adds one device to the group of a conversation and returns the
// Commit every existing member must process and the Welcome the new member
// joins from.
//
// The KeyPackage is bound to the device the directory names before it is
// used: it must name that device in its credential and it must be signed by
// the MLS signature key the authenticated directory entry binds.
//
// The account of the device must be a member of the group the server lists:
// this device does not produce a change the server does not sanction, and no
// key material is spent on a device that may not take part.
func (e *Engine) AddMember(ctx context.Context, conversationID, targetUserID, targetDeviceID string) ([]byte, []byte, error) {
	groupID, err := GroupID(conversationID)
	if err != nil {
		return nil, nil, err
	}
	if err := e.requireGroupMember(ctx, targetUserID, e.membershipOf(conversationID)); err != nil {
		return nil, nil, fmt.Errorf("e2eemls: device %q of %q may not be added: %w", targetDeviceID, targetUserID, err)
	}
	entry, err := e.entryFor(ctx, targetUserID, targetDeviceID)
	if err != nil {
		return nil, nil, err
	}
	resp, err := e.dir.FetchVerifiedKeyPackage(e.withOperationID(ctx), deviceapi.KeyPackageFetch{
		TargetUserID:   targetUserID,
		TargetDeviceID: targetDeviceID,
		Protocol:       ProtocolMLS,
		CipherSuite:    e.cipherSuite,
		OneTime:        true,
	}, entry.SigningPublicKey)
	if err != nil {
		return nil, nil, fmt.Errorf("e2eemls: device %q of %q: %w (%v)",
			targetDeviceID, targetUserID, ErrDeviceNotReady, err)
	}
	pkg := resp.GetKeyPackage()
	if pkg == nil || len(pkg.KeyPackage) == 0 || pkg.KeyPackageID == "" {
		return nil, nil, fmt.Errorf("e2eemls: device %q of %q: %w: the key package carries no material",
			targetDeviceID, targetUserID, ErrDeviceNotReady)
	}
	if pkg.Protocol != ProtocolMLS || pkg.CipherSuite != e.cipherSuite {
		return nil, nil, fmt.Errorf("e2eemls: device %q of %q: %w: the key package names another protocol or suite",
			targetDeviceID, targetUserID, ErrKeyPackageRejected)
	}

	identity, signatureKey, err := crypto.MLSKeyPackageIdentity(pkg.KeyPackage)
	if err != nil {
		return nil, nil, fmt.Errorf("e2eemls: device %q of %q: %w (%v)",
			targetDeviceID, targetUserID, ErrKeyPackageRejected, err)
	}
	wantIdentity, err := DeviceIdentity(targetUserID, targetDeviceID)
	if err != nil {
		return nil, nil, err
	}
	if !bytes.Equal(identity, wantIdentity) {
		return nil, nil, fmt.Errorf("e2eemls: device %q of %q: %w: the key package belongs to another device",
			targetDeviceID, targetUserID, ErrKeyPackageRejected)
	}
	if !bytes.Equal(signatureKey, entry.MlsSignaturePublicKey) {
		return nil, nil, fmt.Errorf("e2eemls: device %q of %q: %w: the key package is not signed by the key the directory binds",
			targetDeviceID, targetUserID, ErrKeyPackageRejected)
	}

	return e.device.AddMember(ctx, groupID, pkg.KeyPackage)
}

// RemoveMember removes one device from the group of a conversation and
// returns the Commit every remaining member must process.
//
// The device may be removed only when its own account revoked it and this
// device verified the evidence, or when the server no longer lists its
// account as a member of the group: a member may not remove a device of an
// account that is still a member of the group, and a device that merely left
// the directory is not evidence.
func (e *Engine) RemoveMember(ctx context.Context, conversationID, targetUserID, targetDeviceID string) ([]byte, error) {
	groupID, err := GroupID(conversationID)
	if err != nil {
		return nil, err
	}
	identity, err := DeviceIdentity(targetUserID, targetDeviceID)
	if err != nil {
		return nil, err
	}
	if err := e.removalAuthorized(ctx, targetUserID, targetDeviceID, e.membershipOf(conversationID)); err != nil {
		return nil, fmt.Errorf("e2eemls: device %q of %q may not be removed: %w", targetDeviceID, targetUserID, err)
	}
	return e.device.RemoveMember(ctx, groupID, identity)
}

// PublishKeyPackages generates count fresh KeyPackages and uploads them as
// one-time key packages of this device.
//
// Every KeyPackage is persisted before it leaves this process; the private
// init keys stay inside the crypto core.
func (e *Engine) PublishKeyPackages(ctx context.Context, count int) error {
	packages, err := e.generateKeyPackages(ctx, count)
	if err != nil {
		return err
	}
	_, err = e.dir.UploadKeyPackages(e.withOperationID(ctx), packages)
	return err
}

// generateKeyPackages produces count fresh one-time KeyPackages of this
// device.
//
// Every KeyPackage is persisted by the crypto core before it leaves this
// process, and the private init keys stay inside it. A package is never
// produced twice: the identifier is derived from the material, so two uploads
// of one KeyPackage collide instead of being stored twice.
func (e *Engine) generateKeyPackages(ctx context.Context, count int) ([]deviceapi.KeyPackageUpload, error) {
	if count <= 0 {
		return nil, fmt.Errorf("e2eemls: %w: the number of packages must be positive", ErrInvalidRequest)
	}
	nowMs := e.nowMs()
	expiresAt := nowMs + e.ttl.Milliseconds()
	packages := make([]deviceapi.KeyPackageUpload, 0, count)
	for i := 0; i < count; i++ {
		material, err := e.device.KeyPackageGenerate(ctx)
		if err != nil {
			return nil, err
		}
		sum := sha256.Sum256(material)
		packages = append(packages, deviceapi.KeyPackageUpload{
			KeyPackageID: hex.EncodeToString(sum[:16]),
			Protocol:     ProtocolMLS,
			CipherSuite:  e.cipherSuite,
			OneTime:      true,
			Material:     material,
			ExpiresAt:    expiresAt,
		})
	}
	return packages, nil
}

// Encrypt builds the envelope of one message.
//
// It returns an envelope only when this device is still published by its own
// account and the group of the conversation exists. A device that cannot be
// confirmed fails the whole call with [ErrLocalDeviceNotEligible] and no
// envelope is produced.
func (e *Engine) Encrypt(ctx context.Context, msg Message) (*pbe2ee.EncryptedEnvelope, error) {
	if msg.ConversationID == "" || msg.MessageID == "" || len(msg.Plaintext) == 0 {
		return nil, fmt.Errorf("e2eemls: %w: the conversation, the message and the body are required", ErrEnvelopeRejected)
	}
	nowMs := e.nowMs()

	if _, err := e.entryFor(ctx, e.local.UserID, e.local.DeviceID); err != nil {
		return nil, fmt.Errorf("e2eemls: device %q of %q: %w (%v)",
			e.local.DeviceID, e.local.UserID, ErrLocalDeviceNotEligible, err)
	}

	groupID, err := GroupID(msg.ConversationID)
	if err != nil {
		return nil, err
	}
	epoch, err := e.device.Epoch(groupID)
	if err != nil {
		return nil, err
	}
	ciphertext, err := e.device.Seal(ctx, groupID, msg.Plaintext)
	if err != nil {
		return nil, err
	}

	return &pbe2ee.EncryptedEnvelope{
		EnvelopeVersion: EnvelopeVersion,
		Protocol:        pbe2ee.ProtocolKind_PROTOCOL_KIND_MLS,
		CipherSuite:     e.cipherSuite,
		SenderUserID:    e.local.UserID,
		SenderDeviceID:  e.local.DeviceID,
		ConversationID:  msg.ConversationID,
		Mls: &pbe2ee.MLSMessage{
			Message: ciphertext,
			GroupID: string(groupID),
			Epoch:   int64(epoch),
			Kind:    pbe2ee.MLSMessageKind_MLS_MESSAGE_KIND_APPLICATION,
		},
		SentAt: nowMs,
	}, nil
}

// Decrypt opens the application message an envelope carries.
//
// Every refusal below happens before the crypto core is asked to open
// anything: an envelope of another protocol, of another cipher suite, of
// another version, one that names another group than its conversation and one
// whose sender is no longer published by its account are all refused here.
func (e *Engine) Decrypt(ctx context.Context, env *pbe2ee.EncryptedEnvelope) (*Opened, error) {
	if env == nil {
		return nil, fmt.Errorf("e2eemls: %w: the envelope is missing", ErrEnvelopeRejected)
	}
	if env.EnvelopeVersion != EnvelopeVersion {
		return nil, fmt.Errorf("e2eemls: %w: envelope version %d", ErrEnvelopeRejected, env.EnvelopeVersion)
	}
	if env.Protocol != pbe2ee.ProtocolKind_PROTOCOL_KIND_MLS {
		return nil, fmt.Errorf("e2eemls: %w: protocol %v", ErrEnvelopeRejected, env.Protocol)
	}
	if env.CipherSuite != e.cipherSuite {
		return nil, fmt.Errorf("e2eemls: %w: cipher suite %q", ErrEnvelopeRejected, env.CipherSuite)
	}
	if env.ConversationID == "" {
		return nil, fmt.Errorf("e2eemls: %w: the envelope names no conversation", ErrEnvelopeRejected)
	}
	if env.Mls == nil || len(env.Mls.Message) == 0 {
		return nil, fmt.Errorf("e2eemls: %w: the envelope carries no MLS message", ErrEnvelopeRejected)
	}
	if env.Mls.Kind != pbe2ee.MLSMessageKind_MLS_MESSAGE_KIND_APPLICATION {
		return nil, fmt.Errorf("e2eemls: %w: the envelope does not carry an application message", ErrEnvelopeRejected)
	}
	sender := crypto.SignalAddress{UserID: env.SenderUserID, DeviceID: env.SenderDeviceID}
	if err := sender.Validate(); err != nil {
		return nil, fmt.Errorf("e2eemls: %w: %v", ErrEnvelopeRejected, err)
	}
	groupID, err := GroupID(env.ConversationID)
	if err != nil {
		return nil, err
	}
	if env.Mls.GroupID != string(groupID) {
		return nil, fmt.Errorf("e2eemls: %w: the envelope names another group than its conversation", ErrEnvelopeRejected)
	}

	// The sending device must still be published by its account. An
	// eligibility that cannot be established refuses the delivery.
	if _, err := e.entryFor(ctx, env.SenderUserID, env.SenderDeviceID); err != nil {
		return nil, fmt.Errorf("e2eemls: device %q of %q: %w (%v)",
			env.SenderDeviceID, env.SenderUserID, ErrSenderNotEligible, err)
	}

	received, err := e.device.Receive(ctx, groupID, env.Mls.Message)
	if err != nil {
		return nil, err
	}
	if received.Kind != crypto.MLSMessageKindApplication {
		return nil, fmt.Errorf("e2eemls: %w: the message is not an application message", ErrEnvelopeRejected)
	}
	if len(received.Plaintext) == 0 {
		return nil, fmt.Errorf("e2eemls: %w: the opened message carries no body", ErrEnvelopeRejected)
	}
	return &Opened{
		Plaintext:      received.Plaintext,
		Sender:         sender,
		ConversationID: env.ConversationID,
		Epoch:          uint64(env.Mls.Epoch),
	}, nil
}

// ProcessCommit applies one Commit to the group of a conversation and returns
// the epoch it produced.
func (e *Engine) ProcessCommit(ctx context.Context, conversationID string, commit []byte) (uint64, error) {
	if len(commit) == 0 {
		return 0, fmt.Errorf("e2eemls: %w: the commit is empty", ErrEnvelopeRejected)
	}
	groupID, err := GroupID(conversationID)
	if err != nil {
		return 0, err
	}
	received, err := e.device.Receive(ctx, groupID, commit)
	if err != nil {
		return 0, err
	}
	if received.Kind != crypto.MLSMessageKindCommit {
		return 0, fmt.Errorf("e2eemls: %w: the message is not a commit", ErrEnvelopeRejected)
	}
	return received.Epoch, nil
}

// Member is one device that is currently a member of a group.
type Member struct {
	UserID   string
	DeviceID string
}

// Members returns the devices that are currently members of the group of a
// conversation, sorted by account and then by device.
//
// It is a pure read of membership metadata every member already sees: it
// exposes no key material and it persists nothing.
//
// Every identity must be one this package derived. A member whose credential
// it cannot read is refused instead of being reported as a member it cannot
// name, because a caller could then neither add nor remove that member.
func (e *Engine) Members(ctx context.Context, conversationID string) ([]Member, error) {
	groupID, err := GroupID(conversationID)
	if err != nil {
		return nil, err
	}
	return membersOf(e.device.MemberIdentities(groupID))
}

// Groups returns the conversations whose group this device currently holds
// state for, sorted.
//
// It is a pure read of the group state this device already holds: it exposes
// no key material and it persists nothing. A device that holds no group
// returns an empty list.
//
// Every group id must be one this package derived. A group whose conversation
// cannot be named is refused instead of being left out: a caller that cannot
// name a group it holds could neither reconcile it nor deliver a change of it.
func (e *Engine) Groups(_ context.Context) ([]string, error) {
	ids, err := e.device.GroupIDs()
	if err != nil {
		return nil, fmt.Errorf("e2eemls: %w: the groups of this device cannot be read (%v)",
			ErrDeviceNotReady, err)
	}
	conversations := make([]string, 0, len(ids))
	for _, id := range ids {
		conversation, err := ConversationIDOf(id)
		if err != nil {
			return nil, fmt.Errorf("e2eemls: %w: a group of this device was not derived by this package", err)
		}
		conversations = append(conversations, conversation)
	}
	sort.Strings(conversations)
	return conversations, nil
}

// ReconcileToServer returns what must change in the group of a conversation
// so that it holds exactly the eligible devices of the accounts the server
// lists as members of that group.
//
// It changes nothing, exactly like [Engine.Reconcile]: the caller performs the
// additions and the removals and delivers the Commit and the Welcome.
//
// A membership that cannot be read refuses the whole call, and so does a
// membership that lists no account at all: a device that holds a group is a
// member of it, so an empty list is never read as "remove every member".
func (e *Engine) ReconcileToServer(ctx context.Context, conversationID string) (ReconcilePlan, error) {
	accounts, err := e.groups.GroupMembers(ctx, conversationID)
	if err != nil {
		return ReconcilePlan{}, fmt.Errorf("e2eemls: %w: the membership of the group of %q cannot be read (%v)",
			ErrDeviceNotReady, conversationID, err)
	}
	if len(accounts) == 0 {
		return ReconcilePlan{}, fmt.Errorf("e2eemls: %w: the server lists no member of the group of %q, which this device holds",
			ErrDeviceNotReady, conversationID)
	}
	return e.Reconcile(ctx, conversationID, accounts)
}

// ReconcilePlan is what must change in the group of a conversation so that it
// holds exactly the eligible devices of the given accounts.
type ReconcilePlan struct {
	// Add lists the devices that must be added, sorted by account and device.
	Add []Member
	// Remove lists the devices that must be removed, sorted by account and
	// device.
	Remove []Member
}

// Reconcile returns what must change in the group of a conversation so that
// it holds exactly the devices the given accounts currently publish.
//
// It changes nothing: the caller performs the additions and the removals and
// delivers the Commit and the Welcome.
//
// A device that is in the group and whose account is not in accounts, and a
// device whose directory entry lapsed or no longer exists, are both listed
// for removal: such a device still holds the group secrets it was given, so
// it must leave the group before the next message is sealed.
//
// An account whose directory cannot be read refuses the whole call: a plan
// built from a directory that could not be read could remove a device that is
// still authorized. An account that publishes no device at all is not an
// error; it simply contributes no eligible device.
func (e *Engine) Reconcile(ctx context.Context, conversationID string, accounts []string) (ReconcilePlan, error) {
	var plan ReconcilePlan
	seen := make(map[string]bool, len(accounts))
	unique := make([]string, 0, len(accounts))
	for _, account := range accounts {
		if account == "" {
			return plan, fmt.Errorf("e2eemls: %w: an account is empty", ErrInvalidRequest)
		}
		if seen[account] {
			continue
		}
		seen[account] = true
		unique = append(unique, account)
	}

	groupID, err := GroupID(conversationID)
	if err != nil {
		return plan, err
	}
	identities, err := e.device.MemberIdentities(groupID)
	if err != nil {
		return plan, err
	}
	current := make(map[Member]bool, len(identities))
	for _, identity := range identities {
		userID, deviceID, err := ParseDeviceIdentity(identity)
		if err != nil {
			return plan, fmt.Errorf("e2eemls: %w: a member credential was not derived by this package", err)
		}
		current[Member{UserID: userID, DeviceID: deviceID}] = true
	}

	eligible := make(map[Member]bool)
	for _, account := range unique {
		entries, err := e.directoryEntries(ctx, account)
		if err != nil {
			return plan, fmt.Errorf("e2eemls: account %q: %w: %w", account, ErrDeviceNotReady, err)
		}
		nowMs := e.nowMs()
		for _, entry := range entries {
			if entry == nil {
				return plan, fmt.Errorf("e2eemls: account %q: %w: the directory returned an empty entry",
					account, ErrDeviceNotReady)
			}
			if entry.GetUserID() != account {
				continue
			}
			if entryUsable(entry, nowMs) != nil {
				// A device whose entry cannot be used is not eligible; a
				// device that is already in the group is listed for removal
				// below.
				continue
			}
			eligible[Member{UserID: account, DeviceID: entry.GetDeviceID()}] = true
		}
	}

	for member := range current {
		if !eligible[member] {
			plan.Remove = append(plan.Remove, member)
		}
	}
	for member := range eligible {
		if !current[member] {
			plan.Add = append(plan.Add, member)
		}
	}
	sortMembers(plan.Add)
	sortMembers(plan.Remove)
	return plan, nil
}

// sortMembers orders members by account and then by device, so that two
// devices that hold the same group report the same list.
func sortMembers(members []Member) {
	sort.Slice(members, func(i, j int) bool {
		if members[i].UserID != members[j].UserID {
			return members[i].UserID < members[j].UserID
		}
		return members[i].DeviceID < members[j].DeviceID
	})
}

// Epoch returns the current epoch of the group of a conversation.
func (e *Engine) Epoch(conversationID string) (uint64, error) {
	groupID, err := GroupID(conversationID)
	if err != nil {
		return 0, err
	}
	return e.device.Epoch(groupID)
}

// Close releases the device. It is idempotent.
func (e *Engine) Close() error { return e.device.Close() }
