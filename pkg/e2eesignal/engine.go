// Package e2eesignal joins the Signal provider of package crypto with the
// device trust service of package deviceapi.
//
// It owns no cryptography and no trust decision of its own: every key
// agreement, ratchet step and encryption is performed by the crypto core
// behind [crypto.ProviderV2], and every signature is verified by package
// deviceapi. This package only decides what is asked of them and in which
// order, and it builds and reads the encrypted envelope of the protocol.
//
// # Rules
//
//   - The target set is the peer's published devices plus the sender's own
//     other devices. The sending device itself is never a target.
//   - A device that can neither be reached through an existing session nor
//     through verified key material pauses the send with [ErrDeviceNotReady].
//     It is never silently dropped, and an expired directory entry is not an
//     authoritative revocation, so it pauses the send as well.
//   - The message kind of every device comes from what the Signal library
//     returned and is mapped explicitly. It is never a numeric cast, never
//     guessed from the ciphertext and never tried in both variants.
//   - An envelope of an unknown version, of another protocol or of another
//     cipher suite is refused. Nothing is downgraded and nothing falls back to
//     plaintext.
//   - The envelope carries no AAD: no outer authentication binding is approved
//     yet, so no field may claim to be authenticated by one.
//
// # Known limits of this slice
//
//   - Session state is not persisted by this package; the provider behind it
//     owns it.
//   - The sender counter is kept in memory per conversation.
//   - The checkpoint a page carries is required and is used to bind paging to
//     one directory version, but its signature is not verified here yet: that
//     needs the deployment directory public key, which package deviceapi does
//     not carry. Until it does, a deployment must not claim to defend fully
//     against a server that substitutes directory pages.
package e2eesignal

import (
	"context"
	cryptorand "crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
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

// ProtocolSignal is the protocol identifier of the key material this package
// publishes and consumes.
const ProtocolSignal = "signal"

const (
	defaultPageLimit     int32 = 100
	maxDirectoryPages          = 20
	maxDirectoryRestarts       = 2
	defaultKeyPackageTTL       = 7 * 24 * time.Hour
)

// Errors of this package. None of them ever carries key material, plaintext
// or ciphertext.
var (
	// ErrDeviceNotReady means a required device cannot be prepared: it has no
	// session, no verified key material, or a directory entry that is no
	// longer valid. The send must pause and enter an explicit recovery state.
	ErrDeviceNotReady = errors.New("e2eesignal: a required device cannot be prepared")
	// ErrNoAuthorizedDevice means the peer publishes no device at all.
	ErrNoAuthorizedDevice = errors.New("e2eesignal: the peer publishes no authorized device")
	// ErrNotAddressedToThisDevice means the envelope carries no ciphertext
	// for this device. It is not a failure of the message: the envelope is
	// addressed to other devices of this account.
	ErrNotAddressedToThisDevice = errors.New("e2eesignal: the envelope carries no ciphertext for this device")
	// ErrEnvelopeRejected means the envelope is refused before any key
	// material is touched.
	ErrEnvelopeRejected = errors.New("e2eesignal: the envelope is refused")
	// ErrLocalDeviceNotEligible means this device is no longer published by
	// its own account, so it may not send.
	ErrLocalDeviceNotEligible = errors.New("e2eesignal: this device is not published by its own account")
	// ErrSenderNotEligible means the sending device is no longer published by
	// its account, so nothing it sends may be delivered.
	ErrSenderNotEligible = errors.New("e2eesignal: the sending device is not published by its account")
)

// errDirectoryChanged marks a read whose pages did not describe one directory
// version. It never leaves this package.
var errDirectoryChanged = errors.New("e2eesignal: the directory changed while it was read")

// Directory is the device trust surface this package needs.
//
// *deviceapi.Client satisfies it. Every method already verifies the material
// it returns: nothing unverified can reach this package through it.
type Directory interface {
	VerifiedDirectoryEntries(ctx context.Context, targetUserID string, sinceSequence int64, limit int32) (*pbdevice.GetDirectoryEntriesResp, error)
	FetchVerifiedKeyPackage(ctx context.Context, req deviceapi.KeyPackageFetch, targetSigningPublicKey []byte) (*pbdevice.FetchKeyPackageResp, error)
	UploadKeyPackages(ctx context.Context, packages []deviceapi.KeyPackageUpload) (*pbdevice.UploadKeyPackagesResp, error)
}

// Config configures an Engine.
type Config struct {
	// Local is the account and device this engine acts for.
	Local crypto.LocalContext
	// CipherSuite names the Signal suite of this deployment. It must be one
	// the server supports; it is never guessed and never downgraded.
	CipherSuite string
	// KeyPackageTTL bounds the lifetime of the material this engine
	// publishes. Zero means defaultKeyPackageTTL.
	KeyPackageTTL time.Duration
	// PageLimit bounds one directory page. Zero means defaultPageLimit.
	PageLimit int32
	// Now is the clock. Tests replace it.
	Now func() time.Time
	// PeerDevices remembers what this device last saw an account publish. It
	// is optional: an engine without it still sends and receives, and
	// ObservePeerDirectory refuses rather than reporting every peer as new
	// on every call.
	PeerDevices PeerDeviceStore
}

// Message is one message to encrypt.
type Message struct {
	// ConversationID scopes the conversation.
	ConversationID string
	// MessageID is the stable identity of this message.
	MessageID string
	// PeerUserID is the account of the peer.
	PeerUserID string
	// Plaintext is the message body. It never leaves this process in clear
	// form.
	Plaintext []byte
}

// Opened is one decrypted message.
type Opened struct {
	// Plaintext is the recovered body.
	Plaintext []byte
	// Sender is the device the message came from.
	Sender crypto.SignalAddress
	// ConversationID is the conversation the envelope named.
	ConversationID string
	// SenderCounter and SentAt are what the envelope claimed. They are
	// reported for gap and replay detection; nothing here trusts them.
	SenderCounter int64
	SentAt        int64
}

// Engine owns the orchestration of one local Signal device.
type Engine struct {
	provider crypto.ProviderV2
	dir      Directory

	local       crypto.LocalContext
	cipherSuite string
	ttl         time.Duration
	pageLimit   int32
	now         func() time.Time
	peerDevices PeerDeviceStore

	mu        sync.Mutex
	counters  map[string]int64
	opCounter int64

	// observeMu serialises the observations of the directories of peers.
	//
	// It is held for one whole observation, so reading what was recorded,
	// comparing it with the directory and writing the new view back cannot
	// interleave with another observation: two that overlapped would each
	// read the same record and each write their own view, and the view of the
	// later read would be silently replaced by the view of the earlier one.
	//
	// It is deliberately not mu: mu is taken for a moment by every directory
	// call an observation makes, so holding it here would deadlock.
	observeMu sync.Mutex
}

// NewEngine returns an Engine.
//
// It refuses an incomplete configuration instead of guessing one: a missing
// provider, a missing directory, a missing cipher suite or a missing local
// context would each produce a request that cannot be honoured safely.
func NewEngine(provider crypto.ProviderV2, dir Directory, cfg Config) (*Engine, error) {
	if provider == nil {
		return nil, fmt.Errorf("e2eesignal: %w: no signal provider", crypto.ErrNotReady)
	}
	if dir == nil {
		return nil, fmt.Errorf("e2eesignal: %w: no device directory", crypto.ErrNotReady)
	}
	if cfg.CipherSuite == "" {
		return nil, fmt.Errorf("e2eesignal: %w: the cipher suite is required", crypto.ErrProtocolMismatch)
	}
	if err := cfg.Local.Address().Validate(); err != nil {
		return nil, fmt.Errorf("e2eesignal: %w", err)
	}
	ttl := cfg.KeyPackageTTL
	if ttl == 0 {
		ttl = defaultKeyPackageTTL
	}
	if ttl < 0 {
		return nil, fmt.Errorf("e2eesignal: %w: the key package lifetime must be positive", crypto.ErrProtocolMismatch)
	}
	pageLimit := cfg.PageLimit
	if pageLimit == 0 {
		pageLimit = defaultPageLimit
	}
	if pageLimit < 0 {
		return nil, fmt.Errorf("e2eesignal: %w: the page limit must be positive", crypto.ErrProtocolMismatch)
	}
	now := cfg.Now
	if now == nil {
		now = time.Now
	}
	return &Engine{
		provider:    provider,
		dir:         dir,
		local:       cfg.Local,
		cipherSuite: cfg.CipherSuite,
		ttl:         ttl,
		pageLimit:   pageLimit,
		now:         now,
		peerDevices: cfg.PeerDevices,
		counters:    map[string]int64{},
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
		// collide. The counter alone is not unique across restarts, so the
		// call is refused rather than issued with a weak identifier.
		return mcontext.SetOperationID(ctx, "")
	}
	return mcontext.SetOperationID(ctx, fmt.Sprintf("e2ee-%d-%s", n, hex.EncodeToString(buf)))
}

// directoryEntries returns every verified directory entry of one account.
//
// The whole directory is read as one view: every page must carry a checkpoint,
// the page and its checkpoint must name the same directory version, and all
// pages of one read must name the same version. A read that cannot be tied to
// one version is repeated a bounded number of times and then refused, because a
// partially read directory would silently omit devices.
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
	return nil, fmt.Errorf("e2eesignal: %w: %v", ErrDeviceNotReady, lastErr)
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
			return nil, fmt.Errorf("e2eesignal: %w: the directory returned nothing", ErrDeviceNotReady)
		}
		cp := resp.Checkpoint
		if cp == nil {
			return nil, fmt.Errorf("e2eesignal: %w: the directory page carries no checkpoint", ErrDeviceNotReady)
		}
		if cp.DirectoryVersion != resp.DirectoryVersion {
			return nil, fmt.Errorf("e2eesignal: %w: the page and its checkpoint name different directory versions",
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
			return nil, fmt.Errorf("e2eesignal: %w: the directory cursor does not advance", ErrDeviceNotReady)
		}
		since = cp.Sequence
	}
	return nil, fmt.Errorf("e2eesignal: %w: the directory does not fit in %d pages", ErrDeviceNotReady, maxDirectoryPages)
}

// OwnEntry returns the directory entry the account of this device still
// publishes for it, or nil when the account publishes none.
//
// A device renews its own entry from what the directory holds, so this read
// follows the rules of every other directory read: it is one view, every page
// is bound to its checkpoint, and an unreadable directory is an error rather
// than "no entry".
func (e *Engine) OwnEntry(ctx context.Context) (*pbdevice.PublicKeyDirectoryEntry, error) {
	entries, err := e.directoryEntries(ctx, e.local.UserID)
	if err != nil {
		return nil, err
	}
	for _, entry := range entries {
		if entry.GetUserID() == e.local.UserID && entry.GetDeviceID() == e.local.DeviceID {
			return entry, nil
		}
	}
	return nil, nil
}

// publishedBy reports whether one account still publishes one device.
func publishedBy(entries []*pbdevice.PublicKeyDirectoryEntry, userID, deviceID string) bool {
	for _, entry := range entries {
		if entry.GetUserID() == userID && entry.GetDeviceID() == deviceID {
			return true
		}
	}
	return false
}

// PublishPreKeys generates count fresh pre-key bundles and uploads them as
// one-time key packages of this device.
//
// The private records stay inside the crypto core; only the public bundle
// leaves this process.
func (e *Engine) PublishPreKeys(ctx context.Context, count int) error {
	if count <= 0 {
		return fmt.Errorf("e2eesignal: %w: the number of bundles must be positive", crypto.ErrProtocolMismatch)
	}
	nowMs := e.nowMs()
	expiresAt := nowMs + e.ttl.Milliseconds()
	packages := make([]deviceapi.KeyPackageUpload, 0, count)
	for i := 0; i < count; i++ {
		bundle, keyID, err := e.provider.PreKeyBundle(nowMs)
		if err != nil {
			return err
		}
		packages = append(packages, deviceapi.KeyPackageUpload{
			KeyPackageID: keyID,
			Protocol:     ProtocolSignal,
			CipherSuite:  e.cipherSuite,
			OneTime:      true,
			Material:     bundle,
			ExpiresAt:    expiresAt,
		})
	}
	_, err := e.dir.UploadKeyPackages(e.withOperationID(ctx), packages)
	return err
}

// Encrypt builds the envelope of one message.
//
// It returns an envelope only when every authorized device of the peer and
// every other device of this account is prepared and sealed. Any device that
// cannot be prepared fails the whole call with [ErrDeviceNotReady] and no
// envelope is produced.
func (e *Engine) Encrypt(ctx context.Context, msg Message) (*pbe2ee.EncryptedEnvelope, error) {
	if msg.ConversationID == "" || msg.MessageID == "" || msg.PeerUserID == "" {
		return nil, fmt.Errorf("e2eesignal: %w: the conversation, the message and the peer are required", ErrEnvelopeRejected)
	}
	nowMs := e.nowMs()

	peerEntries, err := e.directoryEntries(ctx, msg.PeerUserID)
	if err != nil {
		return nil, err
	}
	if len(peerEntries) == 0 {
		return nil, fmt.Errorf("e2eesignal: %w: %q", ErrNoAuthorizedDevice, msg.PeerUserID)
	}
	ownEntries, err := e.directoryEntries(ctx, e.local.UserID)
	if err != nil {
		return nil, err
	}
	// A device that its own account no longer publishes may not send, and it
	// must not consume the key inventory of a peer on its way out.
	if !publishedBy(ownEntries, e.local.UserID, e.local.DeviceID) {
		return nil, fmt.Errorf("e2eesignal: device %q of %q: %w",
			e.local.DeviceID, e.local.UserID, ErrLocalDeviceNotEligible)
	}

	targets := make([]crypto.TargetDevice, 0, len(peerEntries)+len(ownEntries))
	appendTargets := func(entries []*pbdevice.PublicKeyDirectoryEntry) error {
		for _, entry := range entries {
			if entry == nil {
				return fmt.Errorf("e2eesignal: %w: the directory returned an empty entry", ErrDeviceNotReady)
			}
			if entry.UserID == e.local.UserID && entry.DeviceID == e.local.DeviceID {
				// The sending device never seals to itself.
				continue
			}
			address := crypto.SignalAddress{UserID: entry.UserID, DeviceID: entry.DeviceID}
			if err := address.Validate(); err != nil {
				return fmt.Errorf("e2eesignal: %w", err)
			}
			if entry.ExpiresAt <= nowMs {
				// An expired entry is not an authoritative revocation: the
				// device must republish before it can receive anything again.
				return fmt.Errorf("e2eesignal: device %q of %q: %w: its directory entry expired",
					entry.DeviceID, entry.UserID, ErrDeviceNotReady)
			}
			if len(entry.IdentityPublicKey) == 0 || len(entry.SigningPublicKey) == 0 {
				return fmt.Errorf("e2eesignal: device %q of %q: %w: its directory entry is incomplete",
					entry.DeviceID, entry.UserID, ErrDeviceNotReady)
			}
			target := crypto.TargetDevice{
				Address:           address,
				IdentityPublicKey: entry.IdentityPublicKey,
			}
			exists, err := e.provider.HasSession(address)
			if err != nil {
				return err
			}
			if !exists {
				resp, err := e.dir.FetchVerifiedKeyPackage(e.withOperationID(ctx), deviceapi.KeyPackageFetch{
					TargetUserID:   entry.UserID,
					TargetDeviceID: entry.DeviceID,
					Protocol:       ProtocolSignal,
					CipherSuite:    e.cipherSuite,
					OneTime:        true,
				}, entry.SigningPublicKey)
				if err != nil {
					return fmt.Errorf("e2eesignal: device %q of %q: %w (%v)",
						entry.DeviceID, entry.UserID, ErrDeviceNotReady, err)
				}
				pkg := resp.GetKeyPackage()
				if pkg == nil || len(pkg.KeyPackage) == 0 || pkg.KeyPackageID == "" {
					return fmt.Errorf("e2eesignal: device %q of %q: %w: the key package carries no material",
						entry.DeviceID, entry.UserID, ErrDeviceNotReady)
				}
				if pkg.Protocol != ProtocolSignal || pkg.CipherSuite != e.cipherSuite {
					return fmt.Errorf("e2eesignal: device %q of %q: %w: the key package names another protocol or suite",
						entry.DeviceID, entry.UserID, ErrDeviceNotReady)
				}
				target.Bundle = pkg.KeyPackage
				target.KeyID = pkg.KeyPackageID
			}
			targets = append(targets, target)
		}
		return nil
	}
	if err := appendTargets(peerEntries); err != nil {
		return nil, err
	}
	if err := appendTargets(ownEntries); err != nil {
		return nil, err
	}
	if len(targets) == 0 {
		return nil, fmt.Errorf("e2eesignal: %w: %q", ErrNoAuthorizedDevice, msg.PeerUserID)
	}

	sealed, err := e.provider.SealV2(ctx, &crypto.SealV2Request{
		Kind:           crypto.KindSignal,
		ConversationID: msg.ConversationID,
		MessageID:      msg.MessageID,
		Local:          e.local,
		PeerUserID:     msg.PeerUserID,
		Targets:        targets,
		Plaintext:      msg.Plaintext,
		NowMs:          nowMs,
	})
	if err != nil {
		return nil, err
	}

	ciphertexts := make([]*pbe2ee.DeviceCiphertext, 0, len(sealed.Devices))
	for _, device := range sealed.Devices {
		kind, err := protoKind(device.Kind)
		if err != nil {
			return nil, err
		}
		ciphertexts = append(ciphertexts, &pbe2ee.DeviceCiphertext{
			TargetDeviceID: device.TargetDeviceID,
			Ciphertext:     device.Ciphertext,
			KeyID:          device.KeyID,
			Kind:           kind,
		})
	}

	e.mu.Lock()
	e.counters[msg.ConversationID]++
	counter := e.counters[msg.ConversationID]
	e.mu.Unlock()

	return &pbe2ee.EncryptedEnvelope{
		EnvelopeVersion:   EnvelopeVersion,
		Protocol:          pbe2ee.ProtocolKind_PROTOCOL_KIND_SIGNAL,
		CipherSuite:       e.cipherSuite,
		SenderUserID:      e.local.UserID,
		SenderDeviceID:    e.local.DeviceID,
		ConversationID:    msg.ConversationID,
		DeviceCiphertexts: ciphertexts,
		SenderCounter:     counter,
		SentAt:            nowMs,
	}, nil
}

// Decrypt opens the ciphertext an envelope carries for this device.
//
// An envelope that names no ciphertext for this device returns
// [ErrNotAddressedToThisDevice]; that is not a failure of the message. Every
// other refusal happens before any key material is touched.
func (e *Engine) Decrypt(ctx context.Context, env *pbe2ee.EncryptedEnvelope) (*Opened, error) {
	if env == nil {
		return nil, fmt.Errorf("e2eesignal: %w: the envelope is missing", ErrEnvelopeRejected)
	}
	if env.EnvelopeVersion != EnvelopeVersion {
		return nil, fmt.Errorf("e2eesignal: %w: envelope version %d", ErrEnvelopeRejected, env.EnvelopeVersion)
	}
	if env.Protocol != pbe2ee.ProtocolKind_PROTOCOL_KIND_SIGNAL {
		return nil, fmt.Errorf("e2eesignal: %w: protocol %v", ErrEnvelopeRejected, env.Protocol)
	}
	if env.CipherSuite != e.cipherSuite {
		return nil, fmt.Errorf("e2eesignal: %w: cipher suite %q", ErrEnvelopeRejected, env.CipherSuite)
	}
	if env.ConversationID == "" {
		return nil, fmt.Errorf("e2eesignal: %w: the envelope names no conversation", ErrEnvelopeRejected)
	}
	sender := crypto.SignalAddress{UserID: env.SenderUserID, DeviceID: env.SenderDeviceID}
	if err := sender.Validate(); err != nil {
		return nil, fmt.Errorf("e2eesignal: %w: %v", ErrEnvelopeRejected, err)
	}

	var mine *pbe2ee.DeviceCiphertext
	for _, dc := range env.DeviceCiphertexts {
		if dc == nil {
			return nil, fmt.Errorf("e2eesignal: %w: the envelope carries an empty device entry", ErrEnvelopeRejected)
		}
		if dc.TargetDeviceID != e.local.DeviceID {
			continue
		}
		if mine != nil {
			return nil, fmt.Errorf("e2eesignal: %w: two ciphertexts are addressed to this device", ErrEnvelopeRejected)
		}
		mine = dc
	}
	if mine == nil {
		return nil, ErrNotAddressedToThisDevice
	}
	if len(mine.Ciphertext) == 0 {
		return nil, fmt.Errorf("e2eesignal: %w: the ciphertext for this device is empty", ErrEnvelopeRejected)
	}
	kind, err := cryptoKind(mine.Kind)
	if err != nil {
		return nil, err
	}

	// The sending device must still be published by its account. An
	// eligibility that cannot be established refuses the delivery: nothing is
	// delivered from a device this client cannot confirm.
	senderEntries, err := e.directoryEntries(ctx, env.SenderUserID)
	if err != nil {
		return nil, err
	}
	if !publishedBy(senderEntries, env.SenderUserID, env.SenderDeviceID) {
		return nil, fmt.Errorf("e2eesignal: device %q of %q: %w",
			env.SenderDeviceID, env.SenderUserID, ErrSenderNotEligible)
	}

	opened, err := e.provider.OpenV2(ctx, &crypto.OpenV2Request{
		Kind:           crypto.KindSignal,
		ConversationID: env.ConversationID,
		Local:          e.local,
		Sender:         sender,
		MessageKind:    kind,
		Ciphertext:     mine.Ciphertext,
	})
	if err != nil {
		return nil, err
	}
	return &Opened{
		Plaintext:      opened.Plaintext,
		Sender:         sender,
		ConversationID: env.ConversationID,
		SenderCounter:  env.SenderCounter,
		SentAt:         env.SentAt,
	}, nil
}

// protoKind maps the kind the Signal library returned to the protocol value.
//
// The mapping is explicit: a numeric cast between the library's own values
// and this module's enum is forbidden.
func protoKind(kind crypto.SignalMessageKind) (pbe2ee.SignalMessageKind, error) {
	switch kind {
	case crypto.SignalMessageKindPreKey:
		return pbe2ee.SignalMessageKind_SIGNAL_MESSAGE_KIND_PREKEY, nil
	case crypto.SignalMessageKindWhisper:
		return pbe2ee.SignalMessageKind_SIGNAL_MESSAGE_KIND_WHISPER, nil
	default:
		return pbe2ee.SignalMessageKind_SIGNAL_MESSAGE_KIND_UNSPECIFIED,
			fmt.Errorf("e2eesignal: %w: unsupported signal message kind %d", ErrEnvelopeRejected, uint8(kind))
	}
}

// cryptoKind maps a protocol value to the kind the Signal library must parse
// the ciphertext as. An unknown or missing kind is refused: the kind is never
// guessed and both kinds are never tried.
func cryptoKind(kind pbe2ee.SignalMessageKind) (crypto.SignalMessageKind, error) {
	switch kind {
	case pbe2ee.SignalMessageKind_SIGNAL_MESSAGE_KIND_PREKEY:
		return crypto.SignalMessageKindPreKey, nil
	case pbe2ee.SignalMessageKind_SIGNAL_MESSAGE_KIND_WHISPER:
		return crypto.SignalMessageKindWhisper, nil
	default:
		return 0, fmt.Errorf("e2eesignal: %w: unsupported signal message kind %v", ErrEnvelopeRejected, kind)
	}
}
