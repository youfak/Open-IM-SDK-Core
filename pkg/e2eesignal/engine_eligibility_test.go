package e2eesignal

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/openimsdk/openim-sdk-core/v3/pkg/crypto"
	pbdevice "github.com/openimsdk/protocol/device"
	pbe2ee "github.com/openimsdk/protocol/e2ee"
)

func localEntry() *pbdevice.PublicKeyDirectoryEntry {
	return entry("alice", "alice-1", []byte("local-identity"), testNowMs+60_000)
}

func peerEntry() *pbdevice.PublicKeyDirectoryEntry {
	return entry("bob", "bob-1", []byte("identity-bob-1"), testNowMs+60_000)
}

func sendMessage() Message {
	return Message{
		ConversationID: testConversation,
		MessageID:      "msg-1",
		PeerUserID:     "bob",
		Plaintext:      []byte("hello"),
	}
}

func envelopeFromBob() *pbe2ee.EncryptedEnvelope {
	return &pbe2ee.EncryptedEnvelope{
		EnvelopeVersion: EnvelopeVersion,
		Protocol:        pbe2ee.ProtocolKind_PROTOCOL_KIND_SIGNAL,
		CipherSuite:     testSuite,
		SenderUserID:    "bob",
		SenderDeviceID:  "bob-1",
		ConversationID:  testConversation,
		DeviceCiphertexts: []*pbe2ee.DeviceCiphertext{
			{TargetDeviceID: "alice-1", Ciphertext: []byte("ct:alice-1"), Kind: pbe2ee.SignalMessageKind_SIGNAL_MESSAGE_KIND_PREKEY},
		},
	}
}

func requireReason(t *testing.T, err error, want string) {
	t.Helper()
	if !errors.Is(err, ErrDeviceNotReady) {
		t.Fatalf("err = %v, want ErrDeviceNotReady", err)
	}
	if !strings.Contains(err.Error(), want) {
		t.Fatalf("err = %v, want the reason to name %q", err, want)
	}
}

// A device that its own account no longer publishes may not send, and it must
// not consume the key inventory of a peer on its way out.
func TestEncryptRefusesWhenTheLocalDeviceIsNotPublished(t *testing.T) {
	provider := newFakeProvider()
	dir := &fakeDirectory{
		entries: map[string][]*pbdevice.PublicKeyDirectoryEntry{
			"bob": {peerEntry()},
			"alice": {
				entry("alice", "alice-2", []byte("identity-alice-2"), testNowMs+60_000),
			},
		},
		packages: map[string]*pbdevice.KeyPackage{
			"bob-1": keyPackage("bob-1", []byte("bundle-bob-1")),
		},
	}
	engine := newTestEngine(t, provider, dir)

	env, err := engine.Encrypt(context.Background(), sendMessage())
	if !errors.Is(err, ErrLocalDeviceNotEligible) {
		t.Fatalf("err = %v, want ErrLocalDeviceNotEligible", err)
	}
	if env != nil {
		t.Fatal("a refused send must produce no envelope at all")
	}
	if len(provider.sealed) != 0 {
		t.Fatal("nothing may be sealed by a device that may not send")
	}
	if len(dir.fetches) != 0 {
		t.Fatalf("a device that may not send must not consume key packages, fetched %v", dir.fetches)
	}
}

// A device that left the directory is not a target any more, even when this
// client already holds a session with it.
func TestEncryptOmitsADeviceThatLeftTheDirectoryEvenWithASession(t *testing.T) {
	provider := newFakeProvider()
	provider.sessions[crypto.SignalAddress{UserID: "bob", DeviceID: "bob-1"}.Account()] = true
	provider.sessions[crypto.SignalAddress{UserID: "bob", DeviceID: "bob-2"}.Account()] = true

	dir := &fakeDirectory{
		entries: map[string][]*pbdevice.PublicKeyDirectoryEntry{
			"bob":   {peerEntry()},
			"alice": {localEntry()},
		},
	}
	engine := newTestEngine(t, provider, dir)

	env, err := engine.Encrypt(context.Background(), sendMessage())
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	if len(env.DeviceCiphertexts) != 1 || env.DeviceCiphertexts[0].TargetDeviceID != "bob-1" {
		t.Fatalf("device ciphertexts = %+v, want only bob-1", env.DeviceCiphertexts)
	}
}

// A page without a checkpoint cannot be tied to a directory version, so the
// read is refused instead of being trusted.
func TestEncryptRefusesWhenAPageCarriesNoCheckpoint(t *testing.T) {
	engine := newTestEngine(t, newFakeProvider(), &fakeDirectory{
		pageFn: func(string, int64) (*pbdevice.GetDirectoryEntriesResp, error) {
			return &pbdevice.GetDirectoryEntriesResp{
				Entries:          []*pbdevice.PublicKeyDirectoryEntry{peerEntry(), localEntry()},
				DirectoryVersion: 1,
			}, nil
		},
	})

	_, err := engine.Encrypt(context.Background(), sendMessage())
	requireReason(t, err, "carries no checkpoint")
}

// A page and the checkpoint it carries must name the same directory version.
func TestEncryptRefusesWhenThePageAndItsCheckpointDisagree(t *testing.T) {
	engine := newTestEngine(t, newFakeProvider(), &fakeDirectory{
		pageFn: func(string, int64) (*pbdevice.GetDirectoryEntriesResp, error) {
			return &pbdevice.GetDirectoryEntriesResp{
				Entries:          []*pbdevice.PublicKeyDirectoryEntry{peerEntry(), localEntry()},
				DirectoryVersion: 2,
				Checkpoint:       &pbdevice.DirectoryCheckpoint{DirectoryVersion: 1, Sequence: 1},
			}, nil
		},
	})

	_, err := engine.Encrypt(context.Background(), sendMessage())
	requireReason(t, err, "name different directory versions")
}

// A directory that changes while it is read is never answered with a mixture
// of two versions.
func TestEncryptRefusesWhenTheDirectoryVersionChangesAcrossPages(t *testing.T) {
	calls := 0
	engine := newTestEngine(t, newFakeProvider(), &fakeDirectory{
		pageFn: func(_ string, since int64) (*pbdevice.GetDirectoryEntriesResp, error) {
			calls++
			version := int64(1)
			if since > 0 {
				version = 2
			}
			return &pbdevice.GetDirectoryEntriesResp{
				Entries:          []*pbdevice.PublicKeyDirectoryEntry{peerEntry()},
				DirectoryVersion: version,
				HasMore:          true,
				Checkpoint:       &pbdevice.DirectoryCheckpoint{DirectoryVersion: version, Sequence: since + 1},
			}, nil
		},
	})

	_, err := engine.Encrypt(context.Background(), sendMessage())
	requireReason(t, err, "the directory changed while it was read")
	if calls < 2 {
		t.Fatalf("the read must have been repeated, got %d calls", calls)
	}
}

// A cursor that does not advance would let a reader believe it holds the whole
// directory while it keeps reading the same page.
func TestEncryptRefusesWhenTheCursorDoesNotAdvance(t *testing.T) {
	engine := newTestEngine(t, newFakeProvider(), &fakeDirectory{
		pageFn: func(_ string, since int64) (*pbdevice.GetDirectoryEntriesResp, error) {
			return &pbdevice.GetDirectoryEntriesResp{
				Entries:          []*pbdevice.PublicKeyDirectoryEntry{peerEntry()},
				DirectoryVersion: 1,
				HasMore:          true,
				Checkpoint:       &pbdevice.DirectoryCheckpoint{DirectoryVersion: 1, Sequence: since},
			}, nil
		},
	})

	_, err := engine.Encrypt(context.Background(), sendMessage())
	requireReason(t, err, "cursor does not advance")
}

// A directory that does not fit in the page budget is refused: a partially
// read directory would silently omit devices.
func TestEncryptRefusesWhenTheDirectoryDoesNotFitInThePageBudget(t *testing.T) {
	engine := newTestEngine(t, newFakeProvider(), &fakeDirectory{
		pageFn: func(_ string, since int64) (*pbdevice.GetDirectoryEntriesResp, error) {
			return &pbdevice.GetDirectoryEntriesResp{
				Entries:          []*pbdevice.PublicKeyDirectoryEntry{peerEntry()},
				DirectoryVersion: 1,
				HasMore:          true,
				Checkpoint:       &pbdevice.DirectoryCheckpoint{DirectoryVersion: 1, Sequence: since + 1},
			}, nil
		},
	})

	_, err := engine.Encrypt(context.Background(), sendMessage())
	requireReason(t, err, "does not fit in")
}

// A page that holds no entry at all still advances the cursor, so a device
// that left the directory never makes a reader stop early.
func TestEncryptReadsPastAPageThatHoldsNoEntries(t *testing.T) {
	dir := &fakeDirectory{
		packages: map[string]*pbdevice.KeyPackage{
			"bob-1": keyPackage("bob-1", []byte("bundle-bob-1")),
		},
		pageFn: func(targetUserID string, since int64) (*pbdevice.GetDirectoryEntriesResp, error) {
			if targetUserID == "alice" {
				return &pbdevice.GetDirectoryEntriesResp{
					Entries:          []*pbdevice.PublicKeyDirectoryEntry{localEntry()},
					DirectoryVersion: 1,
					Checkpoint:       &pbdevice.DirectoryCheckpoint{DirectoryVersion: 1, Sequence: 1},
				}, nil
			}
			if since == 0 {
				return &pbdevice.GetDirectoryEntriesResp{
					DirectoryVersion: 1,
					HasMore:          true,
					Checkpoint:       &pbdevice.DirectoryCheckpoint{DirectoryVersion: 1, Sequence: 7},
				}, nil
			}
			return &pbdevice.GetDirectoryEntriesResp{
				Entries:          []*pbdevice.PublicKeyDirectoryEntry{peerEntry()},
				DirectoryVersion: 1,
				Checkpoint:       &pbdevice.DirectoryCheckpoint{DirectoryVersion: 1, Sequence: 8},
			}, nil
		},
	}
	engine := newTestEngine(t, newFakeProvider(), dir)

	env, err := engine.Encrypt(context.Background(), sendMessage())
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	if len(env.DeviceCiphertexts) != 1 || env.DeviceCiphertexts[0].TargetDeviceID != "bob-1" {
		t.Fatalf("device ciphertexts = %+v, want only bob-1", env.DeviceCiphertexts)
	}
}

// A sending device that is no longer published must not be able to deliver
// anything to this device.
func TestDecryptRefusesAnEnvelopeFromADeviceThatIsNotPublished(t *testing.T) {
	provider := newFakeProvider()
	engine := newTestEngine(t, provider, &fakeDirectory{
		entries: map[string][]*pbdevice.PublicKeyDirectoryEntry{
			"bob": {entry("bob", "bob-2", []byte("identity-bob-2"), testNowMs+60_000)},
		},
	})

	_, err := engine.Decrypt(context.Background(), envelopeFromBob())
	if !errors.Is(err, ErrSenderNotEligible) {
		t.Fatalf("err = %v, want ErrSenderNotEligible", err)
	}
	if len(provider.openCalls) != 0 {
		t.Fatal("an envelope from a device that may not act must never reach the crypto core")
	}
}

// A directory that cannot be read leaves the eligibility of the sender
// unknown, and an unknown eligibility is never a reason to deliver.
func TestDecryptRefusesWhenTheSenderDirectoryCannotBeRead(t *testing.T) {
	provider := newFakeProvider()
	engine := newTestEngine(t, provider, &fakeDirectory{
		dirErr: errors.New("test: the directory is unavailable"),
	})

	if _, err := engine.Decrypt(context.Background(), envelopeFromBob()); err == nil {
		t.Fatal("an envelope whose sender cannot be confirmed must be refused")
	}
	if len(provider.openCalls) != 0 {
		t.Fatal("an envelope whose sender cannot be confirmed must never reach the crypto core")
	}
}
