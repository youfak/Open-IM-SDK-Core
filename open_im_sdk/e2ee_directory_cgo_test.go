// Copyright © 2023 OpenIM SDK. All rights reserved.
// Licensed under the GNU Affero General Public License, version 3.

//go:build e2ee_cgo

package open_im_sdk

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/openimsdk/openim-sdk-core/v3/pkg/ccontext"
	"github.com/openimsdk/openim-sdk-core/v3/pkg/deviceapi"
	"github.com/openimsdk/openim-sdk-core/v3/pkg/deviceenroll"
	pbdevice "github.com/openimsdk/protocol/device"
)

const directorySuite = "signal/pqxdh-triple-ratchet/v1"

func openDirectorySession(t *testing.T, server *stubKeyPackageServer) *deviceenroll.Session {
	t.Helper()
	session, err := deviceenroll.Open(context.Background(), deviceenroll.Config{
		AccountID: "user-1",
		TenantID:  "tenant-1",
		Storage:   newMemoryDeviceStorage(),
		Post:      server.post,
	})
	if err != nil {
		t.Fatalf("deviceenroll.Open: %v", err)
	}
	return session
}

func directoryContextFor(session *deviceenroll.Session) *UserContext {
	u := newE2EEContext()
	u.ctx = ccontext.WithInfo(context.Background(), u.info)
	u.deviceSession = session
	return u
}

// enableForDirectory installs the engine and stops the background renewal, so
// that a test drives every renewal step itself.
func enableForDirectory(t *testing.T, u *UserContext) {
	t.Helper()
	if err := u.EnableSignalE2EE(e2eeContext(), directorySuite); err != nil {
		t.Fatalf("EnableSignalE2EE: %v", err)
	}
	u.stopSignalDirectoryRenewal()
	if err := u.RegisterSignalDevice(e2eeContext(), pbdevice.DevicePlatform_DEVICE_PLATFORM_WINDOWS, "test device"); err != nil {
		t.Fatalf("RegisterSignalDevice: %v", err)
	}
}

// An entry that inherits the validity window of the request signature lapses
// minutes after it is published, and a peer then refuses to send to this
// device until it republishes.
func TestPublishSignalDirectoryEntryCarriesTheMaterialLifetime(t *testing.T) {
	server := &stubKeyPackageServer{}
	session := openDirectorySession(t, server)
	defer func() { _ = session.Close() }()

	u := directoryContextFor(session)
	defer u.closeSignalEngine(context.Background())
	enableForDirectory(t, u)

	if err := u.PublishSignalDirectoryEntry(e2eeContext()); err != nil {
		t.Fatalf("PublishSignalDirectoryEntry: %v", err)
	}
	entries := server.entriesSnapshot()
	if len(entries) != 1 {
		t.Fatalf("got %d directory entries, want 1", len(entries))
	}
	entry := entries[0].GetEntry()
	lifetime := entry.GetExpiresAt() - entry.GetIssuedAt()
	want := signalDirectoryEntryTTL.Milliseconds()
	if lifetime < want-2000 || lifetime > want+2000 {
		t.Fatalf("the entry lives %d ms, want about %d ms", lifetime, want)
	}
}

// An entry that is about to lapse is what stops a peer from reaching this
// device, so the renewal republishes it before it does.
func TestSignalDirectoryRenewalRepublishesAnEntryThatIsAboutToExpire(t *testing.T) {
	server := &stubKeyPackageServer{}
	session := openDirectorySession(t, server)
	defer func() { _ = session.Close() }()

	u := directoryContextFor(session)
	defer u.closeSignalEngine(context.Background())
	enableForDirectory(t, u)

	identity, err := u.signalProvider.IdentityPublicKey()
	if err != nil {
		t.Fatalf("IdentityPublicKey: %v", err)
	}
	if _, err := session.Client().PublishDirectoryEntry(e2eeContext(), deviceapi.DirectoryEntryRequest{
		IdentityPublicKey: identity,
		ExpiresAt:         time.Now().Add(time.Hour).UnixMilli(),
	}); err != nil {
		t.Fatalf("publish a short lived entry: %v", err)
	}
	before := len(server.entriesSnapshot())

	if err := u.renewSignalDirectoryEntry(e2eeContext()); err != nil {
		t.Fatalf("renewSignalDirectoryEntry: %v", err)
	}

	after := server.entriesSnapshot()
	if len(after) != before+1 {
		t.Fatalf("got %d entries after the renewal, want %d", len(after), before+1)
	}
	renewed := after[len(after)-1].GetEntry()
	lifetime := renewed.GetExpiresAt() - renewed.GetIssuedAt()
	if want := signalDirectoryEntryTTL.Milliseconds(); lifetime < want-2000 {
		t.Fatalf("the renewed entry lives %d ms, want about %d ms", lifetime, want)
	}
}

// Publishing is a decision of the application, and a fresh entry needs
// nothing: the renewal must leave both alone.
func TestSignalDirectoryRenewalLeavesAFreshEntryAndAnUnpublishedDeviceAlone(t *testing.T) {
	server := &stubKeyPackageServer{}
	session := openDirectorySession(t, server)
	defer func() { _ = session.Close() }()

	u := directoryContextFor(session)
	defer u.closeSignalEngine(context.Background())
	enableForDirectory(t, u)

	if err := u.renewSignalDirectoryEntry(e2eeContext()); err != nil {
		t.Fatalf("renewSignalDirectoryEntry without an entry: %v", err)
	}
	if got := len(server.entriesSnapshot()); got != 0 {
		t.Fatalf("a device that publishes nothing published %d entries", got)
	}

	if err := u.PublishSignalDirectoryEntry(e2eeContext()); err != nil {
		t.Fatalf("PublishSignalDirectoryEntry: %v", err)
	}
	before := len(server.entriesSnapshot())
	if err := u.renewSignalDirectoryEntry(e2eeContext()); err != nil {
		t.Fatalf("renewSignalDirectoryEntry on a fresh entry: %v", err)
	}
	if got := len(server.entriesSnapshot()); got != before {
		t.Fatalf("a fresh entry was republished: %d then %d", before, got)
	}
}

// The renewal belongs to the engine: a closed engine renews nothing.
func TestSignalDirectoryRenewalStopsWhenTheEngineIsClosed(t *testing.T) {
	server := &stubKeyPackageServer{}
	session := openDirectorySession(t, server)
	defer func() { _ = session.Close() }()

	u := directoryContextFor(session)
	if err := u.EnableSignalE2EE(e2eeContext(), directorySuite); err != nil {
		t.Fatalf("EnableSignalE2EE: %v", err)
	}
	u.signalMu.Lock()
	stop := u.signalRenewalStop
	u.signalMu.Unlock()
	if stop == nil {
		t.Fatal("installing the engine must start the renewal")
	}

	u.closeSignalEngine(context.Background())
	select {
	case <-stop:
	default:
		t.Fatal("closing the engine must stop the renewal")
	}
	if err := u.renewSignalDirectoryEntry(e2eeContext()); !errors.Is(err, errNoSignalEngine) {
		t.Fatalf("err = %v, want errNoSignalEngine", err)
	}
}
