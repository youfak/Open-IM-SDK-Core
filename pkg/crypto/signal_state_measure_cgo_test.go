//go:build e2ee_cgo && !js

package crypto

import (
	"testing"
	"time"
)

// TestSignalStateSizeAndExportCost measures what a full state export costs.
//
// Every mutation of the protocol state is followed by a full export and a full
// write to protected storage, so the size of the blob and the time of the
// export are what a message costs on the storage path. This test measures both
// against the real crypto core; it asserts nothing about a threshold, because
// no threshold has been decided yet.
func TestSignalStateSizeAndExportCost(t *testing.T) {
	alice, err := NewSignalDevice(signalAliceAccount, signalAliceDeviceID)
	if err != nil {
		t.Fatalf("NewSignalDevice: %v", err)
	}
	defer func() { _ = alice.Close() }()

	aliceState, ok := alice.(SignalStateDevice)
	if !ok {
		t.Fatal("the crypto core device cannot export its state")
	}

	baseline, err := aliceState.ExportState()
	if err != nil {
		t.Fatalf("ExportState of a fresh device: %v", err)
	}
	t.Logf("sessions=0 state=%d bytes", len(baseline))

	const peers = 20
	const messagesPerPeer = 5
	peersDevices := make([]SignalDevice, 0, peers)
	defer func() {
		for _, peer := range peersDevices {
			_ = peer.Close()
		}
	}()

	var exportTotal time.Duration
	var exportCount int
	lastSize := len(baseline)

	for i := 0; i < peers; i++ {
		account := "peer-" + string(rune('a'+i%26)) + string(rune('a'+i/26))
		peer, err := NewSignalDevice(account, uint32(100+i))
		if err != nil {
			t.Fatalf("NewSignalDevice(%q): %v", account, err)
		}
		peersDevices = append(peersDevices, peer)

		bundle, err := peer.PreKeyBundleGenerate(signalTestNowMs, 1, 1, 1)
		if err != nil {
			t.Fatalf("PreKeyBundleGenerate: %v", err)
		}
		if err := alice.InitiateSession(account, uint32(100+i), bundle, signalTestNowMs); err != nil {
			t.Fatalf("InitiateSession: %v", err)
		}
		for m := 0; m < messagesPerPeer; m++ {
			if _, _, err := alice.Seal(account, uint32(100+i), []byte("a message body of ordinary length"), signalTestNowMs+int64(m)); err != nil {
				t.Fatalf("Seal: %v", err)
			}
		}

		start := time.Now()
		state, err := aliceState.ExportState()
		if err != nil {
			t.Fatalf("ExportState: %v", err)
		}
		exportTotal += time.Since(start)
		exportCount++
		growth := len(state) - lastSize
		lastSize = len(state)

		if i == 0 || i == 4 || i == 9 || i == peers-1 {
			t.Logf("sessions=%d messages=%d state=%d bytes growth=%d bytes",
				i+1, (i+1)*messagesPerPeer, len(state), growth)
		}
	}

	final, err := aliceState.ExportState()
	if err != nil {
		t.Fatalf("final ExportState: %v", err)
	}
	t.Logf("sessions=%d messages=%d state=%d bytes", peers, peers*messagesPerPeer, len(final))
	t.Logf("export cost: %d exports, mean %s each", exportCount, exportTotal/time.Duration(exportCount))

	if len(final) <= len(baseline) {
		t.Fatalf("the state did not grow: %d bytes after %d sessions, %d bytes before",
			len(final), peers, len(baseline))
	}
}
