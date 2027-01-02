//go:build e2ee_cgo && e2ee_live

package e2eelive

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"
	"time"

	"github.com/openimsdk/openim-sdk-core/v3/open_im_sdk"
	pbdevice "github.com/openimsdk/protocol/device"
)

// TestLiveAttachmentClient sends or receives end-to-end encrypted
// attachments against a real deployment.
//
// It closes the whole path of an attachment in one run: the plaintext is
// sealed into a container on this device, the container is uploaded to the
// object storage through the attachment service, the server binds the object
// to the message, the key travels only inside the encrypted body, and the
// receiver asks for a download credential, fetches the ciphertext and opens it
// with the key it kept. Nothing in between sees a plaintext, a file name or a
// MIME type.
//
// # What it prints
//
// It reports the SHA-256 and the length of a plaintext, never the plaintext
// itself, never an object reference, never a key and never a signed URL.
//
// # Environment
//
//	E2EE_LIVE_ATTACHMENT_BODIES  plaintexts, separated by |, one attachment per
//	                             message; both sides are configured with the
//	                             same list so the receiver can verify what it
//	                             opened
//	E2EE_LIVE_ATTACHMENT_MODE    send or receive, default send
//
// Every other variable is the one of TestLiveClient.
func TestLiveAttachmentClient(t *testing.T) {
	cfg := loadConfig(t)
	bodies := splitBodies(os.Getenv("E2EE_LIVE_ATTACHMENT_BODIES"))
	if len(bodies) == 0 {
		t.Skip("E2EE_LIVE_ATTACHMENT_BODIES is not configured")
	}
	if cfg.peer == "" {
		t.Fatalf("E2EE_LIVE_PEER is required")
	}
	mode := env("E2EE_LIVE_ATTACHMENT_MODE", "send")
	if mode != "send" && mode != "receive" {
		t.Fatalf("E2EE_LIVE_ATTACHMENT_MODE must be send or receive")
	}

	listener := newMsgListener()
	open_im_sdk.SetAdvancedMsgListener(listener)

	conn := newConnListener()
	imConfig, err := json.Marshal(map[string]any{
		"systemType":          "live",
		"platformID":          cfg.platform,
		"apiAddr":             cfg.api,
		"wsAddr":              cfg.ws,
		"dataDir":             cfg.dataDir,
		"logLevel":            6,
		"isLogStandardOutput": false,
		"logFilePath":         cfg.dataDir,
		"logRemainCount":      1,
		"tenantID":            cfg.tenant,
	})
	if err != nil {
		t.Fatalf("configuration: %v", err)
	}
	if !open_im_sdk.InitSDK(conn, "live-init", string(imConfig)) {
		t.Fatalf("InitSDK refused the configuration")
	}

	login := newBaseCallback()
	open_im_sdk.Login(login, "live-login", cfg.user, cfg.token)
	if _, err := login.wait(60 * time.Second); err != nil {
		t.Fatalf("login: %v", err)
	}
	select {
	case <-conn.ready:
	case <-time.After(60 * time.Second):
		t.Fatalf("the long connection did not come up")
	}
	if reason := conn.reason(); reason != "" {
		t.Fatalf("the long connection failed: %s", reason)
	}

	session := open_im_sdk.IMUserContext.DeviceSession()
	if session == nil {
		t.Fatalf("this installation holds no device identity: %v", open_im_sdk.IMUserContext.DeviceEnrollmentError())
	}

	// An attachment is never uploaded for a client that cannot encrypt the
	// message that carries its key.
	if err := open_im_sdk.EnableSignalE2EE("live-enable", cfg.suite); err != nil {
		cfg.report("error enable: %v", err)
		t.Fatalf("EnableSignalE2EE: %v", err)
	}
	if cfg.setup == setupFull {
		if err := open_im_sdk.RegisterSignalDevice("live-register",
			pbdevice.DevicePlatform_DEVICE_PLATFORM_WINDOWS, cfg.deviceName); err != nil {
			cfg.report("error register: %v", err)
			t.Fatalf("RegisterSignalDevice: %v", err)
		}
		if err := open_im_sdk.PublishSignalDirectoryEntry("live-directory"); err != nil {
			cfg.report("error directory: %v", err)
			t.Fatalf("PublishSignalDirectoryEntry: %v", err)
		}
		if err := open_im_sdk.PublishSignalKeyPackages("live-prekeys", cfg.keyPackages); err != nil {
			cfg.report("error keypackages: %v", err)
			t.Fatalf("PublishSignalKeyPackages: %v", err)
		}
	}

	cfg.report("ready user=%s device=%s storage=%s setup=%s mode=%s",
		cfg.user, session.DeviceID(), session.StorageName(), cfg.setup, mode)

	conversationID := open_im_sdk.GetConversationIDBySessionType("live-conversation", cfg.peer, 1)
	if conversationID == "" {
		t.Fatalf("the conversation of the peer could not be named")
	}

	switch mode {
	case "send":
		sendAttachments(t, cfg, bodies)
	case "receive":
		receiveAttachments(t, cfg, conversationID, bodies, listener)
	}
}

// sendAttachments seals and uploads one attachment per body and sends one
// message for each of them.
func sendAttachments(t *testing.T, cfg config, bodies []string) {
	t.Helper()
	for _, body := range bodies {
		cb := sendCallback{newBaseCallback()}
		clientMsgID, err := open_im_sdk.SendE2EEAttachment(cb, "live-attachment-send",
			cfg.peer, "", "attachment",
			[]open_im_sdk.E2EEAttachmentSource{{
				FileName:        "live-attachment.bin",
				MIMEType:        "application/octet-stream",
				Plaintext:       bytes.NewReader([]byte(body)),
				PlaintextLength: int64(len(body)),
			}})
		if err != nil {
			cfg.report("error send-attachment: %v", err)
			t.Fatalf("SendE2EEAttachment: %v", err)
		}
		if _, err := cb.wait(120 * time.Second); err != nil {
			cfg.report("error send-attachment: %v", err)
			t.Fatalf("the message that carries the attachment was not accepted: %v", err)
		}
		sum, size := digest(body)
		cfg.report("sent-attachment clientMsgID=%s sha256=%s len=%d", clientMsgID, sum, size)
	}
	// The server binds the object to the message before it delivers it, and
	// the receiver asks for its credential as soon as the message arrives, so
	// the sender stays up until every binding is in place.
	time.Sleep(3 * time.Second)
	cfg.report("done sent=%d", len(bodies))
}

// receiveAttachments waits for one message per body, downloads the attachment
// of each of them and proves that the plaintext it opened is the one that was
// sent.
func receiveAttachments(t *testing.T, cfg config, conversationID string, bodies []string, listener *msgListener) {
	t.Helper()
	received := 0
	deadline := time.After(cfg.wait)
	for received < len(bodies) {
		select {
		case m := <-listener.ch:
			if m.SendID != cfg.peer {
				continue
			}
			attachments, err := open_im_sdk.ListE2EEAttachments("live-attachment-list", conversationID, m.ClientMsgID)
			if err != nil {
				cfg.report("error list: %v", err)
				t.Fatalf("ListE2EEAttachments: %v", err)
			}
			if len(attachments) != 1 {
				cfg.report("error list: the message carries %d attachments", len(attachments))
				t.Fatalf("the message carries %d attachments, want 1", len(attachments))
			}
			attachment := attachments[0]

			// The destination is temporary: it is discarded when the call
			// fails, and it is never published.
			var opened bytes.Buffer
			length, err := open_im_sdk.DownloadE2EEAttachment("live-attachment-download",
				conversationID, m.ClientMsgID, attachment.ObjectID, &opened)
			if err != nil {
				cfg.report("error download: %v", err)
				t.Fatalf("DownloadE2EEAttachment: %v", err)
			}

			sum := sha256.Sum256(opened.Bytes())
			gotSum := hex.EncodeToString(sum[:])
			wantSum, wantLen := digest(bodies[received])
			if gotSum != wantSum {
				cfg.report("error verify: sha256=%s len=%d want sha256=%s len=%d",
					gotSum, opened.Len(), wantSum, wantLen)
				t.Fatalf("the opened plaintext is not the one that was sent")
			}
			if opened.Len() != wantLen || int(length) != wantLen {
				cfg.report("error verify: len=%d want len=%d", opened.Len(), wantLen)
				t.Fatalf("the opened plaintext is not the length that was sent")
			}
			cfg.report("recv-attachment clientMsgID=%s attachments=1 index=%d sha256=%s len=%d",
				m.ClientMsgID, attachment.Index, gotSum, length)
			received++
		case <-deadline:
			cfg.report("timeout received=%d", received)
			t.Fatalf("timed out after %s: %d of %d attachments arrived", cfg.wait, received, len(bodies))
		}
	}
	cfg.report("done recv=%d", received)
}
