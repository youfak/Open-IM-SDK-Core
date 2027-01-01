//go:build e2ee_cgo && e2ee_live

package e2eelive

import (
	"encoding/json"
	"fmt"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/openimsdk/openim-sdk-core/v3/open_im_sdk"
	"github.com/openimsdk/openim-sdk-core/v3/sdk_struct"
)

// One client of a live deployment that takes part in an end-to-end encrypted
// group.
//
// It brings the long connection up the same way TestLiveClient does, and then
// installs both engines: the group engine publishes a directory entry that
// binds the MLS signature key of this device to the Signal identity it already
// holds, so the single chat engine has to be installed first.
//
// A device that is not a member of the group of the conversation receives the
// group messages of the server and refuses them: the harness reports nothing
// for them, because a refused message never reaches a listener.
//
// # Environment
//
//	E2EE_LIVE_GROUP_ID      group of the server this run takes part in
//	E2EE_LIVE_GROUP_CREATE  true to create the mls group of the conversation
//	E2EE_LIVE_GROUP_ADD     userID:deviceID entries to add, separated by |
//	E2EE_LIVE_GROUP_REMOVE  userID:deviceID entries to remove, separated by |
//	E2EE_LIVE_GROUP_SESSION_TYPE  session type of the group, default 3
//
// Every other variable is the one TestLiveClient reads.
func TestLiveGroupClient(t *testing.T) {
	cfg := loadConfig(t)
	groupID := os.Getenv("E2EE_LIVE_GROUP_ID")
	if groupID == "" {
		t.Skip("E2EE_LIVE_GROUP_ID is not configured: this harness only runs against a real deployment")
	}
	// The conversation of a group depends on the session type the message
	// path uses for it, and the session type depends on the type of the
	// group on the server. The prefix is never derived here: the sdk owns
	// that mapping and is asked for the identifier.
	sessionType := 3
	if v := os.Getenv("E2EE_LIVE_GROUP_SESSION_TYPE"); v != "" {
		parsed, convErr := strconv.Atoi(v)
		if convErr != nil || parsed == 0 {
			t.Fatalf("E2EE_LIVE_GROUP_SESSION_TYPE must be a session type, got %q", v)
		}
		sessionType = parsed
	}
	conversationID := open_im_sdk.GetConversationIDBySessionType("live-conv", groupID, sessionType)
	if conversationID == "" {
		t.Fatalf("the sdk derived no conversation for group %q and session type %d", groupID, sessionType)
	}
	added, err := splitGroupAdd(os.Getenv("E2EE_LIVE_GROUP_ADD"))
	if err != nil {
		t.Fatalf("E2EE_LIVE_GROUP_ADD: %v", err)
	}
	removed, err := splitGroupAdd(os.Getenv("E2EE_LIVE_GROUP_REMOVE"))
	if err != nil {
		t.Fatalf("E2EE_LIVE_GROUP_REMOVE: %v", err)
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

	if err := open_im_sdk.EnableSignalE2EE("live-enable", cfg.suite); err != nil {
		cfg.report("error enable: %v", err)
		t.Fatalf("EnableSignalE2EE: %v", err)
	}
	if err := open_im_sdk.EnableMLSE2EE("live-mls-enable"); err != nil {
		cfg.report("error mls enable: %v", err)
		t.Fatalf("EnableMLSE2EE: %v", err)
	}
	if err := open_im_sdk.PublishMLSDirectoryEntry("live-mls-directory"); err != nil {
		cfg.report("error mls directory: %v", err)
		t.Fatalf("PublishMLSDirectoryEntry: %v", err)
	}
	if err := open_im_sdk.PublishMLSKeyPackages("live-mls-keypackages", cfg.keyPackages); err != nil {
		cfg.report("error mls keypackages: %v", err)
		t.Fatalf("PublishMLSKeyPackages: %v", err)
	}

	cfg.report("ready user=%s device=%s storage=%s group=%s conversation=%s",
		cfg.user, session.DeviceID(), session.StorageName(), groupID, conversationID)

	if os.Getenv("E2EE_LIVE_GROUP_CREATE") == "true" {
		if err := open_im_sdk.CreateMLSGroup("live-mls-create", conversationID); err != nil {
			cfg.report("error create: %v", err)
			t.Fatalf("CreateMLSGroup: %v", err)
		}
		cfg.report("group created conversation=%s", conversationID)
	}

	stamp := time.Now().UnixNano()
	for _, entry := range added {
		commitID := fmt.Sprintf("live-commit-%s-%d", entry.deviceID, stamp)
		welcomeID := fmt.Sprintf("live-welcome-%s-%d", entry.deviceID, stamp)
		if err := open_im_sdk.AddMLSGroupMember("live-mls-add", conversationID, groupID,
			entry.userID, entry.deviceID, commitID, welcomeID); err != nil {
			cfg.report("error add: %v", err)
			t.Fatalf("AddMLSGroupMember: %v", err)
		}
		cfg.report("member added user=%s device=%s", entry.userID, entry.deviceID)
	}

	// A device that is removed keeps the secrets of the epochs it was a member
	// of, and must not be able to open a message of a later one.
	removedStamp := time.Now().UnixNano()
	for _, entry := range removed {
		commitID := fmt.Sprintf("live-remove-%s-%d", entry.deviceID, removedStamp)
		if err := open_im_sdk.RemoveMLSGroupMember("live-mls-remove", conversationID, groupID,
			entry.userID, entry.deviceID, commitID); err != nil {
			cfg.report("error remove: %v", err)
			t.Fatalf("RemoveMLSGroupMember: %v", err)
		}
		cfg.report("member removed user=%s device=%s", entry.userID, entry.deviceID)
	}

	// The gateway batches a change of the online state of a connection and
	// writes it about a second later, so a message that reaches the server
	// before that write is routed as if the peer were offline.
	if cfg.preSend > 0 {
		time.Sleep(cfg.preSend)
	}

	sent := 0
	for _, body := range cfg.sends {
		id, err := cfg.sendGroup(body, groupID)
		if err != nil {
			cfg.report("error send: %v", err)
			t.Fatalf("send: %v", err)
		}
		sent++
		sum, size := digest(body)
		cfg.report("sent clientMsgID=%s sha256=%s len=%d", id, sum, size)
	}

	exp := newExpectation(cfg.expect, cfg.expectDigests)
	replyIdx := 0
	deadline := time.After(cfg.wait)
	for !exp.satisfied() || replyIdx < len(cfg.replies) {
		select {
		case m := <-listener.ch:
			if m.SendID != cfg.peer {
				continue
			}
			text, field := textOf(m)
			sum, size := digest(text)
			if !exp.accepts(m.ClientMsgID, sum) {
				cfg.report("skip from=%s clientMsgID=%s field=%s sha256=%s len=%d",
					m.SendID, m.ClientMsgID, field, sum, size)
				continue
			}
			cfg.report("recv from=%s clientMsgID=%s field=%s sha256=%s len=%d",
				m.SendID, m.ClientMsgID, field, sum, size)
			if replyIdx < len(cfg.replies) {
				body := cfg.replies[replyIdx]
				replyIdx++
				id, err := cfg.sendGroup(body, groupID)
				if err != nil {
					cfg.report("error reply: %v", err)
					t.Fatalf("reply: %v", err)
				}
				sent++
				rsum, rsize := digest(body)
				cfg.report("sent clientMsgID=%s sha256=%s len=%d", id, rsum, rsize)
			}
		case <-deadline:
			cfg.report("timeout sent=%d replies=%d %s", sent, replyIdx, exp.describe())
			t.Fatalf("timed out after %s: %s, %d of %d replies sent",
				cfg.wait, exp.describe(), replyIdx, len(cfg.replies))
		}
	}

	time.Sleep(2 * time.Second)
	cfg.report("done sent=%d recv=%d", sent, exp.receivedCount())
}

// sendGroup writes one text message to a group and waits until the server
// accepted it.
func (c config) sendGroup(body, groupID string) (string, error) {
	message := open_im_sdk.CreateTextMessage("live-create", body)
	if message == "" {
		return "", fmt.Errorf("the text message could not be created")
	}
	var created sdk_struct.MsgStruct
	if err := json.Unmarshal([]byte(message), &created); err != nil {
		return "", fmt.Errorf("the created message is not readable: %w", err)
	}
	cb := sendCallback{newBaseCallback()}
	open_im_sdk.SendMessage(cb, "live-send", message, "", groupID, "{}", false)
	if _, err := cb.wait(60 * time.Second); err != nil {
		return created.ClientMsgID, err
	}
	return created.ClientMsgID, nil
}

// groupAddEntry is one device a run adds to the group of a conversation.
type groupAddEntry struct {
	userID   string
	deviceID string
}

// splitGroupAdd reads the devices a run adds. An entry that names no account
// or no device is refused: a silently dropped entry would leave a group that
// holds fewer devices than the caller asked for.
func splitGroupAdd(v string) ([]groupAddEntry, error) {
	out := make([]groupAddEntry, 0)
	for _, part := range strings.Split(v, "|") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		userID, deviceID, ok := strings.Cut(part, ":")
		if !ok || userID == "" || deviceID == "" {
			return nil, fmt.Errorf("an entry must be userID:deviceID, got %q", part)
		}
		out = append(out, groupAddEntry{userID: userID, deviceID: deviceID})
	}
	return out, nil
}
