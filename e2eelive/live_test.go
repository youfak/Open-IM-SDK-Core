//go:build e2ee_cgo && e2ee_live

// Package e2eelive drives one real client of this SDK against a real OpenIM
// server, so that end-to-end encryption can be verified on a live deployment
// instead of against a stub.
//
// One process is one account and one device: the SDK keeps its user context in
// package level state, so two accounts of one conversation must run in two
// processes. Every step uses the real crypto core, the real device trust
// service, the real long connection and the real message path.
//
// # What it prints
//
// The harness never prints a message body, a token, a key or a ciphertext. A
// message is reported by the SHA-256 of its text and by its length, which is
// enough to prove that the receiver recovered exactly the bytes the sender
// wrote, without writing a body anywhere.
//
// # Environment
//
//	E2EE_LIVE_API          http://host:port of the OpenIM API
//	E2EE_LIVE_WS           ws://host:port of the message gateway
//	E2EE_LIVE_USER         account identifier
//	E2EE_LIVE_TOKEN        login token of that account
//	E2EE_LIVE_DATADIR      data directory of this installation
//	E2EE_LIVE_TENANT       tenant of the deployment
//	E2EE_LIVE_SUITE        cipher suite, default signal/pqxdh-triple-ratchet/v1
//	E2EE_LIVE_PLATFORM     platform identifier, default 1
//	E2EE_LIVE_DEVICE_NAME  device name, default live-harness (or
//	                       live-harness-<slot> when E2EE_LIVE_DEVICE_SLOT is set)
//	E2EE_LIVE_KEYPACKAGES  key packages to publish, default 20
//	E2EE_LIVE_SETUP        full (default), reuse or enroll
//	E2EE_LIVE_DEVICE_SLOT  device slot of this installation, default none
//	E2EE_LIVE_CHALLENGE_DIR directory where an authorization challenge is
//	                       exchanged between two processes of one account
//	E2EE_LIVE_AUTHORIZE_DEVICE  pending device to authorize through its challenge
//	E2EE_LIVE_REVOKE_DEVICE     device to revoke from this installation
//	E2EE_LIVE_REVOKE_TRUST      true (default) for a trust revocation, false for
//	                            an ordinary sign-out
//	E2EE_LIVE_BIND_DEVICE_ID    device of the token proof (TestLiveDeviceProof)
//	E2EE_LIVE_PROOF_OUT         file that receives the token binding request
//	                            body (TestLiveDeviceProof)
//	E2EE_LIVE_PEER         account of the peer
//	E2EE_LIVE_SENDS        bodies to send, separated by |
//	E2EE_LIVE_REPLIES      bodies to answer with, one per received message
//	E2EE_LIVE_EXPECT       number of peer messages that must arrive
//	E2EE_LIVE_WAIT_MS      how long to keep listening, default 30000
//	E2EE_LIVE_PRE_SEND_MS  how long to wait after the client is ready before
//	                       it sends, default 0
//	E2EE_LIVE_STATE        optional file that receives one line per event
package e2eelive

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/openimsdk/openim-sdk-core/v3/open_im_sdk"
	"github.com/openimsdk/openim-sdk-core/v3/sdk_struct"
	pbdevice "github.com/openimsdk/protocol/device"
)

const defaultSuite = "signal/pqxdh-triple-ratchet/v1"

// setupMode decides whether this process registers its device and publishes
// its directory entry and key packages, or only restores what an earlier run
// of the same installation already published.
type setupMode string

const (
	setupFull   setupMode = "full"
	setupReuse  setupMode = "reuse"
	setupEnroll setupMode = "enroll"
)

type config struct {
	api         string
	ws          string
	user        string
	token       string
	dataDir     string
	tenant      string
	suite       string
	platform    int32
	deviceName  string
	deviceSlot  string
	keyPackages int
	setup       setupMode
	peer        string
	sends       []string
	replies     []string
	expect      int
	wait        time.Duration
	preSend     time.Duration
	stateFile   string

	authorizeDevice string
	revokeDevice    string
	revokeTrust     bool
	challengeDir    string
	expectDigests   []string
}

func env(name, fallback string) string {
	if v := os.Getenv(name); v != "" {
		return v
	}
	return fallback
}

func loadConfig(t *testing.T) config {
	t.Helper()
	c := config{
		api:        os.Getenv("E2EE_LIVE_API"),
		ws:         os.Getenv("E2EE_LIVE_WS"),
		user:       os.Getenv("E2EE_LIVE_USER"),
		token:      os.Getenv("E2EE_LIVE_TOKEN"),
		dataDir:    os.Getenv("E2EE_LIVE_DATADIR"),
		tenant:     os.Getenv("E2EE_LIVE_TENANT"),
		suite:      env("E2EE_LIVE_SUITE", defaultSuite),
		setup:      setupMode(env("E2EE_LIVE_SETUP", string(setupFull))),
		peer:       os.Getenv("E2EE_LIVE_PEER"),
		stateFile:  os.Getenv("E2EE_LIVE_STATE"),

		deviceSlot:      os.Getenv("E2EE_LIVE_DEVICE_SLOT"),
		authorizeDevice: os.Getenv("E2EE_LIVE_AUTHORIZE_DEVICE"),
		revokeDevice:    os.Getenv("E2EE_LIVE_REVOKE_DEVICE"),
		revokeTrust:     true,
		challengeDir:    os.Getenv("E2EE_LIVE_CHALLENGE_DIR"),
	}
	c.deviceName = os.Getenv("E2EE_LIVE_DEVICE_NAME")
	if c.deviceName == "" {
		c.deviceName = "live-harness"
		if c.deviceSlot != "" {
			c.deviceName = "live-harness-" + c.deviceSlot
		}
	}
	if v := os.Getenv("E2EE_LIVE_REVOKE_TRUST"); v != "" {
		b, err := strconv.ParseBool(v)
		if err != nil {
			t.Fatalf("E2EE_LIVE_REVOKE_TRUST must be true or false")
		}
		c.revokeTrust = b
	}
	if c.api == "" || c.ws == "" || c.user == "" || c.token == "" || c.dataDir == "" || c.tenant == "" {
		t.Skip("E2EE_LIVE_* is not configured: this harness only runs against a real deployment")
	}
	platform, err := strconv.Atoi(env("E2EE_LIVE_PLATFORM", "1"))
	if err != nil || platform == 0 {
		t.Fatalf("E2EE_LIVE_PLATFORM must be a non zero platform identifier")
	}
	c.platform = int32(platform)
	packages, err := strconv.Atoi(env("E2EE_LIVE_KEYPACKAGES", "20"))
	if err != nil || packages <= 0 {
		t.Fatalf("E2EE_LIVE_KEYPACKAGES must be a positive number")
	}
	c.keyPackages = packages
	expect, err := strconv.Atoi(env("E2EE_LIVE_EXPECT", "0"))
	if err != nil || expect < 0 {
		t.Fatalf("E2EE_LIVE_EXPECT must not be negative")
	}
	c.expect = expect
	digests, err := parseDigests(os.Getenv("E2EE_LIVE_EXPECT_DIGESTS"))
	if err != nil {
		t.Fatalf("E2EE_LIVE_EXPECT_DIGESTS: %v", err)
	}
	c.expectDigests = digests
	if len(c.expectDigests) > 0 && c.expect > 0 {
		t.Fatalf("E2EE_LIVE_EXPECT must be 0 when E2EE_LIVE_EXPECT_DIGESTS names the messages")
	}
	waitMs, err := strconv.Atoi(env("E2EE_LIVE_WAIT_MS", "30000"))
	if err != nil || waitMs <= 0 {
		t.Fatalf("E2EE_LIVE_WAIT_MS must be positive")
	}
	c.wait = time.Duration(waitMs) * time.Millisecond
	preSendMs, err := strconv.Atoi(env("E2EE_LIVE_PRE_SEND_MS", "0"))
	if err != nil || preSendMs < 0 {
		t.Fatalf("E2EE_LIVE_PRE_SEND_MS must not be negative")
	}
	c.preSend = time.Duration(preSendMs) * time.Millisecond
	c.sends = splitBodies(os.Getenv("E2EE_LIVE_SENDS"))
	c.replies = splitBodies(os.Getenv("E2EE_LIVE_REPLIES"))
	if (len(c.sends) > 0 || len(c.replies) > 0) && c.peer == "" {
		t.Fatalf("E2EE_LIVE_PEER is required to send or to answer")
	}
	switch c.setup {
	case setupFull, setupReuse, setupEnroll:
	default:
		t.Fatalf("E2EE_LIVE_SETUP must be %q, %q or %q", setupFull, setupReuse, setupEnroll)
	}
	if c.setup == setupEnroll && (len(c.sends) > 0 || len(c.replies) > 0 || c.expect > 0) {
		t.Fatalf("E2EE_LIVE_SETUP=enroll does not enable end-to-end encryption: it cannot send or receive")
	}
	return c
}

// parseDigests reads the digests a run waits for. Every one of them must be
// a SHA-256 in hex: a run that waits for a digest it cannot compare would
// count a message it did not ask for.
func parseDigests(v string) ([]string, error) {
	if strings.TrimSpace(v) == "" {
		return nil, nil
	}
	out := make([]string, 0)
	for _, part := range strings.Split(v, ",") {
		sum := strings.ToLower(strings.TrimSpace(part))
		if len(sum) != 64 {
			return nil, fmt.Errorf("a digest must be 64 hex characters, got %d", len(sum))
		}
		for _, r := range sum {
			if (r < '0' || r > '9') && (r < 'a' || r > 'f') {
				return nil, fmt.Errorf("a digest must be hex")
			}
		}
		out = append(out, sum)
	}
	return out, nil
}

func splitBodies(v string) []string {
	if v == "" {
		return nil
	}
	parts := strings.Split(v, "|")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

// report writes one event to the standard output and, when a state file is
// configured, to that file. It never carries a body.
func (c config) report(format string, args ...any) {
	line := "LIVE " + fmt.Sprintf(format, args...)
	fmt.Println(line)
	if c.stateFile == "" {
		return
	}
	f, err := os.OpenFile(c.stateFile, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	_, _ = f.WriteString(line + "\n")
	_ = f.Close()
}

func digest(text string) (string, int) {
	sum := sha256.Sum256([]byte(text))
	return hex.EncodeToString(sum[:]), len(text)
}

// textOf returns the text of one received message and the field it came from.
//
// A text message reaches a listener with its text in TextElem; the raw content
// is only the fallback for a message that carries no element. The field is
// reported so that a reader can tell which representation was used.
func textOf(m *sdk_struct.MsgStruct) (text, field string) {
	if m.TextElem != nil && m.TextElem.Content != "" {
		return m.TextElem.Content, "textElem"
	}
	var v struct {
		Text string `json:"text"`
	}
	if err := json.Unmarshal([]byte(m.Content), &v); err == nil && v.Text != "" {
		return v.Text, "content"
	}
	return m.Content, "raw"
}

type callResult struct {
	err  error
	data string
}

type baseCallback struct {
	done chan callResult
	once sync.Once
}

func newBaseCallback() *baseCallback {
	return &baseCallback{done: make(chan callResult, 1)}
}

func (c *baseCallback) OnError(code int32, msg string) {
	c.once.Do(func() { c.done <- callResult{err: fmt.Errorf("code=%d msg=%s", code, msg)} })
}

func (c *baseCallback) OnSuccess(data string) {
	c.once.Do(func() { c.done <- callResult{data: data} })
}

type sendCallback struct{ *baseCallback }

func (c sendCallback) OnProgress(int) {}

func (c *baseCallback) wait(timeout time.Duration) (string, error) {
	select {
	case r := <-c.done:
		return r.data, r.err
	case <-time.After(timeout):
		return "", fmt.Errorf("the call did not answer within %s", timeout)
	}
}

type connListener struct {
	ready chan struct{}
	once  sync.Once
	mu    sync.Mutex
	note  string
}

func newConnListener() *connListener { return &connListener{ready: make(chan struct{})} }

func (l *connListener) OnConnecting() {}

func (l *connListener) OnConnectSuccess() { l.once.Do(func() { close(l.ready) }) }

func (l *connListener) OnConnectFailed(code int32, msg string) {
	l.mu.Lock()
	l.note = fmt.Sprintf("connect failed code=%d msg=%s", code, msg)
	l.mu.Unlock()
	l.once.Do(func() { close(l.ready) })
}

func (l *connListener) OnKickedOffline() {
	l.mu.Lock()
	l.note = "kicked offline"
	l.mu.Unlock()
}

func (l *connListener) OnUserTokenExpired() {
	l.mu.Lock()
	l.note = "token expired"
	l.mu.Unlock()
}

func (l *connListener) OnUserTokenInvalid(msg string) {
	l.mu.Lock()
	l.note = "token invalid: " + msg
	l.mu.Unlock()
}

func (l *connListener) reason() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.note
}

type msgListener struct{ ch chan *sdk_struct.MsgStruct }

func newMsgListener() *msgListener { return &msgListener{ch: make(chan *sdk_struct.MsgStruct, 256)} }

func (l *msgListener) deliver(raw string) {
	var m sdk_struct.MsgStruct
	if err := json.Unmarshal([]byte(raw), &m); err != nil {
		return
	}
	select {
	case l.ch <- &m:
	default:
	}
}

func (l *msgListener) OnRecvNewMessage(message string)      { l.deliver(message) }
func (l *msgListener) OnRecvOfflineNewMessage(m string)    { l.deliver(m) }
func (l *msgListener) OnRecvOnlineOnlyMessage(m string)    { l.deliver(m) }
func (l *msgListener) OnRecvC2CReadReceipt(string)         {}
func (l *msgListener) OnNewRecvMessageRevoked(string)      {}
func (l *msgListener) OnMsgDeleted(string)                 {}
func (l *msgListener) OnMessageModified(string)            {}

// TestLiveClient runs one client of a live deployment.
//
// It fails when a step that must succeed does not, and when fewer peer
// messages arrive than the caller asked for. It never falls back to
// plaintext: a client whose encryption could not be enabled reports the
// failure and stops.
func TestLiveClient(t *testing.T) {
	cfg := loadConfig(t)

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

	if cfg.setup == setupEnroll {
		// Enrollment registers the device and publishes its directory entry
		// and key packages without enabling end-to-end encryption: it runs on
		// an unbound token, which must never enter an encrypted session.
		enrollDevice(t, cfg, session)
	} else {
		// The message path refuses plaintext from the moment the process starts.
		// Enabling encryption is what makes it able to send at all.
		if err := open_im_sdk.EnableSignalE2EE("live-enable", cfg.suite); err != nil {
			cfg.report("error enable: %v", err)
			t.Fatalf("EnableSignalE2EE: %v", err)
		}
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

	cfg.report("ready user=%s device=%s storage=%s setup=%s",
		cfg.user, session.DeviceID(), session.StorageName(), cfg.setup)

	if cfg.authorizeDevice != "" {
		authorizeDevice(t, cfg, session)
	}
	if cfg.revokeDevice != "" {
		revokeDevice(t, cfg, session)
	}

	// The gateway batches a change of the online state of a connection and
	// writes it about a second later, so a message that reaches the server
	// before that write is routed as if the peer were offline. A caller that
	// wants the online path waits here; it never changes what is encrypted.
	if cfg.preSend > 0 {
		time.Sleep(cfg.preSend)
	}

	sent := 0
	for _, body := range cfg.sends {
		id, err := cfg.send(body)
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
				id, err := cfg.send(body)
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

	// Give the last delivery a moment to settle so that a message that was
	// already on the wire is not mistaken for a lost one.
	time.Sleep(2 * time.Second)
	cfg.report("done sent=%d recv=%d", sent, exp.receivedCount())
}

// send writes one text message to the peer and waits until the server
// accepted it.
func (c config) send(body string) (string, error) {
	message := open_im_sdk.CreateTextMessage("live-create", body)
	if message == "" {
		return "", fmt.Errorf("the text message could not be created")
	}
	var created sdk_struct.MsgStruct
	if err := json.Unmarshal([]byte(message), &created); err != nil {
		return "", fmt.Errorf("the created message is not readable: %w", err)
	}
	cb := sendCallback{newBaseCallback()}
	// The offline push information is a JSON document: the call layer parses
	// every string argument into the type the entry point declares, so an
	// empty string is refused with "unexpected end of JSON input".
	open_im_sdk.SendMessage(cb, "live-send", message, c.peer, "", "{}", false)
	if _, err := cb.wait(60 * time.Second); err != nil {
		return created.ClientMsgID, err
	}
	return created.ClientMsgID, nil
}
