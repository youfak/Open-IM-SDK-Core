package interaction

import (
	"bytes"
	"context"
	"encoding/base64"
	"io"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/openimsdk/openim-sdk-core/v3/pkg/ccontext"
	"github.com/openimsdk/openim-sdk-core/v3/pkg/common"
	"github.com/openimsdk/openim-sdk-core/v3/pkg/constant"
	"github.com/openimsdk/openim-sdk-core/v3/sdk_struct"
	"github.com/openimsdk/protocol/msg"
	"github.com/openimsdk/protocol/sdkws"
	"github.com/openimsdk/tools/log"
	"google.golang.org/protobuf/proto"
)

// The canary acceptance of the log redaction of the long connection.
//
// The guard of this package reads source and proves that no call site can
// bypass a view. This test proves the other half: that the views really drop
// the body. It runs the real receive and sync paths with a message whose
// body, attached info and extension all carry the canary, points the package
// logger at a pipe of its own, and refuses any log line that contains it.
//
// The test also refuses to pass vacuously: every path it exercises must have
// left a line of its own in the log, otherwise a path that silently stopped
// logging would look like a path that stopped leaking.
//
// The credential of a websocket request is not reachable from a path that
// runs without a live connection; it is covered by the guard, which refuses
// reading a Token field at all.
const canaryBody = "canary-body-4f1c9b7e-must-never-reach-a-log"

// canaryForms returns every form the canary can take in a log line.
//
// A logger writes a byte slice as base64, so a raw frame that reaches a log
// does not contain the canary: it contains its base64. A base64 stream groups
// three bytes at a time, so the canary can start at any of the three
// alignments; for each of them the groups that lie entirely inside the canary
// depend on nothing but the canary itself, which makes them a signature.
func canaryForms() []string {
	raw := []byte(canaryBody)
	forms := []string{canaryBody}
	for shift := 0; shift < 3; shift++ {
		buf := append(bytes.Repeat([]byte{0}, shift), raw...)
		enc := base64.StdEncoding.EncodeToString(buf)
		start := (shift/3)*4 + 4
		end := ((shift + len(raw) - 1) / 3) * 4
		if start < end {
			forms = append(forms, enc[start:end])
		}
	}
	return forms
}

func canaryWireMessage() *sdkws.MsgData {
	return &sdkws.MsgData{
		SendID:       "sender",
		RecvID:       "receiver",
		ClientMsgID:  "client-1",
		ServerMsgID:  "server-1",
		SessionType:  1,
		ContentType:  101,
		Seq:          1,
		Content:      []byte(canaryBody),
		AttachedInfo: canaryBody,
		Ex:           canaryBody,
	}
}

func canaryPull() *sdkws.PullMsgs {
	return &sdkws.PullMsgs{Msgs: []*sdkws.MsgData{canaryWireMessage()}, IsEnd: true, EndSeq: 1}
}

func canaryPush() *sdkws.PushMessages {
	return &sdkws.PushMessages{
		Msgs:             map[string]*sdkws.PullMsgs{"c_1": canaryPull()},
		NotificationMsgs: map[string]*sdkws.PullMsgs{"n_1": canaryPull()},
	}
}

func canaryContext() context.Context {
	ctx := ccontext.WithInfo(context.Background(), &ccontext.GlobalConfig{
		UserID:   "sender",
		IMConfig: &sdk_struct.IMConfig{},
	})
	return ccontext.WithOperationID(ctx, "canary-operation")
}

// canaryListener is the goroutine the event queue drives. It reports the
// command it handled, so the test never reads the log before that command has
// been written.
type canaryListener struct {
	ch       chan common.Cmd2Value
	handled  chan struct{}
	handledN int
}

func (l *canaryListener) Work(common.Cmd2Value) {
	l.handledN++
	if l.handledN == 1 {
		close(l.handled)
	}
}

func (l *canaryListener) GetCh() chan common.Cmd2Value { return l.ch }

// canaryLog captures everything the package logger writes while the test
// runs. The logger is pointed at a pipe instead of a file so that no handle
// outlives the test.
type canaryLog struct {
	reader   *os.File
	writer   *os.File
	original *os.File
	written  bytes.Buffer
	drained  chan struct{}
	closed   bool
}

func newCanaryLog(t *testing.T) *canaryLog {
	t.Helper()
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatalf("open the log pipe: %v", err)
	}
	c := &canaryLog{reader: reader, writer: writer, original: os.Stdout, drained: make(chan struct{})}
	os.Stdout = writer
	if err := log.InitLoggerFromConfig(
		"canary", "canary", "", "",
		log.LevelDebug, true, false,
		"", 1, 24, "canary", false,
	); err != nil {
		os.Stdout = c.original
		t.Fatalf("point the logger at the canary pipe: %v", err)
	}
	go func() {
		defer close(c.drained)
		_, _ = io.Copy(&c.written, c.reader)
	}()
	t.Cleanup(func() {
		os.Stdout = c.original
		c.close()
		_ = log.InitLoggerFromConfig(
			"DefaultLogger", "DefaultLoggerModule", "", "",
			log.LevelDebug, true, false,
			"./logs/", 1, 24, "undefined version", false,
		)
		_ = c.reader.Close()
	})
	return c
}

// close flushes the logger and shuts the pipe. It runs once, so a test that
// already read the log does not flush a closed pipe again.
func (c *canaryLog) close() {
	if c.closed {
		return
	}
	c.closed = true
	log.Flush()
	_ = c.writer.Close()
	<-c.drained
}

// text closes the pipe and returns everything that was written to it.
func (c *canaryLog) text() string {
	c.close()
	return c.written.String()
}

func TestNoLogLineOfTheLongConnectionCarriesTheCanaryBody(t *testing.T) {
	captured := newCanaryLog(t)

	ctx := canaryContext()
	pushCh := make(chan common.Cmd2Value, 32)
	convCh := make(chan common.Cmd2Value, 32)
	mgr := NewLongConnMgr(ctx, func(map[string][]int32) {}, pushCh, make(chan common.Cmd2Value, 8))

	// The outbound request of a send: the whole message is marshalled into
	// the frame, so logging the request would log the body.
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	_ = mgr.SendReqWaitResp(cancelled, canaryWireMessage(), constant.SendMsg, &msg.SendMsgResp{})

	// The inbound push frame: decoded, dispatched and batched.
	mgr.IsCompression = false
	data, err := proto.Marshal(canaryPush())
	if err != nil {
		t.Fatalf("marshal the push batch: %v", err)
	}
	frame, err := mgr.encoder.Encode(GeneralWsResp{
		ReqIdentifier: constant.PushMsg,
		OperationID:   "canary-operation",
		Data:          data,
	})
	if err != nil {
		t.Fatalf("encode the frame: %v", err)
	}
	if err := mgr.handleMessage(frame); err != nil {
		t.Fatalf("handle the push frame: %v", err)
	}

	// A frame that cannot be decoded: the bytes are still a body.
	if err := mgr.handleMessage([]byte(canaryBody)); err == nil {
		t.Fatal("a frame that is not a frame must not be accepted")
	}

	// A frame that cannot be decompressed: the bytes are still a body.
	mgr.IsCompression = true
	if err := mgr.handleMessage([]byte(canaryBody)); err == nil {
		t.Fatal("a frame that is not compressed must not be accepted")
	}

	// The sync path: the push batch, the messages it stores and the
	// conversations it triggers.
	syncer := NewMsgSyncer(convCh, pushCh, mgr)
	syncer.doPushMsg(ctx, canaryPush())
	syncer.handlePushMsgAndEvent(common.Cmd2Value{
		Cmd:   constant.CmdIMMessageSync,
		Value: canaryPush(),
		Ctx:   ctx,
	})
	_ = syncer.triggerReinstallConversation(ctx, map[string]*sdkws.PullMsgs{"c_1": canaryPull()}, 1)
	_ = syncer.triggerNotification(ctx, map[string]*sdkws.PullMsgs{})

	// The event queue of the package that carries the batch.
	listener := &canaryListener{ch: make(chan common.Cmd2Value, 8), handled: make(chan struct{})}
	listenerCtx, stopListener := context.WithCancel(ctx)
	listenerDone := make(chan struct{})
	go func() {
		defer close(listenerDone)
		common.DoListener(listenerCtx, listener)
	}()
	listener.ch <- common.Cmd2Value{Cmd: constant.CmdPushMsg, Value: canaryPush(), Ctx: ctx}
	select {
	case <-listener.handled:
	case <-time.After(10 * time.Second):
		t.Fatal("the event queue never handled the command")
	}
	stopListener()
	<-listenerDone

	// The response channel of the long connection.
	asyn := NewWsRespAsyn()
	asyn.AddChByIncr("canary-incr")
	asyn.AddChByIncr("canary-incr")

	written := captured.text()

	for _, marker := range []string{
		"send message to send channel success",
		"recv msg",
		"recv push msg",
		"decodeBinaryWs err",
		"DeCompress failed",
		"push msgs",
		"trigger msgs",
		"triggerConversation",
		"invalid value type for IMMessageSync",
		"triggerReinstallConversation",
		"triggerNotification is nil",
		"sendCmd channel success",
		"recv cmd",
		"done cmd",
		"Repeat failed",
	} {
		if !strings.Contains(written, marker) {
			t.Fatalf("the path that logs %q did not run, so this test proves nothing", marker)
		}
	}

	for _, form := range canaryForms() {
		if strings.Contains(written, form) {
			t.Fatalf("a log line of the long connection carries the canary body in the form %q", form)
		}
	}
}
