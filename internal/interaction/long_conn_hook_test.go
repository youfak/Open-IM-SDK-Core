// Copyright © 2023 OpenIM SDK. All rights reserved.
// Licensed under the GNU Affero General Public License, version 3.
// Licensed under the Apache License, Version 2.0.

package interaction

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/openimsdk/openim-sdk-core/v3/open_im_sdk_callback"
	"github.com/openimsdk/openim-sdk-core/v3/pkg/ccontext"
	"github.com/openimsdk/openim-sdk-core/v3/pkg/common"
	"github.com/openimsdk/openim-sdk-core/v3/sdk_struct"
)

// fakeLongConn is a long connection that dials successfully and accepts every
// write, so a test can drive one connection attempt without a server.
type fakeLongConn struct{}

func (f *fakeLongConn) Close() error                                 { return nil }
func (f *fakeLongConn) WriteMessage(messageType int, b []byte) error { return nil }
func (f *fakeLongConn) ReadMessage() (int, []byte, error)            { return 0, nil, ErrConnClosed }
func (f *fakeLongConn) SetReadDeadline(timeout time.Duration) error  { return nil }
func (f *fakeLongConn) SetWriteDeadline(timeout time.Duration) error { return nil }
func (f *fakeLongConn) Dial(urlStr string, req map[string]any) (*http.Response, error) {
	return nil, nil
}
func (f *fakeLongConn) IsNil() bool                            { return false }
func (f *fakeLongConn) SetReadLimit(limit int64)               {}
func (f *fakeLongConn) SetPingHandler(handler PingPongHandler) {}
func (f *fakeLongConn) SetPongHandler(handler PingPongHandler) {}
func (f *fakeLongConn) LocalAddr() string                      { return "127.0.0.1:0" }

type hookTestListener struct {
	connecting int
	connected  int
	failed     int
}

func (l *hookTestListener) OnConnecting()                          { l.connecting++ }
func (l *hookTestListener) OnConnectSuccess()                      { l.connected++ }
func (l *hookTestListener) OnConnectFailed(code int32, msg string) { l.failed++ }
func (l *hookTestListener) OnKickedOffline()                       {}
func (l *hookTestListener) OnUserTokenExpired()                    {}
func (l *hookTestListener) OnUserTokenInvalid(errMsg string)       {}

func newHookTestConn(t *testing.T) (*LongConnMgr, *hookTestListener, context.Context) {
	t.Helper()
	ctx := ccontext.WithInfo(context.Background(), &ccontext.GlobalConfig{
		UserID: "user-1",
		Token:  "token-1",
		IMConfig: &sdk_struct.IMConfig{
			PlatformID: 1,
			WsAddr:     "ws://127.0.0.1:1",
		},
	})
	ctx = ccontext.WithOperationID(ctx, "op-conn-1")
	mgr := NewLongConnMgr(ctx, func(map[string][]int32) {},
		make(chan common.Cmd2Value, 1), make(chan common.Cmd2Value, 1))
	mgr.conn = &fakeLongConn{}
	listener := &hookTestListener{}
	mgr.SetListener(func() open_im_sdk_callback.OnConnListener { return listener })
	return mgr, listener, ctx
}

// A connection that was established runs the hook once, after the application
// was told about it.
func TestConnectedHookRunsAfterTheConnectionSucceeds(t *testing.T) {
	mgr, listener, ctx := newHookTestConn(t)
	runs := 0
	mgr.SetConnectedHook(func() { runs++ })

	num := 0
	needRecon, err := mgr.reConn(ctx, &num)
	if err != nil || !needRecon {
		t.Fatalf("reConn = (%v, %v), want (true, nil)", needRecon, err)
	}
	if listener.connected != 1 {
		t.Fatalf("the listener was told %d times about the connection, want 1", listener.connected)
	}
	if runs != 1 {
		t.Fatalf("the connected hook ran %d times, want 1", runs)
	}
}

// A hook that panics is contained: the connection stays established.
func TestConnectedHookPanicDoesNotBreakTheConnection(t *testing.T) {
	mgr, _, ctx := newHookTestConn(t)
	runs := 0
	mgr.SetConnectedHook(func() {
		runs++
		panic("test: the hook panicked")
	})

	num := 0
	needRecon, err := mgr.reConn(ctx, &num)
	if err != nil || !needRecon {
		t.Fatalf("reConn = (%v, %v), want (true, nil)", needRecon, err)
	}
	if runs != 1 {
		t.Fatalf("the connected hook ran %d times, want 1", runs)
	}
	if status := mgr.GetConnectionStatus(); status != Connected {
		t.Fatalf("connection status = %d, want %d: a panicking hook must not close the connection", status, Connected)
	}
}
