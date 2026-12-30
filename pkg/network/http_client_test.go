package network

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/openimsdk/openim-sdk-core/v3/pkg/ccontext"
	"github.com/openimsdk/openim-sdk-core/v3/sdk_struct"
)

// TestName exercises the HTTP client against a local server.
//
// The upstream version of this test built a ccontext.GlobalConfig with a nil
// embedded *sdk_struct.IMConfig and then assigned conf.ApiAddr, which panics
// with a nil pointer dereference before any request is made. It also pointed
// at a hard-coded address that is not listening, so the request path was never
// actually verified.
func TestName(t *testing.T) {
	var (
		gotMethod string
		gotPath   string
		gotToken  string
		gotOpID   string
		gotBody   string
	)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotMethod, gotPath = r.Method, r.URL.Path
		gotToken, gotOpID = r.Header.Get("token"), r.Header.Get("operationID")
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Error(err)
			return
		}
		gotBody = string(body)
		w.Header().Set("Content-Type", "application/json")
		if _, err := w.Write([]byte(`{"errCode":0,"errMsg":"","errDlt":"","data":{"ok":true}}`)); err != nil {
			t.Error(err)
		}
	}))
	defer server.Close()

	conf := &ccontext.GlobalConfig{
		UserID: "network-test-user",
		Token:  "network-test-token",
		IMConfig: &sdk_struct.IMConfig{
			ApiAddr: server.URL,
		},
	}
	ctx := ccontext.WithInfo(context.Background(), conf)
	ctx = ccontext.WithOperationID(ctx, "123456")

	var resp map[string]any
	if err := ApiPost(ctx, "/test", map[string]any{"hello": "world"}, &resp); err != nil {
		t.Fatal(err)
	}
	if gotMethod != http.MethodPost {
		t.Errorf("request method = %q, want %q", gotMethod, http.MethodPost)
	}
	if gotPath != "/test" {
		t.Errorf("request path = %q, want %q", gotPath, "/test")
	}
	if gotToken != "network-test-token" {
		t.Errorf("token header = %q, want %q", gotToken, "network-test-token")
	}
	if gotOpID != "123456" {
		t.Errorf("operationID header = %q, want %q", gotOpID, "123456")
	}
	if gotBody != `{"hello":"world"}` {
		t.Errorf("request body = %q, want %q", gotBody, `{"hello":"world"}`)
	}
	if ok, _ := resp["ok"].(bool); !ok {
		t.Errorf("response was not decoded into resp: %v", resp)
	}
}
