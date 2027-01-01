package network

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/openimsdk/openim-sdk-core/v3/pkg/ccontext"
	"github.com/openimsdk/openim-sdk-core/v3/sdk_struct"
	"github.com/openimsdk/tools/log"
)

// canaryToken and canarySecret are synthetic credentials. They are never real
// secrets and exist only so the tests below can assert that no log record
// produced while the API path runs contains them.
const (
	canaryToken  = "SYNTHETIC-CANARY-TOKEN-DO-NOT-USE-0001"
	canarySecret = "SYNTHETIC-CANARY-SECRET-DO-NOT-USE-0002"
)

// TestApiPostWritesNoCredentialToTheLog is the dynamic log canary for
// DEC-81 B4: it drives the real API path against a stub server that returns a
// synthetic token, then reads every log file the logger produced and asserts
// that neither the token nor the request secret reached the log.
func TestApiPostWritesNoCredentialToTheLog(t *testing.T) {
	dir, err := os.MkdirTemp("", "sdk-network-canary")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	// The logger keeps the log file open for the rest of the process, so the
	// directory cannot be removed reliably on Windows. The removal is best effort.
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	if err := log.InitLoggerFromConfig("canary", "canary", "", "", log.LevelDebug, false, false, dir, 1, 24, "test", false); err != nil {
		t.Fatalf("InitLoggerFromConfig: %v", err)
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"errCode":0,"errMsg":"","errDlt":"","data":{"token":"` + canaryToken + `"}}`))
	}))
	defer srv.Close()

	ctx := context.WithValue(context.Background(), "operationID", "canary-op")
	ctx = ccontext.WithInfo(ctx, &ccontext.GlobalConfig{
		UserID:   "canaryUser",
		Token:    canaryToken,
		IMConfig: &sdk_struct.IMConfig{ApiAddr: srv.URL, PlatformID: 1},
	})

	var resp struct {
		Token string `json:"token"`
	}
	if err := ApiPost(ctx, "/auth/get_user_token", map[string]string{"secret": canarySecret}, &resp); err != nil {
		t.Fatalf("ApiPost: %v", err)
	}
	if resp.Token != canaryToken {
		t.Fatal("the call did not return the synthetic token, so the canary did not exercise the credential path")
	}
	log.Flush()

	checked := 0
	err = filepath.Walk(dir, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if info.IsDir() {
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		checked++
		for _, secret := range []string{canaryToken, canarySecret} {
			if strings.Contains(string(data), secret) {
				t.Errorf("log file %s contains a credential", filepath.Base(path))
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk: %v", err)
	}
	if checked == 0 {
		t.Fatal("no log file was produced, so the canary proved nothing")
	}
}

var (
	logCallRe       = regexp.MustCompile(`\b(log\.Z\w+|fmt\.Print\w*)\(`)
	credentialKeyRe = regexp.MustCompile(`(?i)"(token|secret|password|authorization|credential)"\s*,`)
)

// logCallSpans returns the source text of every log or print call, from the
// opening parenthesis to the parenthesis that balances it.
func logCallSpans(src string) []string {
	var spans []string
	for _, loc := range logCallRe.FindAllStringIndex(src, -1) {
		start := loc[1] - 1
		depth := 0
		inStr, inRune, escaped := false, false, false
	scan:
		for i := start; i < len(src); i++ {
			c := src[i]
			if escaped {
				escaped = false
				continue
			}
			if inStr {
				switch c {
				case '\\':
					escaped = true
				case '"':
					inStr = false
				}
				continue
			}
			if inRune {
				switch c {
				case '\\':
					escaped = true
				case '\'':
					inRune = false
				}
				continue
			}
			switch c {
			case '"':
				inStr = true
			case '\'':
				inRune = true
			case '(':
				depth++
			case ')':
				depth--
				if depth == 0 {
					spans = append(spans, src[start:i+1])
					break scan
				}
			}
		}
	}
	return spans
}

// dropFirstStringLiteral removes the event message of a call so that an event
// name may legitimately mention a credential without being reported.
func dropFirstStringLiteral(s string) string {
	i := strings.Index(s, `"`)
	if i < 0 {
		return s
	}
	j := i + 1
	for j < len(s) {
		if s[j] == '\\' {
			j += 2
			continue
		}
		if s[j] == '"' {
			break
		}
		j++
	}
	if j >= len(s) {
		return s
	}
	return s[:i] + s[j+1:]
}

// TestNoCredentialFieldIsLogged is the source level guard for the SDK paths
// that handle credentials. It fails if a log or print call passes a credential
// field, so the removal cannot be silently reverted.
func TestNoCredentialFieldIsLogged(t *testing.T) {
	root := filepath.Join("..", "..")
	dirs := []string{
		filepath.Join(root, "open_im_sdk"),
		filepath.Join(root, "internal", "interaction"),
		filepath.Join(root, "internal", "third"),
		filepath.Join(root, "msgtest", "module"),
		filepath.Join(root, "pkg", "network"),
	}
	checked := 0
	for _, d := range dirs {
		err := filepath.Walk(d, func(path string, info os.FileInfo, err error) error {
			if err != nil {
				return err
			}
			if info.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return nil
			}
			data, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			checked++
			for _, span := range logCallSpans(string(data)) {
				if credentialKeyRe.MatchString(dropFirstStringLiteral(span)) {
					t.Errorf("%s logs a credential field: %s", path, strings.TrimSpace(span))
				}
			}
			return nil
		})
		if err != nil {
			t.Fatalf("walk %s: %v", d, err)
		}
	}
	if checked == 0 {
		t.Fatal("no source file was scanned, so the guard proved nothing")
	}
}

// TestGuardDetectsACredentialField is the self test of the guard above.
func TestGuardDetectsACredentialField(t *testing.T) {
	cases := []struct {
		name   string
		source string
		want   bool
	}{
		{"the call as it was written before the fix", "\tlog.ZDebug(ctx, \"ApiRequest\", \"url\", reqUrl, \"token\", ctxInfo.Token(), \"body\", string(reqBody))\n", true},
		{"a credential on a continuation line", "\tlog.ZInfo(ctx, \"conn start\", \"url\", info.WsAddr(),\n\t\t\"token\", info.Token())\n", true},
		{"a secret field", "\tlog.ZError(ctx, \"call failed\", err, \"secret\", c.imSecret)\n", true},
		{"the call as it is written now", "\tlog.ZDebug(ctx, \"ApiRequest\", \"url\", reqUrl, \"bodyBytes\", len(reqBody))\n", false},
		{"an event message that merely mentions a token", "\tlog.ZDebug(ctx, \"get im admin token from server\", \"userID\", userID)\n", false},
		{"a header that is not a log call", "\trequest.Header.Set(\"token\", ctxInfo.Token())\n", false},
	}
	for _, c := range cases {
		got := false
		for _, span := range logCallSpans(c.source) {
			if credentialKeyRe.MatchString(dropFirstStringLiteral(span)) {
				got = true
			}
		}
		if got != c.want {
			t.Errorf("%s: detected = %v, want %v", c.name, got, c.want)
		}
	}
}
