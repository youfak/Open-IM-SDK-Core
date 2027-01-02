package conversation_msg

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// guardedLogKeys are the keys under which a message, a conversation or a
// notification may be logged. A value logged under one of them must be a log
// view, a length or a plain identifier, never the value itself.
var guardedLogKeys = map[string]bool{
	"msg": true, "msgs": true, "message": true, "messages": true,
	"localMessage": true, "latestMsg": true, "lastMsg": true, "newLatestMsg": true,
	"chatLog": true, "chat Log content": true, "tips": true,
	"before": true, "after": true, "data": true, "lc": true, "st": true,
	"cLists": true, "missingMessages": true, "streamElem": true, "dbMsg": true,
	"req": true, "resp": true, "messageContent": true, "value": true,
	"localMessage.AttachedInfo": true, "v": true, "s": true,
	"conversations": true, "conversationsArgs": true, "node": true, "args": true,
	"local conversation": true, "generated c map": true, "conversion": true,
	"newConversations": true, "changedConversations": true,
}

// viewFunctions are the only functions a guarded key may be logged through.
var viewFunctions = map[string]bool{
	"logValue": true, "logWireMessage": true, "logWireMessages": true,
	"logMessageStruct": true, "logChatLog": true, "logChatLogs": true,
	"logConversation": true, "logConversations": true, "logConversationMap": true,
	"logRevokeTips": true, "logMarkAsReadTips": true, "logClearConversationTips": true,
	"logStreamTips": true, "logStreamElem": true,
	"logPullRequest": true, "logPullResponse": true, "logUpdateConNode": true,
	"logLength": true, "logSeq": true,
}

// safeValueIdents are identifiers that never carry a body.
//
// A name is not a type: an identifier is listed here only when no caller of
// this package could plausibly hold a message body in a variable of that name.
// A generic name such as value is not on this list, because a variable that
// happens to be called that way can hold anything.
var safeValueIdents = map[string]bool{
	"conversationID": true, "conversationIDs": true, "conversationIDList": true,
	"cidList": true, "seq": true, "seqs": true, "seqList": true,
	"clientMsgID": true, "serverMsgID": true, "msgIDList": true,
	"userID": true, "sendID": true, "recvID": true, "userName": true,
	"groupMember": true, "count": true, "len": true,
	"maxSeq": true, "minSeq": true, "lastEndSeq": true, "thisEndSeq": true,
	"startSeq": true, "endSeq": true, "lostSeqList": true, "haveSeqList": true,
	"markDelete": true, "duration": true, "cost": true, "err": true,
}

// forbiddenSelectors are fields that hold a body or a whole record.
var forbiddenSelectors = map[string]bool{
	"Content": true, "AttachedInfo": true, "LatestMsg": true,
	"Packets": true, "NewContent": true, "E2EeEnvelope": true, "Modify": true,
}

func isViewCall(expr ast.Expr) bool {
	call, ok := expr.(*ast.CallExpr)
	if !ok {
		return false
	}
	switch fun := call.Fun.(type) {
	case *ast.Ident:
		return viewFunctions[fun.Name]
	case *ast.SelectorExpr:
		return fun.Sel != nil && viewFunctions[fun.Sel.Name]
	}
	return false
}

func isLenCall(expr ast.Expr) bool {
	call, ok := expr.(*ast.CallExpr)
	if !ok {
		return false
	}
	ident, ok := call.Fun.(*ast.Ident)
	return ok && ident.Name == "len"
}

func isSafeGuardedValue(expr ast.Expr) bool {
	switch v := expr.(type) {
	case *ast.BasicLit:
		return true
	case *ast.Ident:
		return safeValueIdents[v.Name]
	case *ast.CallExpr:
		return isViewCall(v) || isLenCall(v)
	}
	return false
}

// carriesForbidden reports whether the expression reads a body field or
// serializes a whole record.
//
// A log view and a length never render a body, so their arguments are not
// inspected: that is exactly what makes them the safe shapes.
func carriesForbidden(expr ast.Expr) bool {
	found := false
	ast.Inspect(expr, func(n ast.Node) bool {
		if found {
			return false
		}
		switch node := n.(type) {
		case *ast.CallExpr:
			if isViewCall(node) || isLenCall(node) {
				return false
			}
			if sel, ok := node.Fun.(*ast.SelectorExpr); ok {
				if ident, ok := sel.X.(*ast.Ident); ok && ident.Name == "utils" && sel.Sel.Name == "StructToJsonString" {
					found = true
					return false
				}
			}
		case *ast.SelectorExpr:
			if forbiddenSelectors[node.Sel.Name] {
				found = true
				return false
			}
		}
		return true
	})
	return found
}

// logCallViolations returns every log call of a parsed file that could write a
// message body, a stored record or a serialized conversation to a log.
func logCallViolations(fset *token.FileSet, file *ast.File) []string {
	var violations []string
	ast.Inspect(file, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		pkg, ok := sel.X.(*ast.Ident)
		if !ok || pkg.Name != "log" {
			return true
		}
		start := -1
		switch sel.Sel.Name {
		case "ZDebug", "ZInfo":
			start = 2
		case "ZWarn", "ZError":
			start = 3
		default:
			return true
		}
		if len(call.Args) <= start {
			return true
		}
		args := call.Args[start:]
		for i := 0; i+1 < len(args); i += 2 {
			keyLit, ok := args[i].(*ast.BasicLit)
			if !ok || keyLit.Kind != token.STRING {
				pos := fset.Position(args[i].Pos())
				violations = append(violations, fmt.Sprintf("%s:%d: a key that is not a string literal cannot be checked",
					filepath.Base(pos.Filename), pos.Line))
				continue
			}
			key, err := strconv.Unquote(keyLit.Value)
			if err != nil {
				continue
			}
			value := args[i+1]
			pos := fset.Position(value.Pos())
			if carriesForbidden(value) {
				violations = append(violations, fmt.Sprintf("%s:%d: %q reads a body field or serializes a record",
					filepath.Base(pos.Filename), pos.Line, key))
				continue
			}
			if guardedLogKeys[key] && !isSafeGuardedValue(value) {
				violations = append(violations, fmt.Sprintf("%s:%d: %q is logged without a log view",
					filepath.Base(pos.Filename), pos.Line, key))
			}
		}
		return true
	})
	return violations
}

// violationsOfSource parses one source text and returns its violations.
func violationsOfSource(t *testing.T, source string) []string {
	t.Helper()
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "synthetic.go", source, 0)
	if err != nil {
		t.Fatalf("parse the synthetic file: %v", err)
	}
	return logCallViolations(fset, file)
}

// TestAGuardedKeyLoggedAsABareIdentifierIsRefused pins the loophole of the
// guard: the name of a variable is not a type. A variable that happens to be
// called value can hold a message body, so a guarded key logged as a bare
// identifier of that name must be refused.
func TestAGuardedKeyLoggedAsABareIdentifierIsRefused(t *testing.T) {
	source := `package conversation_msg

func f(ctx context.Context, value any) {
	log.ZWarn(ctx, "a log line", nil, "value", value)
}
`
	if got := violationsOfSource(t, source); len(got) == 0 {
		t.Fatal("a guarded key logged as a bare identifier must be refused")
	}
}

// The pair of the refusal above: a view is what makes a guarded key safe.
func TestAGuardedKeyLoggedThroughAViewIsAccepted(t *testing.T) {
	source := `package conversation_msg

func f(ctx context.Context, value any) {
	log.ZWarn(ctx, "a log line", nil, "value", logValue(value))
}
`
	if got := violationsOfSource(t, source); len(got) != 0 {
		t.Fatalf("a guarded key logged through a view must be accepted: %v", got)
	}
}

// A sequence number is not a body, and the view that renders it takes an
// int64, so no body can be passed through it.
func TestASequenceViewIsAcceptedForAGuardedKey(t *testing.T) {
	source := `package conversation_msg

func f(ctx context.Context, value int64) {
	log.ZWarn(ctx, "a log line", nil, "value", logSeq(value))
}
`
	if got := violationsOfSource(t, source); len(got) != 0 {
		t.Fatalf("a sequence view must be accepted for a guarded key: %v", got)
	}
}

// TestALogCallWithAKeyThatIsNotALiteralIsRefused pins the second loophole of
// the guard: a key the guard cannot read is a key it cannot check. A key that
// is not a string literal may guard a body, so the call is refused instead of
// being skipped.
func TestALogCallWithAKeyThatIsNotALiteralIsRefused(t *testing.T) {
	source := `package conversation_msg

func f(ctx context.Context, key string, body any) {
	log.ZWarn(ctx, "a log line", nil, key, body)
}
`
	if got := violationsOfSource(t, source); len(got) == 0 {
		t.Fatal("a log call whose key is not a string literal must be refused")
	}
}

// TestNoLogCallCanCarryAMessageBody reads every source file of this package
// and refuses any log call that could write a message body, a stored record
// or a serialized conversation to a log.
func TestNoLogCallCanCarryAMessageBody(t *testing.T) {
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatalf("read the package directory: %v", err)
	}
	fset := token.NewFileSet()
	var violations []string

	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatalf("parse %s: %v", name, err)
		}
		violations = append(violations, logCallViolations(fset, file)...)
	}

	sort.Strings(violations)
	if len(violations) != 0 {
		t.Fatalf("%d log calls can carry a message body:\n%s", len(violations), strings.Join(violations, "\n"))
	}
}
