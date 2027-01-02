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
	"logLength": true,
}

// safeValueIdents are identifiers that never carry a body.
var safeValueIdents = map[string]bool{
	"conversationID": true, "conversationIDs": true, "conversationIDList": true,
	"cidList": true, "seq": true, "seqs": true, "seqList": true,
	"clientMsgID": true, "serverMsgID": true, "msgIDList": true,
	"userID": true, "sendID": true, "recvID": true, "userName": true,
	"groupMember": true, "count": true, "len": true, "value": true,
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
	}

	sort.Strings(violations)
	if len(violations) != 0 {
		t.Fatalf("%d log calls can carry a message body:\n%s", len(violations), strings.Join(violations, "\n"))
	}
}
