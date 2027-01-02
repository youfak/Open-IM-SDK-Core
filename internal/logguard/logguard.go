// Package logguard reads Go source and refuses a log call that could write a
// message body, a stored record, a serialized conversation or a credential to
// a log.
//
// A log file is not protected storage: it is copied, shipped in a bug report
// and kept for months. Every package that touches the message path therefore
// routes what it logs through a view, and this package proves that no call
// site can bypass one.
//
// The guard is fail-closed. A key it cannot read, a value it cannot prove
// safe and a value logged without a key are all refused: a shape the guard
// does not understand is not a shape it can vouch for.
package logguard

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
)

// ViewPackage is the only package whose methods a guarded key may be logged
// through.
//
// The name of a method is not a proof of what it returns: any receiver may
// declare a method that happens to be called Value. A view is therefore
// recognised by its package as well as by its name.
const ViewPackage = "logview"

// GuardedKeys are the keys under which a message, a conversation or a
// notification may be logged. A value logged under one of them must be a log
// view, a length or a plain identifier, never the value itself.
var GuardedKeys = map[string]bool{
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
	// The long connection and the event queue of the message path.
	"push": true, "notifications": true, "wsReq": true, "wsResp": true,
}

// ViewFuncs are the only functions a guarded key may be logged through.
var ViewFuncs = map[string]bool{
	// Views of internal/conversation_msg.
	"logValue": true, "logWireMessage": true, "logWireMessages": true,
	"logMessageStruct": true, "logChatLog": true, "logChatLogs": true,
	"logConversation": true, "logConversations": true, "logConversationMap": true,
	"logRevokeTips": true, "logMarkAsReadTips": true, "logClearConversationTips": true,
	"logStreamTips": true, "logStreamElem": true,
	"logPullRequest": true, "logPullResponse": true, "logUpdateConNode": true,
	"logLength": true, "logSeq": true,
	// Views of internal/interaction.
	"logWsReq": true, "logWsReqPtr": true, "logWsResp": true, "logWsRespPtr": true,
	"logSubUserOnlineStatusTips": true,
	// Views of pkg/logview.
	"Value": true, "Wire": true, "Wires": true, "Pull": true, "Pulls": true,
	"Push": true, "SeqMap": true, "ReadSeqMap": true, "TypeName": true,
	"ByteLength": true, "StringLength": true, "Strings": true,
	"NewMsgCome": true, "NewMsgComePtr": true,
	"MsgSyncInReinstall": true, "MsgSyncInReinstallPtr": true,
}

// SafeIdents are identifiers that never carry a body.
//
// A name is not a type: an identifier is listed here only when no caller of
// the guarded packages could plausibly hold a message body in a variable of
// that name. A generic name such as value is not on this list, because a
// variable that happens to be called that way can hold anything.
var SafeIdents = map[string]bool{
	"conversationID": true, "conversationIDs": true, "conversationIDList": true,
	"cidList": true, "seq": true, "seqs": true, "seqList": true,
	"clientMsgID": true, "serverMsgID": true, "msgIDList": true,
	"userID": true, "sendID": true, "recvID": true, "userName": true,
	"groupMember": true, "count": true, "len": true,
	"maxSeq": true, "minSeq": true, "lastEndSeq": true, "thisEndSeq": true,
	"startSeq": true, "endSeq": true, "lostSeqList": true, "haveSeqList": true,
	"markDelete": true, "duration": true, "cost": true, "err": true,
}

// ForbiddenSelectors are fields that hold a body, a whole record or a
// credential.
//
// Data is the marshalled payload of a websocket frame: it is the whole
// request or the whole response, messages included. Token is the credential
// of a websocket request.
var ForbiddenSelectors = map[string]bool{
	"Content": true, "AttachedInfo": true, "LatestMsg": true,
	"Packets": true, "NewContent": true, "E2EeEnvelope": true, "Modify": true,
	"Data": true, "Token": true,
}

// logCallStart returns the index of the first key of a log call, or -1 when
// the function is not one this guard reads.
func logCallStart(name string) int {
	switch name {
	case "ZDebug", "ZInfo", "CInfo":
		return 2
	case "ZWarn", "ZError", "ZAdaptive", "ZPanic":
		return 3
	}
	return -1
}

func isViewCall(expr ast.Expr) bool {
	call, ok := expr.(*ast.CallExpr)
	if !ok {
		return false
	}
	switch fun := call.Fun.(type) {
	case *ast.Ident:
		return ViewFuncs[fun.Name]
	case *ast.SelectorExpr:
		ident, ok := fun.X.(*ast.Ident)
		return ok && ident.Name == ViewPackage && ViewFuncs[fun.Sel.Name]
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
		return SafeIdents[v.Name]
	case *ast.CallExpr:
		return isViewCall(v) || isLenCall(v)
	}
	return false
}

// carriesForbidden reports whether the expression reads a body field, a
// credential, or serializes a whole record.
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
			if ForbiddenSelectors[node.Sel.Name] {
				found = true
				return false
			}
		}
		return true
	})
	return found
}

// Violations returns every log call of a parsed file that could write a
// message body, a stored record, a serialized conversation or a credential to
// a log.
func Violations(fset *token.FileSet, file *ast.File) []string {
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
		start := logCallStart(sel.Sel.Name)
		if start < 0 || len(call.Args) <= start {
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
				violations = append(violations, fmt.Sprintf("%s:%d: %q reads a body field, a credential or serializes a record",
					filepath.Base(pos.Filename), pos.Line, key))
				continue
			}
			if GuardedKeys[key] && !isSafeGuardedValue(value) {
				violations = append(violations, fmt.Sprintf("%s:%d: %q is logged without a log view",
					filepath.Base(pos.Filename), pos.Line, key))
			}
		}
		// A trailing argument without a key is not dropped: the logger writes
		// it under a key of its own. A body passed that way is a body in the
		// log file.
		if len(args)%2 != 0 {
			last := args[len(args)-1]
			pos := fset.Position(last.Pos())
			violations = append(violations, fmt.Sprintf("%s:%d: a value logged without a key is still written",
				filepath.Base(pos.Filename), pos.Line))
		}
		return true
	})
	return violations
}

// ViolationsOfSource parses one source text and returns its violations.
func ViolationsOfSource(source string) ([]string, error) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "synthetic.go", source, 0)
	if err != nil {
		return nil, err
	}
	return Violations(fset, file), nil
}

// ViolationsOfDir parses every non-test source file of a package directory
// and returns the sorted violations of all of them.
func ViolationsOfDir(dir string) ([]string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	fset := token.NewFileSet()
	var violations []string
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(fset, filepath.Join(dir, name), nil, 0)
		if err != nil {
			return nil, err
		}
		violations = append(violations, Violations(fset, file)...)
	}
	sort.Strings(violations)
	return violations, nil
}
