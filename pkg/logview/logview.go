// Package logview renders what a log may carry about a value of the message
// path.
//
// A message body, a whole websocket frame and a credential must never reach a
// log: a log file is not protected storage, it is copied, shipped in a bug
// report and kept for months. Every value a package logs about a message
// therefore goes through a view that keeps identifiers and counters and drops
// everything else.
//
// This package is shared so that the long connection, the event queue and the
// conversation layer cannot drift apart: a type that can hold a body has
// exactly one view, and a type without a view is reduced to its name.
package logview

import (
	"fmt"
	"sort"

	"github.com/openimsdk/openim-sdk-core/v3/sdk_struct"
	"github.com/openimsdk/protocol/msg"
	"github.com/openimsdk/protocol/sdkws"
)

// WireView is what a log may carry about one wire message: identifiers only,
// never the body and never the ciphertext.
type WireView struct {
	ClientMsgID string
	ServerMsgID string
	SendID      string
	RecvID      string
	SessionType int32
	ContentType int32
	Seq         int64
}

// Wire returns the view of one wire message.
func Wire(v *sdkws.MsgData) any {
	if v == nil {
		return nil
	}
	return WireView{
		ClientMsgID: v.ClientMsgID,
		ServerMsgID: v.ServerMsgID,
		SendID:      v.SendID,
		RecvID:      v.RecvID,
		SessionType: v.SessionType,
		ContentType: v.ContentType,
		Seq:         v.Seq,
	}
}

// Wires returns the view of a list of wire messages.
func Wires(list []*sdkws.MsgData) any {
	views := make([]WireView, 0, len(list))
	for _, v := range list {
		if v == nil {
			continue
		}
		views = append(views, WireView{
			ClientMsgID: v.ClientMsgID,
			ServerMsgID: v.ServerMsgID,
			SendID:      v.SendID,
			RecvID:      v.RecvID,
			SessionType: v.SessionType,
			ContentType: v.ContentType,
			Seq:         v.Seq,
		})
	}
	return views
}

// PullView is what a log may carry about the messages of one conversation.
type PullView struct {
	ConversationID string
	MessageCount   int
	IsEnd          bool
	EndSeq         int64
}

func pullView(conversationID string, p *sdkws.PullMsgs) PullView {
	view := PullView{ConversationID: conversationID}
	if p != nil {
		view.MessageCount = len(p.Msgs)
		view.IsEnd = p.IsEnd
		view.EndSeq = p.EndSeq
	}
	return view
}

// Pull returns the view of the messages of one conversation.
func Pull(conversationID string, p *sdkws.PullMsgs) any {
	return pullView(conversationID, p)
}

// Pulls returns the view of a set of conversations, ordered by identifier so
// that a log line is reproducible.
func Pulls(m map[string]*sdkws.PullMsgs) any {
	ids := make([]string, 0, len(m))
	for id := range m {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	views := make([]PullView, 0, len(ids))
	for _, id := range ids {
		views = append(views, pullView(id, m[id]))
	}
	return views
}

// PushView is what a log may carry about a push batch: how many conversations
// and messages it holds, never the messages themselves.
type PushView struct {
	ConversationCount             int
	MessageCount                  int
	NotificationConversationCount int
	NotificationMessageCount      int
}

func countPulls(m map[string]*sdkws.PullMsgs) (conversations, messages int) {
	for _, p := range m {
		if p == nil {
			continue
		}
		conversations++
		messages += len(p.Msgs)
	}
	return conversations, messages
}

// Push returns the view of a push batch.
func Push(p *sdkws.PushMessages) any {
	if p == nil {
		return nil
	}
	view := PushView{}
	view.ConversationCount, view.MessageCount = countPulls(p.Msgs)
	view.NotificationConversationCount, view.NotificationMessageCount = countPulls(p.NotificationMsgs)
	return view
}

// LengthView is what a log may carry about a value that is only interesting
// for its size.
type LengthView struct {
	Length int
}

// ByteLength returns the view of a byte slice.
func ByteLength(b []byte) any { return LengthView{Length: len(b)} }

// StringLength returns the view of a string.
func StringLength(s string) any { return LengthView{Length: len(s)} }

// StringsView is what a log may carry about a list of identifiers.
type StringsView struct {
	Items []string
}

// Strings returns the view of a list of identifiers. Identifiers are not
// bodies, so they are kept: they are what makes a log line useful.
func Strings(list []string) any { return StringsView{Items: list} }

// TypeView is what a log may carry about a value that has no view: its type,
// and nothing else.
type TypeView struct {
	Type string
}

// TypeName returns the view of a value that has no view of its own, so a
// value this package does not know can never leak a body by being logged as
// it is.
func TypeName(v any) any { return TypeView{Type: fmt.Sprintf("%T", v)} }

// SeqMapView is what a log may carry about the maximum sequence numbers of a
// set of conversations.
type SeqMapView struct {
	Seqs map[string]int64
}

// SeqMap returns the view of a map of sequence numbers.
func SeqMap(m map[string]int64) any { return SeqMapView{Seqs: m} }

// ReadSeqView is what a log may carry about the sequence numbers of one
// conversation.
type ReadSeqView struct {
	MaxSeq     int64
	HasReadSeq int64
	MaxSeqTime int64
}

// ReadSeqMapView is what a log may carry about the read state of a set of
// conversations.
type ReadSeqMapView struct {
	Seqs map[string]ReadSeqView
}

// ReadSeqMap returns the view of a map of read sequence numbers.
func ReadSeqMap(m map[string]*msg.Seqs) any {
	view := ReadSeqMapView{Seqs: make(map[string]ReadSeqView, len(m))}
	for id, s := range m {
		if s == nil {
			continue
		}
		view.Seqs[id] = ReadSeqView{MaxSeq: s.MaxSeq, HasReadSeq: s.HasReadSeq, MaxSeqTime: s.MaxSeqTime}
	}
	return view
}

// NewMsgComeView is what a log may carry about a batch of incoming messages.
type NewMsgComeView struct {
	ConversationCount int
	MessageCount      int
	SyncFlag          int
}

// NewMsgCome returns the view of a batch of incoming messages.
func NewMsgCome(v sdk_struct.CmdNewMsgComeToConversation) any {
	conversations, messages := countPulls(v.Msgs)
	return NewMsgComeView{ConversationCount: conversations, MessageCount: messages, SyncFlag: v.SyncFlag}
}

// NewMsgComePtr returns the view of a batch of incoming messages.
func NewMsgComePtr(v *sdk_struct.CmdNewMsgComeToConversation) any {
	if v == nil {
		return nil
	}
	return NewMsgCome(*v)
}

// MsgSyncInReinstallView is what a log may carry about a batch of messages
// that arrive while the application is installed again.
type MsgSyncInReinstallView struct {
	ConversationCount int
	MessageCount      int
	Total             int
}

// MsgSyncInReinstall returns the view of a batch of reinstalled messages.
func MsgSyncInReinstall(v sdk_struct.CmdMsgSyncInReinstall) any {
	conversations, messages := countPulls(v.Msgs)
	return MsgSyncInReinstallView{ConversationCount: conversations, MessageCount: messages, Total: v.Total}
}

// MsgSyncInReinstallPtr returns the view of a batch of reinstalled messages.
func MsgSyncInReinstallPtr(v *sdk_struct.CmdMsgSyncInReinstall) any {
	if v == nil {
		return nil
	}
	return MsgSyncInReinstall(*v)
}

// Value returns what a log may carry about v.
//
// Every type that can hold a message body has a view here. A type without a
// view is reduced to its name.
func Value(v any) any {
	switch t := v.(type) {
	case nil:
		return nil
	case *sdkws.MsgData:
		return Wire(t)
	case []*sdkws.MsgData:
		return Wires(t)
	case *sdkws.PullMsgs:
		return Pull("", t)
	case map[string]*sdkws.PullMsgs:
		return Pulls(t)
	case *sdkws.PushMessages:
		return Push(t)
	case sdkws.PushMessages:
		return Push(&t)
	case sdk_struct.CmdNewMsgComeToConversation:
		return NewMsgCome(t)
	case *sdk_struct.CmdNewMsgComeToConversation:
		return NewMsgComePtr(t)
	case sdk_struct.CmdMsgSyncInReinstall:
		return MsgSyncInReinstall(t)
	case *sdk_struct.CmdMsgSyncInReinstall:
		return MsgSyncInReinstallPtr(t)
	case map[string]int64:
		return SeqMap(t)
	case map[string]*msg.Seqs:
		return ReadSeqMap(t)
	case []string:
		return Strings(t)
	case string:
		return StringLength(t)
	case []byte:
		return ByteLength(t)
	default:
		return TypeName(v)
	}
}
