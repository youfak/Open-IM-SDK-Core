package conversation_msg

import (
	"fmt"
	"sort"

	"github.com/openimsdk/openim-sdk-core/v3/pkg/common"
	"github.com/openimsdk/openim-sdk-core/v3/pkg/db/model_struct"
	"github.com/openimsdk/openim-sdk-core/v3/sdk_struct"
	"github.com/openimsdk/protocol/msg"
	"github.com/openimsdk/protocol/sdkws"
)

// Log views of the message path.
//
// A message body, a stored record and a serialized conversation must never
// reach a log: a log file is not protected storage, it is copied, shipped in
// a bug report and kept for months. Every value this package logs about a
// message therefore goes through a view that keeps identifiers and drops
// everything else.
//
// The views of this file extend the ones of e2ee.go, which cover the wire
// message, the message structure and the stored message of the receive path.

// seqLogView is what a log may carry about a sequence number.
type seqLogView struct {
	Seq int64
}

// logSeq returns the view of a sequence number.
//
// It takes an int64, so a message body can never be passed through it: that
// is what makes it a safe shape for a guarded key, where the name of a
// variable is not.
func logSeq(n int64) any { return seqLogView{Seq: n} }

// lengthLogView is what a log may carry about a value that is only
// interesting for its size.
type lengthLogView struct {
	Length int
}

// logLength returns the view of a length.
func logLength(n int) any { return lengthLogView{Length: n} }

// conversationLogView is what a log may carry about a conversation: its
// identifier and its counters, never the latest message it stores.
type conversationLogView struct {
	ConversationID    string
	ConversationType  int32
	LatestMsgSendTime int64
	LatestMsgLength   int
}

func logConversation(c *model_struct.LocalConversation) any {
	if c == nil {
		return nil
	}
	return conversationLogView{
		ConversationID:    c.ConversationID,
		ConversationType:  c.ConversationType,
		LatestMsgSendTime: c.LatestMsgSendTime,
		LatestMsgLength:   len(c.LatestMsg),
	}
}

func logConversations(list []*model_struct.LocalConversation) any {
	views := make([]conversationLogView, 0, len(list))
	for _, c := range list {
		if c == nil {
			continue
		}
		views = append(views, conversationLogView{
			ConversationID:    c.ConversationID,
			ConversationType:  c.ConversationType,
			LatestMsgSendTime: c.LatestMsgSendTime,
			LatestMsgLength:   len(c.LatestMsg),
		})
	}
	return views
}

// conversationMapLogView is what a log may carry about a set of
// conversations: the identifiers, never the conversations themselves.
type conversationMapLogView struct {
	ConversationIDs []string
}

func logConversationMap(m map[string]*model_struct.LocalConversation) any {
	ids := make([]string, 0, len(m))
	for id := range m {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return conversationMapLogView{ConversationIDs: ids}
}

// revokeTipsLogView is what a log may carry about a revoke notification.
type revokeTipsLogView struct {
	ConversationID string
	ClientMsgID    string
	RevokerUserID  string
	Seq            int64
	RevokeTime     int64
	SessionType    int32
	IsAdminRevoke  bool
}

func logRevokeTips(t *sdkws.RevokeMsgTips) any {
	if t == nil {
		return nil
	}
	return revokeTipsLogView{
		ConversationID: t.ConversationID,
		ClientMsgID:    t.ClientMsgID,
		RevokerUserID:  t.RevokerUserID,
		Seq:            t.Seq,
		RevokeTime:     t.RevokeTime,
		SessionType:    t.SesstionType,
		IsAdminRevoke:  t.IsAdminRevoke,
	}
}

// markAsReadTipsLogView is what a log may carry about a read receipt.
type markAsReadTipsLogView struct {
	ConversationID   string
	MarkAsReadUserID string
	Seqs             []int64
	HasReadSeq       int64
}

func logMarkAsReadTips(t *sdkws.MarkAsReadTips) any {
	if t == nil {
		return nil
	}
	return markAsReadTipsLogView{
		ConversationID:   t.ConversationID,
		MarkAsReadUserID: t.MarkAsReadUserID,
		Seqs:             t.Seqs,
		HasReadSeq:       t.HasReadSeq,
	}
}

// clearConversationTipsLogView is what a log may carry about a clear
// conversation notification.
type clearConversationTipsLogView struct {
	UserID          string
	ConversationIDs []string
}

func logClearConversationTips(t *sdkws.ClearConversationTips) any {
	if t == nil {
		return nil
	}
	return clearConversationTipsLogView{UserID: t.UserID, ConversationIDs: t.ConversationIDs}
}

// streamTipsLogView is what a log may carry about a stream notification. The
// packets it carries are message content and are counted, never rendered.
type streamTipsLogView struct {
	ConversationID string
	ClientMsgID    string
	StartIndex     int64
	PacketCount    int
	End            bool
}

func logStreamTips(t *sdkws.StreamMsgTips) any {
	if t == nil {
		return nil
	}
	return streamTipsLogView{
		ConversationID: t.ConversationID,
		ClientMsgID:    t.ClientMsgID,
		StartIndex:     t.StartIndex,
		PacketCount:    len(t.Packets),
		End:            t.End,
	}
}

// streamElemLogView is what a log may carry about a stream element.
type streamElemLogView struct {
	PacketCount int
	End         bool
}

func logStreamElem(e *sdk_struct.StreamElem) any {
	if e == nil {
		return nil
	}
	return streamElemLogView{PacketCount: len(e.Packets), End: e.End}
}

// pullRequestLogView is what a log may carry about a pull request.
type pullRequestLogView struct {
	UserID            string
	ConversationCount int
	Order             int32
}

func logPullRequest(r *msg.GetSeqMessageReq) any {
	if r == nil {
		return nil
	}
	return pullRequestLogView{
		UserID:            r.UserID,
		ConversationCount: len(r.Conversations),
		Order:             int32(r.Order),
	}
}

// pullResponseLogView is what a log may carry about a pull response: how many
// conversations and messages it holds, never the messages themselves.
type pullResponseLogView struct {
	ConversationCount             int
	MessageCount                  int
	NotificationConversationCount int
	NotificationMessageCount      int
}

func logPullResponse(r *msg.GetSeqMessageResp) any {
	if r == nil {
		return nil
	}
	view := pullResponseLogView{
		ConversationCount:             len(r.Msgs),
		NotificationConversationCount: len(r.NotificationMsgs),
	}
	for _, pulled := range r.Msgs {
		if pulled != nil {
			view.MessageCount += len(pulled.Msgs)
		}
	}
	for _, pulled := range r.NotificationMsgs {
		if pulled != nil {
			view.NotificationMessageCount += len(pulled.Msgs)
		}
	}
	return view
}

// updateConNodeLogView is what a log may carry about a conversation update
// node. Its arguments may hold a whole conversation, so only the type of the
// arguments is kept.
type updateConNodeLogView struct {
	ConID     string
	Action    any
	ArgsType  string
	ArgsCount int
}

func logUpdateConNode(node common.UpdateConNode) any {
	argsType := ""
	argsCount := 0
	switch args := node.Args.(type) {
	case nil:
	case []string:
		argsType = "[]string"
		argsCount = len(args)
	case string:
		argsType = "string"
		argsCount = 1
	default:
		argsType = fmt.Sprintf("%T", node.Args)
		argsCount = 1
	}
	return updateConNodeLogView{
		ConID:     node.ConID,
		Action:    node.Action,
		ArgsType:  argsType,
		ArgsCount: argsCount,
	}
}

// cmdNewMsgComeLogView is what a log may carry about a batch of incoming
// messages: how many conversations and messages it holds, never the messages
// themselves.
type cmdNewMsgComeLogView struct {
	ConversationCount int
	MessageCount      int
	SyncFlag          int
}

func logCmdNewMsgCome(v sdk_struct.CmdNewMsgComeToConversation) any {
	view := cmdNewMsgComeLogView{ConversationCount: len(v.Msgs), SyncFlag: v.SyncFlag}
	for _, pulled := range v.Msgs {
		if pulled != nil {
			view.MessageCount += len(pulled.Msgs)
		}
	}
	return view
}

// cmdMsgSyncLogView is what a log may carry about a batch of messages that
// arrive while the application is installed again.
type cmdMsgSyncLogView struct {
	ConversationCount int
	MessageCount      int
	Total             int
}

func logCmdMsgSync(v sdk_struct.CmdMsgSyncInReinstall) any {
	view := cmdMsgSyncLogView{ConversationCount: len(v.Msgs), Total: v.Total}
	for _, pulled := range v.Msgs {
		if pulled != nil {
			view.MessageCount += len(pulled.Msgs)
		}
	}
	return view
}

// typeNameLogView is what a log may carry about a value this package has no
// view for: its type, and nothing else.
type typeNameLogView struct {
	Type string
}

// logValue returns what a log may carry about v.
//
// Every type that can hold a message body has a view here. A type without a
// view is reduced to its name, so a value this package does not know can
// never leak a body by being logged as it is.
func logValue(v any) any {
	switch t := v.(type) {
	case nil:
		return nil
	case *sdkws.MsgData:
		return logWireMessage(t)
	case []*sdkws.MsgData:
		return logWireMessages(t)
	case *sdkws.PullMsgs:
		if t == nil {
			return nil
		}
		return logWireMessages(t.Msgs)
	case sdk_struct.MsgStruct:
		return logMessageStruct(&t)
	case *sdk_struct.MsgStruct:
		return logMessageStruct(t)
	case []*sdk_struct.MsgStruct:
		views := make([]any, 0, len(t))
		for _, m := range t {
			views = append(views, logMessageStruct(m))
		}
		return views
	case sdk_struct.CmdNewMsgComeToConversation:
		return logCmdNewMsgCome(t)
	case *sdk_struct.CmdNewMsgComeToConversation:
		if t == nil {
			return nil
		}
		return logCmdNewMsgCome(*t)
	case sdk_struct.CmdMsgSyncInReinstall:
		return logCmdMsgSync(t)
	case *sdk_struct.CmdMsgSyncInReinstall:
		if t == nil {
			return nil
		}
		return logCmdMsgSync(*t)
	case model_struct.LocalChatLog:
		return logChatLog(&t)
	case *model_struct.LocalChatLog:
		return logChatLog(t)
	case []*model_struct.LocalChatLog:
		return logChatLogs(t)
	case model_struct.LocalConversation:
		return logConversation(&t)
	case *model_struct.LocalConversation:
		return logConversation(t)
	case []*model_struct.LocalConversation:
		return logConversations(t)
	case map[string]*model_struct.LocalConversation:
		return logConversationMap(t)
	case *sdkws.RevokeMsgTips:
		return logRevokeTips(t)
	case *sdkws.MarkAsReadTips:
		return logMarkAsReadTips(t)
	case *sdkws.ClearConversationTips:
		return logClearConversationTips(t)
	case *sdkws.StreamMsgTips:
		return logStreamTips(t)
	case *sdk_struct.StreamElem:
		return logStreamElem(t)
	case *msg.GetSeqMessageReq:
		return logPullRequest(t)
	case *msg.GetSeqMessageResp:
		return logPullResponse(t)
	case common.UpdateConNode:
		return logUpdateConNode(t)
	case string:
		return logLength(len(t))
	case []byte:
		return logLength(len(t))
	default:
		return typeNameLogView{Type: fmt.Sprintf("%T", v)}
	}
}
