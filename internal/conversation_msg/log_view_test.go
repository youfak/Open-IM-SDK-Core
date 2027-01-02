package conversation_msg

import (
	"fmt"
	"strings"
	"testing"

	"github.com/openimsdk/openim-sdk-core/v3/pkg/common"
	"github.com/openimsdk/openim-sdk-core/v3/pkg/db/model_struct"
	"github.com/openimsdk/openim-sdk-core/v3/sdk_struct"
	"github.com/openimsdk/protocol/msg"
	"github.com/openimsdk/protocol/sdkws"
)

// canaryBody stands in for a message body. No log view may ever render it.
const canaryBody = "CANARY-BODY-MUST-NEVER-BE-LOGGED"

// unknownType carries a body in a field this package does not know. The
// fallback view must still refuse to render it.
type unknownType struct {
	Content string
	Seq     int64
}

func render(v any) string { return fmt.Sprintf("%+v", v) }

func TestLogValueNeverRendersABody(t *testing.T) {
	cases := []struct {
		name       string
		value      any
		identifier string
	}{
		{
			name:       "wire message",
			value:      &sdkws.MsgData{ClientMsgID: "client-1", Seq: 7, Content: []byte(canaryBody)},
			identifier: "client-1",
		},
		{
			name:       "wire message list",
			value:      []*sdkws.MsgData{{ClientMsgID: "client-2", Content: []byte(canaryBody)}},
			identifier: "client-2",
		},
		{
			name:       "pulled messages",
			value:      &sdkws.PullMsgs{Msgs: []*sdkws.MsgData{{ClientMsgID: "client-3", Content: []byte(canaryBody)}}},
			identifier: "client-3",
		},
		{
			name: "message struct",
			value: &sdk_struct.MsgStruct{
				ClientMsgID: "client-4",
				Content:     canaryBody,
				TextElem:    &sdk_struct.TextElem{Content: canaryBody},
			},
			identifier: "client-4",
		},
		{
			name:       "message struct value",
			value:      sdk_struct.MsgStruct{ClientMsgID: "client-5", Content: canaryBody},
			identifier: "client-5",
		},
		{
			name: "stored message",
			value: &model_struct.LocalChatLog{
				ClientMsgID:  "client-6",
				Content:      canaryBody,
				AttachedInfo: canaryBody,
			},
			identifier: "client-6",
		},
		{
			name:       "stored message value",
			value:      model_struct.LocalChatLog{ClientMsgID: "client-7", Content: canaryBody},
			identifier: "client-7",
		},
		{
			name:       "stored message list",
			value:      []*model_struct.LocalChatLog{{ClientMsgID: "client-8", Content: canaryBody}},
			identifier: "client-8",
		},
		{
			name: "conversation",
			value: &model_struct.LocalConversation{
				ConversationID: "conv-1",
				LatestMsg:      canaryBody,
			},
			identifier: "conv-1",
		},
		{
			name:       "conversation value",
			value:      model_struct.LocalConversation{ConversationID: "conv-2", LatestMsg: canaryBody},
			identifier: "conv-2",
		},
		{
			name:       "conversation list",
			value:      []*model_struct.LocalConversation{{ConversationID: "conv-3", LatestMsg: canaryBody}},
			identifier: "conv-3",
		},
		{
			name: "conversation map",
			value: map[string]*model_struct.LocalConversation{
				"conv-4": {ConversationID: "conv-4", LatestMsg: canaryBody},
			},
			identifier: "conv-4",
		},
		{
			name: "stream tips",
			value: &sdkws.StreamMsgTips{
				ConversationID: "conv-5",
				ClientMsgID:    "client-9",
				Packets:        []string{canaryBody},
			},
			identifier: "client-9",
		},
		{
			name:       "stream element",
			value:      &sdk_struct.StreamElem{Packets: []string{canaryBody}},
			identifier: "PacketCount",
		},
		{
			name:       "revoke tips",
			value:      &sdkws.RevokeMsgTips{ConversationID: "conv-6", Seq: 11, ClientMsgID: "client-10"},
			identifier: "client-10",
		},
		{
			name:       "mark as read tips",
			value:      &sdkws.MarkAsReadTips{ConversationID: "conv-7", Seqs: []int64{1, 2}},
			identifier: "conv-7",
		},
		{
			name:       "clear conversation tips",
			value:      &sdkws.ClearConversationTips{UserID: "user-1", ConversationIDs: []string{"conv-8"}},
			identifier: "conv-8",
		},
		{
			name: "pull response",
			value: &msg.GetSeqMessageResp{Msgs: map[string]*sdkws.PullMsgs{
				"conv-9": {Msgs: []*sdkws.MsgData{{ClientMsgID: "client-11", Content: []byte(canaryBody)}}},
			}},
			identifier: "ConversationCount",
		},
		{
			name:       "pull request",
			value:      &msg.GetSeqMessageReq{UserID: "user-2"},
			identifier: "user-2",
		},
		{
			name: "conversation update node",
			value: common.UpdateConNode{
				ConID:  "conv-10",
				Action: 1,
				Args:   model_struct.LocalConversation{ConversationID: "conv-10", LatestMsg: canaryBody},
			},
			identifier: "conv-10",
		},
		{
			name:       "body as a string",
			value:      canaryBody,
			identifier: "Length",
		},
		{
			name:       "body as bytes",
			value:      []byte(canaryBody),
			identifier: "Length",
		},
		{
			name: "a batch of incoming messages",
			value: sdk_struct.CmdNewMsgComeToConversation{Msgs: map[string]*sdkws.PullMsgs{
				"conv-11": {Msgs: []*sdkws.MsgData{{ClientMsgID: "client-12", Content: []byte(canaryBody)}}},
			}},
			identifier: "ConversationCount",
		},
		{
			name: "a batch of messages of an install again",
			value: sdk_struct.CmdMsgSyncInReinstall{Msgs: map[string]*sdkws.PullMsgs{
				"conv-12": {Msgs: []*sdkws.MsgData{{ClientMsgID: "client-13", Content: []byte(canaryBody)}}},
			}},
			identifier: "ConversationCount",
		},
		{
			name:       "a type this package does not know",
			value:      unknownType{Content: canaryBody, Seq: 3},
			identifier: "conversation_msg.unknownType",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			view := logValue(tc.value)
			if view == nil {
				t.Fatal("logValue returned nothing")
			}
			got := render(view)
			if strings.Contains(got, canaryBody) {
				t.Fatalf("the view carries the body: %s", got)
			}
			if !strings.Contains(got, tc.identifier) {
				t.Fatalf("the view lost the identifier %q: %s", tc.identifier, got)
			}
		})
	}
}

func TestLogValueOfNilIsNil(t *testing.T) {
	if view := logValue(nil); view != nil {
		t.Fatalf("logValue(nil) = %v, want nil", view)
	}
	if view := logValue((*sdkws.MsgData)(nil)); view != nil {
		t.Fatalf("logValue of a nil message = %v, want nil", view)
	}
	if view := logValue((*model_struct.LocalChatLog)(nil)); view != nil {
		t.Fatalf("logValue of a nil stored message = %v, want nil", view)
	}
}
