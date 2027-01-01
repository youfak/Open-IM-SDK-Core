//go:build !js
// +build !js

package db

import (
	"context"

	"github.com/openimsdk/openim-sdk-core/v3/pkg/db/model_struct"
	"github.com/openimsdk/openim-sdk-core/v3/pkg/utils"
	"github.com/openimsdk/tools/errs"
)

// GetConversationAllMessageClientMsgIDs returns the client message
// identifiers of every message of one conversation.
//
// The local database is the only place that knows which messages a
// conversation holds, so a removal that has to name every message of a
// conversation reads them here, before the messages are removed.
func (d *DataBase) GetConversationAllMessageClientMsgIDs(ctx context.Context, conversationID string) ([]string, error) {
	if err := d.initChatLog(ctx, conversationID); err != nil {
		return nil, err
	}
	d.mRWMutex.RLock()
	defer d.mRWMutex.RUnlock()

	var ids []string
	if err := errs.WrapMsg(d.conn.WithContext(ctx).Table(utils.GetTableName(conversationID)).
		Model(model_struct.LocalChatLog{}).Pluck("client_msg_id", &ids).Error,
		"GetConversationAllMessageClientMsgIDs failed"); err != nil {
		return nil, err
	}
	return ids, nil
}
