// Copyright © 2023 OpenIM SDK. All rights reserved.
// Licensed under the GNU Affero General Public License, version 3.

package open_im_sdk

import (
	"context"
	"fmt"
	"strings"

	"github.com/openimsdk/openim-sdk-core/v3/pkg/e2eemls"
)

// The group membership the server lists.
//
// The server owns who takes part in a group: a device of an account the server
// no longer lists as a member of a group must leave the group it holds secrets
// of, and a device may join a group only while the server lists its account as
// a member of that group.
//
// # Rules
//
//   - The answer is never taken from a stale list: the joined groups and their
//     members are brought up to date with the server before they are read.
//   - A membership that cannot be read is an error, never an empty group. An
//     account this device cannot check is never read as one that left.
//   - A conversation that is not a group conversation is refused instead of
//     being mapped onto a group it does not name.

// groupConversationPrefixes are the prefixes of the conversation identifier of
// a group chat: "g_" for a group chat and "sg_" for a read group chat.
var groupConversationPrefixes = []string{"g_", "sg_"}

// mlsGroupAuthority answers which accounts the server lists as members of the
// group of a conversation.
type mlsGroupAuthority struct {
	user *UserContext
}

var _ e2eemls.GroupAuthority = mlsGroupAuthority{}

// AccountsInGroup returns the accounts of accounts that the server currently
// lists as members of the group of conversationID.
func (a mlsGroupAuthority) AccountsInGroup(ctx context.Context, conversationID string, accounts []string) ([]string, error) {
	groupID, err := groupIDOfConversation(conversationID)
	if err != nil {
		return nil, err
	}
	if a.user == nil {
		return nil, fmt.Errorf("open_im_sdk: the group membership of %q cannot be read: no account", groupID)
	}
	g := a.user.Group()
	if g == nil {
		return nil, fmt.Errorf("open_im_sdk: the group membership of %q cannot be read: the group service is not ready", groupID)
	}
	// The list this decision is taken on is the list the server reports now.
	if err := g.SyncAllJoinedGroupsAndMembersWithLock(ctx); err != nil {
		return nil, fmt.Errorf("open_im_sdk: the group membership of %q cannot be brought up to date: %w", groupID, err)
	}
	// A group this account is not a member of is not a group whose membership
	// this device can read: an unknown group is never an empty group.
	joined, err := g.IsJoinGroup(ctx, groupID)
	if err != nil {
		return nil, fmt.Errorf("open_im_sdk: the group membership of %q cannot be read: %w", groupID, err)
	}
	if !joined {
		return nil, fmt.Errorf("open_im_sdk: this account is not listed as a member of group %q", groupID)
	}
	listed, err := g.GetUsersInGroup(ctx, groupID, accounts)
	if err != nil {
		return nil, fmt.Errorf("open_im_sdk: the group membership of %q cannot be read: %w", groupID, err)
	}
	return listed, nil
}

// groupIDOfConversation returns the group a conversation identifier names.
func groupIDOfConversation(conversationID string) (string, error) {
	for _, prefix := range groupConversationPrefixes {
		if !strings.HasPrefix(conversationID, prefix) {
			continue
		}
		groupID := strings.TrimPrefix(conversationID, prefix)
		if groupID == "" {
			return "", fmt.Errorf("open_im_sdk: the conversation %q names no group", conversationID)
		}
		return groupID, nil
	}
	return "", fmt.Errorf("open_im_sdk: the conversation %q is not a group conversation", conversationID)
}
