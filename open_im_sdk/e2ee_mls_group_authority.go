// Copyright © 2023 OpenIM SDK. All rights reserved.
// Licensed under the GNU Affero General Public License, version 3.

package open_im_sdk

import (
	"context"
	"fmt"
	"strings"

	"github.com/openimsdk/openim-sdk-core/v3/internal/group"
	"github.com/openimsdk/openim-sdk-core/v3/pkg/constant"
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

const (
	// mlsGroupMemberPage is the page size the membership of a group is read
	// with.
	mlsGroupMemberPage int32 = 100
	// mlsGroupMemberMaxPages bounds one read of the membership of a group.
	mlsGroupMemberMaxPages = 1000
)

// mlsGroupAuthority answers which accounts the server lists as members of the
// group of a conversation.
type mlsGroupAuthority struct {
	user *UserContext
}

var _ e2eemls.GroupAuthority = mlsGroupAuthority{}

// AccountsInGroup returns the accounts of accounts that the server currently
// lists as members of the group of conversationID.
func (a mlsGroupAuthority) AccountsInGroup(ctx context.Context, conversationID string, accounts []string) ([]string, error) {
	groupID, g, err := a.syncedGroup(ctx, conversationID)
	if err != nil {
		return nil, err
	}
	listed, err := g.GetUsersInGroup(ctx, groupID, accounts)
	if err != nil {
		return nil, fmt.Errorf("open_im_sdk: the group membership of %q cannot be read: %w", groupID, err)
	}
	return listed, nil
}

// GroupMembers returns every account the server currently lists as a member of
// the group of conversationID.
func (a mlsGroupAuthority) GroupMembers(ctx context.Context, conversationID string) ([]string, error) {
	groupID, g, err := a.syncedGroup(ctx, conversationID)
	if err != nil {
		return nil, err
	}
	accounts, err := mlsGroupAccounts(ctx, g, groupID)
	if err != nil {
		return nil, fmt.Errorf("open_im_sdk: the group membership of %q cannot be read: %w", groupID, err)
	}
	return accounts, nil
}

// syncedGroup brings the membership of the group of a conversation up to date
// with the server and returns the group it names.
//
// A group this account is not a member of is not a group whose membership this
// device can read: an unknown group is never an empty group.
func (a mlsGroupAuthority) syncedGroup(ctx context.Context, conversationID string) (string, *group.Group, error) {
	groupID, err := groupIDOfConversation(conversationID)
	if err != nil {
		return "", nil, err
	}
	if a.user == nil {
		return "", nil, fmt.Errorf("open_im_sdk: the group membership of %q cannot be read: no account", groupID)
	}
	g := a.user.Group()
	if g == nil {
		return "", nil, fmt.Errorf("open_im_sdk: the group membership of %q cannot be read: the group service is not ready", groupID)
	}
	// The list this decision is taken on is the list the server reports now.
	if err := g.SyncAllJoinedGroupsAndMembersWithLock(ctx); err != nil {
		return "", nil, fmt.Errorf("open_im_sdk: the group membership of %q cannot be brought up to date: %w", groupID, err)
	}
	joined, err := g.IsJoinGroup(ctx, groupID)
	if err != nil {
		return "", nil, fmt.Errorf("open_im_sdk: the group membership of %q cannot be read: %w", groupID, err)
	}
	if !joined {
		return "", nil, fmt.Errorf("open_im_sdk: this account is not listed as a member of group %q", groupID)
	}
	return groupID, g, nil
}

// mlsGroupAccounts reads every account of the membership of a group.
//
// A page that adds no account ends the read: the list is then complete
// whatever the paging of the group service does, and a read can never loop.
func mlsGroupAccounts(ctx context.Context, g *group.Group, groupID string) ([]string, error) {
	var accounts []string
	seen := make(map[string]bool)
	for page := int32(0); page < mlsGroupMemberMaxPages; page++ {
		members, err := g.GetGroupMemberList(ctx, groupID, constant.GroupFilterAll,
			page*mlsGroupMemberPage, mlsGroupMemberPage)
		if err != nil {
			return nil, err
		}
		added := 0
		for _, member := range members {
			if member == nil || member.UserID == "" || seen[member.UserID] {
				continue
			}
			seen[member.UserID] = true
			accounts = append(accounts, member.UserID)
			added++
		}
		if added == 0 {
			return accounts, nil
		}
	}
	return nil, fmt.Errorf("the membership of the group does not fit in %d pages", mlsGroupMemberMaxPages)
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
