package e2eemls

import (
	"context"
	"errors"
	"fmt"

	"github.com/openimsdk/openim-sdk-core/v3/pkg/crypto"
	"github.com/openimsdk/openim-sdk-core/v3/pkg/deviceapi"
)

// Authorization of the membership changes a control message carries.
//
// A Commit changes who holds the secrets of a group, so this device reads
// what a Commit would do before it applies it: a copy of the group state is
// taken, the Commit is applied to that copy, and the membership it would
// produce is compared with the membership this device holds. The group this
// device serves is never touched by the inspection.
//
// # Rules
//
//   - A device may be removed when its own account revoked it and this
//     device verified the evidence: the notice must be signed by a device the
//     account publishes, with the key version the notice names, and it must
//     cover the removed device. A server that says a device was revoked, and a
//     device that merely left the directory, are not evidence.
//   - A device may be removed when the server no longer lists its account as
//     a member of the group: the account left the group or was removed from
//     it, so its devices must leave the group they still hold secrets of.
//   - A device may be added only while its own account publishes it with a
//     usable directory entry and the server lists that account as a member of
//     the group.
//   - Evidence and membership that cannot be read refuse the control message:
//     an authorization this device cannot establish is never assumed.
//
// # Known limits of this slice
//
//   - Removing an account from a group is authorized by the membership the
//     server lists, not by evidence: no signed evidence exists for it.
//   - The membership is the list the server reports, so a server that lies
//     about it can make a device leave a group. It can already drop the
//     messages of that group, and the ruling of the maintainer is that the
//     server list decides who takes part.
//   - The envelope names the sender of a control message and that sender must
//     still be published by its account, but the sender is not bound to the
//     member that signed the Commit, so no rule here depends on who sent the
//     message.

// maxRevocationPages bounds how many pages of revocation evidence one
// authorization reads.
const maxRevocationPages = 20

// inspectCommit returns the membership this device holds and the membership a
// Commit would produce, without changing the group this device serves.
//
// The Commit is applied to a copy of the group state, so a Commit this device
// must refuse leaves no trace in its own state.
func (e *Engine) inspectCommit(groupID, commit []byte) ([]Member, []Member, error) {
	state, err := e.device.ExportState()
	if err != nil {
		return nil, nil, fmt.Errorf("e2eemls: %w: the group state of this device cannot be read (%v)",
			ErrDeviceNotReady, err)
	}
	defer crypto.Wipe(state)

	probe, err := crypto.NewMLSDeviceFromState(state)
	if err != nil {
		return nil, nil, fmt.Errorf("e2eemls: %w: the group state of this device cannot be inspected (%v)",
			ErrDeviceNotReady, err)
	}
	defer func() { _ = probe.Close() }()

	before, err := membersOf(probe.MemberIdentities(groupID))
	if err != nil {
		return nil, nil, err
	}
	live, err := membersOf(e.device.MemberIdentities(groupID))
	if err != nil {
		return nil, nil, err
	}
	if len(membersMissing(before, live)) != 0 || len(membersMissing(live, before)) != 0 {
		return nil, nil, fmt.Errorf("e2eemls: %w: the group changed while it was inspected", ErrDeviceNotReady)
	}

	received, err := probe.Receive(groupID, commit)
	if err != nil {
		return nil, nil, fmt.Errorf("e2eemls: %w: the commit was not applied (%v)", ErrEnvelopeRejected, err)
	}
	if received.Kind != crypto.MLSMessageKindCommit {
		return nil, nil, fmt.Errorf("e2eemls: %w: the message is not a commit", ErrEnvelopeRejected)
	}
	after, err := membersOf(probe.MemberIdentities(groupID))
	if err != nil {
		return nil, nil, err
	}
	return before, after, nil
}

// authorizeControl refuses a membership change this device may not accept.
//
// Every device the change removes must be covered by verified revocation
// evidence or belong to an account the server no longer lists as a member of
// the group, and every device it adds must still be published by its account
// and belong to an account the server lists as a member of the group.
func (e *Engine) authorizeControl(ctx context.Context, conversationID string, before, after []Member) error {
	members := e.membershipOf(conversationID)
	for _, member := range membersMissing(before, after) {
		if err := e.removalAuthorized(ctx, member.UserID, member.DeviceID, members); err != nil {
			return fmt.Errorf("e2eemls: device %q of %q may not be removed: %w", member.DeviceID, member.UserID, err)
		}
	}
	for _, member := range membersMissing(after, before) {
		if err := e.additionEligible(ctx, member.UserID, member.DeviceID); err != nil {
			return fmt.Errorf("e2eemls: device %q of %q may not be added: %w", member.DeviceID, member.UserID, err)
		}
		if err := e.requireGroupMember(ctx, member.UserID, members); err != nil {
			return fmt.Errorf("e2eemls: device %q of %q may not be added: %w", member.DeviceID, member.UserID, err)
		}
	}
	return nil
}

// membership remembers the membership of the group of one conversation for
// the length of one authorization, so that one account is read once.
type membership struct {
	engine         *Engine
	conversationID string
	listed         map[string]bool
}

// membershipOf starts reading the membership of the group of a conversation.
func (e *Engine) membershipOf(conversationID string) *membership {
	return &membership{engine: e, conversationID: conversationID, listed: make(map[string]bool)}
}

// inGroup reports whether the server lists one account as a member of the
// group.
//
// A membership that cannot be read is an error and never an empty group: an
// account this device cannot check is never read as one that left.
func (m *membership) inGroup(ctx context.Context, userID string) (bool, error) {
	if listed, ok := m.listed[userID]; ok {
		return listed, nil
	}
	accounts, err := m.engine.groups.AccountsInGroup(ctx, m.conversationID, []string{userID})
	if err != nil {
		return false, fmt.Errorf("%w: the group membership of %q cannot be read (%v)", ErrDeviceNotReady, userID, err)
	}
	listed := false
	for _, account := range accounts {
		if account == userID {
			listed = true
			break
		}
	}
	m.listed[userID] = listed
	return listed, nil
}

// requireGroupMember refuses an account the server does not list as a member
// of the group.
func (e *Engine) requireGroupMember(ctx context.Context, userID string, members *membership) error {
	listed, err := members.inGroup(ctx, userID)
	if err != nil {
		return err
	}
	if !listed {
		return fmt.Errorf("%w: %q is not a member of the group", ErrAdditionNotEligible, userID)
	}
	return nil
}

// removalAuthorized reports whether one device may be removed from the group.
//
// Verified evidence of the account of the device is enough on its own. Without
// it, the device may be removed only when the server no longer lists its
// account as a member of the group; an account the server still lists keeps
// its devices, so the reason the evidence could not be read is returned.
func (e *Engine) removalAuthorized(ctx context.Context, userID, deviceID string, members *membership) error {
	evidence := e.revocationCovers(ctx, userID, deviceID)
	if evidence == nil {
		return nil
	}
	if !errors.Is(evidence, ErrRemovalNotAuthorized) && !errors.Is(evidence, ErrDeviceNotReady) {
		return evidence
	}
	listed, err := members.inGroup(ctx, userID)
	if err != nil {
		return err
	}
	if listed {
		return evidence
	}
	return nil
}

// revocationCovers reports whether the account of one device signed evidence
// that it revoked that device.
//
// It returns nil only when a notice of that account covers the device and
// verifies against the signing key the account publishes for the device that
// signed it, at the key version the notice names. It returns
// ErrRemovalNotAuthorized when the whole evidence of the account was read and
// nothing covers the device, and ErrDeviceNotReady when the evidence or the
// directory could not be read.
func (e *Engine) revocationCovers(ctx context.Context, userID, deviceID string) error {
	var since int64
	for page := 0; page < maxRevocationPages; page++ {
		resp, err := e.dir.ListRevocations(e.withOperationID(ctx), userID, since, e.pageLimit)
		if err != nil {
			return fmt.Errorf("%w: the revocation evidence of %q cannot be read (%v)", ErrDeviceNotReady, userID, err)
		}
		if resp == nil {
			return fmt.Errorf("%w: the revocation evidence of %q is missing", ErrDeviceNotReady, userID)
		}
		for _, notice := range resp.Notices {
			if notice == nil {
				return fmt.Errorf("%w: the revocation evidence of %q carries an empty notice", ErrDeviceNotReady, userID)
			}
			if notice.UserID != userID || !deviceapi.RevocationNoticeCovers(notice, deviceID) {
				continue
			}
			key, ok, err := e.revokerSigningKey(ctx, userID, notice.RevokedByDeviceID, notice.AuthorizingKeyVersion)
			if err != nil {
				return fmt.Errorf("%w: the directory of %q cannot be read (%v)", ErrDeviceNotReady, userID, err)
			}
			if !ok {
				continue
			}
			if err := e.dir.VerifyRevocationNotice(notice, key); err == nil {
				return nil
			}
		}
		if !resp.HasMore {
			return fmt.Errorf("%w: no verified evidence covers device %q of %q", ErrRemovalNotAuthorized, deviceID, userID)
		}
		next := deviceapi.HighestRevocationVersion(resp)
		if next <= since {
			return fmt.Errorf("%w: the revocation cursor of %q does not advance", ErrDeviceNotReady, userID)
		}
		since = next
	}
	return fmt.Errorf("%w: the revocation evidence of %q does not fit in %d pages",
		ErrDeviceNotReady, userID, maxRevocationPages)
}

// revokerSigningKey returns the device signing key one account publishes for
// one device at one key version.
//
// It reports false when the account publishes no entry for that device at that
// key version: a notice whose key this device cannot obtain proves nothing,
// and it is skipped instead of being trusted.
func (e *Engine) revokerSigningKey(ctx context.Context, userID, deviceID string, keyVersion int64) ([]byte, bool, error) {
	if deviceID == "" || keyVersion <= 0 {
		return nil, false, nil
	}
	entries, err := e.directoryEntries(ctx, userID)
	if err != nil {
		return nil, false, err
	}
	for _, entry := range entries {
		if entry == nil || entry.GetUserID() != userID || entry.GetDeviceID() != deviceID {
			continue
		}
		if entry.KeyVersion != keyVersion || len(entry.SigningPublicKey) == 0 {
			continue
		}
		return append([]byte(nil), entry.SigningPublicKey...), true, nil
	}
	return nil, false, nil
}

// additionEligible reports whether one account currently publishes one device
// with an entry a peer can use.
func (e *Engine) additionEligible(ctx context.Context, userID, deviceID string) error {
	entries, err := e.directoryEntries(ctx, userID)
	if err != nil {
		return fmt.Errorf("%w: the directory of %q cannot be read (%v)", ErrDeviceNotReady, userID, err)
	}
	nowMs := e.nowMs()
	for _, entry := range entries {
		if entry == nil {
			return fmt.Errorf("%w: the directory returned an empty entry", ErrDeviceNotReady)
		}
		if entry.GetUserID() != userID || entry.GetDeviceID() != deviceID {
			continue
		}
		if err := entryUsable(entry, nowMs); err != nil {
			return fmt.Errorf("%w: %v", ErrAdditionNotEligible, err)
		}
		return nil
	}
	return fmt.Errorf("%w: %q publishes no entry for device %q", ErrAdditionNotEligible, userID, deviceID)
}

// membersOf maps the credential identities the crypto core reports to the
// devices this package derived them from, sorted by account and device.
func membersOf(identities [][]byte, err error) ([]Member, error) {
	if err != nil {
		return nil, err
	}
	members := make([]Member, 0, len(identities))
	for _, identity := range identities {
		userID, deviceID, err := ParseDeviceIdentity(identity)
		if err != nil {
			return nil, fmt.Errorf("e2eemls: %w: a member credential was not derived by this package", err)
		}
		members = append(members, Member{UserID: userID, DeviceID: deviceID})
	}
	sortMembers(members)
	return members, nil
}

// membersMissing returns the devices of from that are not in in, sorted.
func membersMissing(from, in []Member) []Member {
	present := make(map[Member]bool, len(in))
	for _, member := range in {
		present[member] = true
	}
	var missing []Member
	for _, member := range from {
		if !present[member] {
			missing = append(missing, member)
		}
	}
	sortMembers(missing)
	return missing
}
