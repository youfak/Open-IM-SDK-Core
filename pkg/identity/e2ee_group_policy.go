package identity

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
)

// The group policy of one account on one device.
//
// It is a record of its own, in the same protected storage as the single chat
// policy and under a key of its own. Keeping the two records apart means that
// recording the single chat policy again never drops the group policy, and
// that a group record never makes a caller believe a single chat policy
// exists.
//
// The record has no field that could turn group encryption off again, and
// nothing in this package ever removes it. A caller that finds no record may
// conclude that group encryption was never enabled for this account and
// device; every other outcome is a record that exists and cannot be trusted,
// and a caller must keep refusing group messages instead of concluding that
// they were never encrypted.

// e2eeGroupPolicyKey derives the storage key of the group policy of one
// account on one device.
//
// The key is the SHA-256 of the account and the device identifier, so two
// accounts on one installation and two devices of one account can never read
// each other's group policy, and the key itself carries neither identifier.
func e2eeGroupPolicyKey(account, deviceID string) string {
	sum := sha256.Sum256([]byte(account + "\x00" + deviceID))
	return "e2ee.policy.group.v1." + hex.EncodeToString(sum[:])
}

// EnableGroup records that group encryption is enabled for account on
// deviceID, with the cipher suite it is enabled with.
//
// It refuses an empty account, an empty device, an empty cipher suite and a
// moment that is not positive: none of them identifies a policy a later run
// could act on.
func (s *E2EEPolicyStore) EnableGroup(ctx context.Context, account, deviceID, cipherSuite string, enabledAtMs int64) error {
	return s.putRecord(ctx, e2eeGroupPolicyKey(account, deviceID), account, deviceID, cipherSuite, enabledAtMs)
}

// LoadGroup returns the recorded group policy of account on deviceID.
//
// A record that does not exist is reported as ErrNotFound, which is the only
// outcome that means "this account and device never enabled group
// encryption". Every other outcome is a record that exists and cannot be
// trusted: it is reported as ErrStorageCorrupted or ErrStorageFailure and
// never as ErrNotFound, so a caller can never conclude from a damaged record
// that group encryption was never enabled.
func (s *E2EEPolicyStore) LoadGroup(ctx context.Context, account, deviceID string) (E2EEPolicyRecord, error) {
	return s.loadRecord(ctx, e2eeGroupPolicyKey(account, deviceID), account, deviceID)
}
