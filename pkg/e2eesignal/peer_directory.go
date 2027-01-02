package e2eesignal

import (
	"context"
	"encoding/hex"
	"fmt"
	"sort"

	"github.com/openimsdk/openim-sdk-core/v3/pkg/crypto"
)

// PeerDeviceStore remembers the devices this device last saw an account
// publish.
//
// It holds no key material and no message content: only the device
// identifiers of an account and the identity key each of them published. A
// deployment is expected to keep it in protected storage, because a record an
// attacker can rewrite would hide exactly the change this package reports.
type PeerDeviceStore interface {
	// LoadPeerDevices returns the device identifiers this device last recorded
	// for the account, each mapped to the identity key it published, and
	// whether a record exists at all.
	LoadPeerDevices(ctx context.Context, userID string) (map[string]string, bool, error)
	// SavePeerDevices records one complete directory view of the account.
	SavePeerDevices(ctx context.Context, userID string, devices map[string]string) error
}

// PeerDirectoryChange describes how the devices an account publishes differ
// from what this device recorded the last time it looked.
//
// It is a report and nothing else: it never removes a device, never drops a
// session and never stops a delivery. A device that left a directory is not an
// authoritative revocation, so a caller that wants to act on a removal has to
// read and verify the revocation evidence itself.
type PeerDirectoryChange struct {
	// UserID is the account that was observed.
	UserID string
	// Baseline is true when this device had no record of the account, so no
	// comparison was possible and nothing is reported as a change.
	Baseline bool
	// Added, Removed and Rotated name the devices that appeared, that
	// disappeared, and that kept their identifier while publishing another
	// identity key. All three are sorted.
	Added   []string
	Removed []string
	Rotated []string
}

// Changed reports whether the account publishes a different set of devices
// than the one this device recorded.
func (c *PeerDirectoryChange) Changed() bool {
	if c == nil || c.Baseline {
		return false
	}
	return len(c.Added) > 0 || len(c.Removed) > 0 || len(c.Rotated) > 0
}

// ObservePeerDirectory reads the verified directory of one account and reports
// how it differs from the last view this device recorded.
//
// The read follows the rules of every other directory read of this package: it
// is one view, every page is bound to its checkpoint, and a directory that
// cannot be read is an error rather than "no device". A read that fails, an
// entry that names no device or publishes no identity key, and a directory
// that contradicts itself all leave the recorded view untouched, so a later
// observation still compares against the last view that was complete.
//
// The first observation of an account is a baseline: it records what was seen
// and reports no change, because otherwise every device would warn about every
// peer the first time it looked at it.
func (e *Engine) ObservePeerDirectory(ctx context.Context, peerUserID string) (*PeerDirectoryChange, error) {
	if peerUserID == "" {
		return nil, fmt.Errorf("e2eesignal: %w: the peer account is required", ErrEnvelopeRejected)
	}
	if e.peerDevices == nil {
		return nil, fmt.Errorf("e2eesignal: %w: no peer device store", crypto.ErrNotReady)
	}

	// One observation at a time, for the whole of it: what was recorded, what
	// the directory publishes now and what is written back belong to one
	// step.
	e.observeMu.Lock()
	defer e.observeMu.Unlock()

	entries, err := e.directoryEntries(ctx, peerUserID)
	if err != nil {
		return nil, err
	}
	current := make(map[string]string, len(entries))
	for _, entry := range entries {
		if entry == nil {
			return nil, fmt.Errorf("e2eesignal: %w: the directory returned an empty entry", ErrDeviceNotReady)
		}
		if entry.GetUserID() != peerUserID {
			return nil, fmt.Errorf("e2eesignal: %w: the directory answered with an entry of another account", ErrDeviceNotReady)
		}
		deviceID := entry.GetDeviceID()
		if deviceID == "" {
			return nil, fmt.Errorf("e2eesignal: %w: the directory returned an entry without a device", ErrDeviceNotReady)
		}
		// An entry that publishes no identity key is refused rather than
		// recorded under an empty fingerprint: the next real identity of that
		// device would then look like a substitution, so a directory that
		// answers with no identity would manufacture exactly the warning this
		// package exists to report.
		if len(entry.GetIdentityPublicKey()) == 0 {
			return nil, fmt.Errorf("e2eesignal: %w: the directory returned an entry without an identity key", ErrDeviceNotReady)
		}
		identity := hex.EncodeToString(entry.GetIdentityPublicKey())
		if previous, seen := current[deviceID]; seen && previous != identity {
			return nil, fmt.Errorf("e2eesignal: %w: the directory publishes two identities for one device", ErrDeviceNotReady)
		}
		current[deviceID] = identity
	}

	recorded, known, err := e.peerDevices.LoadPeerDevices(ctx, peerUserID)
	if err != nil {
		return nil, err
	}

	change := &PeerDirectoryChange{UserID: peerUserID, Baseline: !known}
	if known {
		for deviceID, identity := range current {
			previous, existed := recorded[deviceID]
			switch {
			case !existed:
				change.Added = append(change.Added, deviceID)
			case previous != identity:
				change.Rotated = append(change.Rotated, deviceID)
			}
		}
		for deviceID := range recorded {
			if _, stillPublished := current[deviceID]; !stillPublished {
				change.Removed = append(change.Removed, deviceID)
			}
		}
		sort.Strings(change.Added)
		sort.Strings(change.Removed)
		sort.Strings(change.Rotated)
	}

	// A view that is not a baseline and reports no change is already recorded,
	// so it costs no write.
	if !change.Baseline && !change.Changed() {
		return change, nil
	}
	if err := e.peerDevices.SavePeerDevices(ctx, peerUserID, current); err != nil {
		return nil, err
	}
	return change, nil
}
