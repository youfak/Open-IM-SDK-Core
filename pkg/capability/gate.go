// Copyright © 2023 OpenIM SDK. All rights reserved.
//
// Licensed under the GNU Affero General Public License, version 3.

package capability

import (
	"strconv"
	"strings"
)

// Reason mirrors openim.capability.CapabilityRejectionReason.
type Reason int32

const (
	ReasonUnspecified               Reason = 0
	ReasonMissingCapability         Reason = 1
	ReasonBelowMinimumSecureVersion Reason = 2
	ReasonCapabilityExpired         Reason = 3
	ReasonCapabilityReplayed        Reason = 4
	ReasonUnknownMandatoryOption    Reason = 5
	ReasonLibraryUnavailable        Reason = 6
)

// Decision is what a caller may do.
type Decision int

const (
	// DecisionAllow means every security-required capability is present.
	DecisionAllow Decision = iota
	// DecisionUnavailable means an ordinary feature is missing. The feature is
	// shown as unavailable; nothing security relevant is affected.
	DecisionUnavailable
	// DecisionBlock means the operation must not proceed.
	DecisionBlock
)

// MinimumSecureVersion is the lowest client version a deployment accepts.
type MinimumSecureVersion struct {
	RequiredVersion string
	EffectiveAt     int64
	Reason          string
}

// Policy is the minimum policy of a conversation or a deployment.
type Policy struct {
	Required         []Capability
	SecurityRequired []Capability
	Version          int64
}

// LocalBuild is what this build can do.
type LocalBuild struct {
	MinSecureVersion string
	MaxSecureVersion string
	Capabilities     []Capability
}

// Negotiation is the intersection the server computed for a conversation.
type Negotiation struct {
	ConversationID          string
	Agreed                  []Capability
	Missing                 []Capability
	SecurityRequiredMissing []Capability
	UnknownMandatoryOptions []string
	SecurityRequired        bool
	Reason                  Reason
	PolicyVersion           int64
	EvaluatedAt             int64
}

// Result is the outcome of an evaluation.
type Result struct {
	Decision                Decision
	Reason                  Reason
	Missing                 []Capability
	SecurityRequiredMissing []Capability
	UnknownMandatoryOptions []string
}

func contains(list []Capability, c Capability) bool {
	for _, v := range list {
		if v == c {
			return true
		}
	}
	return false
}

func isSecurityRequired(policy Policy, c Capability) bool {
	return contains(policy.SecurityRequired, c)
}

// Evaluate decides what this build may do against a minimum version and a
// policy.
//
// It fails closed: an uninterpretable version is an error, not a pass, and a
// missing security-required capability blocks the operation.
func Evaluate(local LocalBuild, minimum MinimumSecureVersion, policy Policy, nowMs int64) (Result, error) {
	result := Result{Decision: DecisionAllow}

	if minimum.RequiredVersion != "" {
		ok, err := VersionAtLeast(local.MaxSecureVersion, minimum.RequiredVersion)
		if err != nil {
			return Result{}, err
		}
		if !ok {
			// A build below the minimum is refused, never downgraded.
			return Result{Decision: DecisionBlock, Reason: ReasonBelowMinimumSecureVersion}, nil
		}
	}
	if minimum.EffectiveAt > 0 && nowMs > 0 && nowMs < minimum.EffectiveAt {
		// The minimum is not in force yet; it must not be applied early.
		return result, nil
	}

	for _, c := range policy.Required {
		if contains(local.Capabilities, c) {
			continue
		}
		result.Missing = append(result.Missing, c)
		if isSecurityRequired(policy, c) {
			result.SecurityRequiredMissing = append(result.SecurityRequiredMissing, c)
		}
	}
	if len(result.SecurityRequiredMissing) > 0 {
		result.Decision = DecisionBlock
		result.Reason = ReasonMissingCapability
		return result, nil
	}
	if len(result.Missing) > 0 {
		// An ordinary feature is missing: show it as unavailable.
		result.Decision = DecisionUnavailable
		result.Reason = ReasonMissingCapability
	}
	return result, nil
}

// Interpret turns a server negotiation into a decision.
//
// A negotiation that carries an unknown mandatory option, or that flags a
// missing security-required capability, blocks the operation. It is never
// resolved by falling back to plaintext.
func Interpret(n Negotiation) Result {
	result := Result{
		Reason:                  n.Reason,
		Missing:                 append([]Capability(nil), n.Missing...),
		SecurityRequiredMissing: append([]Capability(nil), n.SecurityRequiredMissing...),
		UnknownMandatoryOptions: append([]string(nil), n.UnknownMandatoryOptions...),
	}
	if len(n.UnknownMandatoryOptions) > 0 {
		result.Decision = DecisionBlock
		result.Reason = ReasonUnknownMandatoryOption
		return result
	}
	if n.SecurityRequired || len(n.SecurityRequiredMissing) > 0 {
		result.Decision = DecisionBlock
		if result.Reason == ReasonUnspecified {
			result.Reason = ReasonMissingCapability
		}
		return result
	}
	if len(n.Missing) > 0 {
		result.Decision = DecisionUnavailable
		if result.Reason == ReasonUnspecified {
			result.Reason = ReasonMissingCapability
		}
		return result
	}
	return result
}

// VersionAtLeast compares two dot separated numeric versions.
//
// An unparsable version is an error rather than a guess: a version nobody can
// interpret must never be treated as new enough.
func VersionAtLeast(have, want string) (bool, error) {
	if want == "" {
		return true, nil
	}
	haveParts, err := parseVersion(have)
	if err != nil {
		return false, err
	}
	wantParts, err := parseVersion(want)
	if err != nil {
		return false, err
	}
	for i := 0; i < len(haveParts) || i < len(wantParts); i++ {
		h, w := 0, 0
		if i < len(haveParts) {
			h = haveParts[i]
		}
		if i < len(wantParts) {
			w = wantParts[i]
		}
		if h != w {
			return h > w, nil
		}
	}
	return true, nil
}

func parseVersion(v string) ([]int, error) {
	trimmed := strings.TrimSpace(v)
	if trimmed == "" {
		return nil, ErrUninterpretableVersion
	}
	parts := strings.Split(trimmed, ".")
	out := make([]int, 0, len(parts))
	for _, p := range parts {
		if p == "" {
			return nil, ErrUninterpretableVersion
		}
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 {
			return nil, ErrUninterpretableVersion
		}
		out = append(out, n)
	}
	return out, nil
}

// Transport is the channel to the capability service.
//
// It is an interface because no channel exists in this build yet: the SDK Core
// reaches the server over its HTTP API and long connection, and the capability
// service is an RPC domain. Until an adapter exists, a caller must treat
// ErrTransportUnavailable as a block, never as a reason to continue.
type Transport interface {
	// Minimum returns the minimum secure version and the policy.
	Minimum() (MinimumSecureVersion, Policy, error)
	// Report sends a signed declaration and returns the refusal reason, if any.
	Report(declaration Declaration, signature []byte, operationID string) (Reason, error)
	// Negotiate returns the intersection for a conversation.
	Negotiate(conversationID string) (Negotiation, error)
}
