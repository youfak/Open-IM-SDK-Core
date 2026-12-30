// Copyright © 2023 OpenIM SDK. All rights reserved.
//
// Licensed under the GNU Affero General Public License, version 3.

package capability

import "errors"

// Errors of this package. Every one of them is a refusal: none of them may be
// resolved by continuing in a weaker mode.
var (
	// ErrInvalidDeclaration means the declaration is not well formed, so it
	// must not be signed or sent.
	ErrInvalidDeclaration = errors.New("capability: invalid declaration")

	// ErrCapabilityOff means the declaration claims a capability this phase
	// keeps off. A client must report it as unsupported instead.
	ErrCapabilityOff = errors.New("capability: the capability is off in this phase")

	// ErrUninterpretableVersion means a version string cannot be compared.
	// A version nobody can interpret must never be treated as new enough.
	ErrUninterpretableVersion = errors.New("capability: version cannot be interpreted")

	// ErrSignerUnavailable means no device signing key is available. It is
	// never resolved by sending an unsigned declaration.
	ErrSignerUnavailable = errors.New("capability: no device signing key is available")

	// ErrTransportUnavailable means the capability channel is not available
	// in this build. A caller must block the operation and prompt for an
	// update; it must never fall back to plaintext.
	ErrTransportUnavailable = errors.New("capability: the capability channel is not available")

	// ErrDeclarationRejected means the server refused the declaration.
	ErrDeclarationRejected = errors.New("capability: the declaration was refused")

	// ErrCapabilityExpired means a cached declaration or negotiation is past
	// its validity.
	ErrCapabilityExpired = errors.New("capability: the capability statement is expired")
)
