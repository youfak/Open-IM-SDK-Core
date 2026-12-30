// Copyright © 2023 OpenIM SDK. All rights reserved.
//
// Licensed under the GNU Affero General Public License, version 3.

package capability

import "sort"

// The canonical signing input is defined in
// docs/protocol/device-signature-inputs.md section 4.10. These constants are
// part of the signed bytes: an unknown algorithm or an unknown input version
// must be refused, never interpreted.
const (
	// SignatureInputVersion is the version of the canonical signing input.
	SignatureInputVersion = "openim.device.sig.v1"
	// SignatureAlgorithmEd25519 is the only algorithm identifier.
	SignatureAlgorithmEd25519 = "ed25519"
	// DomainCapabilityReport is the purpose domain of a capability declaration.
	DomainCapabilityReport = "device.capability-report"
)

// Capability mirrors openim.capability.Capability. The numeric values are the
// protocol enum values and must not be renumbered.
type Capability int32

const (
	CapabilityUnspecified       Capability = 0
	CapabilitySingleChatE2EE    Capability = 1
	CapabilityGroupMLS          Capability = 2
	CapabilityAttachmentE2EE    Capability = 3
	CapabilityAutoDelete        Capability = 4
	CapabilityDeleteForEveryone Capability = 5
	CapabilityEncryptedBackup   Capability = 6
	CapabilityLegacyMigration   Capability = 7
	CapabilityDeviceDirectory   Capability = 8
	CapabilityKeyTransparency   Capability = 9
	CapabilityLocalSearchIndex  Capability = 10
	CapabilityWebRTC            Capability = 11
	CapabilityMediaE2EE         Capability = 12
)

// offInThisPhase lists the capabilities a client must report as unsupported.
func offInThisPhase(c Capability) bool {
	return c == CapabilityWebRTC || c == CapabilityMediaE2EE
}

// Option is one named option of a declaration.
//
// A mandatory option must be understood by the peer: an option nobody
// understands must never be silently ignored.
type Option struct {
	Name      string
	Mandatory bool
}

// Signer signs the canonical input with the device signing key. Both
// identity.Identity and crypto.Signer satisfy it.
type Signer interface {
	Sign(message []byte) ([]byte, error)
}

// Declaration is what one device build says it can do.
type Declaration struct {
	DeviceID string

	KeyVersion        int64
	CapabilityVersion int64

	SdkVersion       string
	ProtocolVersion  string
	MinSecureVersion string
	MaxSecureVersion string
	CipherSuite      string

	Capabilities []Capability
	Options      []Option

	Deprecated bool

	IssuedAt  int64
	ExpiresAt int64
}

// SigningInput returns the canonical bytes a device signs for this
// declaration.
//
// The result does not depend on the order the caller used: capabilities are
// sorted ascending by value and options ascending by name. A duplicate
// capability, a duplicate option name and an empty option name are refused,
// because such a declaration is not well formed.
func (d Declaration) SigningInput(tenantID, userID, operationID string) ([]byte, error) {
	if d.DeviceID == "" || tenantID == "" || userID == "" || operationID == "" {
		return nil, ErrInvalidDeclaration
	}
	if d.SdkVersion == "" || d.ProtocolVersion == "" || d.MinSecureVersion == "" ||
		d.MaxSecureVersion == "" || d.CipherSuite == "" {
		return nil, ErrInvalidDeclaration
	}
	if d.KeyVersion <= 0 || d.CapabilityVersion <= 0 || d.IssuedAt <= 0 || d.ExpiresAt <= 0 {
		return nil, ErrInvalidDeclaration
	}

	caps := make([]uint64, 0, len(d.Capabilities))
	for _, c := range d.Capabilities {
		if c == CapabilityUnspecified || c < 0 {
			return nil, ErrInvalidDeclaration
		}
		if offInThisPhase(c) {
			// A client must report these as unsupported. Signing a claim for
			// them would advertise a feature this phase does not have.
			return nil, ErrCapabilityOff
		}
		caps = append(caps, uint64(c))
	}
	sort.Slice(caps, func(i, j int) bool { return caps[i] < caps[j] })
	for i := 1; i < len(caps); i++ {
		if caps[i] == caps[i-1] {
			return nil, ErrInvalidDeclaration
		}
	}

	options := append([]Option(nil), d.Options...)
	for _, o := range options {
		if o.Name == "" {
			return nil, ErrInvalidDeclaration
		}
	}
	sort.Slice(options, func(i, j int) bool { return options[i].Name < options[j].Name })
	for i := 1; i < len(options); i++ {
		if options[i].Name == options[i-1].Name {
			return nil, ErrInvalidDeclaration
		}
	}

	e := &encoder{}
	// The fixed header: 8 elements.
	e.array(8 + 11)
	e.text(SignatureInputVersion)
	e.text(SignatureAlgorithmEd25519)
	e.text(DomainCapabilityReport)
	e.text(tenantID)
	e.text(userID)
	e.text(operationID)
	e.unsigned(uint64(d.IssuedAt))
	e.unsigned(uint64(d.ExpiresAt))
	// The operation specific tail: 11 elements.
	e.text(d.DeviceID)
	e.unsigned(uint64(d.KeyVersion))
	e.unsigned(uint64(d.CapabilityVersion))
	e.text(d.SdkVersion)
	e.text(d.ProtocolVersion)
	e.text(d.MinSecureVersion)
	e.text(d.MaxSecureVersion)
	e.text(d.CipherSuite)
	e.array(len(caps))
	for _, c := range caps {
		e.unsigned(c)
	}
	e.array(len(options))
	for _, o := range options {
		e.array(2)
		e.text(o.Name)
		e.boolean(o.Mandatory)
	}
	e.boolean(d.Deprecated)
	return e.buf, nil
}

// Sign returns the signature over the canonical input of this declaration.
//
// It refuses to produce anything when no signer is available: an unsigned
// declaration must never be sent.
func (d Declaration) Sign(signer Signer, tenantID, userID, operationID string) ([]byte, error) {
	if signer == nil {
		return nil, ErrSignerUnavailable
	}
	input, err := d.SigningInput(tenantID, userID, operationID)
	if err != nil {
		return nil, err
	}
	return signer.Sign(input)
}
