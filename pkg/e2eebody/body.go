// Copyright © 2023 OpenIM SDK. All rights reserved.
//
// Licensed under the GNU Affero General Public License, version 3.

// Package e2eebody builds and reads the plaintext body that travels inside an
// end-to-end encrypted message.
//
// A message body is the bytes the Signal or MLS engine encrypts. This package
// gives that body a versioned shape so that an attachment key, the real file
// name, the original MIME type and the plaintext checksum can travel with the
// message while staying inside the encrypted body: they must never appear on
// the wire message, in the object storage, in a URL, in a header or in a log.
//
// # Compatibility
//
// A body that does not start with Magic is a legacy body: the raw message
// content written by a build that predates this channel. Decode returns it
// unchanged, so an old message keeps opening. A body that does start with Magic
// and carries a version this build does not know is refused: it is never
// delivered as a legacy body. A body that stops inside Magic is a
// truncated versioned body and is refused as well, so that a cut body is
// never delivered as a legacy body.
//
// # Determinism
//
// The payload is a definite-length CBOR array of byte strings, text strings
// and unsigned integers, in a fixed order. The encoding carries no key
// material of its own: the attachment key is one element of an attachment
// description and is protected by the encryption of the body.
package e2eebody

import (
	"bytes"
	"errors"
	"fmt"
	"math"
	"unicode/utf8"
)

const (
	// Magic marks a versioned body.
	Magic = "E2BD"
	// Version is the only body version this build writes and accepts.
	Version byte = 1
	// KeyLen is the length of an attachment key.
	KeyLen = 32
	// DigestLen is the length of a SHA-256 plaintext checksum.
	DigestLen = 32

	headerLen          = len(Magic) + 1
	attachmentElements = 11
)

var (
	// ErrMalformed reports a body whose framing does not add up.
	ErrMalformed = errors.New("e2eebody: the body is malformed")
	// ErrUnsupportedVersion reports a body of a version this build cannot read.
	ErrUnsupportedVersion = errors.New("e2eebody: unsupported body version")
	// ErrInvalidAttachment reports an attachment description that must not be
	// produced or delivered.
	ErrInvalidAttachment = errors.New("e2eebody: an attachment description is invalid")
)

// Attachment is the in-body description of one encrypted attachment.
//
// It repeats the fields of the server-visible descriptor, so that the receiver
// can compare the descriptor it received with the description that travelled
// inside the authenticated body, and it carries everything that must never
// leave the body: the key, the real file name, the original MIME type and the
// plaintext checksum.
type Attachment struct {
	ObjectID            string
	Role                uint32
	DerivedFromObjectID string
	ContainerVersion    uint32
	ChunkSize           uint32
	CiphertextLength    uint64
	Key                 []byte
	FileName            string
	MIMEType            string
	PlaintextSHA256     []byte
	PlaintextLength     uint64
}

// Encode returns the versioned body for content and its attachments.
//
// Every description is validated first, so an invalid description never
// reaches a body. The result is deterministic: the same content and the same
// descriptions always produce the same bytes.
func Encode(content []byte, attachments []Attachment) ([]byte, error) {
	for _, a := range attachments {
		if err := a.validate(); err != nil {
			return nil, err
		}
	}

	var e encoder
	e.array(2)
	e.bytes(content)
	e.array(len(attachments))
	for _, a := range attachments {
		e.array(attachmentElements)
		e.text(a.ObjectID)
		e.unsigned(uint64(a.Role))
		e.text(a.DerivedFromObjectID)
		e.unsigned(uint64(a.ContainerVersion))
		e.unsigned(uint64(a.ChunkSize))
		e.unsigned(a.CiphertextLength)
		e.bytes(a.Key)
		e.text(a.FileName)
		e.text(a.MIMEType)
		e.bytes(a.PlaintextSHA256)
		e.unsigned(a.PlaintextLength)
	}

	body := make([]byte, 0, headerLen+len(e.buf))
	body = append(body, Magic...)
	body = append(body, Version)
	body = append(body, e.buf...)
	return body, nil
}

// Decode splits a body into the message content and its attachments.
//
// A legacy body is returned unchanged with versioned false. A versioned body
// this build cannot read is refused.
//
// Every value handed out is a copy, so a caller can never reach into the body
// it passed in, and a refused body returns no content and no description.
func Decode(body []byte) (content []byte, attachments []Attachment, versioned bool, err error) {
	magic := []byte(Magic)
	if len(body) < len(magic) {
		if bytes.Equal(body, magic[:len(body)]) {
			// The body stops inside the magic: it is a cut versioned body.
			return nil, nil, true, ErrMalformed
		}
		return body, nil, false, nil
	}
	if !bytes.HasPrefix(body, magic) {
		return body, nil, false, nil
	}
	if len(body) == len(magic) {
		return nil, nil, true, ErrMalformed
	}
	if body[len(magic)] != Version {
		return nil, nil, true, ErrUnsupportedVersion
	}

	d := &decoder{buf: body[headerLen:]}
	length, err := d.expectArray()
	if err != nil {
		return nil, nil, true, err
	}
	if length != 2 {
		return nil, nil, true, ErrMalformed
	}
	content, err = d.readBytes()
	if err != nil {
		return nil, nil, true, err
	}
	count, err := d.expectArray()
	if err != nil {
		return nil, nil, true, err
	}
	// A count that cannot fit in the remaining bytes is refused before
	// anything is allocated for it.
	if count > uint64((len(d.buf)-d.pos)/minAttachmentBytes) {
		return nil, nil, true, ErrMalformed
	}
	attachments = make([]Attachment, 0, int(count))
	for i := uint64(0); i < count; i++ {
		a, err := d.readAttachment()
		if err != nil {
			return nil, nil, true, err
		}
		if err := a.validate(); err != nil {
			return nil, nil, true, err
		}
		attachments = append(attachments, a)
	}
	if !d.atEnd() {
		return nil, nil, true, ErrMalformed
	}
	return content, attachments, true, nil
}

// validate reports whether the description may be encoded or delivered.
func (a Attachment) validate() error {
	if a.ObjectID == "" {
		return fmt.Errorf("%w: the object reference is empty", ErrInvalidAttachment)
	}
	if !utf8.ValidString(a.ObjectID) || !utf8.ValidString(a.DerivedFromObjectID) ||
		!utf8.ValidString(a.FileName) || !utf8.ValidString(a.MIMEType) {
		return fmt.Errorf("%w: a text field is not valid UTF-8", ErrInvalidAttachment)
	}
	if len(a.Key) != KeyLen {
		return fmt.Errorf("%w: the key is not %d bytes", ErrInvalidAttachment, KeyLen)
	}
	if len(a.PlaintextSHA256) != 0 && len(a.PlaintextSHA256) != DigestLen {
		return fmt.Errorf("%w: the plaintext checksum is neither empty nor %d bytes", ErrInvalidAttachment, DigestLen)
	}
	return nil
}

// ---------------------------------------------------------------------------
// Deterministic CBOR, restricted to the subset this package needs: definite
// length arrays, byte strings, text strings and unsigned integers. It is an
// encoding helper, not cryptography.
// ---------------------------------------------------------------------------

const (
	majorUnsigned = byte(0)
	majorBytes    = byte(2)
	majorText     = byte(3)
	majorArray    = byte(4)
)

type encoder struct {
	buf []byte
}

func (e *encoder) head(major byte, value uint64) {
	switch {
	case value < 24:
		e.buf = append(e.buf, major<<5|byte(value))
	case value <= 0xff:
		e.buf = append(e.buf, major<<5|24, byte(value))
	case value <= 0xffff:
		e.buf = append(e.buf, major<<5|25, byte(value>>8), byte(value))
	case value <= 0xffffffff:
		e.buf = append(e.buf, major<<5|26,
			byte(value>>24), byte(value>>16), byte(value>>8), byte(value))
	default:
		e.buf = append(e.buf, major<<5|27,
			byte(value>>56), byte(value>>48), byte(value>>40), byte(value>>32),
			byte(value>>24), byte(value>>16), byte(value>>8), byte(value))
	}
}

func (e *encoder) array(length int) { e.head(majorArray, uint64(length)) }

func (e *encoder) text(s string) {
	e.head(majorText, uint64(len(s)))
	e.buf = append(e.buf, s...)
}

func (e *encoder) bytes(b []byte) {
	e.head(majorBytes, uint64(len(b)))
	e.buf = append(e.buf, b...)
}

func (e *encoder) unsigned(v uint64) { e.head(majorUnsigned, v) }

type decoder struct {
	buf []byte
	pos int
}

func (d *decoder) head() (byte, uint64, error) {
	if d.pos >= len(d.buf) {
		return 0, 0, ErrMalformed
	}
	first := d.buf[d.pos]
	d.pos++
	major := first >> 5
	extra := first & 0x1f
	var value uint64
	switch {
	case extra < 24:
		value = uint64(extra)
	case extra == 24:
		if d.pos+1 > len(d.buf) {
			return 0, 0, ErrMalformed
		}
		value = uint64(d.buf[d.pos])
		d.pos++
	case extra == 25:
		if d.pos+2 > len(d.buf) {
			return 0, 0, ErrMalformed
		}
		value = uint64(d.buf[d.pos])<<8 | uint64(d.buf[d.pos+1])
		d.pos += 2
	case extra == 26:
		if d.pos+4 > len(d.buf) {
			return 0, 0, ErrMalformed
		}
		value = uint64(d.buf[d.pos])<<24 | uint64(d.buf[d.pos+1])<<16 |
			uint64(d.buf[d.pos+2])<<8 | uint64(d.buf[d.pos+3])
		d.pos += 4
	case extra == 27:
		if d.pos+8 > len(d.buf) {
			return 0, 0, ErrMalformed
		}
		for i := 0; i < 8; i++ {
			value = value<<8 | uint64(d.buf[d.pos+i])
		}
		d.pos += 8
	default:
		// Indefinite length and reserved values are not deterministic.
		return 0, 0, ErrMalformed
	}
	return major, value, nil
}

func (d *decoder) expectArray() (uint64, error) {
	major, value, err := d.head()
	if err != nil {
		return 0, err
	}
	if major != majorArray {
		return 0, ErrMalformed
	}
	return value, nil
}

func (d *decoder) readBytes() ([]byte, error) {
	major, length, err := d.head()
	if err != nil {
		return nil, err
	}
	if major != majorBytes {
		return nil, ErrMalformed
	}
	if length > uint64(len(d.buf)-d.pos) {
		return nil, ErrMalformed
	}
	out := make([]byte, int(length))
	copy(out, d.buf[d.pos:d.pos+int(length)])
	d.pos += int(length)
	return out, nil
}

func (d *decoder) readText() (string, error) {
	major, length, err := d.head()
	if err != nil {
		return "", err
	}
	if major != majorText {
		return "", ErrMalformed
	}
	if length > uint64(len(d.buf)-d.pos) {
		return "", ErrMalformed
	}
	text := string(d.buf[d.pos : d.pos+int(length)])
	d.pos += int(length)
	if !utf8.ValidString(text) {
		return "", ErrMalformed
	}
	return text, nil
}

func (d *decoder) readUnsigned() (uint64, error) {
	major, value, err := d.head()
	if err != nil {
		return 0, err
	}
	if major != majorUnsigned {
		return 0, ErrMalformed
	}
	return value, nil
}

func (d *decoder) atEnd() bool { return d.pos == len(d.buf) }

// minAttachmentBytes is the smallest possible encoding of one attachment
// description: the array head plus eleven one-byte elements.
const minAttachmentBytes = 1 + attachmentElements

// readAttachment reads one description of exactly attachmentElements
// elements, each of the kind the layout fixes. An element of another kind,
// a missing element and a value that does not fit its field are all refused
// as malformed.
func (d *decoder) readAttachment() (Attachment, error) {
	var a Attachment
	length, err := d.expectArray()
	if err != nil {
		return Attachment{}, err
	}
	if length != attachmentElements {
		return Attachment{}, ErrMalformed
	}
	if a.ObjectID, err = d.readText(); err != nil {
		return Attachment{}, err
	}
	if a.Role, err = d.readUint32(); err != nil {
		return Attachment{}, err
	}
	if a.DerivedFromObjectID, err = d.readText(); err != nil {
		return Attachment{}, err
	}
	if a.ContainerVersion, err = d.readUint32(); err != nil {
		return Attachment{}, err
	}
	if a.ChunkSize, err = d.readUint32(); err != nil {
		return Attachment{}, err
	}
	if a.CiphertextLength, err = d.readUnsigned(); err != nil {
		return Attachment{}, err
	}
	if a.Key, err = d.readBytes(); err != nil {
		return Attachment{}, err
	}
	if a.FileName, err = d.readText(); err != nil {
		return Attachment{}, err
	}
	if a.MIMEType, err = d.readText(); err != nil {
		return Attachment{}, err
	}
	if a.PlaintextSHA256, err = d.readBytes(); err != nil {
		return Attachment{}, err
	}
	if a.PlaintextLength, err = d.readUnsigned(); err != nil {
		return Attachment{}, err
	}
	return a, nil
}

// readUint32 reads an unsigned integer that fits a 32-bit field. A larger
// value is refused instead of being cut.
func (d *decoder) readUint32() (uint32, error) {
	value, err := d.readUnsigned()
	if err != nil {
		return 0, err
	}
	if value > math.MaxUint32 {
		return 0, ErrMalformed
	}
	return uint32(value), nil
}

// ValidateAttachment reports whether a description may be stored or delivered.
//
// It is the rule Encode and Decode apply, exported so that a store of
// attachment secrets refuses exactly what this package refuses.
func ValidateAttachment(a Attachment) error { return a.validate() }
