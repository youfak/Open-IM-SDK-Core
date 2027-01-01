// Copyright © 2023 OpenIM SDK. All rights reserved.
//
// Licensed under the GNU Affero General Public License, version 3.

package attachmentaad

// A deliberately small CBOR encoder for attachment associated data.
//
// It implements only the controlled subset of RFC 8949 deterministic encoding
// that docs/protocol/attachment-aad-v1.md allows: definite-length arrays, text
// strings and unsigned integers. Maps, floats, tags, null, booleans, byte
// strings, negative integers and indefinite-length items cannot be produced at
// all, because the encoder has no method for them. That is the point: the
// authenticated bytes must not depend on how a value happens to be
// represented.
//
// This is an encoding helper, not cryptography. The container itself is
// produced by the crypto core.

const (
	majorUnsigned = byte(0)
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

func (e *encoder) array(length int) {
	e.head(majorArray, uint64(length))
}

// text appends a definite-length text string. The caller has already checked
// that s is valid UTF-8; the length is the byte length, as the specification
// requires.
func (e *encoder) text(s string) {
	e.head(majorText, uint64(len(s)))
	e.buf = append(e.buf, s...)
}

func (e *encoder) unsigned(v uint64) {
	e.head(majorUnsigned, v)
}
