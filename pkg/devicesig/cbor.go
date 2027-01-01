// Copyright © 2023 OpenIM SDK. All rights reserved.
//
// Licensed under the GNU Affero General Public License, version 3.

package devicesig

// A deliberately small CBOR encoder for signing inputs.
//
// It implements only the controlled subset of RFC 8949 deterministic encoding
// that docs/protocol/device-signature-inputs.md allows: definite-length arrays,
// text strings, byte strings, unsigned integers and booleans. Maps, floats,
// tags, null, negative integers and indefinite-length items cannot be produced at
// all, because the encoder has no method for them. That is the point: the signed
// bytes must not depend on how a value happens to be represented.
//
// This is an encoding helper, not cryptography. The signature itself is
// produced by the crypto core.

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

func (e *encoder) array(length int) {
	e.head(majorArray, uint64(length))
}

func (e *encoder) text(s string) {
	e.head(majorText, uint64(len(s)))
	e.buf = append(e.buf, s...)
}

func (e *encoder) bytes(b []byte) {
	e.head(majorBytes, uint64(len(b)))
	e.buf = append(e.buf, b...)
}

func (e *encoder) unsigned(v uint64) {
	e.head(majorUnsigned, v)
}

func (e *encoder) boolean(v bool) {
	if v {
		e.buf = append(e.buf, 0xf5)
		return
	}
	e.buf = append(e.buf, 0xf4)
}
