// Copyright © 2023 OpenIM SDK. All rights reserved.
//
// Licensed under the GNU Affero General Public License, version 3.

package attachmentaad

import (
	"bytes"
	"testing"
)

// TestEncodeNeverNormalizesOrFoldsText pins that the encoder is a byte
// transcoder and nothing else: it must not apply Unicode normalization, case
// folding or trimming. Two spellings of the same grapheme must produce
// different authenticated bytes, otherwise a substituted identifier could be
// accepted as the original one.
func TestEncodeNeverNormalizesOrFoldsText(t *testing.T) {
	base := baseAAD()

	composed := base
	composed.SenderUserID = "u_\u00e9"
	decomposed := base
	decomposed.SenderUserID = "u_e\u0301"

	composedBytes, err := composed.Encode()
	if err != nil {
		t.Fatalf("encode composed: %v", err)
	}
	decomposedBytes, err := decomposed.Encode()
	if err != nil {
		t.Fatalf("encode decomposed: %v", err)
	}
	if bytes.Equal(composedBytes, decomposedBytes) {
		t.Fatalf("the encoder normalized text: composed and decomposed forms produced the same bytes")
	}

	lower := base
	lower.SenderUserID = "u_alice"
	upper := base
	upper.SenderUserID = "U_ALICE"
	padded := base
	padded.SenderUserID = " u_alice"

	lowerBytes, err := lower.Encode()
	if err != nil {
		t.Fatalf("encode lower: %v", err)
	}
	upperBytes, err := upper.Encode()
	if err != nil {
		t.Fatalf("encode upper: %v", err)
	}
	paddedBytes, err := padded.Encode()
	if err != nil {
		t.Fatalf("encode padded: %v", err)
	}
	if bytes.Equal(lowerBytes, upperBytes) {
		t.Fatalf("the encoder folded case")
	}
	if bytes.Equal(lowerBytes, paddedBytes) {
		t.Fatalf("the encoder trimmed the identifier")
	}
}
