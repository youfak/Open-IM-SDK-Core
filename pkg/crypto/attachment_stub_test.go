// Copyright © 2023 OpenIM SDK. All rights reserved.
//
// Licensed under the GNU Affero General Public License, version 3.

//go:build (!e2ee_cgo && !js) || (js && !wasm)

package crypto_test

import (
	"errors"
	"testing"

	"github.com/openimsdk/openim-sdk-core/v3/pkg/crypto"
)

// TestAttachmentWithoutABackendNeverLooksLikeSuccess is the anti-downgrade
// invariant for a build without a crypto core: an attachment that cannot be
// encrypted must not be uploadable, and no operation may report success.
func TestAttachmentWithoutABackendNeverLooksLikeSuccess(t *testing.T) {
	if out, err := crypto.GenerateAttachmentKey(); !errors.Is(err, crypto.ErrUnimplemented) || out != nil {
		t.Fatalf("key generate: out = %x, err = %v, want nil and ErrUnimplemented", out, err)
	}
	key := make([]byte, crypto.AttachmentKeyLen)
	if out, err := crypto.SealAttachment(key, []byte("aad"), []byte("plaintext"), crypto.AttachmentDefaultChunkSize); !errors.Is(err, crypto.ErrUnimplemented) || out != nil {
		t.Fatalf("seal: out = %x, err = %v, want nil and ErrUnimplemented", out, err)
	}
	if out, err := crypto.OpenAttachment(key, []byte("aad"), make([]byte, 64)); !errors.Is(err, crypto.ErrUnimplemented) || out != nil {
		t.Fatalf("open: out = %x, err = %v, want nil and ErrUnimplemented", out, err)
	}
}
