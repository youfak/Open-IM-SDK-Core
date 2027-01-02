// Copyright © 2023 OpenIM SDK. All rights reserved.
//
// Licensed under the GNU Affero General Public License, version 3.

package open_im_sdk

import (
	"bytes"
	"errors"
	"testing"

	"github.com/openimsdk/openim-sdk-core/v3/pkg/e2eeattachment"
	"github.com/openimsdk/openim-sdk-core/v3/pkg/sdkerrs"
)

// The attachment entry points of this SDK refuse a call they cannot honour
// instead of returning a success that would imply an attachment was sent or
// delivered.

func TestSendE2EEAttachmentRefusesAnUnusableCall(t *testing.T) {
	previous := IMUserContext
	IMUserContext = nil
	defer func() { IMUserContext = previous }()

	source := E2EEAttachmentSource{Plaintext: bytes.NewReader([]byte("x")), PlaintextLength: 1}

	if _, err := SendE2EEAttachment(nil, "op", "user-b", "", "text", []E2EEAttachmentSource{source}); !errors.Is(err, sdkerrs.ErrSDKNotInit) {
		t.Fatalf("err = %v, want ErrSDKNotInit", err)
	}
}

func TestSendE2EEAttachmentRefusesAnIncompleteRequest(t *testing.T) {
	source := E2EEAttachmentSource{Plaintext: bytes.NewReader([]byte("x")), PlaintextLength: 1}

	previous := IMUserContext
	IMUserContext = &UserContext{}
	defer func() { IMUserContext = previous }()

	if _, err := SendE2EEAttachment(nil, "", "user-b", "", "text", []E2EEAttachmentSource{source}); !errors.Is(err, sdkerrs.ErrArgs) {
		t.Fatalf("an empty operation id was accepted: %v", err)
	}
	if _, err := SendE2EEAttachment(nil, "op", "user-b", "", "text", nil); !errors.Is(err, sdkerrs.ErrArgs) {
		t.Fatalf("a message without an attachment was accepted: %v", err)
	}
	if _, err := SendE2EEAttachment(nil, "op", "", "", "text", []E2EEAttachmentSource{source}); !errors.Is(err, sdkerrs.ErrArgs) {
		t.Fatalf("a message without a peer and without a group was accepted: %v", err)
	}
}

func TestReadE2EEAttachmentsRefuseAnUnusableCall(t *testing.T) {
	previous := IMUserContext
	IMUserContext = nil
	defer func() { IMUserContext = previous }()

	if _, err := ListE2EEAttachments("op", "si_user-a_user-b", "client-msg-1"); !errors.Is(err, sdkerrs.ErrSDKNotInit) {
		t.Fatalf("err = %v, want ErrSDKNotInit", err)
	}
	if _, err := DownloadE2EEAttachment("op", "si_user-a_user-b", "client-msg-1", "object", &bytes.Buffer{}); !errors.Is(err, sdkerrs.ErrSDKNotInit) {
		t.Fatalf("err = %v, want ErrSDKNotInit", err)
	}
}

func TestDownloadE2EEAttachmentRefusesWithoutADestination(t *testing.T) {
	previous := IMUserContext
	IMUserContext = &UserContext{}
	defer func() { IMUserContext = previous }()

	if _, err := DownloadE2EEAttachment("op", "si_user-a_user-b", "client-msg-1", "object", nil); !errors.Is(err, sdkerrs.ErrArgs) {
		t.Fatalf("err = %v, want ErrArgs", err)
	}
}

// The upload and the download path stay off until a caller switches them on,
// because the associated data specification is a draft pending maintainer
// review. This SDK is the only caller that switches them on.
func TestTheAttachmentPathsStayOffUntilTheyAreSwitchedOn(t *testing.T) {
	if _, err := e2eeattachment.NewUploader(e2eeattachment.Options{}); !errors.Is(err, e2eeattachment.ErrUploadNotEnabled) {
		t.Fatalf("err = %v, want ErrUploadNotEnabled", err)
	}
	if _, err := e2eeattachment.NewDownloader(e2eeattachment.DownloadOptions{}); !errors.Is(err, e2eeattachment.ErrDownloadNotEnabled) {
		t.Fatalf("err = %v, want ErrDownloadNotEnabled", err)
	}
}

func TestAttachmentScratchDirRefusesWithoutAnInstallation(t *testing.T) {
	var missing *UserContext
	if _, err := missing.attachmentScratchDir(); !errors.Is(err, sdkerrs.ErrSDKNotInit) {
		t.Fatalf("err = %v, want ErrSDKNotInit", err)
	}
	if _, err := (&UserContext{}).attachmentScratchDir(); !errors.Is(err, sdkerrs.ErrSDKNotInit) {
		t.Fatalf("err = %v, want ErrSDKNotInit", err)
	}
}
