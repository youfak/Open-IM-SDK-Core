// Copyright © 2023 OpenIM SDK. All rights reserved.
//
// Licensed under the GNU Affero General Public License, version 3.

//go:build (!e2ee_cgo && !js) || (js && !wasm)

package crypto

import "io"

// This build has no streaming attachment backend: the native binding needs the e2ee_cgo tag and the static library.
//
// This is deliberately not a fallback. A build that cannot encrypt an
// attachment in pieces must not be able to upload one, and must never look as
// if it could.

func attachmentSealerOpen(key, aad []byte, chunkSize uint32) (uint64, error) {
	return 0, errf("attachment sealer new: %w: no backend in this build", ErrUnimplemented)
}

func attachmentSealerUpdate(handle uint64, data []byte, dst io.Writer) error {
	return errf("attachment sealer update: %w: no backend in this build", ErrUnimplemented)
}

func attachmentSealerFinish(handle uint64, dst io.Writer) error {
	return errf("attachment sealer finish: %w: no backend in this build", ErrUnimplemented)
}

func attachmentOpenerOpen(key, aad, header []byte) (uint64, error) {
	return 0, errf("attachment opener new: %w: no backend in this build", ErrUnimplemented)
}

func attachmentOpenerUpdate(handle uint64, data []byte, dst io.Writer) error {
	return errf("attachment opener update: %w: no backend in this build", ErrUnimplemented)
}

func attachmentOpenerFinish(handle uint64, dst io.Writer) error {
	return errf("attachment opener finish: %w: no backend in this build", ErrUnimplemented)
}

func attachmentStreamRelease(handle uint64) {}
