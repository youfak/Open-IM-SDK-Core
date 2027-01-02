// Copyright © 2023 OpenIM SDK. All rights reserved.
//
// Licensed under the GNU Affero General Public License, version 3.

//go:build e2ee_cgo && !js

package crypto

/*
#cgo CFLAGS: -I${SRCDIR}

// The library is deliberately NOT named here, for the same reason as in
// provider_cgo.go: on Windows "-le2ee_crypto_core" resolves to the import
// library and the binary then needs e2ee_crypto_core.dll at runtime. The
// caller passes the static archive through CGO_LDFLAGS.
#include <stdlib.h>
#include "capi.h"
*/
import "C"

import (
	"io"
	"unsafe"
)

// attachmentStreamDrainSize is the size of the buffer a stream is drained
// with. It bounds how much ciphertext or plaintext crosses the boundary at
// once; it is not the container chunk size.
const attachmentStreamDrainSize = 64 * 1024

func attachmentSealerOpen(key, aad []byte, chunkSize uint32) (uint64, error) {
	if err := checkNativeABI(); err != nil {
		return 0, err
	}
	var empty [1]byte
	var handle C.uint64_t
	code := int32(C.e2ee_core_attachment_sealer_new(
		attachmentPtr(key, &empty[0]), C.size_t(len(key)),
		attachmentPtr(aad, &empty[0]), C.size_t(len(aad)),
		C.size_t(chunkSize), &handle,
	))
	if err := ffiError("native attachment sealer new", code); err != nil {
		return 0, err
	}
	return uint64(handle), nil
}

func attachmentSealerUpdate(handle uint64, data []byte, dst io.Writer) error {
	var empty [1]byte
	code := int32(C.e2ee_core_attachment_sealer_update(
		C.uint64_t(handle), attachmentPtr(data, &empty[0]), C.size_t(len(data)),
	))
	if err := ffiError("native attachment sealer update", code); err != nil {
		return err
	}
	return attachmentStreamDrain(C.uint64_t(handle), dst)
}

func attachmentSealerFinish(handle uint64, dst io.Writer) error {
	h := C.uint64_t(handle)
	code := int32(C.e2ee_core_attachment_sealer_finish(h))
	if err := ffiError("native attachment sealer finish", code); err != nil {
		// A container that was not finished is never emitted: what the
		// destination already holds is discarded by the caller.
		C.e2ee_core_attachment_stream_release(h)
		return err
	}
	if err := attachmentStreamDrain(h, dst); err != nil {
		C.e2ee_core_attachment_stream_release(h)
		return err
	}
	C.e2ee_core_attachment_stream_release(h)
	return nil
}

func attachmentOpenerOpen(key, aad, header []byte) (uint64, error) {
	if err := checkNativeABI(); err != nil {
		return 0, err
	}
	var empty [1]byte
	var handle C.uint64_t
	code := int32(C.e2ee_core_attachment_opener_new(
		attachmentPtr(key, &empty[0]), C.size_t(len(key)),
		attachmentPtr(aad, &empty[0]), C.size_t(len(aad)),
		attachmentPtr(header, &empty[0]), C.size_t(len(header)),
		&handle,
	))
	if err := ffiError("native attachment opener new", code); err != nil {
		return 0, err
	}
	return uint64(handle), nil
}

func attachmentOpenerUpdate(handle uint64, data []byte, dst io.Writer) error {
	var empty [1]byte
	code := int32(C.e2ee_core_attachment_opener_update(
		C.uint64_t(handle), attachmentPtr(data, &empty[0]), C.size_t(len(data)),
	))
	if err := ffiError("native attachment opener update", code); err != nil {
		return err
	}
	return attachmentStreamDrain(C.uint64_t(handle), dst)
}

func attachmentOpenerFinish(handle uint64, dst io.Writer) error {
	h := C.uint64_t(handle)
	code := int32(C.e2ee_core_attachment_opener_finish(h))
	if err := ffiError("native attachment opener finish", code); err != nil {
		C.e2ee_core_attachment_stream_release(h)
		return err
	}
	if err := attachmentStreamDrain(h, dst); err != nil {
		C.e2ee_core_attachment_stream_release(h)
		return err
	}
	C.e2ee_core_attachment_stream_release(h)
	return nil
}

func attachmentStreamRelease(handle uint64) {
	C.e2ee_core_attachment_stream_release(C.uint64_t(handle))
}

// attachmentStreamDrain copies everything the native stream produced into
// dst. The buffer is wiped after every piece, so a plaintext piece does not
// outlive the call that handed it over.
func attachmentStreamDrain(handle C.uint64_t, dst io.Writer) error {
	buf := make([]byte, attachmentStreamDrainSize)
	for {
		var outLen C.size_t
		code := int32(C.e2ee_core_attachment_stream_take(
			handle, (*C.uint8_t)(unsafe.Pointer(&buf[0])), C.size_t(len(buf)), &outLen,
		))
		if err := ffiError("native attachment stream take", code); err != nil {
			Wipe(buf)
			return err
		}
		if outLen == 0 {
			return nil
		}
		n := int(outLen)
		if n > len(buf) {
			n = len(buf)
		}
		_, err := dst.Write(buf[:n])
		Wipe(buf[:n])
		if err != nil {
			return errf("attachment stream: %w", err)
		}
	}
}
