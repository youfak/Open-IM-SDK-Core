// Copyright © 2023 OpenIM SDK. All rights reserved.
//
// Licensed under the GNU Affero General Public License, version 3.

//go:build e2ee_cgo && !js

package crypto_test

import (
	"bytes"
	"errors"
	"testing"

	"github.com/openimsdk/openim-sdk-core/v3/pkg/crypto"
)

// The streaming container must be the same container the one-shot entry
// points produce: an object sealed in pieces opens with the one-shot call, and
// an object sealed with the one-shot call opens in pieces.

func streamKey(t *testing.T) []byte {
	t.Helper()
	key, err := crypto.GenerateAttachmentKey()
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	return key
}

func streamPlaintext() []byte {
	// Three full chunks and a tail, so every framing boundary is exercised.
	out := make([]byte, 3*crypto.AttachmentDefaultChunkSize+1234)
	for i := range out {
		out[i] = byte((i*31 + i/7) % 251)
	}
	return out
}

func sealStream(t *testing.T, key, aad, plaintext []byte, chunkSize uint32, pieces []int) []byte {
	t.Helper()
	var container bytes.Buffer
	sealer, err := crypto.NewAttachmentSealer(key, aad, chunkSize, &container)
	if err != nil {
		t.Fatalf("new sealer: %v", err)
	}
	rest := plaintext
	for _, n := range pieces {
		if len(rest) == 0 {
			break
		}
		if n > len(rest) {
			n = len(rest)
		}
		if _, err := sealer.Write(rest[:n]); err != nil {
			t.Fatalf("write %d bytes: %v", n, err)
		}
		rest = rest[n:]
	}
	if len(rest) > 0 {
		if _, err := sealer.Write(rest); err != nil {
			t.Fatalf("write the rest: %v", err)
		}
	}
	if err := sealer.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	return container.Bytes()
}

func openStream(t *testing.T, key, aad, container []byte, pieces []int) ([]byte, error) {
	t.Helper()
	var plaintext bytes.Buffer
	opener, err := crypto.NewAttachmentOpener(key, aad, container[:crypto.AttachmentHeaderLen], &plaintext)
	if err != nil {
		return nil, err
	}
	body := container[crypto.AttachmentHeaderLen:]
	for _, n := range pieces {
		if len(body) == 0 {
			break
		}
		if n > len(body) {
			n = len(body)
		}
		if _, err := opener.Write(body[:n]); err != nil {
			_ = opener.Close()
			return nil, err
		}
		body = body[n:]
	}
	if len(body) > 0 {
		if _, err := opener.Write(body); err != nil {
			_ = opener.Close()
			return nil, err
		}
	}
	if err := opener.Close(); err != nil {
		return nil, err
	}
	return plaintext.Bytes(), nil
}

func TestAttachmentStreamOpensWithTheOneShotCall(t *testing.T) {
	key := streamKey(t)
	aad := []byte("openim.attachment.aad.v1")
	plaintext := streamPlaintext()

	container := sealStream(t, key, aad, plaintext, crypto.AttachmentDefaultChunkSize,
		[]int{1, 7, crypto.AttachmentDefaultChunkSize, 4096})

	want, err := crypto.AttachmentSealedLength(uint64(len(plaintext)), crypto.AttachmentDefaultChunkSize)
	if err != nil {
		t.Fatalf("sealed length: %v", err)
	}
	if uint64(len(container)) != want {
		t.Fatalf("container length = %d, want %d", len(container), want)
	}

	opened, err := crypto.OpenAttachment(key, aad, container)
	if err != nil {
		t.Fatalf("one-shot open of a streamed container: %v", err)
	}
	if !bytes.Equal(opened, plaintext) {
		t.Fatal("a streamed container must open to the original plaintext")
	}
}

func TestAttachmentStreamOpensAOneShotContainer(t *testing.T) {
	key := streamKey(t)
	aad := []byte("openim.attachment.aad.v1")
	plaintext := streamPlaintext()

	container, err := crypto.SealAttachment(key, aad, plaintext, crypto.AttachmentDefaultChunkSize)
	if err != nil {
		t.Fatalf("one-shot seal: %v", err)
	}

	opened, err := openStream(t, key, aad, container, []int{1, 13, crypto.AttachmentDefaultChunkSize, 65536})
	if err != nil {
		t.Fatalf("streamed open of a one-shot container: %v", err)
	}
	if !bytes.Equal(opened, plaintext) {
		t.Fatal("a one-shot container must open in pieces to the original plaintext")
	}
}

func TestAttachmentStreamSealsAnEmptyObject(t *testing.T) {
	key := streamKey(t)
	aad := []byte("openim.attachment.aad.v1")

	container := sealStream(t, key, aad, nil, crypto.AttachmentDefaultChunkSize, nil)
	if len(container) != crypto.AttachmentHeaderLen+crypto.AttachmentTagLen {
		t.Fatalf("an empty object must be a header and one empty final chunk, got %d bytes", len(container))
	}
	opened, err := openStream(t, key, aad, container, nil)
	if err != nil {
		t.Fatalf("open an empty object: %v", err)
	}
	if len(opened) != 0 {
		t.Fatalf("an empty object must open to nothing, got %d bytes", len(opened))
	}
}

func TestAttachmentStreamRefusesATamperedContainer(t *testing.T) {
	key := streamKey(t)
	aad := []byte("openim.attachment.aad.v1")
	plaintext := streamPlaintext()
	container := sealStream(t, key, aad, plaintext, crypto.AttachmentDefaultChunkSize, nil)

	tampered := append([]byte(nil), container...)
	tampered[len(tampered)/2] ^= 0x40

	if _, err := openStream(t, key, aad, tampered, nil); err == nil {
		t.Fatal("a tampered container must not open")
	}
}

func TestAttachmentStreamRefusesATruncatedContainer(t *testing.T) {
	key := streamKey(t)
	aad := []byte("openim.attachment.aad.v1")
	plaintext := streamPlaintext()
	container := sealStream(t, key, aad, plaintext, crypto.AttachmentDefaultChunkSize, nil)

	truncated := container[:len(container)-1]
	if _, err := openStream(t, key, aad, truncated, nil); err == nil {
		t.Fatal("a truncated container must not open")
	}
}

func TestAttachmentStreamRefusesAnotherKeyOrAssociatedData(t *testing.T) {
	key := streamKey(t)
	other := streamKey(t)
	aad := []byte("openim.attachment.aad.v1")
	container := sealStream(t, key, aad, streamPlaintext(), crypto.AttachmentDefaultChunkSize, nil)

	if _, err := openStream(t, other, aad, container, nil); err == nil {
		t.Fatal("a container of another key must not open")
	}
	if _, err := openStream(t, key, []byte("another binding"), container, nil); err == nil {
		t.Fatal("a container of another associated data must not open")
	}
}

func TestAttachmentStreamRefusesUseAfterClose(t *testing.T) {
	key := streamKey(t)
	aad := []byte("openim.attachment.aad.v1")

	var container bytes.Buffer
	sealer, err := crypto.NewAttachmentSealer(key, aad, crypto.AttachmentDefaultChunkSize, &container)
	if err != nil {
		t.Fatalf("new sealer: %v", err)
	}
	if err := sealer.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	if _, err := sealer.Write([]byte("late")); !errors.Is(err, crypto.ErrAttachmentStreamClosed) {
		t.Fatalf("write after close = %v, want ErrAttachmentStreamClosed", err)
	}
	if err := sealer.Close(); !errors.Is(err, crypto.ErrAttachmentStreamClosed) {
		t.Fatalf("second close = %v, want ErrAttachmentStreamClosed", err)
	}

	var plaintext bytes.Buffer
	opener, err := crypto.NewAttachmentOpener(key, aad, container.Bytes()[:crypto.AttachmentHeaderLen], &plaintext)
	if err != nil {
		t.Fatalf("new opener: %v", err)
	}
	if _, err := opener.Write(container.Bytes()[crypto.AttachmentHeaderLen:]); err != nil {
		t.Fatalf("write the body: %v", err)
	}
	if err := opener.Close(); err != nil {
		t.Fatalf("close opener: %v", err)
	}
	if _, err := opener.Write([]byte("late")); !errors.Is(err, crypto.ErrAttachmentStreamClosed) {
		t.Fatalf("write after close = %v, want ErrAttachmentStreamClosed", err)
	}
	if err := opener.Close(); !errors.Is(err, crypto.ErrAttachmentStreamClosed) {
		t.Fatalf("second close of an opener = %v, want ErrAttachmentStreamClosed", err)
	}
}

// An opener that never received the body of its container must not produce
// an object: a truncated container is refused, never delivered as a shorter
// one.
func TestAttachmentStreamRefusesAnOpenerThatNeverReceivedItsBody(t *testing.T) {
	key := streamKey(t)
	aad := []byte("openim.attachment.aad.v1")
	container := sealStream(t, key, aad, streamPlaintext(), crypto.AttachmentDefaultChunkSize, nil)

	var plaintext bytes.Buffer
	opener, err := crypto.NewAttachmentOpener(key, aad, container[:crypto.AttachmentHeaderLen], &plaintext)
	if err != nil {
		t.Fatalf("new opener: %v", err)
	}
	if err := opener.Close(); err == nil {
		t.Fatal("an opener that received no body must not open")
	}
}

func TestAttachmentStreamRefusesUnusableArguments(t *testing.T) {
	key := streamKey(t)
	aad := []byte("openim.attachment.aad.v1")
	var sink bytes.Buffer

	if _, err := crypto.NewAttachmentSealer(key[:16], aad, crypto.AttachmentDefaultChunkSize, &sink); err == nil {
		t.Fatal("a short key must be refused")
	}
	if _, err := crypto.NewAttachmentSealer(key, aad, 0, &sink); err == nil {
		t.Fatal("a zero chunk size must be refused")
	}
	if _, err := crypto.NewAttachmentSealer(key, aad, crypto.AttachmentMaxChunkSize+1, &sink); err == nil {
		t.Fatal("a chunk size above the maximum must be refused")
	}
	if _, err := crypto.NewAttachmentSealer(key, aad, crypto.AttachmentDefaultChunkSize, nil); err == nil {
		t.Fatal("a missing destination must be refused")
	}
	if _, err := crypto.NewAttachmentOpener(key, aad, []byte("short"), &sink); err == nil {
		t.Fatal("a header shorter than the container header must be refused")
	}
}
