// Copyright © 2023 OpenIM SDK. All rights reserved.
//
// Licensed under the GNU Affero General Public License, version 3.

package e2eeattachment

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// FileScratch keeps the sealed containers of the uploads in flight as files
// in one directory.
//
// It holds ciphertext only, and every file is created the way the operating
// system creates a private file. A container that is no longer needed must be
// discarded: it is a copy of what the server already holds.
type FileScratch struct {
	dir string
}

// NewFileScratch returns a scratch storage over dir.
func NewFileScratch(dir string) (*FileScratch, error) {
	if dir == "" {
		return nil, fmt.Errorf("%w: a scratch directory is required", ErrInvalidRequest)
	}
	return &FileScratch{dir: dir}, nil
}

// path returns the file of a handle, and refuses a handle that is not the
// name of one of its own files.
func (s *FileScratch) path(handle string) (string, error) {
	if handle == "" || handle == "." || handle == ".." ||
		handle != filepath.Base(handle) || strings.ContainsAny(handle, `/\`) {
		return "", ErrContainerLost
	}
	return filepath.Join(s.dir, handle), nil
}

// Create returns the handle of a new empty container.
func (s *FileScratch) Create(context.Context) (string, Container, error) {
	file, err := os.CreateTemp(s.dir, "e2ee-attachment-*.container")
	if err != nil {
		return "", nil, err
	}
	return filepath.Base(file.Name()), &fileContainer{file: file}, nil
}

// Open returns the container a handle names.
func (s *FileScratch) Open(_ context.Context, handle string) (Container, error) {
	path, err := s.path(handle)
	if err != nil {
		return nil, err
	}
	file, err := os.OpenFile(path, os.O_RDWR, 0o600)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, ErrContainerLost
		}
		return nil, err
	}
	return &fileContainer{file: file}, nil
}

// Discard removes a container. A handle that names nothing succeeds, so a
// cleanup can be retried.
func (s *FileScratch) Discard(_ context.Context, handle string) error {
	path, err := s.path(handle)
	if err != nil {
		return nil
	}
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

// fileContainer is one sealed container on disk.
type fileContainer struct {
	file *os.File
}

func (c *fileContainer) Write(p []byte) (int, error) { return c.file.Write(p) }

func (c *fileContainer) ReadAt(p []byte, off int64) (int, error) { return c.file.ReadAt(p, off) }

func (c *fileContainer) Size() (int64, error) {
	info, err := c.file.Stat()
	if err != nil {
		return 0, err
	}
	return info.Size(), nil
}

func (c *fileContainer) Close() error { return c.file.Close() }
