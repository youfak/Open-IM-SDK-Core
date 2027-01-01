// Copyright © 2023 OpenIM SDK. All rights reserved.
// Licensed under the GNU Affero General Public License, version 3.

package deviceenroll

import (
	"context"
	"errors"
	"testing"
)

// failingStorage fails every operation. It stands for an installation whose
// platform secure store is unusable.
type failingStorage struct{ err error }

func (f failingStorage) Name() string                                { return "failing" }
func (f failingStorage) Get(context.Context, string) ([]byte, error) { return nil, f.err }
func (f failingStorage) Put(context.Context, string, []byte) error   { return f.err }
func (f failingStorage) Delete(context.Context, string) error        { return f.err }
func (f failingStorage) Exists(context.Context, string) (bool, error) {
	return false, f.err
}

func TestOpenRefusesAnIncompleteConfiguration(t *testing.T) {
	cases := []struct {
		name string
		cfg  Config
		want error
	}{
		{"no account", Config{TenantID: "tenant-1"}, ErrNoAccount},
		{"no tenant", Config{AccountID: "user-1"}, ErrNoTenant},
		{"no storage directory", Config{AccountID: "user-1", TenantID: "tenant-1"}, ErrNoDataDir},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			session, err := Open(context.Background(), tc.cfg)
			if !errors.Is(err, tc.want) {
				t.Fatalf("err = %v, want %v", err, tc.want)
			}
			if session != nil {
				t.Fatal("a refused configuration must never return a session")
			}
		})
	}
}

func TestOpenNeverReturnsASessionWhenTheSecureStoreFails(t *testing.T) {
	session, err := Open(context.Background(), Config{
		AccountID: "user-1",
		TenantID:  "tenant-1",
		Storage:   failingStorage{err: errors.New("test: the secure store is unusable")},
	})
	if err == nil {
		t.Fatal("an unusable secure store must not produce a session")
	}
	if session != nil {
		t.Fatal("an unusable secure store must never return a session")
	}
}
