package identity_test

import (
	"context"
	"fmt"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/openimsdk/openim-sdk-core/v3/pkg/identity"
)

// The benchmarks of this file measure what the sealed layer costs on top of
// the platform store: one write becomes two reads and two writes, each sealed
// with AES-256-GCM.
//
// The sizes cover what a Signal state blob is expected to weigh: a few
// kilobytes for a device with one session, and a few hundred kilobytes for a
// device with many.

func benchValue(size int) []byte {
	value := make([]byte, size)
	for i := range value {
		value[i] = byte(i % 251)
	}
	return value
}

func benchSizes() []int { return []int{4 << 10, 32 << 10, 128 << 10, 512 << 10} }

func BenchmarkSealedPutGetMemory(b *testing.B) {
	ctx := context.Background()
	for _, size := range benchSizes() {
		b.Run(fmt.Sprintf("%dKiB", size>>10), func(b *testing.B) {
			sealed, err := identity.NewSealedStorage(ctx, newMemStore(), identity.NewStdAEAD())
			if err != nil {
				b.Fatalf("NewSealedStorage: %v", err)
			}
			value := benchValue(size)
			b.SetBytes(int64(size))
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				if err := sealed.Put(ctx, "state", value); err != nil {
					b.Fatalf("Put: %v", err)
				}
				if _, err := sealed.Get(ctx, "state"); err != nil {
					b.Fatalf("Get: %v", err)
				}
			}
		})
	}
}

func BenchmarkRawPutGetMemory(b *testing.B) {
	ctx := context.Background()
	for _, size := range benchSizes() {
		b.Run(fmt.Sprintf("%dKiB", size>>10), func(b *testing.B) {
			store := newMemStore()
			value := benchValue(size)
			b.SetBytes(int64(size))
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				if err := store.Put(ctx, "state", value); err != nil {
					b.Fatalf("Put: %v", err)
				}
				if _, err := store.Get(ctx, "state"); err != nil {
					b.Fatalf("Get: %v", err)
				}
			}
		})
	}
}

func BenchmarkSealedPutGetDPAPI(b *testing.B) {
	if runtime.GOOS != "windows" {
		b.Skip("the DPAPI store exists on Windows only")
	}
	ctx := context.Background()
	for _, size := range benchSizes() {
		b.Run(fmt.Sprintf("%dKiB", size>>10), func(b *testing.B) {
			platform, err := identity.NewDPAPIStore(filepath.Join(b.TempDir(), "device-identity"))
			if err != nil {
				b.Fatalf("NewDPAPIStore: %v", err)
			}
			sealed, err := identity.NewSealedStorage(ctx, platform, identity.NewStdAEAD())
			if err != nil {
				b.Fatalf("NewSealedStorage: %v", err)
			}
			value := benchValue(size)
			b.SetBytes(int64(size))
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				if err := sealed.Put(ctx, "state", value); err != nil {
					b.Fatalf("Put: %v", err)
				}
				if _, err := sealed.Get(ctx, "state"); err != nil {
					b.Fatalf("Get: %v", err)
				}
			}
		})
	}
}

func BenchmarkRawPutGetDPAPI(b *testing.B) {
	if runtime.GOOS != "windows" {
		b.Skip("the DPAPI store exists on Windows only")
	}
	ctx := context.Background()
	for _, size := range benchSizes() {
		b.Run(fmt.Sprintf("%dKiB", size>>10), func(b *testing.B) {
			platform, err := identity.NewDPAPIStore(filepath.Join(b.TempDir(), "device-identity"))
			if err != nil {
				b.Fatalf("NewDPAPIStore: %v", err)
			}
			value := benchValue(size)
			b.SetBytes(int64(size))
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				if err := platform.Put(ctx, "state", value); err != nil {
					b.Fatalf("Put: %v", err)
				}
				if _, err := platform.Get(ctx, "state"); err != nil {
					b.Fatalf("Get: %v", err)
				}
			}
		})
	}
}

// TestSealedStorageOverheadInBytes reports what the sealed layer adds to one
// stored value, so the storage cost of sealing is a measured number.
func TestSealedStorageOverheadInBytes(t *testing.T) {
	ctx := context.Background()
	inner := newMemStore()
	sealed, err := identity.NewSealedStorage(ctx, inner, identity.NewStdAEAD())
	if err != nil {
		t.Fatalf("NewSealedStorage: %v", err)
	}
	value := benchValue(4 << 10)
	if err := sealed.Put(ctx, "state", value); err != nil {
		t.Fatalf("Put: %v", err)
	}
	stored := 0
	for _, key := range inner.keys() {
		stored += len(inner.raw(key))
	}
	t.Logf("value=%d bytes, stored=%d bytes over %d entries, overhead=%d bytes",
		len(value), stored, len(inner.keys()), stored-len(value))
	if stored <= len(value) {
		t.Fatalf("the sealed layer stored %d bytes for a %d byte value", stored, len(value))
	}
}
