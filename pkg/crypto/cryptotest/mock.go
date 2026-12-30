// Package cryptotest provides mock providers for tests.
//
// It is a separate package on purpose: production code must not be able to
// import a mock by accident and ship it.
package cryptotest

import (
	"context"
	"sync"

	"github.com/openimsdk/openim-sdk-core/v3/pkg/crypto"
)

// Mock is a scriptable provider.
//
// It records the requests it received so a test can assert that routing went to
// the expected protocol.
type Mock struct {
	kind crypto.Kind

	mu       sync.Mutex
	readyErr error
	sealFn   func(context.Context, *crypto.SealRequest) (*crypto.SealResult, error)
	openFn   func(context.Context, *crypto.OpenRequest) (*crypto.OpenResult, error)
	seals    []*crypto.SealRequest
	opens    []*crypto.OpenRequest
	closed   bool
}

// New returns a mock for one protocol.
func New(kind crypto.Kind) *Mock {
	return &Mock{kind: kind}
}

// SetReady makes Ready return err.
func (m *Mock) SetReady(err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.readyErr = err
}

// SetSeal installs the seal behaviour.
func (m *Mock) SetSeal(fn func(context.Context, *crypto.SealRequest) (*crypto.SealResult, error)) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.sealFn = fn
}

// SetOpen installs the open behaviour.
func (m *Mock) SetOpen(fn func(context.Context, *crypto.OpenRequest) (*crypto.OpenResult, error)) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.openFn = fn
}

// Kind implements crypto.Provider.
func (m *Mock) Kind() crypto.Kind { return m.kind }

// Ready implements crypto.Provider.
func (m *Mock) Ready() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.readyErr
}

// Seal implements crypto.Provider.
func (m *Mock) Seal(ctx context.Context, req *crypto.SealRequest) (*crypto.SealResult, error) {
	m.mu.Lock()
	m.seals = append(m.seals, req)
	fn := m.sealFn
	m.mu.Unlock()
	if fn == nil {
		return nil, crypto.ErrUnimplemented
	}
	return fn(ctx, req)
}

// Open implements crypto.Provider.
func (m *Mock) Open(ctx context.Context, req *crypto.OpenRequest) (*crypto.OpenResult, error) {
	m.mu.Lock()
	m.opens = append(m.opens, req)
	fn := m.openFn
	m.mu.Unlock()
	if fn == nil {
		return nil, crypto.ErrUnimplemented
	}
	return fn(ctx, req)
}

// Close implements crypto.Provider.
func (m *Mock) Close() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.closed = true
	return nil
}

// SealCount returns how many seal requests reached this provider.
func (m *Mock) SealCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.seals)
}

// OpenCount returns how many open requests reached this provider.
func (m *Mock) OpenCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.opens)
}

// Closed reports whether Close was called.
func (m *Mock) Closed() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.closed
}
