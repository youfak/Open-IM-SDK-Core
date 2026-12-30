package crypto

import (
	"context"
	"fmt"
)

// Router dispatches a request to the provider that owns the conversation's
// protocol.
//
// It never falls back to the other protocol and never yields plaintext for a
// failed operation.
type Router struct {
	signal Provider
	mls    Provider
}

// NewRouter builds a router from the two protocol providers.
//
// Either provider may be nil, in which case every request for that protocol
// fails with ErrNotReady. A nil provider is never silently replaced by the
// other one.
func NewRouter(signal, mls Provider) *Router {
	return &Router{signal: signal, mls: mls}
}

// For returns the provider that owns a protocol.
//
// It returns ErrUnknownKind for an unspecified kind and ErrNotReady when the
// provider for that protocol is absent. It never substitutes the other
// protocol.
func (r *Router) For(kind Kind) (Provider, error) {
	var p Provider
	switch kind {
	case KindSignal:
		p = r.signal
	case KindMLS:
		p = r.mls
	default:
		return nil, fmt.Errorf("route: %w", ErrUnknownKind)
	}
	if p == nil {
		return nil, fmt.Errorf("route %s: %w", kind, ErrNotReady)
	}
	if p.Kind() != kind {
		return nil, fmt.Errorf("route %s: %w: provider implements %s", kind, ErrProtocolMismatch, p.Kind())
	}
	if err := p.Ready(); err != nil {
		return nil, fmt.Errorf("route %s: %w", kind, err)
	}
	return p, nil
}

// Seal routes an encryption request.
//
// The protocol is taken from the request and is never inferred from the
// payload.
func (r *Router) Seal(ctx context.Context, req *SealRequest) (*SealResult, error) {
	if err := validateSeal(req); err != nil {
		return nil, err
	}
	p, err := r.For(req.Kind)
	if err != nil {
		return nil, err
	}
	res, err := p.Seal(ctx, req)
	if err != nil {
		return nil, fmt.Errorf("seal %s: %w", req.Kind, err)
	}
	if res == nil {
		return nil, fmt.Errorf("seal %s: %w: provider returned no result", req.Kind, ErrNotReady)
	}
	return res, nil
}

// Open routes a decryption request.
//
// A failure returns an error and never a partial plaintext.
func (r *Router) Open(ctx context.Context, req *OpenRequest) (*OpenResult, error) {
	if err := validateOpen(req); err != nil {
		return nil, err
	}
	p, err := r.For(req.Kind)
	if err != nil {
		return nil, err
	}
	res, err := p.Open(ctx, req)
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", req.Kind, err)
	}
	if res == nil {
		return nil, fmt.Errorf("open %s: %w: provider returned no result", req.Kind, ErrNotReady)
	}
	return res, nil
}

// Close releases both providers.
func (r *Router) Close() error {
	var firstErr error
	for _, p := range []Provider{r.signal, r.mls} {
		if p == nil {
			continue
		}
		if err := p.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}
