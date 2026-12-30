package crypto_test

import (
	"context"
	"errors"
	"testing"

	"github.com/openimsdk/openim-sdk-core/v3/pkg/crypto"
	"github.com/openimsdk/openim-sdk-core/v3/pkg/crypto/cryptotest"
)

func signalSeal() *crypto.SealRequest {
	return &crypto.SealRequest{
		Kind:               crypto.KindSignal,
		ConversationID:     "si_1_2",
		SenderDeviceID:     "device-1",
		RecipientDeviceIDs: []string{"device-2", "device-3"},
		Plaintext:          []byte("hello"),
		AAD:                []byte{1, 2, 3},
	}
}

func mlsSeal() *crypto.SealRequest {
	return &crypto.SealRequest{
		Kind:           crypto.KindMLS,
		ConversationID: "sg_1",
		SenderDeviceID: "device-1",
		Plaintext:      []byte("hello"),
		AAD:            []byte{1, 2, 3},
	}
}

func TestRouterDispatchesToTheOwningProtocol(t *testing.T) {
	signal := cryptotest.New(crypto.KindSignal)
	mls := cryptotest.New(crypto.KindMLS)
	signal.SetSeal(func(context.Context, *crypto.SealRequest) (*crypto.SealResult, error) {
		return &crypto.SealResult{Ciphertext: []byte("signal-ct")}, nil
	})
	mls.SetSeal(func(context.Context, *crypto.SealRequest) (*crypto.SealResult, error) {
		return &crypto.SealResult{Ciphertext: []byte("mls-ct"), Epoch: 7}, nil
	})
	r := crypto.NewRouter(signal, mls)

	got, err := r.Seal(context.Background(), signalSeal())
	if err != nil {
		t.Fatal(err)
	}
	if string(got.Ciphertext) != "signal-ct" {
		t.Fatalf("ciphertext = %q, want signal-ct", got.Ciphertext)
	}
	if signal.SealCount() != 1 || mls.SealCount() != 0 {
		t.Fatalf("a single chat must only reach the Signal provider: signal=%d mls=%d", signal.SealCount(), mls.SealCount())
	}

	got, err = r.Seal(context.Background(), mlsSeal())
	if err != nil {
		t.Fatal(err)
	}
	if string(got.Ciphertext) != "mls-ct" || got.Epoch != 7 {
		t.Fatalf("unexpected MLS result: %+v", got)
	}
	if mls.SealCount() != 1 {
		t.Fatalf("a group chat must reach the MLS provider: mls=%d", mls.SealCount())
	}
}

// TestMissingProviderNeverFallsBackToTheOtherProtocol is the core invariant: a
// conversation must never be handled by the protocol that does not own it.
func TestMissingProviderNeverFallsBackToTheOtherProtocol(t *testing.T) {
	signal := cryptotest.New(crypto.KindSignal)
	signal.SetSeal(func(context.Context, *crypto.SealRequest) (*crypto.SealResult, error) {
		return &crypto.SealResult{Ciphertext: []byte("signal-ct")}, nil
	})
	// The MLS provider is absent.
	r := crypto.NewRouter(signal, nil)

	_, err := r.Seal(context.Background(), mlsSeal())
	if err == nil {
		t.Fatal("a group chat must not be handled by the Signal provider")
	}
	if !errors.Is(err, crypto.ErrNotReady) {
		t.Fatalf("err = %v, want ErrNotReady", err)
	}
	if signal.SealCount() != 0 {
		t.Fatal("the Signal provider must not have been called for a group chat")
	}
}

// TestNotReadyProviderNeverYieldsPlaintext covers the case where the provider
// exists but cannot serve.
func TestNotReadyProviderNeverYieldsPlaintext(t *testing.T) {
	signal := cryptotest.New(crypto.KindSignal)
	signal.SetReady(crypto.ErrABIMismatch)
	r := crypto.NewRouter(signal, cryptotest.New(crypto.KindMLS))

	_, err := r.Seal(context.Background(), signalSeal())
	if err == nil {
		t.Fatal("a provider that is not ready must not produce a result")
	}
	if !errors.Is(err, crypto.ErrABIMismatch) {
		t.Fatalf("err = %v, want ErrABIMismatch", err)
	}
}

// TestFailedOpenNeverYieldsPlaintext is the anti-downgrade invariant on the
// receive path.
func TestFailedOpenNeverYieldsPlaintext(t *testing.T) {
	signal := cryptotest.New(crypto.KindSignal)
	signal.SetOpen(func(context.Context, *crypto.OpenRequest) (*crypto.OpenResult, error) {
		return nil, crypto.ErrAuthenticationFailed
	})
	r := crypto.NewRouter(signal, cryptotest.New(crypto.KindMLS))

	res, err := r.Open(context.Background(), &crypto.OpenRequest{
		Kind:              crypto.KindSignal,
		ConversationID:    "si_1_2",
		SenderDeviceID:    "device-2",
		RecipientDeviceID: "device-1",
		Ciphertext:        []byte("tampered"),
	})
	if err == nil {
		t.Fatal("a failed open must return an error")
	}
	if res != nil {
		t.Fatal("a failed open must never return a result, let alone plaintext")
	}
	if !errors.Is(err, crypto.ErrAuthenticationFailed) {
		t.Fatalf("err = %v, want ErrAuthenticationFailed", err)
	}
}

// TestUnimplementedProviderNeverReportsSuccess keeps an empty implementation
// from looking like a working one.
func TestUnimplementedProviderNeverReportsSuccess(t *testing.T) {
	signal := cryptotest.New(crypto.KindSignal)
	r := crypto.NewRouter(signal, cryptotest.New(crypto.KindMLS))

	_, err := r.Seal(context.Background(), signalSeal())
	if err == nil {
		t.Fatal("a provider with no implementation must not report success")
	}
	if !errors.Is(err, crypto.ErrUnimplemented) {
		t.Fatalf("err = %v, want ErrUnimplemented", err)
	}
}

func TestUnknownKindIsRejected(t *testing.T) {
	r := crypto.NewRouter(cryptotest.New(crypto.KindSignal), cryptotest.New(crypto.KindMLS))

	_, err := r.Seal(context.Background(), &crypto.SealRequest{
		ConversationID:     "x",
		SenderDeviceID:     "device-1",
		RecipientDeviceIDs: []string{"device-2"},
	})
	if !errors.Is(err, crypto.ErrUnknownKind) {
		t.Fatalf("err = %v, want ErrUnknownKind", err)
	}
}

func TestSignalRequiresRecipientsAndMLSRejectsThem(t *testing.T) {
	r := crypto.NewRouter(cryptotest.New(crypto.KindSignal), cryptotest.New(crypto.KindMLS))

	req := signalSeal()
	req.RecipientDeviceIDs = nil
	if _, err := r.Seal(context.Background(), req); !errors.Is(err, crypto.ErrNoRecipient) {
		t.Fatalf("Signal without recipients: err = %v, want ErrNoRecipient", err)
	}

	req = mlsSeal()
	req.RecipientDeviceIDs = []string{"device-2"}
	if _, err := r.Seal(context.Background(), req); !errors.Is(err, crypto.ErrProtocolMismatch) {
		t.Fatalf("MLS with explicit recipients: err = %v, want ErrProtocolMismatch", err)
	}
}

func TestProviderOfTheWrongKindIsRejected(t *testing.T) {
	// A provider that claims the wrong protocol must not be routed to.
	wrong := cryptotest.New(crypto.KindMLS)
	r := crypto.NewRouter(wrong, cryptotest.New(crypto.KindMLS))

	if _, err := r.For(crypto.KindSignal); !errors.Is(err, crypto.ErrProtocolMismatch) {
		t.Fatalf("err = %v, want ErrProtocolMismatch", err)
	}
}

func TestEmptyCiphertextIsRejectedBeforeTheProvider(t *testing.T) {
	signal := cryptotest.New(crypto.KindSignal)
	signal.SetOpen(func(context.Context, *crypto.OpenRequest) (*crypto.OpenResult, error) {
		t.Fatal("the provider must not be called for an empty ciphertext")
		return nil, nil
	})
	r := crypto.NewRouter(signal, cryptotest.New(crypto.KindMLS))

	_, err := r.Open(context.Background(), &crypto.OpenRequest{
		Kind:              crypto.KindSignal,
		ConversationID:    "si_1_2",
		SenderDeviceID:    "device-2",
		RecipientDeviceID: "device-1",
	})
	if !errors.Is(err, crypto.ErrAuthenticationFailed) {
		t.Fatalf("err = %v, want ErrAuthenticationFailed", err)
	}
	if signal.OpenCount() != 0 {
		t.Fatal("the provider must not have been reached")
	}
}

func TestCloseReleasesBothProviders(t *testing.T) {
	signal := cryptotest.New(crypto.KindSignal)
	mls := cryptotest.New(crypto.KindMLS)
	r := crypto.NewRouter(signal, mls)

	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	if !signal.Closed() || !mls.Closed() {
		t.Fatal("both providers must be closed")
	}
}
