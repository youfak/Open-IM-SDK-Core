package crypto

import (
	"context"
	"errors"
	"testing"
)

// A provider that is asked to persist its state must refuse to run without a
// protected store, instead of silently degrading to a device whose sessions
// are lost on the next restart.
func TestNewSignalProviderV2WithStateRefusesAMissingStore(t *testing.T) {
	provider, err := NewSignalProviderV2WithState(
		context.Background(),
		SignalAddress{UserID: "user-1", DeviceID: "device-1"},
		nil,
	)
	if provider != nil {
		t.Fatal("a provider without protected storage must not be handed out")
	}
	if !errors.Is(err, ErrSignalStateNotPersisted) {
		t.Fatalf("error = %v, want ErrSignalStateNotPersisted", err)
	}
}
