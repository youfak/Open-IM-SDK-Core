package open_im_sdk

import (
	"errors"
	"testing"
)

// A device that is asked for group encryption keeps a stock of one-time
// KeyPackages, and a peer consumes one of them every time it adds this device
// to a group. The stock is brought back up through this surface, and every
// gate of it refuses before anything is uploaded.

func TestEnsureMLSKeyPackagesRequiresAnInstalledEngine(t *testing.T) {
	u := newE2EEContext()

	if _, err := u.EnsureMLSKeyPackages(e2eeContext(), 10); !errors.Is(err, errNoMLSEngine) {
		t.Fatalf("err = %v, want errNoMLSEngine", err)
	}
}

func TestEnsureMLSKeyPackagesRefusesANonPositiveTarget(t *testing.T) {
	u := newE2EEContext()

	for _, target := range []int{0, -1} {
		if _, err := u.EnsureMLSKeyPackages(e2eeContext(), target); err == nil {
			t.Fatalf("a target of %d must be refused", target)
		}
	}
}

func TestEnsureMLSKeyPackagesRefusesWhenTheSDKIsNotInitialised(t *testing.T) {
	saved := IMUserContext
	IMUserContext = nil
	t.Cleanup(func() { IMUserContext = saved })

	if _, err := EnsureMLSKeyPackages("op-1", 10); err == nil {
		t.Fatal("a call before InitSDK must be refused")
	}
}

func TestEnsureMLSKeyPackagesRefusesWithoutAnOperationID(t *testing.T) {
	saved := IMUserContext
	IMUserContext = newE2EEContext()
	t.Cleanup(func() { IMUserContext = saved })

	if _, err := EnsureMLSKeyPackages("", 10); err == nil {
		t.Fatal("a call without an operation identifier must be refused")
	}
}
