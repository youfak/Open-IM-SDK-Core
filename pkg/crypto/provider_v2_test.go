package crypto

import (
	"context"
	"errors"
	"testing"
)

// fakeSignalDevice records what the provider asked the crypto core to do. It
// exists so the prepare-then-commit rules of ProviderV2 can be asserted in
// every build; the real cryptography is covered by the e2ee_cgo tests.
type fakeSignalDevice struct {
	identity    []byte
	sessions    map[string]bool
	initiateErr map[string]error
	sealErr     map[string]error
	openErr     error
	initiated   []string
	sealed      []string
	opened      []string
	sealedKind  SignalMessageKind
	closed      bool
}

func newFakeSignalDevice() *fakeSignalDevice {
	return &fakeSignalDevice{
		identity:    []byte("local-identity"),
		sessions:    map[string]bool{},
		initiateErr: map[string]error{},
		sealErr:     map[string]error{},
		sealedKind:  SignalMessageKindPreKey,
	}
}

func (f *fakeSignalDevice) IdentityPublicKey() ([]byte, error) { return f.identity, nil }

func (f *fakeSignalDevice) PreKeyBundleGenerate(nowMs int64, preKeyID, signedPreKeyID, kyberPreKeyID uint32) ([]byte, error) {
	return []byte("bundle"), nil
}

func (f *fakeSignalDevice) InitiateSession(remoteAccount string, remoteDeviceID uint32, bundle []byte, nowMs int64) error {
	f.initiated = append(f.initiated, remoteAccount)
	if err := f.initiateErr[remoteAccount]; err != nil {
		return err
	}
	f.sessions[remoteAccount] = true
	return nil
}

func (f *fakeSignalDevice) HasSession(remoteAccount string, remoteDeviceID uint32) (bool, error) {
	return f.sessions[remoteAccount], nil
}

func (f *fakeSignalDevice) Seal(remoteAccount string, remoteDeviceID uint32, plaintext []byte, nowMs int64) ([]byte, SignalMessageKind, error) {
	f.sealed = append(f.sealed, remoteAccount)
	if err := f.sealErr[remoteAccount]; err != nil {
		return nil, 0, err
	}
	return []byte("ciphertext-for:" + remoteAccount), f.sealedKind, nil
}

func (f *fakeSignalDevice) Open(remoteAccount string, remoteDeviceID uint32, kind SignalMessageKind, ciphertext []byte) ([]byte, error) {
	f.opened = append(f.opened, remoteAccount)
	if f.openErr != nil {
		return nil, f.openErr
	}
	return []byte("plaintext"), nil
}

func (f *fakeSignalDevice) Close() error { f.closed = true; return nil }

// bundleIdentityOf maps a fake bundle to the identity it claims to carry.
func bundleIdentityOf(bundle []byte) ([]byte, uint32, error) {
	if len(bundle) == 0 {
		return nil, 0, ErrSignalProtocol
	}
	if string(bundle) == "malformed" {
		return nil, 0, ErrSignalProtocol
	}
	return []byte("identity-of:" + string(bundle)), SignalLibDeviceID, nil
}

func testAddress(user, device string) SignalAddress {
	return SignalAddress{UserID: user, DeviceID: device}
}

func newTestProvider(t *testing.T, local SignalAddress, device SignalDevice) ProviderV2 {
	t.Helper()
	p, err := newSignalProviderV2(local, device, bundleIdentityOf, nil)
	if err != nil {
		t.Fatalf("newSignalProviderV2: %v", err)
	}
	return p
}

func TestSealV2PreparesEveryDeviceBeforeSealingAny(t *testing.T) {
	device := newFakeSignalDevice()
	p := newTestProvider(t, testAddress("alice", "alice-1"), device)

	_, err := p.SealV2(context.Background(), &SealV2Request{
		Kind:           KindSignal,
		ConversationID: "c1",
		MessageID:      "m1",
		Local:          LocalContext{UserID: "alice", DeviceID: "alice-1"},
		PeerUserID:     "bob",
		Targets: []TargetDevice{
			{Address: testAddress("bob", "bob-1"), IdentityPublicKey: []byte("identity-of:b1")},
			{Address: testAddress("bob", "bob-2"), IdentityPublicKey: []byte("identity-of:b2")},
		},
		Plaintext: []byte("hello"),
		NowMs:     1,
	})
	if !errors.Is(err, ErrNoSessionMaterial) {
		t.Fatalf("err = %v, want ErrNoSessionMaterial", err)
	}
	if len(device.sealed) != 0 {
		t.Fatalf("a device was sealed before every target was ready: %v", device.sealed)
	}
}

func TestSealV2RejectsDuplicateAndForeignTargets(t *testing.T) {
	device := newFakeSignalDevice()
	p := newTestProvider(t, testAddress("alice", "alice-1"), device)

	base := func() *SealV2Request {
		return &SealV2Request{
			Kind:           KindSignal,
			ConversationID: "c1",
			MessageID:      "m1",
			Local:          LocalContext{UserID: "alice", DeviceID: "alice-1"},
			PeerUserID:     "bob",
			Plaintext:      []byte("hello"),
			NowMs:          1,
		}
	}

	dup := base()
	dup.Targets = []TargetDevice{
		{Address: testAddress("bob", "bob-1"), IdentityPublicKey: []byte("identity-of:b1")},
		{Address: testAddress("bob", "bob-1"), IdentityPublicKey: []byte("identity-of:b1")},
	}
	if _, err := p.SealV2(context.Background(), dup); !errors.Is(err, ErrDuplicateTarget) {
		t.Fatalf("duplicate target: err = %v, want ErrDuplicateTarget", err)
	}

	foreign := base()
	foreign.Targets = []TargetDevice{
		{Address: testAddress("carol", "carol-1"), IdentityPublicKey: []byte("identity-of:c1")},
	}
	if _, err := p.SealV2(context.Background(), foreign); !errors.Is(err, ErrTargetAccountMismatch) {
		t.Fatalf("foreign target: err = %v, want ErrTargetAccountMismatch", err)
	}

	empty := base()
	if _, err := p.SealV2(context.Background(), empty); !errors.Is(err, ErrNoRecipient) {
		t.Fatalf("no target: err = %v, want ErrNoRecipient", err)
	}

	if len(device.sealed) != 0 || len(device.initiated) != 0 {
		t.Fatal("a refused request must not touch the crypto core")
	}
}

func TestSealV2InitiatesOnlyWhereNoSessionExistsAndNeverTwice(t *testing.T) {
	device := newFakeSignalDevice()
	device.sessions[testAddress("bob", "bob-1").Account()] = true
	p := newTestProvider(t, testAddress("alice", "alice-1"), device)

	req := &SealV2Request{
		Kind:           KindSignal,
		ConversationID: "c1",
		MessageID:      "m1",
		Local:          LocalContext{UserID: "alice", DeviceID: "alice-1"},
		PeerUserID:     "bob",
		Targets: []TargetDevice{
			{Address: testAddress("bob", "bob-1"), IdentityPublicKey: []byte("identity-of:b1")},
			{Address: testAddress("bob", "bob-2"), IdentityPublicKey: []byte("identity-of:b2"), Bundle: []byte("b2"), KeyID: "pkg-2"},
		},
		Plaintext: []byte("hello"),
		NowMs:     1,
	}

	res, err := p.SealV2(context.Background(), req)
	if err != nil {
		t.Fatalf("SealV2: %v", err)
	}
	if len(res.Devices) != 2 {
		t.Fatalf("got %d sealed devices, want 2", len(res.Devices))
	}
	if len(device.initiated) != 1 {
		t.Fatalf("initiated %v, want exactly the device without a session", device.initiated)
	}
	if res.Devices[0].KeyID != "" {
		t.Fatalf("a device with an existing session must carry no handshake reference, got %q", res.Devices[0].KeyID)
	}
	if res.Devices[1].KeyID != "pkg-2" {
		t.Fatalf("a device initiated in this call must carry its key package id, got %q", res.Devices[1].KeyID)
	}
	if res.Devices[0].TargetDeviceID != "bob-1" || res.Devices[1].TargetDeviceID != "bob-2" {
		t.Fatalf("sealed devices must name the target device ids, got %+v", res.Devices)
	}

	// A second message must not consume a second bundle for the same device.
	if _, err := p.SealV2(context.Background(), req); err != nil {
		t.Fatalf("second SealV2: %v", err)
	}
	if len(device.initiated) != 1 {
		t.Fatalf("the provider initiated %d times, want 1: key material must never be consumed twice", len(device.initiated))
	}
}

func TestSealV2RejectsABundleWhoseIdentityIsNotTheVerifiedOne(t *testing.T) {
	device := newFakeSignalDevice()
	p := newTestProvider(t, testAddress("alice", "alice-1"), device)

	_, err := p.SealV2(context.Background(), &SealV2Request{
		Kind:           KindSignal,
		ConversationID: "c1",
		MessageID:      "m1",
		Local:          LocalContext{UserID: "alice", DeviceID: "alice-1"},
		PeerUserID:     "bob",
		Targets: []TargetDevice{
			{Address: testAddress("bob", "bob-1"), IdentityPublicKey: []byte("identity-of:something-else"), Bundle: []byte("b1")},
		},
		Plaintext: []byte("hello"),
		NowMs:     1,
	})
	if !errors.Is(err, ErrBundleIdentityMismatch) {
		t.Fatalf("err = %v, want ErrBundleIdentityMismatch", err)
	}
	if len(device.initiated) != 0 || len(device.sealed) != 0 {
		t.Fatal("a refused bundle must not initiate a session or seal anything")
	}
}

func TestSealV2RejectsABundleForAnotherLibsignalDevice(t *testing.T) {
	device := newFakeSignalDevice()
	p, err := newSignalProviderV2(testAddress("alice", "alice-1"), device, func(bundle []byte) ([]byte, uint32, error) {
		return []byte("identity-of:" + string(bundle)), 2, nil
	}, nil)
	if err != nil {
		t.Fatalf("newSignalProviderV2: %v", err)
	}
	_, err = p.SealV2(context.Background(), &SealV2Request{
		Kind:           KindSignal,
		ConversationID: "c1",
		MessageID:      "m1",
		Local:          LocalContext{UserID: "alice", DeviceID: "alice-1"},
		PeerUserID:     "bob",
		Targets: []TargetDevice{
			{Address: testAddress("bob", "bob-1"), IdentityPublicKey: []byte("identity-of:b1"), Bundle: []byte("b1")},
		},
		Plaintext: []byte("hello"),
		NowMs:     1,
	})
	if !errors.Is(err, ErrBundleIdentityMismatch) {
		t.Fatalf("err = %v, want ErrBundleIdentityMismatch", err)
	}
	if len(device.initiated) != 0 {
		t.Fatal("a bundle for another device must not initiate a session")
	}
}

func TestSealV2ReturnsNoCiphertextWhenOneDeviceCannotSeal(t *testing.T) {
	device := newFakeSignalDevice()
	device.sessions[testAddress("bob", "bob-1").Account()] = true
	device.sessions[testAddress("bob", "bob-2").Account()] = true
	device.sealErr[testAddress("bob", "bob-2").Account()] = ErrSignalProtocol
	p := newTestProvider(t, testAddress("alice", "alice-1"), device)

	res, err := p.SealV2(context.Background(), &SealV2Request{
		Kind:           KindSignal,
		ConversationID: "c1",
		MessageID:      "m1",
		Local:          LocalContext{UserID: "alice", DeviceID: "alice-1"},
		PeerUserID:     "bob",
		Targets: []TargetDevice{
			{Address: testAddress("bob", "bob-1"), IdentityPublicKey: []byte("identity-of:b1")},
			{Address: testAddress("bob", "bob-2"), IdentityPublicKey: []byte("identity-of:b2")},
		},
		Plaintext: []byte("hello"),
		NowMs:     1,
	})
	if err == nil {
		t.Fatal("a device that cannot seal must fail the whole request")
	}
	if res != nil {
		t.Fatalf("a failed request must return no ciphertext at all, got %+v", res)
	}
}

func TestSealV2RequiresAStableMessageIdentity(t *testing.T) {
	device := newFakeSignalDevice()
	device.sessions[testAddress("bob", "bob-1").Account()] = true
	p := newTestProvider(t, testAddress("alice", "alice-1"), device)

	base := func() *SealV2Request {
		return &SealV2Request{
			Kind:           KindSignal,
			ConversationID: "c1",
			MessageID:      "m1",
			Local:          LocalContext{UserID: "alice", DeviceID: "alice-1"},
			PeerUserID:     "bob",
			Targets: []TargetDevice{
				{Address: testAddress("bob", "bob-1"), IdentityPublicKey: []byte("identity-of:b1")},
			},
			Plaintext: []byte("hello"),
			NowMs:     1,
		}
	}

	noConversation := base()
	noConversation.ConversationID = ""
	if _, err := p.SealV2(context.Background(), noConversation); !errors.Is(err, ErrSignalProtocol) {
		t.Fatalf("missing conversation id: err = %v, want ErrSignalProtocol", err)
	}

	noMessage := base()
	noMessage.MessageID = ""
	if _, err := p.SealV2(context.Background(), noMessage); !errors.Is(err, ErrSignalProtocol) {
		t.Fatalf("missing message id: err = %v, want ErrSignalProtocol", err)
	}

	wrongKind := base()
	wrongKind.Kind = KindMLS
	if _, err := p.SealV2(context.Background(), wrongKind); !errors.Is(err, ErrProtocolMismatch) {
		t.Fatalf("wrong kind: err = %v, want ErrProtocolMismatch", err)
	}

	otherLocal := base()
	otherLocal.Local = LocalContext{UserID: "alice", DeviceID: "alice-2"}
	if _, err := p.SealV2(context.Background(), otherLocal); !errors.Is(err, ErrLocalDeviceMismatch) {
		t.Fatalf("another local device: err = %v, want ErrLocalDeviceMismatch", err)
	}

	if len(device.sealed) != 0 {
		t.Fatal("a refused request must not seal anything")
	}
}

func TestOpenV2RequiresAnExplicitKindAndASender(t *testing.T) {
	device := newFakeSignalDevice()
	p := newTestProvider(t, testAddress("bob", "bob-1"), device)

	base := func() *OpenV2Request {
		return &OpenV2Request{
			Kind:           KindSignal,
			ConversationID: "c1",
			Local:          LocalContext{UserID: "bob", DeviceID: "bob-1"},
			Sender:         testAddress("alice", "alice-1"),
			MessageKind:    SignalMessageKindPreKey,
			Ciphertext:     []byte("ciphertext"),
		}
	}

	res, err := p.OpenV2(context.Background(), base())
	if err != nil {
		t.Fatalf("OpenV2: %v", err)
	}
	if string(res.Plaintext) != "plaintext" {
		t.Fatalf("plaintext = %q", res.Plaintext)
	}

	for _, bad := range []SignalMessageKind{0, 3, 255} {
		req := base()
		req.MessageKind = bad
		if _, err := p.OpenV2(context.Background(), req); !errors.Is(err, ErrSignalProtocol) {
			t.Fatalf("kind %d: err = %v, want ErrSignalProtocol", bad, err)
		}
	}

	noSender := base()
	noSender.Sender = SignalAddress{}
	if _, err := p.OpenV2(context.Background(), noSender); !errors.Is(err, ErrSignalProtocol) {
		t.Fatalf("missing sender: err = %v, want ErrSignalProtocol", err)
	}

	noCiphertext := base()
	noCiphertext.Ciphertext = nil
	if _, err := p.OpenV2(context.Background(), noCiphertext); !errors.Is(err, ErrAuthenticationFailed) {
		t.Fatalf("empty ciphertext: err = %v, want ErrAuthenticationFailed", err)
	}

	otherLocal := base()
	otherLocal.Local = LocalContext{UserID: "bob", DeviceID: "bob-2"}
	if _, err := p.OpenV2(context.Background(), otherLocal); !errors.Is(err, ErrLocalDeviceMismatch) {
		t.Fatalf("another local device: err = %v, want ErrLocalDeviceMismatch", err)
	}
}

func TestProviderV2RefusesAnInvalidLocalAddress(t *testing.T) {
	if _, err := newSignalProviderV2(SignalAddress{}, newFakeSignalDevice(), bundleIdentityOf, nil); err == nil {
		t.Fatal("a provider must refuse an empty local address")
	}
}

// multiDeviceRequest is a request that carries the peer device and another
// device of the sending account, which is how one account keeps its own
// devices in step.
func multiDeviceRequest() *SealV2Request {
	return &SealV2Request{
		Kind:           KindSignal,
		ConversationID: "c1",
		MessageID:      "m1",
		Local:          LocalContext{UserID: "alice", DeviceID: "alice-1"},
		PeerUserID:     "bob",
		Targets: []TargetDevice{
			{Address: testAddress("bob", "bob-1"), IdentityPublicKey: []byte("identity-of:b1")},
			{Address: testAddress("alice", "alice-2"), IdentityPublicKey: []byte("identity-of:a2"), Bundle: []byte("a2"), KeyID: "pkg-a2"},
		},
		Plaintext: []byte("hello"),
		NowMs:     1,
	}
}

func TestSealV2SealsToAnotherDeviceOfTheLocalAccount(t *testing.T) {
	device := newFakeSignalDevice()
	device.sessions[testAddress("bob", "bob-1").Account()] = true
	p := newTestProvider(t, testAddress("alice", "alice-1"), device)

	res, err := p.SealV2(context.Background(), multiDeviceRequest())
	if err != nil {
		t.Fatalf("another device of the sending account must be a valid target: %v", err)
	}
	if len(res.Devices) != 2 {
		t.Fatalf("got %d sealed devices, want one per target: %+v", len(res.Devices), res.Devices)
	}
	if res.Devices[1].TargetDeviceID != "alice-2" {
		t.Fatalf("the own device must be sealed under its own device id, got %q", res.Devices[1].TargetDeviceID)
	}
	if res.Devices[1].KeyID != "pkg-a2" {
		t.Fatalf("the own device established in this call must carry its key package id, got %q", res.Devices[1].KeyID)
	}
	want := testAddress("alice", "alice-2").Account()
	if len(device.initiated) != 1 || device.initiated[0] != want {
		t.Fatalf("initiated %v, want exactly the own device %q", device.initiated, want)
	}
}

func TestSealV2RejectsTheSendingDeviceAsItsOwnTarget(t *testing.T) {
	device := newFakeSignalDevice()
	p := newTestProvider(t, testAddress("alice", "alice-1"), device)

	req := multiDeviceRequest()
	req.Targets[1] = TargetDevice{
		Address:           testAddress("alice", "alice-1"),
		IdentityPublicKey: []byte("identity-of:a1"),
		Bundle:            []byte("a1"),
		KeyID:             "pkg-a1",
	}
	if _, err := p.SealV2(context.Background(), req); !errors.Is(err, ErrSelfTarget) {
		t.Fatalf("err = %v, want ErrSelfTarget", err)
	}
	if len(device.sealed) != 0 || len(device.initiated) != 0 {
		t.Fatal("a refused request must not touch the crypto core")
	}
}

func TestSealV2RejectsARequestThatReachesNoDeviceOfThePeer(t *testing.T) {
	device := newFakeSignalDevice()
	p := newTestProvider(t, testAddress("alice", "alice-1"), device)

	req := multiDeviceRequest()
	req.Targets = req.Targets[1:]
	if _, err := p.SealV2(context.Background(), req); !errors.Is(err, ErrNoPeerTarget) {
		t.Fatalf("err = %v, want ErrNoPeerTarget", err)
	}
	if len(device.sealed) != 0 || len(device.initiated) != 0 {
		t.Fatal("a refused request must not touch the crypto core")
	}
}

func TestSealV2StillRejectsAForeignAccountBesideAnOwnDevice(t *testing.T) {
	device := newFakeSignalDevice()
	p := newTestProvider(t, testAddress("alice", "alice-1"), device)

	req := multiDeviceRequest()
	req.Targets[1] = TargetDevice{
		Address:           testAddress("carol", "carol-1"),
		IdentityPublicKey: []byte("identity-of:c1"),
		Bundle:            []byte("c1"),
		KeyID:             "pkg-c1",
	}
	if _, err := p.SealV2(context.Background(), req); !errors.Is(err, ErrTargetAccountMismatch) {
		t.Fatalf("err = %v, want ErrTargetAccountMismatch", err)
	}
	if len(device.sealed) != 0 || len(device.initiated) != 0 {
		t.Fatal("a refused request must not touch the crypto core")
	}
}
