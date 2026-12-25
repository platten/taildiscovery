package publish

import (
	"context"
	"errors"
	"net/netip"
	"sync"
	"testing"
	"time"
)

func pub(instance string) Publication {
	return Publication{
		ID: modelID(instance), Type: "_ssh._tcp", Instance: "home-" + instance,
		Target:    "home-" + instance + ".local",
		Addresses: []netip.Addr{netip.MustParseAddr("192.168.50.10")},
		Port:      22, TXT: map[string]string{"desc": "x"}, LeaseRemaining: time.Minute,
	}
}

func modelID(instance string) string {
	// Deterministic stand-in ID for publisher tests; reconcile derives real IDs.
	return "id-" + instance
}

type fakeTransport struct {
	mu         sync.Mutex
	added      []addCall
	removed    []string
	failNext   int
	collision  bool
	resolveErr error
}

type addCall struct {
	ifindex int
	pub     Publication
}

func (f *fakeTransport) Add(ctx context.Context, ifindex int, p Publication) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failNext > 0 {
		f.failNext--
		return "", errors.New("daemon busy")
	}
	if f.collision {
		return "", ErrCollision
	}
	f.added = append(f.added, addCall{ifindex: ifindex, pub: p})
	return "group-" + p.ID, nil
}

func (f *fakeTransport) Remove(ctx context.Context, group string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.removed = append(f.removed, group)
	return nil
}

type fakeIface struct{ index int }

func (f fakeIface) Index(name string) (int, error) {
	if name == "eth1" {
		return f.index, nil
	}
	return 0, errors.New("no such interface")
}

// PUB-01: adds only on scoped IPv4 interface with correct target/port.
func TestAvahiPublisherScopedAdd(t *testing.T) {
	tr := &fakeTransport{}
	p, err := NewAvahiPublisher(fakeIface{index: 3}, tr, "eth1")
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Reconcile(context.Background(), []Publication{pub("pi")}); err != nil {
		t.Fatal(err)
	}
	if len(tr.added) != 1 || tr.added[0].ifindex != 3 || tr.added[0].pub.Port != 22 {
		t.Fatalf("added = %+v", tr.added)
	}
}

// PUB-02: missing/wrong interface denies publication; no wildcard scope.
func TestAvahiPublisherMissingInterface(t *testing.T) {
	tr := &fakeTransport{}
	if _, err := NewAvahiPublisher(fakeIface{index: 3}, tr, "eth9"); err == nil {
		t.Fatal("constructor with missing interface succeeded")
	}
	if len(tr.added) != 0 {
		t.Fatal("transport used despite missing interface")
	}
}

// PUB-03: update removes old group; idempotent reconcile makes no calls.
func TestAvahiPublisherUpdateAndIdempotent(t *testing.T) {
	tr := &fakeTransport{}
	p, _ := NewAvahiPublisher(fakeIface{index: 3}, tr, "eth1")
	if err := p.Reconcile(context.Background(), []Publication{pub("pi")}); err != nil {
		t.Fatal(err)
	}
	updated := pub("pi")
	updated.Port = 2222
	if err := p.Reconcile(context.Background(), []Publication{updated}); err != nil {
		t.Fatal(err)
	}
	if len(tr.removed) != 1 || len(tr.added) != 2 {
		t.Fatalf("update: added=%d removed=%v", len(tr.added), tr.removed)
	}
	// Identical desired state: no further transport calls.
	if err := p.Reconcile(context.Background(), []Publication{updated}); err != nil {
		t.Fatal(err)
	}
	if len(tr.added) != 2 || len(tr.removed) != 1 {
		t.Fatalf("not idempotent: added=%d removed=%v", len(tr.added), tr.removed)
	}
}

// PUB-04: collision does not report false success.
func TestAvahiPublisherCollision(t *testing.T) {
	tr := &fakeTransport{collision: true}
	p, _ := NewAvahiPublisher(fakeIface{index: 3}, tr, "eth1")
	if err := p.Reconcile(context.Background(), []Publication{pub("pi")}); err == nil {
		t.Fatal("collision reported as success")
	}
	if len(tr.added) != 0 {
		t.Fatal("collision recorded as added")
	}
}

// PUB-05: partial commit failure is reported; retry succeeds cleanly.
func TestAvahiPublisherPartialFailureRetry(t *testing.T) {
	tr := &fakeTransport{failNext: 1}
	p, _ := NewAvahiPublisher(fakeIface{index: 3}, tr, "eth1")
	if err := p.Reconcile(context.Background(), []Publication{pub("pi")}); err == nil {
		t.Fatal("first reconcile succeeded despite injected failure")
	}
	if err := p.Reconcile(context.Background(), []Publication{pub("pi")}); err != nil {
		t.Fatalf("retry failed: %v", err)
	}
	if len(tr.added) != 1 {
		t.Fatalf("added = %d, want 1 successful add", len(tr.added))
	}
}

// PUB-06 (contract): withdraw all removes every owned group.
func TestAvahiPublisherWithdrawAll(t *testing.T) {
	tr := &fakeTransport{}
	p, _ := NewAvahiPublisher(fakeIface{index: 3}, tr, "eth1")
	if err := p.Reconcile(context.Background(), []Publication{pub("pi"), pub("nas")}); err != nil {
		t.Fatal(err)
	}
	if err := p.WithdrawAll(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(tr.removed) != 2 {
		t.Fatalf("removed = %v, want 2 groups", tr.removed)
	}
	if err := p.WithdrawAll(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(tr.removed) != 2 {
		t.Fatalf("second withdraw removed again: %v", tr.removed)
	}
}

// FakePublisher records calls for reconcile tests.
func TestFakePublisherRecords(t *testing.T) {
	f := NewFakePublisher()
	if err := f.Reconcile(context.Background(), []Publication{pub("pi")}); err != nil {
		t.Fatal(err)
	}
	if len(f.Calls()) != 1 || len(f.Applied()) != 1 {
		t.Fatalf("calls=%d applied=%d", len(f.Calls()), len(f.Applied()))
	}
	f.FailNext(1)
	if err := f.Reconcile(context.Background(), []Publication{pub("pi")}); err == nil {
		t.Fatal("injected failure not surfaced")
	}
	if err := f.WithdrawAll(context.Background()); err != nil {
		t.Fatal(err)
	}
	if f.Withdrawals() != 1 || len(f.Applied()) != 0 {
		t.Fatalf("withdrawals=%d applied=%v", f.Withdrawals(), f.Applied())
	}
}
