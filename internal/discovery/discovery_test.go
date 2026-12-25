package discovery

import (
	"context"
	"errors"
	"net/netip"
	"testing"
	"time"
)

type fakeResolver struct {
	indexes map[string]int
	err     error
}

func (f fakeResolver) Index(name string) (int, error) {
	if f.err != nil {
		return 0, f.err
	}
	i, ok := f.indexes[name]
	if !ok {
		return 0, errors.New("no such interface")
	}
	return i, nil
}

type fakeResolve struct {
	byInstance map[string]Resolved
	delay      time.Duration
}

func (f fakeResolve) Resolve(ctx context.Context, ifindex int, serviceType, instance string) (Resolved, error) {
	if f.delay > 0 {
		select {
		case <-time.After(f.delay):
		case <-ctx.Done():
			return Resolved{}, ctx.Err()
		}
	}
	r, ok := f.byInstance[instance]
	if !ok {
		return Resolved{}, errors.New("not found")
	}
	r.IfIndex = ifindex
	return r, nil
}

type fakeTransport struct {
	events   chan RawEvent
	started  []string
	startErr error
}

func (f *fakeTransport) Start(ctx context.Context, ifindex int, types []string, ch chan<- RawEvent) error {
	f.started = append(f.started, serviceTypeList(types))
	if f.startErr != nil {
		return f.startErr
	}
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case e, ok := <-f.events:
				if !ok {
					return
				}
				select {
				case ch <- e:
				case <-ctx.Done():
					return
				}
			}
		}
	}()
	return nil
}

func serviceTypeList(types []string) string {
	s := ""
	for _, t := range types {
		s += t + ","
	}
	return s
}

func testCollector(tr Transport, res Resolver) *AvahiCollector {
	return NewAvahiCollector(Options{
		Site: "home", Interface: "eth0", InterfaceResolver: fakeResolver{indexes: map[string]int{"eth0": 2}},
		Types: []string{"_ssh._tcp"}, Transport: tr, Resolver: res,
		ResolveTimeout: time.Second, Workers: 2,
	})
}

func drainEvents(t *testing.T, ch <-chan Event, n int, timeout time.Duration) []Event {
	t.Helper()
	var out []Event
	deadline := time.After(timeout)
	for len(out) < n {
		select {
		case e := <-ch:
			out = append(out, e)
		case <-deadline:
			t.Fatalf("timed out waiting for %d events, got %d: %+v", n, len(out), out)
		}
	}
	return out
}

// AV-01: browser scoped to configured interface and allowed types; wrong origin ignored.
func TestCollectorScopesToInterfaceAndTypes(t *testing.T) {
	tr := &fakeTransport{events: make(chan RawEvent, 10)}
	res := fakeResolve{byInstance: map[string]Resolved{
		"pi": {Addresses: []netip.Addr{netip.MustParseAddr("192.168.50.10")}, Port: 22, TXT: map[string]string{"desc": "x"}},
	}}
	c := testCollector(tr, res)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	events := make(chan Event, 10)
	errCh := make(chan error, 1)
	go func() { errCh <- c.Run(ctx, events) }()

	// Wrong interface index and wrong protocol must be ignored.
	tr.events <- RawEvent{Kind: Added, ServiceType: "_ssh._tcp", Instance: "wrong-if", IfIndex: 9, Protocol: 4}
	tr.events <- RawEvent{Kind: Added, ServiceType: "_ssh._tcp", Instance: "v6", IfIndex: 2, Protocol: 6}
	tr.events <- RawEvent{Kind: Added, ServiceType: "_http._tcp", Instance: "not-allowed", IfIndex: 2, Protocol: 4}
	tr.events <- RawEvent{Kind: Added, ServiceType: "_ssh._tcp", Instance: "pi", IfIndex: 2, Protocol: 4}
	got := drainEvents(t, events, 1, 2*time.Second)
	if got[0].Observation.Instance != "pi" || got[0].Observation.Port != 22 {
		t.Fatalf("unexpected event: %+v", got[0])
	}
	if len(tr.started) != 1 || tr.started[0] != "_ssh._tcp," {
		t.Fatalf("transport started with %v, want only _ssh._tcp", tr.started)
	}
	cancel()
	if err := <-errCh; !errors.Is(err, context.Canceled) {
		t.Fatalf("Run returned %v, want context.Canceled", err)
	}
}

// AV-02: valid resolved instance produces normalized observation; malformed rejected.
func TestCollectorRejectsMalformedResolution(t *testing.T) {
	tr := &fakeTransport{events: make(chan RawEvent, 10)}
	res := fakeResolve{byInstance: map[string]Resolved{
		"bad-port": {Addresses: []netip.Addr{netip.MustParseAddr("192.168.50.10")}, Port: 0},
		"bad-addr": {Addresses: []netip.Addr{{}}, Port: 22},
		"ok":       {Addresses: []netip.Addr{netip.MustParseAddr("::ffff:192.168.50.10")}, Port: 22},
	}}
	c := testCollector(tr, res)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	events := make(chan Event, 10)
	go func() { _ = c.Run(ctx, events) }()
	tr.events <- RawEvent{Kind: Added, ServiceType: "_ssh._tcp", Instance: "bad-port", IfIndex: 2, Protocol: 4}
	tr.events <- RawEvent{Kind: Added, ServiceType: "_ssh._tcp", Instance: "bad-addr", IfIndex: 2, Protocol: 4}
	tr.events <- RawEvent{Kind: Added, ServiceType: "_ssh._tcp", Instance: "ok", IfIndex: 2, Protocol: 4}
	got := drainEvents(t, events, 1, 2*time.Second)
	if got[0].Observation.Instance != "ok" || got[0].Observation.Addresses[0].String() != "192.168.50.10" {
		t.Fatalf("mapped address not canonicalized or malformed leaked: %+v", got[0])
	}
	cancel()
}

// AV-03: remove withdraws entry; delayed resolution after removal ignored.
func TestRemovalAndDelayedResolution(t *testing.T) {
	tr := &fakeTransport{events: make(chan RawEvent, 10)}
	res := fakeResolve{
		byInstance: map[string]Resolved{"pi": {Addresses: []netip.Addr{netip.MustParseAddr("192.168.50.10")}, Port: 22}},
		delay:      150 * time.Millisecond,
	}
	c := testCollector(tr, res)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	events := make(chan Event, 10)
	go func() { _ = c.Run(ctx, events) }()
	tr.events <- RawEvent{Kind: Added, ServiceType: "_ssh._tcp", Instance: "pi", IfIndex: 2, Protocol: 4}
	tr.events <- RawEvent{Kind: Removed, ServiceType: "_ssh._tcp", Instance: "pi", IfIndex: 2, Protocol: 4}
	got := drainEvents(t, events, 1, 2*time.Second)
	if got[0].Kind != Removed || got[0].ID != "pi" {
		t.Fatalf("want single removal event, got %+v", got)
	}
	// Wait past the resolution delay; the delayed add must not appear.
	select {
	case extra := <-events:
		t.Fatalf("unexpected event after removal: %+v", extra)
	case <-time.After(300 * time.Millisecond):
	}
	cancel()
}

// AV-04: timeout/daemon loss/interface deletion invalidate associated records, cancel workers.
func TestInterfaceResolutionFailureStartsNothing(t *testing.T) {
	tr := &fakeTransport{events: make(chan RawEvent, 1)}
	c := NewAvahiCollector(Options{
		Site: "home", Interface: "eth9", InterfaceResolver: fakeResolver{indexes: map[string]int{"eth0": 2}},
		Types: []string{"_ssh._tcp"}, Transport: tr, Resolver: fakeResolve{},
	})
	if err := c.Run(context.Background(), make(chan Event, 1)); err == nil {
		t.Fatal("Run with unresolvable interface succeeded, want error")
	}
	if len(tr.started) != 0 {
		t.Fatal("transport started despite interface resolution failure")
	}
}

func TestTransportStartFailureReturnsError(t *testing.T) {
	tr := &fakeTransport{events: make(chan RawEvent, 1), startErr: errors.New("daemon down")}
	if err := testCollector(tr, fakeResolve{}).Run(context.Background(), make(chan Event, 1)); err == nil {
		t.Fatal("Run with failing transport succeeded, want error")
	}
}

// AV-06: burst of discovery events does not exceed channel limits.
func TestEventBurstBounded(t *testing.T) {
	tr := &fakeTransport{events: make(chan RawEvent, 200)}
	res := fakeResolve{byInstance: map[string]Resolved{"pi": {Addresses: []netip.Addr{netip.MustParseAddr("192.168.50.10")}, Port: 22}}, delay: 10 * time.Millisecond}
	c := testCollector(tr, res)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	events := make(chan Event, 2) // deliberately tiny
	go func() { _ = c.Run(ctx, events) }()
	for i := 0; i < 50; i++ {
		tr.events <- RawEvent{Kind: Added, ServiceType: "_ssh._tcp", Instance: "pi", IfIndex: 2, Protocol: 4}
	}
	time.Sleep(200 * time.Millisecond)
	cancel()
	if dropped := c.Dropped(); dropped == 0 {
		t.Fatal("expected some dropped events under burst with tiny output channel")
	}
}

// No freshness evidence is claimed: observations carry Freshness 0 so the
// catalogue never extends leases on cached resolver results.
func TestCollectorClaimsNoFreshness(t *testing.T) {
	tr := &fakeTransport{events: make(chan RawEvent, 10)}
	res := fakeResolve{byInstance: map[string]Resolved{"pi": {Addresses: []netip.Addr{netip.MustParseAddr("192.168.50.10")}, Port: 22}}}
	c := testCollector(tr, res)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	events := make(chan Event, 10)
	go func() { _ = c.Run(ctx, events) }()
	tr.events <- RawEvent{Kind: Added, ServiceType: "_ssh._tcp", Instance: "pi", IfIndex: 2, Protocol: 4}
	got := drainEvents(t, events, 1, 2*time.Second)
	if got[0].Freshness != 0 {
		t.Fatalf("Freshness = %v, want 0 (no TTL evidence from D-Bus)", got[0].Freshness)
	}
	if got[0].SourceInterface != "eth0" || got[0].ObservedAt.IsZero() {
		t.Fatalf("missing provenance: %+v", got[0])
	}
}
