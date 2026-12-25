// Package discovery collects DNS-SD observations from one explicitly
// configured LAN interface. The collector works against transport
// interfaces; the real Avahi D-Bus transport is a Linux integration
// adapter (milestone 3 gate) and is not bundled in this build. The
// contract is fully exercised with fake transports here.
package discovery

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/platten/taildiscovery/internal/model"
	"github.com/platten/taildiscovery/internal/policy"
)

// Kind identifies whether an Event adds or removes a service.
type Kind int

const (
	Added Kind = iota
	Removed
)

// Event is one discovery observation. Freshness is 0 unless the source
// provides reliable TTL evidence; Avahi D-Bus resolution does not, so
// collectors must not claim freshness from cached results.
type Event struct {
	Kind            Kind
	Observation     policy.Observation
	ID              string // instance key for removals (type|instance)
	ObservedAt      time.Time
	Freshness       time.Duration
	Generation      uint64
	SourceInterface string
}

// Collector runs until ctx is cancelled or a fatal adapter error occurs.
type Collector interface {
	Run(ctx context.Context, events chan<- Event) error
}

// Resolved is the result of resolving one service instance.
type Resolved struct {
	Addresses []netip.Addr
	Port      int
	TXT       map[string]string
	IfIndex   int
}

// Resolver resolves service instances on a specific interface.
type Resolver interface {
	Resolve(ctx context.Context, ifindex int, serviceType, instance string) (Resolved, error)
}

// RawEvent is one unvalidated event from a transport (e.g. Avahi D-Bus).
type RawEvent struct {
	Kind        Kind
	ServiceType string
	Instance    string
	IfIndex     int
	Protocol    int // 4 = IPv4, 6 = IPv6
}

// Transport starts browsing for the given types on one interface and
// forwards raw events until ctx is done.
type Transport interface {
	Start(ctx context.Context, ifindex int, types []string, ch chan<- RawEvent) error
}

// InterfaceResolver maps an interface name to its current ifindex.
type InterfaceResolver interface {
	Index(name string) (int, error)
}

const (
	// maxTypes bounds the number of browsers started per collector.
	maxTypes = 32
	// maxRemovalTombstones bounds stale-resolution suppression state.
	maxRemovalTombstones = 256
)

// Options configures an AvahiCollector.
type Options struct {
	Site              string
	Interface         string
	InterfaceResolver InterfaceResolver
	Types             []string
	Transport         Transport
	Resolver          Resolver
	ResolveTimeout    time.Duration
	Workers           int
}

// AvahiCollector implements Collector over a Transport and Resolver.
type AvahiCollector struct {
	opts       Options
	generation atomic.Uint64
	dropped    atomic.Int64

	mu      sync.Mutex
	removed map[string]time.Time
	allowed map[string]bool
	ifindex int
	workers chan struct{}
}

func NewAvahiCollector(opts Options) *AvahiCollector {
	if opts.ResolveTimeout <= 0 {
		opts.ResolveTimeout = 5 * time.Second
	}
	if opts.Workers <= 0 {
		opts.Workers = 4
	}
	return &AvahiCollector{
		opts: opts, removed: make(map[string]time.Time),
		allowed: make(map[string]bool), workers: make(chan struct{}, opts.Workers),
	}
}

// Dropped reports how many events were dropped due to backpressure.
func (c *AvahiCollector) Dropped() int64 { return c.dropped.Load() }

func removalKey(serviceType, instance string) string { return serviceType + "\x00" + instance }

// Run resolves the configured interface, starts browsing for the allowed
// types only, and emits validated events. It returns an error without
// starting anything if the interface cannot be resolved.
func (c *AvahiCollector) Run(ctx context.Context, events chan<- Event) error {
	if c.opts.Transport == nil || c.opts.Resolver == nil || c.opts.InterfaceResolver == nil {
		return errors.New("discovery: transport, resolver, and interface resolver are required")
	}
	if c.opts.Site == "" || c.opts.Interface == "" {
		return errors.New("discovery: site and interface are required")
	}
	ifindex, err := c.opts.InterfaceResolver.Index(c.opts.Interface)
	if err != nil {
		return fmt.Errorf("discovery: resolve interface %q: %w", c.opts.Interface, err)
	}
	if ifindex <= 0 {
		return fmt.Errorf("discovery: interface %q has invalid ifindex %d", c.opts.Interface, ifindex)
	}
	types := make([]string, 0, len(c.opts.Types))
	for _, t := range c.opts.Types {
		nt, err := model.NormalizeServiceType(t)
		if err != nil {
			return fmt.Errorf("discovery: invalid service type %q: %w", t, err)
		}
		if !c.allowed[nt] {
			c.allowed[nt] = true
			types = append(types, nt)
		}
	}
	if len(types) == 0 || len(types) > maxTypes {
		return fmt.Errorf("discovery: %d allowed types out of range 1..%d", len(types), maxTypes)
	}
	c.ifindex = ifindex
	gen := c.generation.Add(1)
	rawCh := make(chan RawEvent, 64)
	if err := c.opts.Transport.Start(ctx, ifindex, types, rawCh); err != nil {
		return fmt.Errorf("discovery: start transport: %w", err)
	}
	defer c.generation.Add(1) // invalidate in-flight resolutions on exit

	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case raw, ok := <-rawCh:
			if !ok {
				return errors.New("discovery: transport closed event channel")
			}
			c.handleRaw(ctx, raw, events, gen)
		}
	}
}

func (c *AvahiCollector) handleRaw(ctx context.Context, raw RawEvent, events chan<- Event, gen uint64) {
	nt, err := model.NormalizeServiceType(raw.ServiceType)
	if err != nil || !c.allowed[nt] {
		return
	}
	if raw.IfIndex != c.ifindex || raw.Protocol != 4 {
		return // wrong origin or not IPv4
	}
	if raw.Kind == Removed {
		c.mu.Lock()
		c.removed[removalKey(nt, raw.Instance)] = time.Now()
		if len(c.removed) > maxRemovalTombstones {
			for k := range c.removed {
				delete(c.removed, k)
				break
			}
		}
		c.mu.Unlock()
		c.emit(events, Event{
			Kind:        Removed,
			Observation: policy.Observation{Type: nt, Instance: raw.Instance},
			ID:          raw.Instance, ObservedAt: time.Now(),
			Generation: gen, SourceInterface: c.opts.Interface,
		})
		return
	}
	if raw.Kind != Added {
		return
	}
	if err := model.ValidateInstance(raw.Instance); err != nil {
		return
	}
	select {
	case c.workers <- struct{}{}:
	case <-ctx.Done():
		return
	}
	requestedAt := time.Now()
	go func() {
		defer func() { <-c.workers }()
		rctx, cancel := context.WithTimeout(ctx, c.opts.ResolveTimeout)
		defer cancel()
		res, err := c.opts.Resolver.Resolve(rctx, c.ifindex, nt, raw.Instance)
		if err != nil {
			return
		}
		if c.generation.Load() != gen {
			return // stale session
		}
		c.mu.Lock()
		removedAt, wasRemoved := c.removed[removalKey(nt, raw.Instance)]
		c.mu.Unlock()
		if wasRemoved && removedAt.After(requestedAt) {
			return // delayed resolution after removal
		}
		if res.Port < 1 || res.Port > 65535 || len(res.Addresses) == 0 {
			return
		}
		addrs := make([]netip.Addr, 0, len(res.Addresses))
		for _, a := range res.Addresses {
			canon, err := model.CanonicalAddress(a)
			if err != nil {
				return
			}
			addrs = append(addrs, canon)
		}
		c.emit(events, Event{
			Kind: Added,
			Observation: policy.Observation{
				Type: nt, Instance: raw.Instance, Addresses: addrs,
				Port: res.Port, TXT: res.TXT,
			},
			ObservedAt: time.Now(), Freshness: 0,
			Generation: gen, SourceInterface: c.opts.Interface,
		})
	}()
}

func (c *AvahiCollector) emit(events chan<- Event, e Event) {
	select {
	case events <- e:
	default:
		c.dropped.Add(1)
	}
}

// ScriptedCollector is a test double that replays a fixed event list
// and then blocks until ctx is done.
type ScriptedCollector struct {
	Events []Event
}

func (s ScriptedCollector) Run(ctx context.Context, events chan<- Event) error {
	for _, e := range s.Events {
		select {
		case events <- e:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	<-ctx.Done()
	return ctx.Err()
}
