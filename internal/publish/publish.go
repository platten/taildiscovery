// Package publish turns approved desired state into DNS-SD
// advertisements on one explicitly configured interface. The Avahi
// adapter works against a transport interface; the real D-Bus transport
// is a Linux integration adapter (milestone 6 gate). Publications never
// remap targets to a proxy: they advertise the approved original IP.
package publish

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"sync"
	"time"

	"github.com/platten/taildiscovery/internal/discovery"
	"github.com/platten/taildiscovery/internal/model"
)

// Publication is one desired advertisement. Instance is site-prefixed and
// Target is the origin-derived .local host name; Addresses and Port are
// the approved original routable endpoint.
type Publication struct {
	ID             string
	Type           string
	Instance       string
	Target         string
	Addresses      []netip.Addr
	Port           int
	TXT            map[string]string
	LeaseRemaining time.Duration
}

// Clone returns a deep copy.
func (p Publication) Clone() Publication {
	c := p
	if p.Addresses != nil {
		c.Addresses = append([]netip.Addr(nil), p.Addresses...)
	}
	if p.TXT != nil {
		c.TXT = make(map[string]string, len(p.TXT))
		for k, v := range p.TXT {
			c.TXT[k] = v
		}
	}
	return c
}

// Equal compares publication content, ignoring LeaseRemaining (leases
// decay on their own; content changes drive re-publication).
func (p Publication) Equal(other Publication) bool {
	if p.ID != other.ID || p.Type != other.Type || p.Instance != other.Instance ||
		p.Target != other.Target || p.Port != other.Port {
		return false
	}
	if len(p.Addresses) != len(other.Addresses) {
		return false
	}
	for i := range p.Addresses {
		if p.Addresses[i] != other.Addresses[i] {
			return false
		}
	}
	if len(p.TXT) != len(other.TXT) {
		return false
	}
	for k, v := range p.TXT {
		if other.TXT[k] != v {
			return false
		}
	}
	return true
}

// Publisher reconciles desired publications and can withdraw everything
// it owns.
type Publisher interface {
	Reconcile(ctx context.Context, desired []Publication) error
	WithdrawAll(ctx context.Context) error
}

// ErrCollision indicates a publication name already exists locally.
var ErrCollision = errors.New("publication name collision")

// ServiceTransport is the minimal daemon boundary for publication.
type ServiceTransport interface {
	Add(ctx context.Context, ifindex int, p Publication) (group string, err error)
	Remove(ctx context.Context, group string) error
}

// AvahiPublisher publishes on exactly one interface index.
type AvahiPublisher struct {
	ifindex   int
	transport ServiceTransport

	mu      sync.Mutex
	applied map[string]Publication
	groups  map[string]string // publication ID -> daemon group
}

// NewAvahiPublisher resolves the interface name to an ifindex up front;
// it refuses to construct (and therefore publish) when the interface is
// missing.
func NewAvahiPublisher(resolver discovery.InterfaceResolver, transport ServiceTransport, iface string) (*AvahiPublisher, error) {
	idx, err := resolver.Index(iface)
	if err != nil {
		return nil, fmt.Errorf("publish: resolve interface %q: %w", iface, err)
	}
	if idx <= 0 || transport == nil {
		return nil, fmt.Errorf("publish: invalid interface index %d or nil transport", idx)
	}
	return &AvahiPublisher{
		ifindex: idx, transport: transport,
		applied: make(map[string]Publication), groups: make(map[string]string),
	}, nil
}

// Reconcile makes the daemon's owned state match desired. Changed
// publications are removed then re-added; on any transport error the
// operation returns an error and the failed publication is not recorded
// as applied. Identical desired state makes no transport calls.
func (p *AvahiPublisher) Reconcile(ctx context.Context, desired []Publication) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	// Validate every publication before touching the daemon.
	for _, d := range desired {
		if err := validatePublication(d); err != nil {
			return err
		}
	}
	want := make(map[string]Publication, len(desired))
	for _, d := range desired {
		if _, dup := want[d.ID]; dup {
			return fmt.Errorf("publish: duplicate publication id %q", d.ID)
		}
		want[d.ID] = d.Clone()
	}
	// Withdraw publications no longer desired, or whose content changed.
	for id, cur := range p.applied {
		next, ok := want[id]
		if !ok || !cur.Equal(next) {
			if group, owned := p.groups[id]; owned {
				if err := p.transport.Remove(ctx, group); err != nil {
					return fmt.Errorf("publish: remove %q: %w", id, err)
				}
				delete(p.groups, id)
			}
			delete(p.applied, id)
		}
	}
	for id, d := range want {
		if _, ok := p.applied[id]; ok {
			continue
		}
		group, err := p.transport.Add(ctx, p.ifindex, d.Clone())
		if err != nil {
			return fmt.Errorf("publish: add %q: %w", id, err)
		}
		p.groups[id] = group
		p.applied[id] = d.Clone()
	}
	return nil
}

// WithdrawAll removes every owned publication and clears local state.
func (p *AvahiPublisher) WithdrawAll(ctx context.Context) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	var firstErr error
	for id, group := range p.groups {
		if err := p.transport.Remove(ctx, group); err != nil && firstErr == nil {
			firstErr = fmt.Errorf("publish: withdraw %q: %w", id, err)
		}
		delete(p.groups, id)
	}
	p.applied = make(map[string]Publication)
	return firstErr
}

func validatePublication(p Publication) error {
	if p.ID == "" {
		return errors.New("publish: empty publication id")
	}
	if _, err := model.NormalizeServiceType(p.Type); err != nil {
		return err
	}
	if err := model.ValidateInstance(p.Instance); err != nil {
		return err
	}
	if err := model.ValidateTarget(p.Target); err != nil {
		return err
	}
	if p.Port < 1 || p.Port > 65535 {
		return fmt.Errorf("publish: port %d out of range", p.Port)
	}
	if len(p.Addresses) == 0 || len(p.Addresses) > 8 {
		return fmt.Errorf("publish: address count %d out of range", len(p.Addresses))
	}
	for _, a := range p.Addresses {
		if err := model.ValidatePrivateIPv4(a); err != nil {
			return err
		}
	}
	return nil
}

// FakePublisher records reconcile calls for tests.
type FakePublisher struct {
	mu          sync.Mutex
	calls       [][]Publication
	applied     []Publication
	withdrawals int
	failNext    int
}

func NewFakePublisher() *FakePublisher { return &FakePublisher{} }

func (f *FakePublisher) FailNext(n int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.failNext += n
}

func (f *FakePublisher) Reconcile(ctx context.Context, desired []Publication) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failNext > 0 {
		f.failNext--
		return errors.New("fake publisher failure")
	}
	clone := make([]Publication, len(desired))
	for i, d := range desired {
		clone[i] = d.Clone()
	}
	f.calls = append(f.calls, clone)
	f.applied = clone
	return nil
}

func (f *FakePublisher) WithdrawAll(ctx context.Context) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.withdrawals++
	f.applied = nil
	return nil
}

// Calls returns a copy of recorded reconcile arguments.
func (f *FakePublisher) Calls() [][]Publication {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([][]Publication, len(f.calls))
	for i, c := range f.calls {
		out[i] = append([]Publication(nil), c...)
	}
	return out
}

// Applied returns the last successfully reconciled desired state.
func (f *FakePublisher) Applied() []Publication {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]Publication(nil), f.applied...)
}

// Withdrawals returns the number of WithdrawAll calls.
func (f *FakePublisher) Withdrawals() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.withdrawals
}
