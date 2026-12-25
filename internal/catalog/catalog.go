// Package catalog is the bounded, in-memory registry of policy-approved
// service records. A single mutex owns all state. Entries expire by
// lease; observations without freshness evidence never extend an existing
// deadline; removals leave bounded tombstones so stale events cannot
// resurrect entries. The epoch changes on every (re)start and the
// registry starts empty — no live advertisement is rebuilt from disk.
package catalog

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"hash/fnv"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/platten/taildiscovery/internal/model"
	"github.com/platten/taildiscovery/internal/policy"
)

// ErrCapExceeded is returned when the registry is at capacity and no
// expired entries can be reclaimed.
var ErrCapExceeded = errors.New("catalogue at capacity")

// Clock abstracts time so registry behavior is deterministic in tests.
type Clock interface {
	Now() time.Time
}

// RealClock reports wall-clock time.
type RealClock struct{}

func (RealClock) Now() time.Time { return time.Now() }

// FakeClock is a manually advanced clock for deterministic tests.
type FakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func NewFakeClock(t time.Time) *FakeClock { return &FakeClock{now: t} }

func (c *FakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

// Advance moves the clock forward by d.
func (c *FakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

// Scope describes one authorized peer view. AllowedTypes empty means all
// types (still capped by MaxServices). Snapshots for a scope never reveal
// records outside the scope and revisions are per scope.
type Scope struct {
	ID           string
	Tag          string
	Site         string
	MaxServices  int
	AllowedTypes []string
}

func (s Scope) key() string {
	types := append([]string(nil), s.AllowedTypes...)
	sort.Strings(types)
	return s.ID + "\x00" + s.Tag + "\x00" + s.Site + "\x00" + fmt.Sprintf("%d", s.MaxServices) + "\x00" + strings.Join(types, ",")
}

// Input is one discovery observation plus freshness evidence. Freshness
// <= 0 means no freshness evidence was available.
type Input struct {
	Observation policy.Observation
	ObservedAt  time.Time
	Freshness   time.Duration
}

// Options configures a Registry.
type Options struct {
	Clock        Clock
	Site         string
	Policy       policy.Policy
	MaxServices  int
	DefaultLease time.Duration
	MaxLease     time.Duration
	MaxAddresses int
	MaxTXTBytes  int
}

type entry struct {
	record   model.ServiceRecord
	deadline time.Time
}

// Registry is a bounded, clock-driven catalogue.
type Registry struct {
	mu       sync.Mutex
	clock    Clock
	site     string
	pol      policy.Policy
	lims     model.Limits
	maxSvc   int
	defLease time.Duration
	maxLease time.Duration

	entries    map[string]*entry
	tombstones map[string]time.Time
	epoch      string
	scopeRev   map[string]uint64
	scopeHash  map[string]uint64
}

func New(opts Options) *Registry {
	if opts.Clock == nil {
		opts.Clock = RealClock{}
	}
	if opts.MaxServices <= 0 {
		opts.MaxServices = 1
	}
	if opts.DefaultLease <= 0 {
		opts.DefaultLease = time.Minute
	}
	if opts.MaxLease < opts.DefaultLease {
		opts.MaxLease = opts.DefaultLease
	}
	r := &Registry{
		clock: opts.Clock, site: opts.Site, pol: opts.Policy,
		lims:   model.Limits{MaxAddresses: opts.MaxAddresses, MaxTXTBytes: opts.MaxTXTBytes, MaxLease: opts.MaxLease},
		maxSvc: opts.MaxServices, defLease: opts.DefaultLease, maxLease: opts.MaxLease,
		entries: make(map[string]*entry), tombstones: make(map[string]time.Time),
		scopeRev: make(map[string]uint64), scopeHash: make(map[string]uint64),
	}
	r.Reset()
	return r
}

// Reset clears all state and starts a new epoch.
func (r *Registry) Reset() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.entries = make(map[string]*entry)
	r.tombstones = make(map[string]time.Time)
	r.scopeRev = make(map[string]uint64)
	r.scopeHash = make(map[string]uint64)
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		// Fall back to time-based epoch; uniqueness is best-effort here.
		r.epoch = hex.EncodeToString([]byte(time.Now().Format(time.RFC3339Nano)))
		return
	}
	r.epoch = hex.EncodeToString(b[:])
}

// Epoch returns the current epoch identifier.
func (r *Registry) Epoch() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.epoch
}

// Put evaluates the observation under the export policy and stores the
// resulting record if it is new or an update. It returns false (and no
// error) when policy denies the observation. A duplicate without
// freshness evidence updates the payload but never extends the deadline.
func (r *Registry) Put(in Input) (bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.clock.Now()
	if in.ObservedAt.IsZero() {
		in.ObservedAt = now
	}
	rec, ok := policy.EvaluateExport(r.site, in.Observation, r.pol, r.lims)
	if !ok {
		return false, nil
	}
	if removedAt, tombstoned := r.tombstones[rec.ID]; tombstoned && !in.ObservedAt.After(removedAt) {
		return false, nil // stale event for a removed entry
	}
	var deadline time.Time
	switch {
	case in.Freshness > 0:
		deadline = in.ObservedAt.Add(in.Freshness)
		if capDeadline := now.Add(r.maxLease); deadline.After(capDeadline) {
			deadline = capDeadline
		}
	default:
		deadline = now.Add(r.defLease)
		if deadline.After(now.Add(r.maxLease)) {
			deadline = now.Add(r.maxLease)
		}
	}
	if !deadline.After(now) {
		return false, nil // already expired on arrival
	}
	if existing, exists := r.entries[rec.ID]; exists {
		// Without freshness evidence a duplicate may never extend expiry.
		if in.Freshness > 0 && deadline.After(existing.deadline) {
			existing.deadline = deadline
		}
		existing.record = rec.Clone()
		return true, nil
	}
	if len(r.entries) >= r.maxSvc {
		r.pruneExpiredLocked(now)
		if len(r.entries) >= r.maxSvc {
			return false, ErrCapExceeded
		}
	}
	delete(r.tombstones, rec.ID)
	r.entries[rec.ID] = &entry{record: rec.Clone(), deadline: deadline}
	return true, nil
}

// Remove withdraws a record immediately and records a bounded tombstone
// so a stale event observed before the removal cannot resurrect it.
func (r *Registry) Remove(id string, at time.Time) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if at.IsZero() {
		at = r.clock.Now()
	}
	delete(r.entries, id)
	r.tombstones[id] = at
	if len(r.tombstones) > r.maxSvc {
		// Evict the oldest tombstone; the map stays bounded by capacity.
		var oldestID string
		var oldest time.Time
		for k, v := range r.tombstones {
			if oldestID == "" || v.Before(oldest) {
				oldestID, oldest = k, v
			}
		}
		delete(r.tombstones, oldestID)
	}
}

// Snapshot returns deep copies of the unexpired records visible to scope,
// sorted by ID. It never includes a count of records outside the scope.
func (r *Registry) Snapshot(scope Scope) []model.ServiceRecord {
	recs, _, _ := r.SnapshotWithRevision(scope)
	return recs
}

// SnapshotWithRevision returns the scope's records plus a per-scope
// revision that advances only when the visible content changes, and the
// current epoch. Lease-only changes do not advance the revision.
func (r *Registry) SnapshotWithRevision(scope Scope) ([]model.ServiceRecord, uint64, string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.clock.Now()
	r.pruneExpiredLocked(now)
	var allowed map[string]bool
	if len(scope.AllowedTypes) > 0 {
		allowed = make(map[string]bool, len(scope.AllowedTypes))
		for _, t := range scope.AllowedTypes {
			allowed[t] = true
		}
	}
	ids := make([]string, 0, len(r.entries))
	for id, e := range r.entries {
		if allowed != nil && !allowed[e.record.Type] {
			continue
		}
		ids = append(ids, id)
	}
	sort.Strings(ids)
	if scope.MaxServices >= 0 && len(ids) > scope.MaxServices {
		ids = ids[:scope.MaxServices]
	}
	recs := make([]model.ServiceRecord, 0, len(ids))
	h := fnv.New64a()
	for _, id := range ids {
		e := r.entries[id]
		rec := e.record.Clone()
		remaining := e.deadline.Sub(now)
		if remaining < 0 {
			remaining = 0
		}
		if remaining > r.maxLease {
			remaining = r.maxLease
		}
		rec.LeaseRemaining = remaining
		// Hash content only (not lease), so lease decay alone does not
		// advance the revision.
		fmt.Fprintf(h, "%s|%s|%s|%s|%d|%v|%v\n", rec.ID, rec.Type, rec.Instance, rec.Target, rec.Port, rec.Addresses, rec.TXT)
		recs = append(recs, rec)
	}
	key := scope.key()
	if prev, seen := r.scopeHash[key]; !seen || prev != h.Sum64() {
		r.scopeHash[key] = h.Sum64()
		r.scopeRev[key]++
	}
	return recs, r.scopeRev[key], r.epoch
}

// Count returns the number of unexpired entries (any scope).
func (r *Registry) Count() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.pruneExpiredLocked(r.clock.Now())
	return len(r.entries)
}

func (r *Registry) pruneExpiredLocked(now time.Time) {
	for id, e := range r.entries {
		if !e.deadline.After(now) {
			delete(r.entries, id)
		}
	}
}
