// Package reconcile derives desired publication state from validated
// snapshots, applies the importer's own policy, and drives a Publisher
// idempotently. It never extends leases on stale data, never applies a
// partial snapshot, and withdraws on authorization loss or sync-loss
// cutoff. It holds no persisted state: a fresh process starts empty.
package reconcile

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"hash/fnv"
	"sort"
	"sync"
	"time"

	"github.com/platten/taildiscovery/internal/catalog"
	"github.com/platten/taildiscovery/internal/model"
	"github.com/platten/taildiscovery/internal/policy"
	"github.com/platten/taildiscovery/internal/protocol"
	"github.com/platten/taildiscovery/internal/publish"
)

// ErrRollback indicates an epoch/revision regression or a same-revision
// snapshot whose content changed.
var ErrRollback = errors.New("snapshot revision rollback")

// ErrInvalidSnapshot indicates a snapshot that must not be applied at all.
var ErrInvalidSnapshot = errors.New("invalid snapshot")

// Options configures an Engine.
type Options struct {
	Policy       policy.Policy
	ExpectedSite string // exporter site this importer trusts
	OwnSite      string // prefix applied to published instance names
	Limits       model.Limits
	Publisher    publish.Publisher
	Clock        catalog.Clock
}

// Engine tracks desired state and drives a Publisher.
type Engine struct {
	opts Options

	mu              sync.Mutex
	applied         []publish.Publication
	expiries        map[string]time.Time
	lastEpoch       string
	lastRevision    uint64
	hasRevision     bool
	lastFingerprint uint64
	lastSuccess     time.Time
}

func New(opts Options) *Engine {
	if opts.Clock == nil {
		opts.Clock = catalog.RealClock{}
	}
	return &Engine{opts: opts, expiries: make(map[string]time.Time)}
}

// Apply validates the whole snapshot and reconciles desired publications.
// Import-policy denials drop individual records; structural problems
// (wrong schema/site, revision rollback) reject the snapshot entirely.
// Repeated identical content makes no publisher calls.
func (e *Engine) Apply(ctx context.Context, snap protocol.Snapshot, now time.Time) error {
	if snap.SchemaVersion != protocol.SchemaVersion {
		return fmt.Errorf("%w: schema %d", ErrInvalidSnapshot, snap.SchemaVersion)
	}
	if snap.Site != e.opts.ExpectedSite {
		return fmt.Errorf("%w: site %q, want %q", ErrInvalidSnapshot, snap.Site, e.opts.ExpectedSite)
	}
	if len(snap.Records) > protocol.MaxRecords {
		return fmt.Errorf("%w: too many records", ErrInvalidSnapshot)
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.hasRevision && snap.Epoch == e.lastEpoch {
		if snap.Revision < e.lastRevision {
			return fmt.Errorf("%w: revision %d < %d", ErrRollback, snap.Revision, e.lastRevision)
		}
		// Same-revision content change is checked after fingerprinting.
	}
	desired := make([]publish.Publication, 0, len(snap.Records))
	for _, rec := range snap.Records {
		if rec.Site != snap.Site {
			return fmt.Errorf("%w: record %q site %q differs from snapshot site %q", ErrInvalidSnapshot, rec.ID, rec.Site, snap.Site)
		}
		filtered, ok := policy.EvaluateImport(rec, e.opts.ExpectedSite, e.opts.Policy, e.opts.Limits)
		if !ok {
			continue // import policy denial: drop this record only
		}
		desired = append(desired, publish.Publication{
			ID: filtered.ID, Type: filtered.Type,
			Instance: prefixInstance(e.opts.OwnSite, filtered.Instance),
			Target:   filtered.Target, Addresses: filtered.Addresses,
			Port: filtered.Port, TXT: filtered.TXT,
			LeaseRemaining: filtered.LeaseRemaining,
		})
	}
	sort.Slice(desired, func(i, j int) bool { return desired[i].ID < desired[j].ID })
	fp := fingerprint(desired)
	if e.hasRevision && snap.Epoch == e.lastEpoch && snap.Revision == e.lastRevision && fp != e.lastFingerprint {
		return fmt.Errorf("%w: same revision %d with changed content", ErrRollback, snap.Revision)
	}
	// Refresh lease expiries even when content is unchanged.
	expiries := make(map[string]time.Time, len(desired))
	for _, d := range desired {
		expiries[d.ID] = now.Add(d.LeaseRemaining)
	}
	e.expiries = expiries
	e.lastSuccess = now
	if fp == e.lastFingerprint && e.hasRevision && snap.Epoch == e.lastEpoch {
		e.lastRevision = snap.Revision
		return nil
	}
	if err := e.opts.Publisher.Reconcile(ctx, desired); err != nil {
		return fmt.Errorf("reconcile: %w", err)
	}
	e.applied = desired
	e.lastFingerprint = fp
	e.lastEpoch = snap.Epoch
	e.lastRevision = snap.Revision
	e.hasRevision = true
	return nil
}

// Expire removes desired publications whose lease has elapsed, driving
// the publisher only when the surviving set actually changes.
func (e *Engine) Expire(ctx context.Context, now time.Time) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if len(e.applied) == 0 {
		return nil
	}
	var survivors []publish.Publication
	for _, d := range e.applied {
		if exp, ok := e.expiries[d.ID]; ok && exp.After(now) {
			survivors = append(survivors, d)
		}
	}
	if len(survivors) == len(e.applied) {
		return nil
	}
	if err := e.opts.Publisher.Reconcile(ctx, survivors); err != nil {
		return fmt.Errorf("expire: %w", err)
	}
	e.applied = survivors
	e.lastFingerprint = fingerprint(survivors)
	return nil
}

// CheckSyncLoss withdraws everything once the last successful sync is
// older than cutoff. It reports whether a withdrawal happened.
func (e *Engine) CheckSyncLoss(ctx context.Context, now time.Time, cutoff time.Duration) (bool, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.lastSuccess.IsZero() || now.Sub(e.lastSuccess) <= cutoff {
		return false, nil
	}
	if err := e.withdrawLocked(ctx); err != nil {
		return false, err
	}
	return true, nil
}

// WithdrawAll withdraws all owned publications and clears local state.
func (e *Engine) WithdrawAll(ctx context.Context) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.withdrawLocked(ctx)
}

func (e *Engine) withdrawLocked(ctx context.Context) error {
	if err := e.opts.Publisher.WithdrawAll(ctx); err != nil {
		return fmt.Errorf("withdraw: %w", err)
	}
	e.applied = nil
	e.expiries = make(map[string]time.Time)
	e.hasRevision = false
	e.lastFingerprint = 0
	e.lastSuccess = time.Time{}
	return nil
}

func fingerprint(desired []publish.Publication) uint64 {
	h := fnv.New64a()
	for _, d := range desired {
		fmt.Fprintf(h, "%s|%s|%s|%s|%d|%v|%v\n", d.ID, d.Type, d.Instance, d.Target, d.Port, d.Addresses, d.TXT)
	}
	return h.Sum64()
}

// prefixInstance makes a published instance name readable and
// site-prefixed, staying within the 63-byte instance limit.
func prefixInstance(site, instance string) string {
	if site == "" {
		return instance
	}
	full := site + "-" + instance
	if len(full) <= model.MaxInstanceLen {
		return full
	}
	sum := sha256.Sum256([]byte(instance))
	suffix := "-" + hex.EncodeToString(sum[:4])
	keep := model.MaxInstanceLen - len(site) - 1 - len(suffix)
	if keep < 1 {
		keep = 1
	}
	return site + "-" + instance[:keep] + suffix
}
