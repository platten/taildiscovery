package catalog

import (
	"errors"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/platten/taildiscovery/internal/model"
	"github.com/platten/taildiscovery/internal/policy"
)

var testPolicy = policy.Policy{Rules: []policy.Rule{{
	ServiceType: "_ssh._tcp", Ports: []int{22},
	AddressCIDRs: []netip.Prefix{netip.MustParsePrefix("192.168.50.0/24")},
	TXTKeys:      []string{"desc"},
}}}

func newRegistry(clock Clock, maxServices int) *Registry {
	return New(Options{
		Clock: clock, Site: "home", Policy: testPolicy,
		MaxServices: maxServices, DefaultLease: 120 * time.Second, MaxLease: 300 * time.Second,
		MaxAddresses: 4, MaxTXTBytes: 1024,
	})
}

func obs(instance string) policy.Observation {
	return policy.Observation{
		Type: "_ssh._tcp", Instance: instance,
		Addresses: []netip.Addr{netip.MustParseAddr("192.168.50.10")},
		Port:      22, TXT: map[string]string{"desc": "x"},
	}
}

var scopeAll = Scope{ID: "peer-a", Tag: "tag:importer", Site: "home", MaxServices: 100}

// CAT-01: insert/update/remove returns expected authorized snapshot.
func TestInsertUpdateRemove(t *testing.T) {
	clk := NewFakeClock(time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC))
	r := newRegistry(clk, 10)
	ok, err := r.Put(Input{Observation: obs("pi"), ObservedAt: clk.Now()})
	if err != nil || !ok {
		t.Fatalf("Put = %v, %v", ok, err)
	}
	recs := r.Snapshot(scopeAll)
	if len(recs) != 1 || recs[0].Instance != "pi" {
		t.Fatalf("Snapshot = %+v", recs)
	}
	if recs[0].LeaseRemaining != 120*time.Second {
		t.Fatalf("lease remaining = %v, want 120s", recs[0].LeaseRemaining)
	}
	// Update payload via fresh observation.
	updated := obs("pi")
	updated.TXT = map[string]string{"desc": "changed"}
	if ok, err := r.Put(Input{Observation: updated, ObservedAt: clk.Now(), Freshness: 60 * time.Second}); err != nil || !ok {
		t.Fatalf("update Put = %v, %v", ok, err)
	}
	recs = r.Snapshot(scopeAll)
	if len(recs) != 1 || recs[0].TXT["desc"] != "changed" {
		t.Fatalf("after update: %+v", recs)
	}
	r.Remove(recs[0].ID, clk.Now())
	if got := r.Snapshot(scopeAll); len(got) != 0 {
		t.Fatalf("after Remove: %+v", got)
	}
}

// CAT-02: expired record omitted at exact deadline; lease remaining never negative or above cap.
func TestExpiryAtExactDeadline(t *testing.T) {
	clk := NewFakeClock(time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC))
	r := newRegistry(clk, 10)
	if _, err := r.Put(Input{Observation: obs("pi"), ObservedAt: clk.Now()}); err != nil {
		t.Fatal(err)
	}
	clk.Advance(119 * time.Second)
	if got := r.Snapshot(scopeAll); len(got) != 1 || got[0].LeaseRemaining != time.Second {
		t.Fatalf("at +119s: %+v", got)
	}
	clk.Advance(time.Second) // exactly at deadline
	if got := r.Snapshot(scopeAll); len(got) != 0 {
		t.Fatalf("at exact deadline: %+v, want empty", got)
	}
	// Freshness evidence caps lease below default.
	if _, err := r.Put(Input{Observation: obs("pi2"), ObservedAt: clk.Now(), Freshness: 10 * time.Second}); err != nil {
		t.Fatal(err)
	}
	if got := r.Snapshot(scopeAll); len(got) != 1 || got[0].LeaseRemaining != 10*time.Second {
		t.Fatalf("freshness cap: %+v", got)
	}
	// Freshness above max lease is capped.
	if _, err := r.Put(Input{Observation: obs("pi3"), ObservedAt: clk.Now(), Freshness: time.Hour}); err != nil {
		t.Fatal(err)
	}
	for _, rec := range r.Snapshot(scopeAll) {
		if rec.LeaseRemaining > 300*time.Second || rec.LeaseRemaining < 0 {
			t.Fatalf("lease %v out of bounds", rec.LeaseRemaining)
		}
	}
}

// CAT-03: duplicate stale event cannot extend deadline or resurrect removed entry.
func TestStaleDuplicateCannotExtendOrResurrect(t *testing.T) {
	clk := NewFakeClock(time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC))
	r := newRegistry(clk, 10)
	if _, err := r.Put(Input{Observation: obs("pi"), ObservedAt: clk.Now()}); err != nil {
		t.Fatal(err)
	}
	clk.Advance(100 * time.Second)
	// Duplicate without freshness evidence: must not extend deadline.
	if ok, err := r.Put(Input{Observation: obs("pi"), ObservedAt: clk.Now()}); err != nil || !ok {
		t.Fatalf("duplicate Put = %v, %v", ok, err)
	}
	clk.Advance(20 * time.Second) // original deadline (120s) passes
	if got := r.Snapshot(scopeAll); len(got) != 0 {
		t.Fatalf("stale duplicate extended lease: %+v", got)
	}
	// Removal then stale event with older ObservedAt must not resurrect.
	if _, err := r.Put(Input{Observation: obs("pi"), ObservedAt: clk.Now(), Freshness: time.Minute}); err != nil {
		t.Fatal(err)
	}
	recs := r.Snapshot(scopeAll)
	r.Remove(recs[0].ID, clk.Now())
	stale := clk.Now().Add(-time.Second)
	if ok, _ := r.Put(Input{Observation: obs("pi"), ObservedAt: stale, Freshness: time.Minute}); ok {
		t.Fatal("stale event resurrected removed entry")
	}
	if got := r.Snapshot(scopeAll); len(got) != 0 {
		t.Fatalf("resurrected: %+v", got)
	}
	// Fresh event after removal is accepted.
	clk.Advance(time.Second)
	if ok, err := r.Put(Input{Observation: obs("pi"), ObservedAt: clk.Now(), Freshness: time.Minute}); err != nil || !ok {
		t.Fatalf("fresh re-add = %v, %v", ok, err)
	}
}

// CAT-04: registry cap enforced with many concurrent events; expired reclaimed.
func TestCapEnforcedConcurrentAndExpiredReclaimed(t *testing.T) {
	clk := NewFakeClock(time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC))
	r := newRegistry(clk, 5)
	var wg sync.WaitGroup
	var mu sync.Mutex
	var capErrs int
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			_, err := r.Put(Input{Observation: obs("pi-" + string(rune('a'+i))), ObservedAt: clk.Now()})
			if errors.Is(err, ErrCapExceeded) {
				mu.Lock()
				capErrs++
				mu.Unlock()
			} else if err != nil {
				t.Errorf("Put error: %v", err)
			}
		}(i)
	}
	wg.Wait()
	if got := len(r.Snapshot(scopeAll)); got != 5 {
		t.Fatalf("count = %d, want cap 5", got)
	}
	if capErrs == 0 {
		t.Fatal("expected some cap rejections")
	}
	// Expire everything, then a new insert reclaims space.
	clk.Advance(121 * time.Second)
	if _, err := r.Put(Input{Observation: obs("fresh"), ObservedAt: clk.Now()}); err != nil {
		t.Fatalf("reclaim after expiry: %v", err)
	}
	if got := r.Snapshot(scopeAll); len(got) != 1 || got[0].Instance != "fresh" {
		t.Fatalf("after reclaim: %+v", got)
	}
}

// CAT-05: snapshot copies cannot mutate stored data or peer view.
func TestSnapshotIsDeepCopy(t *testing.T) {
	clk := NewFakeClock(time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC))
	r := newRegistry(clk, 10)
	if _, err := r.Put(Input{Observation: obs("pi"), ObservedAt: clk.Now()}); err != nil {
		t.Fatal(err)
	}
	first := r.Snapshot(scopeAll)
	first[0].TXT["desc"] = "tampered"
	first[0].Addresses[0] = netip.MustParseAddr("192.168.50.99")
	second := r.Snapshot(scopeAll)
	if second[0].TXT["desc"] != "x" || second[0].Addresses[0].String() != "192.168.50.10" {
		t.Fatalf("snapshot mutation leaked into registry: %+v", second[0])
	}
}

// CAT-06: two scopes receive only allowed subsets; no unauthorized count leakage.
func TestScopesSeeOnlyAllowedSubsets(t *testing.T) {
	clk := NewFakeClock(time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC))
	r := newRegistry(clk, 10)
	if _, err := r.Put(Input{Observation: obs("pi"), ObservedAt: clk.Now()}); err != nil {
		t.Fatal(err)
	}
	sshOnly := Scope{ID: "peer-ssh", Tag: "tag:importer", Site: "home", MaxServices: 100, AllowedTypes: []string{"_ssh._tcp"}}
	none := Scope{ID: "peer-none", Tag: "tag:importer", Site: "home", MaxServices: 100, AllowedTypes: []string{"_http._tcp"}}
	if got := r.Snapshot(sshOnly); len(got) != 1 {
		t.Fatalf("sshOnly scope: %+v", got)
	}
	if got := r.Snapshot(none); len(got) != 0 {
		t.Fatalf("none scope leaked: %+v", got)
	}
	capped := Scope{ID: "peer-cap", Tag: "tag:importer", Site: "home", MaxServices: 0}
	if got := r.Snapshot(capped); len(got) != 0 {
		t.Fatalf("zero-cap scope: %+v", got)
	}
	// Per-scope revision: none-scope must not observe mutations to
	// records it cannot see.
	_, revBefore, _ := r.SnapshotWithRevision(none)
	if _, err := r.Put(Input{Observation: obs("pi2"), ObservedAt: clk.Now()}); err != nil {
		t.Fatal(err)
	}
	_, revAfter, _ := r.SnapshotWithRevision(none)
	if revBefore != revAfter {
		t.Fatalf("unrelated scope revision changed: %d -> %d", revBefore, revAfter)
	}
	_, revSSH, _ := r.SnapshotWithRevision(sshOnly)
	if revSSH <= revBefore {
		t.Fatalf("ssh scope revision should advance: %d (before %d)", revSSH, revBefore)
	}
}

// CAT-07: epoch changes on startup/reset; revision monotonic within epoch.
func TestEpochAndRevision(t *testing.T) {
	clk := NewFakeClock(time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC))
	r := newRegistry(clk, 10)
	_, rev1, epoch1 := r.SnapshotWithRevision(scopeAll)
	if _, err := r.Put(Input{Observation: obs("pi"), ObservedAt: clk.Now()}); err != nil {
		t.Fatal(err)
	}
	_, rev2, epoch2 := r.SnapshotWithRevision(scopeAll)
	if epoch1 != epoch2 || rev2 <= rev1 {
		t.Fatalf("epoch %q/%q revision %d -> %d", epoch1, epoch2, rev1, rev2)
	}
	r.Reset()
	if got := r.Snapshot(scopeAll); len(got) != 0 {
		t.Fatalf("after reset: %+v", got)
	}
	_, _, epoch3 := r.SnapshotWithRevision(scopeAll)
	if epoch3 == epoch1 {
		t.Fatal("epoch did not change on reset")
	}
}

// CAT-08: race/cancellation safety is exercised by -race runs of the
// concurrent cap test; bounded queue behavior lives in internal/app.
func TestDeniedObservationNotStored(t *testing.T) {
	clk := NewFakeClock(time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC))
	r := newRegistry(clk, 10)
	bad := obs("pi")
	bad.Type = "_http._tcp"
	if ok, err := r.Put(Input{Observation: bad, ObservedAt: clk.Now()}); ok || err != nil {
		t.Fatalf("denied Put = %v, %v", ok, err)
	}
	if got := r.Snapshot(scopeAll); len(got) != 0 {
		t.Fatalf("denied record stored: %+v", got)
	}
	// Records are sorted deterministically by ID.
	for _, name := range []string{"zeta", "alpha", "mid"} {
		if _, err := r.Put(Input{Observation: obs(name), ObservedAt: clk.Now()}); err != nil {
			t.Fatal(err)
		}
	}
	recs := r.Snapshot(scopeAll)
	for i := 1; i < len(recs); i++ {
		if recs[i-1].ID > recs[i].ID {
			t.Fatalf("snapshot not sorted: %v", recs)
		}
	}
	_ = model.ComputeID
}
