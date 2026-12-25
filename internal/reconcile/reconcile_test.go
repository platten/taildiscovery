package reconcile

import (
	"context"
	"errors"
	"net/netip"
	"testing"
	"time"

	"github.com/platten/taildiscovery/internal/catalog"
	"github.com/platten/taildiscovery/internal/model"
	"github.com/platten/taildiscovery/internal/policy"
	"github.com/platten/taildiscovery/internal/protocol"
	"github.com/platten/taildiscovery/internal/publish"
)

var impPolicy = policy.Policy{Rules: []policy.Rule{{
	ServiceType: "_ssh._tcp", Ports: []int{22},
	AddressCIDRs: []netip.Prefix{netip.MustParsePrefix("192.168.50.0/24")},
	TXTKeys:      []string{"desc"},
}}}

var impLims = model.Limits{MaxAddresses: 4, MaxTXTBytes: 1024, MaxLease: 300 * time.Second}

func exportedRecord(instance string, lease time.Duration) model.ServiceRecord {
	return model.ServiceRecord{
		ID: model.ComputeID("home", "_ssh._tcp", instance), Site: "home",
		Type: "_ssh._tcp", Instance: instance, Target: "home-abc.local",
		Addresses: []netip.Addr{netip.MustParseAddr("192.168.50.10")},
		Port:      22, TXT: map[string]string{"desc": "x", "version": "1"},
		LeaseRemaining: lease,
	}
}

func snap(epoch string, revision uint64, records ...model.ServiceRecord) protocol.Snapshot {
	return protocol.Snapshot{
		SchemaVersion: 1, Site: "home", Epoch: epoch, Revision: revision,
		GeneratedAt: time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC), Records: records,
	}
}

func newEngine(pub publish.Publisher, clk catalog.Clock) *Engine {
	return New(Options{Policy: impPolicy, ExpectedSite: "home", OwnSite: "remote", Limits: impLims, Publisher: pub, Clock: clk})
}

func at(t *testing.T, e *Engine, s protocol.Snapshot, now time.Time) error {
	t.Helper()
	return e.Apply(context.Background(), s, now)
}

// IMP-01: authorized snapshot yields desired scoped publication.
func TestApplyProducesPublication(t *testing.T) {
	clk := catalog.NewFakeClock(time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC))
	fp := publish.NewFakePublisher()
	e := newEngine(fp, clk)
	if err := at(t, e, snap("e1", 1, exportedRecord("pi", time.Minute)), clk.Now()); err != nil {
		t.Fatal(err)
	}
	applied := fp.Applied()
	if len(applied) != 1 {
		t.Fatalf("applied = %+v", applied)
	}
	p := applied[0]
	if p.Instance != "remote-pi" {
		t.Fatalf("instance = %q, want site-prefixed remote-pi", p.Instance)
	}
	if p.Port != 22 || p.Addresses[0].String() != "192.168.50.10" || p.Target != "home-abc.local" {
		t.Fatalf("publication endpoint wrong: %+v", p)
	}
	if _, ok := p.TXT["version"]; ok {
		t.Fatalf("unapproved TXT retained: %v", p.TXT)
	}
	if p.TXT["desc"] != "x" {
		t.Fatalf("approved TXT missing: %v", p.TXT)
	}
}

// IMP-02: independent import policy denies even exported records.
func TestImportPolicyDenies(t *testing.T) {
	clk := catalog.NewFakeClock(time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC))
	fp := publish.NewFakePublisher()
	e := newEngine(fp, clk)
	bad := exportedRecord("pi", time.Minute)
	bad.Port = 2222
	if err := at(t, e, snap("e1", 1, bad), clk.Now()); err != nil {
		t.Fatal(err)
	}
	if len(fp.Applied()) != 0 {
		t.Fatalf("denied record published: %+v", fp.Applied())
	}
	// A snapshot from the wrong site is rejected wholesale.
	if err := at(t, e, snap("e1", 2, func() model.ServiceRecord {
		r := exportedRecord("pi", time.Minute)
		r.Site = "other"
		return r
	}()), clk.Now()); err == nil {
		t.Fatal("wrong-site snapshot accepted")
	}
}

// IMP-03: duplicate IDs, wrong schema, and revision rollback rejected.
func TestSnapshotValidationRejects(t *testing.T) {
	clk := catalog.NewFakeClock(time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC))
	fp := publish.NewFakePublisher()
	e := newEngine(fp, clk)
	if err := at(t, e, snap("e1", 5, exportedRecord("pi", time.Minute)), clk.Now()); err != nil {
		t.Fatal(err)
	}
	if err := at(t, e, snap("e1", 4, exportedRecord("pi", time.Minute)), clk.Now()); !errors.Is(err, ErrRollback) {
		t.Fatalf("rollback error = %v, want ErrRollback", err)
	}
	badSchema := snap("e1", 6, exportedRecord("pi", time.Minute))
	badSchema.SchemaVersion = 2
	if err := at(t, e, badSchema, clk.Now()); err == nil {
		t.Fatal("bad schema accepted")
	}
	// Previous good state must still be applied (nothing partially replaced).
	if len(fp.Applied()) != 1 {
		t.Fatalf("state lost after rejected snapshots: %+v", fp.Applied())
	}
	// Same revision with changed content is rejected.
	if err := at(t, e, snap("e1", 5, exportedRecord("pi", time.Minute), exportedRecord("nas", time.Minute)), clk.Now()); !errors.Is(err, ErrRollback) {
		t.Fatalf("same-revision different content: %v", err)
	}
}

// IMP-04: new epoch replaces old state; empty valid snapshot withdraws all.
func TestEpochReplaceAndEmptyWithdraws(t *testing.T) {
	clk := catalog.NewFakeClock(time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC))
	fp := publish.NewFakePublisher()
	e := newEngine(fp, clk)
	if err := at(t, e, snap("e1", 1, exportedRecord("pi", time.Minute)), clk.Now()); err != nil {
		t.Fatal(err)
	}
	// New epoch with lower revision is fine and replaces state.
	if err := at(t, e, snap("e2", 1, exportedRecord("nas", time.Minute)), clk.Now()); err != nil {
		t.Fatal(err)
	}
	if len(fp.Applied()) != 1 || fp.Applied()[0].Instance != "remote-nas" {
		t.Fatalf("epoch replace: %+v", fp.Applied())
	}
	if err := at(t, e, snap("e2", 2), clk.Now()); err != nil {
		t.Fatal(err)
	}
	if len(fp.Applied()) != 0 {
		t.Fatalf("empty snapshot did not withdraw: %+v", fp.Applied())
	}
}

// IMP-05: leases expire exactly; sync-loss cutoff withdraws.
func TestLeaseExpiryAndSyncLoss(t *testing.T) {
	clk := catalog.NewFakeClock(time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC))
	fp := publish.NewFakePublisher()
	e := newEngine(fp, clk)
	if err := at(t, e, snap("e1", 1, exportedRecord("pi", 30*time.Second)), clk.Now()); err != nil {
		t.Fatal(err)
	}
	clk.Advance(29 * time.Second)
	if err := e.Expire(context.Background(), clk.Now()); err != nil {
		t.Fatal(err)
	}
	if len(fp.Applied()) != 1 {
		t.Fatalf("expired early: %+v", fp.Applied())
	}
	clk.Advance(time.Second) // exactly at lease deadline
	if err := e.Expire(context.Background(), clk.Now()); err != nil {
		t.Fatal(err)
	}
	if len(fp.Applied()) != 0 {
		t.Fatalf("lease not expired at deadline: %+v", fp.Applied())
	}
	// Sync loss: re-apply, then stop syncing past the cutoff.
	if err := at(t, e, snap("e1", 2, exportedRecord("pi", time.Minute)), clk.Now()); err != nil {
		t.Fatal(err)
	}
	clk.Advance(31 * time.Second)
	if withdrew, err := e.CheckSyncLoss(context.Background(), clk.Now(), 30*time.Second); err != nil || !withdrew {
		t.Fatalf("sync-loss check = %v, %v; want withdraw", withdrew, err)
	}
	if len(fp.Applied()) != 0 {
		t.Fatalf("sync loss did not withdraw: %+v", fp.Applied())
	}
}

// IMP-07: repeated identical snapshot is idempotent; change produces minimal ops.
func TestIdempotentApply(t *testing.T) {
	clk := catalog.NewFakeClock(time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC))
	fp := publish.NewFakePublisher()
	e := newEngine(fp, clk)
	s := snap("e1", 1, exportedRecord("pi", time.Minute))
	if err := at(t, e, s, clk.Now()); err != nil {
		t.Fatal(err)
	}
	if err := at(t, e, snap("e1", 2, exportedRecord("pi", 59*time.Second)), clk.Now()); err != nil {
		t.Fatal(err)
	}
	if len(fp.Calls()) != 1 {
		t.Fatalf("publisher called %d times for lease-only change, want 1", len(fp.Calls()))
	}
	changed := exportedRecord("pi", time.Minute)
	changed.Port = 2222 // denied by import policy -> desired becomes empty
	if err := at(t, e, snap("e1", 3, changed), clk.Now()); err != nil {
		t.Fatal(err)
	}
	if len(fp.Calls()) != 2 || len(fp.Applied()) != 0 {
		t.Fatalf("policy-filtered change: calls=%d applied=%+v", len(fp.Calls()), fp.Applied())
	}
}

// IMP-08: publisher failures are reported and not marked applied.
func TestPublisherFailureNotApplied(t *testing.T) {
	clk := catalog.NewFakeClock(time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC))
	fp := publish.NewFakePublisher()
	e := newEngine(fp, clk)
	fp.FailNext(1)
	if err := at(t, e, snap("e1", 1, exportedRecord("pi", time.Minute)), clk.Now()); err == nil {
		t.Fatal("publisher failure swallowed")
	}
	if len(fp.Applied()) != 0 {
		t.Fatalf("failed reconcile marked applied: %+v", fp.Applied())
	}
	if err := at(t, e, snap("e1", 1, exportedRecord("pi", time.Minute)), clk.Now()); err != nil {
		t.Fatalf("retry failed: %v", err)
	}
	if len(fp.Applied()) != 1 {
		t.Fatalf("retry did not apply: %+v", fp.Applied())
	}
}

// IMP-06: explicit withdrawal API.
func TestWithdrawAll(t *testing.T) {
	clk := catalog.NewFakeClock(time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC))
	fp := publish.NewFakePublisher()
	e := newEngine(fp, clk)
	if err := at(t, e, snap("e1", 1, exportedRecord("pi", time.Minute)), clk.Now()); err != nil {
		t.Fatal(err)
	}
	if err := e.WithdrawAll(context.Background()); err != nil {
		t.Fatal(err)
	}
	if fp.Withdrawals() != 1 || len(fp.Applied()) != 0 {
		t.Fatalf("withdrawals=%d applied=%+v", fp.Withdrawals(), fp.Applied())
	}
}
