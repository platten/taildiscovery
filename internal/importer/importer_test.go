package importer

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/platten/taildiscovery/internal/catalog"
	"github.com/platten/taildiscovery/internal/model"
	"github.com/platten/taildiscovery/internal/policy"
	"github.com/platten/taildiscovery/internal/protocol"
	"github.com/platten/taildiscovery/internal/publish"
	"github.com/platten/taildiscovery/internal/reconcile"
)

func testSnapshot() protocol.Snapshot {
	return protocol.Snapshot{
		SchemaVersion: 1, Site: "home", Epoch: "e1", Revision: 1,
		GeneratedAt: time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC),
		Records: []model.ServiceRecord{{
			ID: model.ComputeID("home", "_ssh._tcp", "pi"), Site: "home",
			Type: "_ssh._tcp", Instance: "pi", Target: "home-abc.local",
			Addresses: []netip.Addr{netip.MustParseAddr("192.168.50.10")},
			Port:      22, TXT: map[string]string{"desc": "x"}, LeaseRemaining: time.Minute,
		}},
	}
}

func tlsServer(t *testing.T, handler http.HandlerFunc) *httptest.Server {
	t.Helper()
	srv := httptest.NewTLSServer(handler)
	t.Cleanup(srv.Close)
	return srv
}

// IMP-01 (client): Fetch parses a valid TLS snapshot; redirects not followed.
func TestFetchValidTLS(t *testing.T) {
	srv := tlsServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/catalog" {
			http.NotFound(w, r)
			return
		}
		data, _ := protocol.Encode(testSnapshot())
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(data)
	})
	c, err := NewHTTPClient(srv.URL+"/v1/catalog", srv.Client(), protocol.MaxSnapshotBytes)
	if err != nil {
		t.Fatal(err)
	}
	snap, err := c.Fetch(context.Background())
	if err != nil {
		t.Fatalf("Fetch: %v", err)
	}
	if len(snap.Records) != 1 || snap.Records[0].Instance != "pi" {
		t.Fatalf("snapshot = %+v", snap)
	}
}

func TestFetchRejectsNonHTTPSAndRedirect(t *testing.T) {
	if _, err := NewHTTPClient("http://home-pi/v1/catalog", http.DefaultClient, 1024); err == nil {
		t.Fatal("http:// URL accepted")
	}
	var srv *httptest.Server
	srv = tlsServer(t, func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, srv.URL+"/elsewhere", http.StatusFound)
	})
	c, err := NewHTTPClient(srv.URL+"/v1/catalog", srv.Client(), protocol.MaxSnapshotBytes)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Fetch(context.Background()); err == nil {
		t.Fatal("redirect followed")
	}
}

func TestFetchClassifiesErrors(t *testing.T) {
	mkClient := func(status int, body string, maxBytes int) *HTTPClient {
		srv := tlsServer(t, func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(status)
			_, _ = w.Write([]byte(body))
		})
		c, err := NewHTTPClient(srv.URL+"/v1/catalog", srv.Client(), maxBytes)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	if _, err := mkClient(403, `{"error":"forbidden"}`, 1024).Fetch(context.Background()); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("403 error = %v, want ErrUnauthorized", err)
	}
	if _, err := mkClient(200, `{garbage`, 1024).Fetch(context.Background()); !errors.Is(err, ErrInvalidSnapshot) {
		t.Fatalf("bad JSON error = %v, want ErrInvalidSnapshot", err)
	}
	if _, err := mkClient(500, `oops`, 1024).Fetch(context.Background()); !errors.Is(err, ErrTransport) {
		t.Fatalf("500 error = %v, want ErrTransport", err)
	}
	// Oversized body rejected before decode.
	big := strings.Repeat(" ", 4097)
	if _, err := mkClient(200, big, 4096).Fetch(context.Background()); err == nil {
		t.Fatal("oversized body accepted")
	}
}

func TestFetchTLSMismatchFails(t *testing.T) {
	// Server with its own cert; a client trusting a different server fails.
	srv := tlsServer(t, func(w http.ResponseWriter, r *http.Request) {})
	other := tlsServer(t, func(w http.ResponseWriter, r *http.Request) {})
	_ = other
	c, err := NewHTTPClient(srv.URL+"/v1/catalog", http.DefaultClient, 1024)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Fetch(context.Background()); err == nil {
		t.Fatal("fetch with untrusted TLS succeeded")
	}
}

// Sync loop: success applies, transport failure withdraws only after cutoff,
// authorization denial withdraws immediately (IMP-05/IMP-06).
func TestSyncLoopBehavior(t *testing.T) {
	var status atomic.Int32
	var calls atomic.Int32
	status.Store(200)
	srv := tlsServer(t, func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if status.Load() == 200 {
			data, _ := protocol.Encode(testSnapshot())
			_, _ = w.Write(data)
			return
		}
		w.WriteHeader(int(status.Load()))
	})
	fetcher, err := NewHTTPClient(srv.URL+"/v1/catalog", srv.Client(), protocol.MaxSnapshotBytes)
	if err != nil {
		t.Fatal(err)
	}
	fp := publish.NewFakePublisher()
	clk := catalog.NewFakeClock(time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC))
	eng := reconcile.New(reconcile.Options{
		Policy: policy.Policy{Rules: []policy.Rule{{
			ServiceType: "_ssh._tcp", Ports: []int{22},
			AddressCIDRs: []netip.Prefix{netip.MustParsePrefix("192.168.50.0/24")},
			TXTKeys:      []string{"desc"},
		}}},
		ExpectedSite: "home", OwnSite: "remote",
		Limits:    model.Limits{MaxAddresses: 4, MaxTXTBytes: 1024, MaxLease: 300 * time.Second},
		Publisher: fp, Clock: clk,
	})
	syncer := NewSyncer(fetcher, eng, Options{
		Clock: clk, Interval: 5 * time.Second, SyncLossCutoff: 30 * time.Second,
		Sleep: func(ctx context.Context, d time.Duration) error {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(time.Millisecond):
				return nil // fake: loop as fast as possible, but not a spin
			}
		},
	})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- syncer.Run(ctx) }()

	// Wait for first successful apply.
	deadline := time.Now().Add(2 * time.Second)
	for len(fp.Applied()) != 1 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if len(fp.Applied()) != 1 {
		t.Fatalf("no apply after sync; calls=%d", calls.Load())
	}
	// Transport outage: advance clock past cutoff; loop must withdraw.
	status.Store(500)
	clk.Advance(31 * time.Second)
	waitFor := func(cond func() bool) bool {
		deadline := time.Now().Add(3 * time.Second)
		for !cond() && time.Now().Before(deadline) {
			time.Sleep(2 * time.Millisecond)
		}
		return cond()
	}
	if !waitFor(func() bool { return fp.Withdrawals() > 0 }) {
		t.Fatal("sync-loss withdrawal did not happen")
	}
	// Authorization denial withdraws immediately even without cutoff.
	status.Store(200)
	if !waitFor(func() bool { return len(fp.Applied()) == 1 }) {
		t.Fatal("re-apply after recovery failed")
	}
	status.Store(403)
	if !waitFor(func() bool { return fp.Withdrawals() >= 2 }) {
		t.Fatal("403 did not withdraw immediately")
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("Run returned %v, want nil on cancel", err)
	}
	if err := json.Valid([]byte("{}")); !err {
		t.Fatal("sanity")
	}
}
