package app

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/platten/taildiscovery/internal/catalog"
	"github.com/platten/taildiscovery/internal/config"
	"github.com/platten/taildiscovery/internal/discovery"
	"github.com/platten/taildiscovery/internal/model"
	"github.com/platten/taildiscovery/internal/observe"
	"github.com/platten/taildiscovery/internal/policy"
	"github.com/platten/taildiscovery/internal/protocol"
	"github.com/platten/taildiscovery/internal/publish"
)

func exporterCfg() config.Config {
	return config.Config{
		Version: 1, Role: config.RoleExporter, Site: "home", LANInterface: "eth0",
		StateDir: "/var/lib/taildiscovery",
		Limits: config.Limits{
			MaxServices: 10, MaxPerPeer: 10, MaxAddresses: 4, MaxTXTBytes: 1024,
			MaxLease: 300 * time.Second, DefaultLease: 120 * time.Second,
			PollInterval: 5 * time.Second, SyncLossCutoff: 30 * time.Second,
			MaxRequestBytes: protocol.MaxSnapshotBytes,
		},
		ExportPolicy: policy.Policy{Rules: []policy.Rule{{
			ServiceType: "_ssh._tcp", Ports: []int{22},
			AddressCIDRs: []netip.Prefix{netip.MustParsePrefix("192.168.50.0/24")},
			TXTKeys:      []string{"desc"},
		}}},
	}
}

type testAuthorizer struct{ allowed bool }

func (a testAuthorizer) Authorize(ctx context.Context, remoteAddr string) (catalog.Scope, error) {
	if !a.allowed {
		return catalog.Scope{}, errors.New("denied")
	}
	return catalog.Scope{ID: "node-remote-01", Tag: "tag:importer", Site: "home", MaxServices: 10}, nil
}

func serveOnLoopback(ln net.Listener) func(ctx context.Context, h http.Handler) error {
	return func(ctx context.Context, h http.Handler) error {
		srv := &http.Server{Handler: h}
		go func() { _ = srv.Serve(ln) }()
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		return srv.Shutdown(shutdownCtx)
	}
}

// APP-01/APP-05: exporter wires collector + registry + authenticated HTTP;
// logs never contain TXT values.
func TestExporterEndToEnd(t *testing.T) {
	clk := catalog.NewFakeClock(time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC))
	now := clk.Now()
	obs := policy.Observation{
		Type: "_ssh._tcp", Instance: "pi", Addresses: []netip.Addr{netip.MustParseAddr("192.168.50.10")},
		Port: 22, TXT: map[string]string{"desc": "TOP-SECRET-TXT"},
	}
	collector := discovery.ScriptedCollector{Events: []discovery.Event{{
		Kind: discovery.Added, Observation: obs, ObservedAt: now,
	}}}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	var logBuf bytes.Buffer
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- RunExporter(ctx, exporterCfg(), ExporterDeps{
			Collector: collector, Authorizer: testAuthorizer{allowed: true},
			Serve: serveOnLoopback(ln), Clock: clk, Logger: observe.NewLogger(&logBuf),
		})
	}()
	// Poll the real HTTP listener until the record appears.
	var snap protocol.Snapshot
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if s, ok := fetchCatalog(t, ln.Addr().String()); ok {
			snap = s
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if len(snap.Records) != 1 || snap.Records[0].Instance != "pi" {
		t.Fatalf("catalogue over HTTP = %+v", snap)
	}
	if strings.Contains(logBuf.String(), "TOP-SECRET-TXT") {
		t.Fatalf("log leaked TXT value: %q", logBuf.String())
	}
	cancel()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("RunExporter did not return after cancel")
	}
}

func fetchCatalog(t *testing.T, addr string) (protocol.Snapshot, bool) {
	t.Helper()
	resp, err := http.Get("http://" + addr + "/v1/catalog")
	if err != nil {
		return protocol.Snapshot{}, false
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return protocol.Snapshot{}, false
	}
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		return protocol.Snapshot{}, false
	}
	s, err := protocol.Decode(data, protocol.MaxSnapshotBytes)
	if err != nil || len(s.Records) == 0 {
		return protocol.Snapshot{}, false
	}
	return s, true
}

// APP-02: collector failure at startup is fatal and the HTTP server is
// shut down again (no partial startup is left running).
func TestExporterCollectorFailureStartsNothing(t *testing.T) {
	collector := &errCollector{err: errors.New("daemon down")}
	started := make(chan struct{}, 1)
	stopped := make(chan struct{}, 1)
	serve := func(ctx context.Context, h http.Handler) error {
		started <- struct{}{}
		<-ctx.Done()
		stopped <- struct{}{}
		return nil
	}
	err := RunExporter(context.Background(), exporterCfg(), ExporterDeps{
		Collector: collector, Authorizer: testAuthorizer{allowed: true}, Serve: serve,
	})
	if err == nil {
		t.Fatal("RunExporter succeeded despite collector failure")
	}
	select {
	case <-started:
	default:
		t.Fatal("serve never started")
	}
	select {
	case <-stopped:
	default:
		t.Fatal("serve was not shut down after collector failure")
	}
}

type errCollector struct{ err error }

func (c *errCollector) Run(ctx context.Context, events chan<- discovery.Event) error { return c.err }

// APP-01: importer wires fetcher + engine + publisher; wrong role rejected.
func TestImporterEndToEndAndRoleCheck(t *testing.T) {
	clk := catalog.NewFakeClock(time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC))
	impCfg := config.Config{
		Version: 1, Role: config.RoleImporter, Site: "remote", LANInterface: "eth1",
		PublishInterface: "eth1", StateDir: "/var/lib/taildiscovery",
		Limits:   exporterCfg().Limits,
		Exporter: config.ExporterConfig{Hostname: "home-pi", Site: "home"},
		ImportPolicy: policy.Policy{Rules: []policy.Rule{{
			ServiceType: "_ssh._tcp", Ports: []int{22},
			AddressCIDRs: []netip.Prefix{netip.MustParsePrefix("192.168.50.0/24")},
			TXTKeys:      []string{"desc"},
		}}},
	}
	fp := publish.NewFakePublisher()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- RunImporter(ctx, impCfg, ImporterDeps{
			Fetcher: &staticFetcher{snap: sampleSnapshot()}, Publisher: fp,
			Clock: clk, Interval: 5 * time.Millisecond,
		})
	}()
	deadline := time.Now().Add(3 * time.Second)
	for len(fp.Applied()) != 1 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if len(fp.Applied()) != 1 {
		t.Fatalf("importer applied = %+v", fp.Applied())
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("RunImporter returned %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("RunImporter did not stop")
	}
	if len(fp.Applied()) != 0 {
		t.Fatalf("shutdown did not withdraw: %+v", fp.Applied())
	}
	// Exporter config fed to importer entry point must fail.
	if err := RunImporter(context.Background(), exporterCfg(), ImporterDeps{}); err == nil {
		t.Fatal("importer accepted exporter config")
	}
}

type staticFetcher struct{ snap protocol.Snapshot }

func (f *staticFetcher) Fetch(ctx context.Context) (protocol.Snapshot, error) { return f.snap, nil }

func sampleSnapshot() protocol.Snapshot {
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
