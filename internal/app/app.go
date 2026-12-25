// Package app composes the tested components into exporter and importer
// roles. It starts only the components for its role, validates config
// before creating dependencies, and shuts down cleanly on cancellation:
// owned publications are withdrawn best-effort and the catalogue
// starts empty on every restart.
package app

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"sync/atomic"
	"time"

	"github.com/platten/taildiscovery/internal/catalog"
	"github.com/platten/taildiscovery/internal/config"
	"github.com/platten/taildiscovery/internal/discovery"
	"github.com/platten/taildiscovery/internal/importer"
	"github.com/platten/taildiscovery/internal/model"
	"github.com/platten/taildiscovery/internal/observe"
	"github.com/platten/taildiscovery/internal/publish"
	"github.com/platten/taildiscovery/internal/reconcile"
	"github.com/platten/taildiscovery/internal/tailnet"
)

// ExporterDeps are the injected transports for the exporter role. Serve
// must block until ctx is done and shut the listener down. In
// production it is a tsnet ListenTLS adapter; this build has no tsnet
// transport, so the CLI fails closed instead of listening anywhere.
type ExporterDeps struct {
	Collector  discovery.Collector
	Authorizer tailnet.Authorizer
	Serve      func(ctx context.Context, handler http.Handler) error
	Clock      catalog.Clock
	Logger     *slog.Logger
}

// ImporterDeps are the injected transports for the importer role.
type ImporterDeps struct {
	Fetcher   importer.Fetcher
	Publisher publish.Publisher
	Clock     catalog.Clock
	Interval  time.Duration
}

func validateForRun(cfg config.Config, role config.Role) error {
	if cfg.Version != config.SchemaVersion {
		return fmt.Errorf("unsupported config version %d", cfg.Version)
	}
	if cfg.Role != role {
		return fmt.Errorf("config role %q, want %q", cfg.Role, role)
	}
	if err := model.ValidateSite(cfg.Site); err != nil {
		return err
	}
	l := cfg.Limits
	if l.MaxServices <= 0 || l.MaxPerPeer <= 0 || l.MaxPerPeer > l.MaxServices ||
		l.MaxAddresses <= 0 || l.MaxTXTBytes <= 0 || l.MaxLease <= 0 ||
		l.DefaultLease <= 0 || l.DefaultLease > l.MaxLease || l.PollInterval <= 0 ||
		l.SyncLossCutoff <= 0 || l.MaxRequestBytes <= 0 {
		return errors.New("config limits are invalid")
	}
	return nil
}

// RunExporter runs the exporter: scoped collector → bounded catalogue →
// authenticated HTTP handler. It returns nil on cancellation and the
// collector's error (after shutting the server down) on adapter failure.
func RunExporter(ctx context.Context, cfg config.Config, deps ExporterDeps) error {
	if err := validateForRun(cfg, config.RoleExporter); err != nil {
		return err
	}
	if deps.Collector == nil || deps.Authorizer == nil || deps.Serve == nil {
		return errors.New("exporter: collector, authorizer, and serve transport are required")
	}
	log := deps.Logger
	if log == nil {
		log = slog.Default()
	}
	counters := &observe.Counters{}
	clock := deps.Clock
	if clock == nil {
		clock = catalog.RealClock{}
	}
	reg := catalog.New(catalog.Options{
		Clock: clock, Site: cfg.Site, Policy: cfg.ExportPolicy,
		MaxServices: cfg.Limits.MaxServices, DefaultLease: cfg.Limits.DefaultLease,
		MaxLease: cfg.Limits.MaxLease, MaxAddresses: cfg.Limits.MaxAddresses,
		MaxTXTBytes: cfg.Limits.MaxTXTBytes,
	})
	var ready atomic.Bool
	handler := tailnet.NewServer(reg, deps.Authorizer, tailnet.Options{
		Clock: clock, Ready: ready.Load,
		RequestsPerMinute: 120, MaxResponseBytes: cfg.Limits.MaxRequestBytes,
	})
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	serveErr := make(chan error, 1)
	go func() { serveErr <- deps.Serve(runCtx, handler) }()
	events := make(chan discovery.Event, 64)
	collectorErr := make(chan error, 1)
	go func() {
		ready.Store(true)
		defer ready.Store(false)
		collectorErr <- deps.Collector.Run(runCtx, events)
	}()
	for {
		select {
		case <-ctx.Done():
			cancel()
			<-serveErr
			return nil
		case err := <-collectorErr:
			if err != nil && !errors.Is(err, context.Canceled) {
				log.Error("collector failed", "error", err)
				cancel()
				<-serveErr
				return err
			}
			cancel()
			<-serveErr
			return nil
		case e, ok := <-events:
			if !ok {
				continue
			}
			switch e.Kind {
			case discovery.Added:
				ok, perr := reg.Put(catalog.Input{
					Observation: e.Observation, ObservedAt: e.ObservedAt, Freshness: e.Freshness,
				})
				if perr != nil {
					log.Error("catalogue put failed", "error", perr)
					continue
				}
				if !ok {
					observe.LogDenied(log, counters, "policy")
				}
			case discovery.Removed:
				if e.Observation.Type != "" && e.Observation.Instance != "" {
					reg.Remove(model.ComputeID(cfg.Site, e.Observation.Type, e.Observation.Instance), e.ObservedAt)
				}
			}
		case <-serveErr:
			cancel()
			return errors.New("exporter: serve transport exited")
		}
	}
}

// RunImporter runs the importer: authenticated fetcher → reconcile
// engine → publisher. Cancellation withdraws publications (the syncer
// handles this) and returns nil.
func RunImporter(ctx context.Context, cfg config.Config, deps ImporterDeps) error {
	if err := validateForRun(cfg, config.RoleImporter); err != nil {
		return err
	}
	if deps.Fetcher == nil || deps.Publisher == nil {
		return errors.New("importer: fetcher and publisher are required")
	}
	clock := deps.Clock
	if clock == nil {
		clock = catalog.RealClock{}
	}
	interval := deps.Interval
	if interval <= 0 {
		interval = cfg.Limits.PollInterval
	}
	engine := reconcile.New(reconcile.Options{
		Policy: cfg.ImportPolicy, ExpectedSite: cfg.Exporter.Site, OwnSite: cfg.Site,
		Limits: cfg.Limits.ModelLimits(), Publisher: deps.Publisher, Clock: clock,
	})
	syncer := importer.NewSyncer(deps.Fetcher, engine, importer.Options{
		Clock: clock, Interval: interval, SyncLossCutoff: cfg.Limits.SyncLossCutoff,
	})
	return syncer.Run(ctx)
}
