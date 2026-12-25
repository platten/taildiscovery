// Command taildiscovery is the single binary for the exporter and importer
// roles. It discovers explicitly allowed DNS-SD services on one LAN and
// republishes an authorized subset on another LAN. It never forwards raw
// multicast or application traffic.
package main

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"

	"github.com/platten/taildiscovery/internal/app"
	"github.com/platten/taildiscovery/internal/avahi"
	"github.com/platten/taildiscovery/internal/config"
	"github.com/platten/taildiscovery/internal/discovery"
	"github.com/platten/taildiscovery/internal/importer"
	"github.com/platten/taildiscovery/internal/observe"
	"github.com/platten/taildiscovery/internal/publish"
	"github.com/platten/taildiscovery/internal/tailnet"
)

// version is set at build time via -ldflags "-X main.version=<value>".
// "dev" is the explicit unreleased build marker.
var version = "dev"

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func usage(w io.Writer) {
	fmt.Fprintln(w, "usage: taildiscovery <command> [args]")
	fmt.Fprintln(w, "commands:")
	fmt.Fprintln(w, "  version                   print build version")
	fmt.Fprintln(w, "  validate-config <path>    validate a JSON config file (no side effects)")
	fmt.Fprintln(w, "  doctor [--config <path>]  read-only local checks; no network, no mutation")
	fmt.Fprintln(w, "  run --config <path>       run exporter or importer per config")
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		usage(stderr)
		return 2
	}
	switch args[0] {
	case "version":
		if len(args) != 1 {
			usage(stderr)
			return 2
		}
		fmt.Fprintf(stdout, "taildiscovery %s\n", version)
		return 0
	case "validate-config":
		if len(args) != 2 {
			usage(stderr)
			return 2
		}
		return validateConfig(args[1], stdout, stderr)
	case "doctor":
		return doctor(args[1:], stdout, stderr)
	case "run":
		return runApp(args[1:], stdout, stderr)
	default:
		fmt.Fprintf(stderr, "unknown command %q\n", args[0])
		usage(stderr)
		return 2
	}
}

// loadRuntimeConfig ensures the container's Avahi allowlist and the
// application agree before either role can start.
func loadRuntimeConfig(path string) (config.Config, error) {
	cfg, err := config.Load(path)
	if err != nil {
		return cfg, err
	}
	if iface := os.Getenv("TAILDISCOVERY_AVAHI_IFACE"); iface != "" &&
		(iface != cfg.LANInterface || (cfg.Role == config.RoleImporter && iface != cfg.PublishInterface)) {
		return config.Config{}, fmt.Errorf("TAILDISCOVERY_AVAHI_IFACE %q must match the configured LAN and any publication interface", iface)
	}
	return cfg, nil
}

// validateConfig loads and validates a config file. It performs no
// network access and no mutation.
func validateConfig(path string, stdout, stderr io.Writer) int {
	if _, err := loadRuntimeConfig(path); err != nil {
		fmt.Fprintf(stderr, "validate-config: %v\n", err)
		return 1
	}
	fmt.Fprintf(stdout, "config %s is valid\n", path)
	return 0
}

// doctor performs read-only local checks: config validity and interface
// existence. It never mutates state or probes the network.
func doctor(args []string, stdout, stderr io.Writer) int {
	var path string
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--config":
			if i+1 >= len(args) {
				fmt.Fprintln(stderr, "doctor: --config requires a path")
				return 2
			}
			path = args[i+1]
			i++
		default:
			fmt.Fprintf(stderr, "doctor: unknown argument %q\n", args[i])
			return 2
		}
	}
	if path == "" {
		fmt.Fprintln(stderr, "doctor: --config <path> is required")
		return 2
	}
	cfg, err := config.Load(path)
	if err != nil {
		fmt.Fprintf(stderr, "doctor: %v\n", err)
		return 1
	}
	if err := checkInterface(cfg.LANInterface); err != nil {
		fmt.Fprintf(stderr, "doctor: %v\n", err)
		return 1
	}
	if cfg.Role == config.RoleImporter {
		if err := checkInterface(cfg.PublishInterface); err != nil {
			fmt.Fprintf(stderr, "doctor: %v\n", err)
			return 1
		}
	}
	fmt.Fprintf(stdout, "doctor: config ok (role=%s site=%s interface=%s)\n", cfg.Role, cfg.Site, cfg.LANInterface)
	return 0
}

func checkInterface(name string) error {
	ifs, err := net.Interfaces()
	if err != nil {
		return fmt.Errorf("list interfaces: %w", err)
	}
	for _, iface := range ifs {
		if iface.Name == name {
			return nil
		}
	}
	return fmt.Errorf("interface %q does not exist", name)
}

// runApp validates the config first, then brings up the tsnet server
// and dispatches to the role entry point with signal-driven
// cancellation. Exporter: Avahi collector + WhoIs authorizer +
// ListenTLS. Importer: tsnet dial client + Avahi entry-group publisher.
func runApp(args []string, stdout, stderr io.Writer) int {
	var path string
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--config":
			if i+1 >= len(args) {
				fmt.Fprintln(stderr, "run: --config requires a path")
				return 2
			}
			path = args[i+1]
			i++
		default:
			fmt.Fprintf(stderr, "run: unknown argument %q\n", args[i])
			return 2
		}
	}
	if path == "" {
		fmt.Fprintln(stderr, "run: --config <path> is required")
		return 2
	}
	cfg, err := loadRuntimeConfig(path)
	if err != nil {
		fmt.Fprintf(stderr, "run: %v\n", err)
		return 1
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	logger := observe.NewLogger(os.Stderr)
	srv, err := tailnet.StartServer(ctx, cfg, logger)
	if err != nil {
		fmt.Fprintf(stderr, "run: %v\n", err)
		return 1
	}
	defer srv.Close()
	switch cfg.Role {
	case config.RoleExporter:
		whois, err := tailnet.LocalClient(srv)
		if err != nil {
			fmt.Fprintf(stderr, "run: %v\n", err)
			return 1
		}
		types := make([]string, 0, len(cfg.ExportPolicy.Rules))
		seen := make(map[string]bool)
		for _, rule := range cfg.ExportPolicy.Rules {
			if !seen[rule.ServiceType] {
				seen[rule.ServiceType] = true
				types = append(types, rule.ServiceType)
			}
		}
		collector := discovery.NewAvahiCollector(discovery.Options{
			Site: cfg.Site, Interface: cfg.LANInterface,
			InterfaceResolver: avahi.NewEntryGroupTransport(),
			Transport:         avahi.Transport{},
			Resolver:          avahi.Resolver{},
			Types:             types,
		})
		if err := app.RunExporter(ctx, cfg, app.ExporterDeps{
			Collector:  collector,
			Authorizer: tailnet.NewPeerAuthorizer(whois, cfg.Site, cfg.Peers),
			Serve: func(sctx context.Context, handler http.Handler) error {
				return tailnet.ServeTLS(sctx, srv, handler)
			},
			Logger: logger,
		}); err != nil {
			fmt.Fprintf(stderr, "run: %v\n", err)
			return 1
		}
	case config.RoleImporter:
		fetcher, err := importer.NewHTTPClient(
			"https://"+cfg.Exporter.Hostname+":443/v1/catalog",
			tailnet.DialClient(srv), cfg.Limits.MaxRequestBytes)
		if err != nil {
			fmt.Fprintf(stderr, "run: %v\n", err)
			return 1
		}
		eg := avahi.NewEntryGroupTransport()
		pub, err := publish.NewAvahiPublisher(eg, eg, cfg.PublishInterface)
		if err != nil {
			fmt.Fprintf(stderr, "run: %v\n", err)
			return 1
		}
		defer eg.Close()
		if err := app.RunImporter(ctx, cfg, app.ImporterDeps{
			Fetcher: fetcher, Publisher: pub,
		}); err != nil {
			fmt.Fprintf(stderr, "run: %v\n", err)
			return 1
		}
	default:
		fmt.Fprintf(stderr, "run: unsupported role %q\n", cfg.Role)
		return 1
	}
	return 0
}
