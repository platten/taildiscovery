// Command taildiscovery is the single binary for the exporter and importer
// roles. It discovers explicitly allowed DNS-SD services on one LAN and
// republishes an authorized subset on another LAN. It never forwards raw
// multicast or application traffic.
package main

import (
	"fmt"
	"io"
	"net"
	"os"

	"github.com/platten/taildiscovery/internal/config"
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

// validateConfig loads and validates a config file. It performs no
// network access and no mutation.
func validateConfig(path string, stdout, stderr io.Writer) int {
	if _, err := config.Load(path); err != nil {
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

func runApp(args []string, stdout, stderr io.Writer) int {
	fmt.Fprintln(stderr, "run: application not yet implemented in this build")
	return 1
}
