// Command taildiscovery is the single binary for the exporter and importer
// roles. It discovers explicitly allowed DNS-SD services on one LAN and
// republishes an authorized subset on another LAN. It never forwards raw
// multicast or application traffic.
package main

import (
	"fmt"
	"io"
	"os"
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

// validateConfig, doctor and runApp are implemented against internal/config
// and internal/app in milestone 1. Until then they fail closed without side
// effects so no configuration is ever trusted by accident.
func validateConfig(path string, stdout, stderr io.Writer) int {
	if _, err := os.Stat(path); err != nil {
		fmt.Fprintf(stderr, "validate-config: cannot read config: %v\n", err)
		return 1
	}
	fmt.Fprintln(stderr, "validate-config: config validation not yet implemented in this build")
	return 1
}

func doctor(args []string, stdout, stderr io.Writer) int {
	fmt.Fprintln(stderr, "doctor: not yet implemented in this build")
	return 1
}

func runApp(args []string, stdout, stderr io.Writer) int {
	fmt.Fprintln(stderr, "run: application not yet implemented in this build")
	return 1
}
