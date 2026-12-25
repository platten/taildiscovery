package main

import (
	"bytes"
	"strings"
	"testing"
)

// BASE-01: version returns an explicit build version and exits successfully.
func TestVersionCommand(t *testing.T) {
	var out, errOut bytes.Buffer
	code := run([]string{"version"}, &out, &errOut)
	if code != 0 {
		t.Fatalf("version exit = %d, want 0 (stderr=%q)", code, errOut.String())
	}
	if !strings.Contains(out.String(), "taildiscovery "+version) {
		t.Fatalf("version output = %q, want it to contain %q", out.String(), "taildiscovery "+version)
	}
}

// BASE-02: unknown CLI command fails with nonzero exit code; no server started.
func TestUnknownCommandFails(t *testing.T) {
	var out, errOut bytes.Buffer
	if code := run([]string{"frobnicate"}, &out, &errOut); code == 0 {
		t.Fatal("unknown command exit = 0, want nonzero")
	}
	if !strings.Contains(errOut.String(), "unknown command") {
		t.Fatalf("stderr = %q, want unknown command message", errOut.String())
	}
}

// BASE-03: empty input and invalid config path fail without side effects.
func TestValidateConfigMissingFileFails(t *testing.T) {
	var out, errOut bytes.Buffer
	if code := run([]string{"validate-config", "/nonexistent/nope.json"}, &out, &errOut); code == 0 {
		t.Fatal("validate-config on missing file exit = 0, want nonzero")
	}
	if strings.Contains(out.String()+errOut.String(), "panic") {
		t.Fatal("output indicates panic")
	}
}

func TestValidateConfigEmptyPathFails(t *testing.T) {
	var out, errOut bytes.Buffer
	if code := run([]string{"validate-config"}, &out, &errOut); code == 0 {
		t.Fatal("validate-config without path exit = 0, want nonzero")
	}
}

func TestDockerRejectsMismatchedAvahiInterface(t *testing.T) {
	t.Setenv("TAILDISCOVERY_AVAHI_IFACE", "br0")
	var out, errOut bytes.Buffer
	if code := run([]string{"validate-config", "../../docker/config/exporter.json"}, &out, &errOut); code == 0 {
		t.Fatal("accepted config for eth0 with Avahi restricted to br0")
	}
}

func TestRunBadArgsFail(t *testing.T) {
	var out, errOut bytes.Buffer
	if code := run([]string{"run", "--config", "/nonexistent/nope.json"}, &out, &errOut); code == 0 {
		t.Fatal("run with missing config exit = 0, want nonzero")
	}
	if code := run([]string{"run"}, &out, &errOut); code == 0 {
		t.Fatal("run without --config exit = 0, want nonzero")
	}
}

func TestNoArgsPrintsUsageAndFails(t *testing.T) {
	var out, errOut bytes.Buffer
	if code := run(nil, &out, &errOut); code == 0 {
		t.Fatal("no args exit = 0, want nonzero")
	}
	if !strings.Contains(errOut.String(), "usage:") {
		t.Fatalf("stderr = %q, want usage", errOut.String())
	}
}
