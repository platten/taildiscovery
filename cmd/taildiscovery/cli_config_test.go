package main

import (
	"bytes"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const testExporterJSON = `{
  "version": 1, "role": "exporter", "site": "home", "lan_interface": "eth0",
  "state_dir": "/var/lib/taildiscovery",
  "export_policy": {"rules": [{"service_type": "_ssh._tcp", "ports": [22], "address_cidrs": ["192.168.50.0/24"], "txt_keys": []}]}
}`

func writeCfg(t *testing.T, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "c.json")
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// CFG-01 (CLI): validate-config accepts a valid file and rejects an invalid one.
func TestValidateConfigCommand(t *testing.T) {
	var out, errOut bytes.Buffer
	if code := run([]string{"validate-config", writeCfg(t, testExporterJSON)}, &out, &errOut); code != 0 {
		t.Fatalf("valid config exit = %d, want 0 (stderr=%q)", code, errOut.String())
	}
	var out2, errOut2 bytes.Buffer
	if code := run([]string{"validate-config", writeCfg(t, `{bad`)}, &out2, &errOut2); code == 0 {
		t.Fatal("invalid config exit = 0, want nonzero")
	}
	// Error output must not echo file contents.
	if strings.Contains(errOut2.String(), "bad") && strings.Contains(errOut2.String(), "config") && len(errOut2.String()) > 200 {
		t.Fatalf("error output too verbose, possible leak: %q", errOut2.String())
	}
}

// APP-06 (CLI part): doctor is read-only and reports interface existence
// without mutating anything. A missing interface must fail.
func TestDoctorMissingInterfaceFails(t *testing.T) {
	// Use a syntactically valid but nonexistent interface name.
	cfg := strings.Replace(testExporterJSON, `"eth0"`, `"definitely-not-an-iface-xyz"`, 1)
	var out, errOut bytes.Buffer
	if code := run([]string{"doctor", "--config", writeCfg(t, cfg)}, &out, &errOut); code == 0 {
		t.Fatal("doctor exit = 0 for missing interface, want nonzero")
	}
	if !strings.Contains(out.String()+errOut.String(), "definitely-not-an-iface-xyz") {
		t.Fatalf("doctor output does not name the missing interface: out=%q err=%q", out.String(), errOut.String())
	}
}

func TestDoctorBadConfigFails(t *testing.T) {
	var out, errOut bytes.Buffer
	if code := run([]string{"doctor", "--config", writeCfg(t, `{}`)}, &out, &errOut); code == 0 {
		t.Fatal("doctor exit = 0 for bad config, want nonzero")
	}
}

// Sanity: at least one real interface (lo) exists on any host, so doctor
// with an interface that exists passes the interface check. Config must
// name a real interface; find one dynamically.
func TestDoctorWithRealInterface(t *testing.T) {
	ifs, err := net.Interfaces()
	if err != nil {
		t.Skip("no interfaces available")
	}
	var name string
	for _, iface := range ifs {
		if iface.Flags&net.FlagLoopback == 0 {
			name = iface.Name
			break
		}
	}
	if name == "" {
		t.Skip("no non-loopback interface available")
	}
	cfg := strings.Replace(testExporterJSON, `"eth0"`, `"`+name+`"`, 1)
	var out, errOut bytes.Buffer
	if code := run([]string{"doctor", "--config", writeCfg(t, cfg)}, &out, &errOut); code != 0 {
		t.Fatalf("doctor exit = %d, want 0 (stderr=%q)", code, errOut.String())
	}
}
