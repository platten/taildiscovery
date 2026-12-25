package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const validExporter = `{
  "version": 1,
  "role": "exporter",
  "site": "home",
  "lan_interface": "eth0",
  "state_dir": "/var/lib/taildiscovery",
  "export_policy": {"rules": [{"service_type": "_ssh._tcp", "ports": [22], "address_cidrs": ["192.168.50.0/24"], "txt_keys": ["desc"]}]},
  "peers": [{"id": "node-remote-01", "tag": "tag:importer", "site": "home", "max_services": 50}]
}`

const validImporter = `{
  "version": 1,
  "role": "importer",
  "site": "remote",
  "lan_interface": "eth1",
  "publish_interface": "eth1",
  "state_dir": "/var/lib/taildiscovery",
  "exporter": {"hostname": "home-pi", "site": "home"},
  "import_policy": {"rules": [{"service_type": "_ssh._tcp", "ports": [22], "address_cidrs": ["192.168.50.0/24"], "txt_keys": []}]}
}`

func writeTemp(t *testing.T, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// CFG-01: minimal valid exporter parses; absent role or interface rejected.
func TestLoadValidExporter(t *testing.T) {
	cfg, err := Load(writeTemp(t, validExporter))
	if err != nil {
		t.Fatalf("Load(valid exporter) = %v", err)
	}
	if cfg.Role != RoleExporter || cfg.Site != "home" || cfg.LANInterface != "eth0" {
		t.Fatalf("unexpected cfg: %+v", cfg)
	}
	if cfg.Limits.MaxServices != DefaultMaxServices || cfg.Limits.PollInterval != 5*time.Second {
		t.Fatalf("defaults not applied: %+v", cfg.Limits)
	}
	if len(cfg.ExportPolicy.Rules) != 1 || len(cfg.Peers) != 1 {
		t.Fatalf("policies not parsed: %+v", cfg)
	}
}

func TestLoadValidImporter(t *testing.T) {
	cfg, err := Load(writeTemp(t, validImporter))
	if err != nil {
		t.Fatalf("Load(valid importer) = %v", err)
	}
	if cfg.Role != RoleImporter || cfg.PublishInterface != "eth1" || cfg.Exporter.Hostname != "home-pi" {
		t.Fatalf("unexpected cfg: %+v", cfg)
	}
}

func TestLoadRejectsMissingRoleAndInterface(t *testing.T) {
	mut := func(old, new string) string { return strings.Replace(validExporter, old, new, 1) }
	cases := map[string]string{
		"missing role":      strings.Replace(validExporter, `"role": "exporter",`, ``, 1),
		"missing interface": strings.Replace(validExporter, `"lan_interface": "eth0",`, ``, 1),
		"empty interface":   mut(`"eth0"`, `""`),
		"wildcard":          mut(`"eth0"`, `"*"`),
		"tailscale0":        mut(`"eth0"`, `"tailscale0"`),
		"unknown role":      mut(`"exporter"`, `"proxy"`),
		"missing site":      strings.Replace(validExporter, `"site": "home",`, ``, 1),
	}
	for name, content := range cases {
		if _, err := Load(writeTemp(t, content)); err == nil {
			t.Errorf("%s: Load succeeded, want error", name)
		}
	}
}

// CFG-02: unknown/trailing JSON and unsupported schema denied.
func TestLoadRejectsUnknownAndTrailing(t *testing.T) {
	cases := map[string]string{
		"unknown top field": strings.Replace(validExporter, `"version": 1,`, `"version": 1, "surprise": true,`, 1),
		"unknown nested":    strings.Replace(validExporter, `"txt_keys": ["desc"]`, `"txt_keys": ["desc"], "nope": 1`, 1),
		"trailing JSON":     validExporter + ` {"extra": 1}`,
		"unsupported ver":   strings.Replace(validExporter, `"version": 1`, `"version": 2`, 1),
		"missing version":   strings.Replace(validExporter, `"version": 1,`, ``, 1),
		"wrong type":        strings.Replace(validExporter, `"lan_interface": "eth0"`, `"lan_interface": 42`, 1),
		"empty file":        ``,
		"not json":          `hello`,
	}
	for name, content := range cases {
		if _, err := Load(writeTemp(t, content)); err == nil {
			t.Errorf("%s: Load succeeded, want error", name)
		}
	}
}

// CFG-03: invalid limit, overlapping/ambiguous role config and reserved interface denied.
func TestLoadRejectsBadLimits(t *testing.T) {
	limits := `"limits": {"max_services": %d, "max_per_peer": %d},`
	cases := map[string]string{
		"max_services 0":     strings.Replace(validExporter, `"export_policy"`, strings.Replace(limits, "0", "0", 1), 1),
		"max_per_peer > max": strings.Replace(validExporter, `"export_policy"`, `"limits": {"max_services": 10, "max_per_peer": 11}, "export_policy"`, 1),
		"negative lease":     strings.Replace(validExporter, `"export_policy"`, `"limits": {"default_lease_seconds": -1}, "export_policy"`, 1),
		"lease > max":        strings.Replace(validExporter, `"export_policy"`, `"limits": {"max_lease_seconds": 60, "default_lease_seconds": 120}, "export_policy"`, 1),
		"poll 0":             strings.Replace(validExporter, `"export_policy"`, `"limits": {"poll_interval_seconds": 0}, "export_policy"`, 1),
		"sync cutoff 0":      strings.Replace(validExporter, `"export_policy"`, `"limits": {"sync_loss_cutoff_seconds": 0}, "export_policy"`, 1),
		"huge max":           strings.Replace(validExporter, `"export_policy"`, `"limits": {"max_services": 100000}, "export_policy"`, 1),
	}
	for name, content := range cases {
		if _, err := Load(writeTemp(t, content)); err == nil {
			t.Errorf("%s: Load succeeded, want error", name)
		}
	}
}

func TestLoadRejectsAmbiguousRoleConfig(t *testing.T) {
	cases := map[string]string{
		"exporter with publish iface":  strings.Replace(validExporter, `"state_dir"`, `"publish_interface": "eth1", "state_dir"`, 1),
		"exporter with exporter block": strings.Replace(validExporter, `"state_dir"`, `"exporter": {"hostname": "home-pi", "site": "home"}, "state_dir"`, 1),
		"exporter with import policy":  strings.Replace(validExporter, `"peers"`, `"import_policy": {"rules": []}, "peers"`, 1),
		"exporter without policy":      strings.Replace(validExporter, `"export_policy": {"rules": [{"service_type": "_ssh._tcp", "ports": [22], "address_cidrs": ["192.168.50.0/24"], "txt_keys": ["desc"]}]},`, ``, 1),
		"importer with export policy":  strings.Replace(validImporter, `"exporter"`, `"export_policy": {"rules": []}, "exporter"`, 1),
		"importer without policy":      strings.Replace(validImporter, `"import_policy": {"rules": [{"service_type": "_ssh._tcp", "ports": [22], "address_cidrs": ["192.168.50.0/24"], "txt_keys": []}]}`, `"import_policy": null`, 1),
		"duplicate peer id":            strings.Replace(validExporter, `"max_services": 50}]`, `"max_services": 50}, {"id": "node-remote-01", "tag": "tag:importer", "site": "home", "max_services": 10}]`, 1),
		"duplicate rule":               strings.Replace(validExporter, `"txt_keys": ["desc"]}]`, `"txt_keys": ["desc"]}, {"service_type": "_ssh._tcp", "ports": [22], "address_cidrs": ["192.168.50.0/24"], "txt_keys": ["desc"]}]`, 1),
	}
	for name, content := range cases {
		if _, err := Load(writeTemp(t, content)); err == nil {
			t.Errorf("%s: Load succeeded, want error", name)
		}
	}
}

func TestLoadRejectsBadRulesAndPeers(t *testing.T) {
	rule := func(r string) string {
		return strings.Replace(validExporter, `{"service_type": "_ssh._tcp", "ports": [22], "address_cidrs": ["192.168.50.0/24"], "txt_keys": ["desc"]}`, r, 1)
	}
	cases := map[string]string{
		"udp type":         rule(`{"service_type": "_http._udp", "ports": [80], "address_cidrs": ["192.168.50.0/24"], "txt_keys": []}`),
		"port 0":           rule(`{"service_type": "_ssh._tcp", "ports": [0], "address_cidrs": ["192.168.50.0/24"], "txt_keys": []}`),
		"port dup":         rule(`{"service_type": "_ssh._tcp", "ports": [22, 22], "address_cidrs": ["192.168.50.0/24"], "txt_keys": []}`),
		"empty ports":      rule(`{"service_type": "_ssh._tcp", "ports": [], "address_cidrs": ["192.168.50.0/24"], "txt_keys": []}`),
		"public cidr":      rule(`{"service_type": "_ssh._tcp", "ports": [22], "address_cidrs": ["8.8.8.0/24"], "txt_keys": []}`),
		"ipv6 cidr":        rule(`{"service_type": "_ssh._tcp", "ports": [22], "address_cidrs": ["2001:db8::/32"], "txt_keys": []}`),
		"bad cidr":         rule(`{"service_type": "_ssh._tcp", "ports": [22], "address_cidrs": ["not-a-cidr"], "txt_keys": []}`),
		"empty cidrs":      rule(`{"service_type": "_ssh._tcp", "ports": [22], "address_cidrs": [], "txt_keys": []}`),
		"bad txt key":      rule(`{"service_type": "_ssh._tcp", "ports": [22], "address_cidrs": ["192.168.50.0/24"], "txt_keys": ["Bad Key!"]}`),
		"peer no tag:":     strings.Replace(validExporter, `"tag": "tag:importer"`, `"tag": "importer"`, 1),
		"peer placeholder": strings.Replace(validExporter, `"id": "node-remote-01"`, `"id": "example-node"`, 1),
		"peer wrong site":  strings.Replace(validExporter, `"tag": "tag:importer", "site": "home"`, `"tag": "tag:importer", "site": "remote"`, 1),
		"peer max 0":       strings.Replace(validExporter, `"max_services": 50`, `"max_services": 0`, 1),
		"relative state":   strings.Replace(validExporter, `"/var/lib/taildiscovery"`, `"relative/path"`, 1),
	}
	for name, content := range cases {
		if _, err := Load(writeTemp(t, content)); err == nil {
			t.Errorf("%s: Load succeeded, want error", name)
		}
	}
}

// CFG-04: importer with missing exporter identity/host or publish interface denied.
func TestLoadImporterMissingFields(t *testing.T) {
	cases := map[string]string{
		"no exporter":        strings.Replace(validImporter, `"exporter": {"hostname": "home-pi", "site": "home"},`, ``, 1),
		"no hostname":        strings.Replace(validImporter, `"hostname": "home-pi",`, ``, 1),
		"no exporter site":   strings.Replace(validImporter, `"hostname": "home-pi", "site": "home"`, `"hostname": "home-pi"`, 1),
		"placeholder host":   strings.Replace(validImporter, `"hostname": "home-pi"`, `"hostname": "example-host"`, 1),
		"no publish iface":   strings.Replace(validImporter, `"publish_interface": "eth1",`, ``, 1),
		"publish tailscale0": strings.Replace(validImporter, `"publish_interface": "eth1"`, `"publish_interface": "tailscale0"`, 1),
		"exporter==own site": strings.Replace(validImporter, `"hostname": "home-pi", "site": "home"`, `"hostname": "home-pi", "site": "remote"`, 1),
	}
	for name, content := range cases {
		if _, err := Load(writeTemp(t, content)); err == nil {
			t.Errorf("%s: Load succeeded, want error", name)
		}
	}
}

func TestLoadMissingFile(t *testing.T) {
	if _, err := Load("/nonexistent/config.json"); err == nil {
		t.Fatal("Load(missing) succeeded, want error")
	}
}
