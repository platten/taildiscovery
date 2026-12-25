package model

import (
	"net/netip"
	"strings"
	"testing"
	"time"
)

// DOM-01: valid _ssh._tcp, canonical address, nonzero port and bounded TXT accepted.
func TestValidateServiceRecordAcceptsValid(t *testing.T) {
	rec := ServiceRecord{
		ID:             ComputeID("home", "_ssh._tcp", "pi"),
		Site:           "home",
		Type:           "_ssh._tcp",
		Instance:       "pi",
		Target:         "home-pi.local",
		Addresses:      []netip.Addr{netip.MustParseAddr("192.168.50.10")},
		Port:           22,
		TXT:            map[string]string{"desc": "home pi"},
		LeaseRemaining: 60 * time.Second,
	}
	if err := rec.Validate([]netip.Prefix{netip.MustParsePrefix("192.168.50.0/24")}, Limits{MaxAddresses: 4, MaxTXTBytes: 1024, MaxLease: 300 * time.Second}); err != nil {
		t.Fatalf("Validate() = %v, want nil", err)
	}
}

// DOM-02: invalid suffix, empty instance, control bytes, invalid UTF-8, overlong labels denied.
func TestNormalizeServiceType(t *testing.T) {
	good := map[string]string{"_ssh._tcp": "_ssh._tcp", "_SSH._TCP": "_ssh._tcp", "_printer._tcp": "_printer._tcp"}
	for in, want := range good {
		got, err := NormalizeServiceType(in)
		if err != nil || got != want {
			t.Errorf("NormalizeServiceType(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	bad := []string{"_http._udp", "_ssh", "ssh._tcp", "__._tcp", "_s._tcp", "_ssh._tcp.extra", "_ssh._tcp\x00", "", "_ssh._tcp ", "_ssh._tcp.", "ssh", "_" + strings.Repeat("a", 64) + "._tcp"}
	for _, in := range bad {
		if got, err := NormalizeServiceType(in); err == nil {
			t.Errorf("NormalizeServiceType(%q) = %q, want error", in, got)
		}
	}
}

func TestValidateInstance(t *testing.T) {
	good := []string{"pi", "Pi 4 (USB)", "Canon MF420", "a", "name-with-dash_and_underscore"}
	for _, in := range good {
		if err := ValidateInstance(in); err != nil {
			t.Errorf("ValidateInstance(%q) = %v, want nil", in, err)
		}
	}
	bad := []string{"", "bad\x01name", "bad\x7fname", "tab\tname", string([]byte{0xff, 0xfe}), "slash/name", `back\slash`, "newline\nname"}
	for _, in := range bad {
		if err := ValidateInstance(in); err == nil {
			t.Errorf("ValidateInstance(%q) = nil, want error", in)
		}
	}
	if err := ValidateInstance("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"); err == nil {
		t.Error("overlong instance (64 chars) accepted, want error")
	}
}

// DOM-03: mapped IP cannot bypass checks; public, loopback, multicast, link-local, out-of-scope rejected.
func TestValidateAddress(t *testing.T) {
	allowed := []netip.Prefix{netip.MustParsePrefix("192.168.50.0/24")}
	ok := []string{"192.168.50.10", "::ffff:192.168.50.10"}
	for _, s := range ok {
		if err := ValidateAddress(netip.MustParseAddr(s), allowed); err != nil {
			t.Errorf("ValidateAddress(%q) = %v, want nil (mapped form canonicalized)", s, err)
		}
	}
	bad := []string{
		"8.8.8.8",         // public
		"127.0.0.1",       // loopback
		"224.0.0.1",       // multicast
		"169.254.1.1",     // link-local
		"0.0.0.0",         // unspecified
		"255.255.255.255", // broadcast
		"192.168.51.10",   // out of scope
		"::ffff:8.8.8.8",  // mapped public must not bypass
		"2001:db8::1",     // IPv6 unsupported in v1
		"fe80::1",         // IPv6 link-local
	}
	for _, s := range bad {
		if err := ValidateAddress(netip.MustParseAddr(s), allowed); err == nil {
			t.Errorf("ValidateAddress(%q) = nil, want error", s)
		}
	}
}

// DOM-04: oversized TXT, address array, record count or invalid port rejected safely.
func TestValidateServiceRecordBounds(t *testing.T) {
	base := ServiceRecord{
		ID: ComputeID("home", "_ssh._tcp", "pi"), Site: "home", Type: "_ssh._tcp",
		Instance: "pi", Target: "home-pi.local",
		Addresses: []netip.Addr{netip.MustParseAddr("192.168.50.10")}, Port: 22,
		LeaseRemaining: time.Minute,
	}
	allowed := []netip.Prefix{netip.MustParsePrefix("192.168.50.0/24")}
	lims := Limits{MaxAddresses: 2, MaxTXTBytes: 10, MaxLease: 300 * time.Second}

	for _, port := range []int{0, -1, 65536} {
		r := base
		r.Port = port
		if err := r.Validate(allowed, lims); err == nil {
			t.Errorf("port %d accepted, want error", port)
		}
	}
	r := base
	r.Addresses = []netip.Addr{netip.MustParseAddr("192.168.50.10"), netip.MustParseAddr("192.168.50.11"), netip.MustParseAddr("192.168.50.12")}
	if err := r.Validate(allowed, lims); err == nil {
		t.Error("3 addresses with MaxAddresses=2 accepted, want error")
	}
	r = base
	r.TXT = map[string]string{"k": "this value is definitely too long"}
	if err := r.Validate(allowed, lims); err == nil {
		t.Error("oversized TXT accepted, want error")
	}
	r = base
	r.TXT = map[string]string{"Bad Key!": "v"}
	if err := r.Validate(allowed, lims); err == nil {
		t.Error("invalid TXT key accepted, want error")
	}
	r = base
	r.TXT = map[string]string{"k": "bad\x01value"}
	if err := r.Validate(allowed, lims); err == nil {
		t.Error("TXT with control byte accepted, want error")
	}
	r = base
	r.LeaseRemaining = -time.Second
	if err := r.Validate(allowed, lims); err == nil {
		t.Error("negative lease accepted, want error")
	}
	r = base
	r.LeaseRemaining = 301 * time.Second
	if err := r.Validate(allowed, lims); err == nil {
		t.Error("lease above cap accepted, want error")
	}
	r = base
	r.ID = "not-a-computed-id"
	if err := r.Validate(allowed, lims); err == nil {
		t.Error("non-computed ID accepted, want error")
	}
}

// POL-04: stable ID deterministic, no separator ambiguity, address changes don't change identity.
func TestComputeIDDeterministicAndAmbiguitySafe(t *testing.T) {
	a := ComputeID("home", "_ssh._tcp", "pi")
	b := ComputeID("home", "_ssh._tcp", "pi")
	if a != b || a == "" {
		t.Fatalf("ComputeID not deterministic: %q vs %q", a, b)
	}
	// Separator ambiguity: naive concatenation would collide.
	if ComputeID("ho", "me", "pi") == ComputeID("home", "", "pi") {
		t.Fatal("ComputeID collides across field boundaries")
	}
	if ComputeID("home", "_ssh._tcp", "pi") == ComputeID("home", "_ssh._tcp", "pi2") {
		t.Fatal("ComputeID collides for different instances")
	}
	if ComputeID("home", "_ssh._tcp", "pi") == ComputeID("remote", "_ssh._tcp", "pi") {
		t.Fatal("ComputeID ignores site")
	}
}

// TXT key normalization: case-insensitive keys canonicalize to lowercase.
func TestNormalizeTXT(t *testing.T) {
	out, err := NormalizeTXT(map[string]string{"Desc": "a", "VERSION": "1"}, 1024)
	if err != nil {
		t.Fatalf("NormalizeTXT() = %v", err)
	}
	if out["desc"] != "a" || out["version"] != "1" {
		t.Fatalf("NormalizeTXT() = %v, want lowercase keys", out)
	}
	if _, err := NormalizeTXT(map[string]string{"desc": "a", "DESC": "b"}, 1024); err == nil {
		t.Fatal("duplicate normalized TXT key accepted, want error")
	}
}
