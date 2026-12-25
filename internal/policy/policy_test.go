package policy

import (
	"net/netip"
	"testing"
	"time"

	"github.com/platten/taildiscovery/internal/model"
)

var testLimits = model.Limits{MaxAddresses: 4, MaxTXTBytes: 1024, MaxLease: 300 * time.Second}

func sshRule() Policy {
	return Policy{Rules: []Rule{{
		ServiceType:  "_ssh._tcp",
		Ports:        []int{22},
		AddressCIDRs: []netip.Prefix{netip.MustParsePrefix("192.168.50.0/24")},
		TXTKeys:      []string{"desc", "version"},
	}}}
}

func sshObs() Observation {
	return Observation{
		Type:      "_ssh._tcp",
		Instance:  "pi",
		Addresses: []netip.Addr{netip.MustParseAddr("192.168.50.10")},
		Port:      22,
		TXT:       map[string]string{"desc": "home pi", "version": "1", "secret": "do-not-export"},
	}
}

// POL-01: explicit fixture allowed; unknown type, wrong port/address denied.
func TestEvaluateExport(t *testing.T) {
	rec, ok := EvaluateExport("home", sshObs(), sshRule(), testLimits)
	if !ok {
		t.Fatal("allowed fixture denied")
	}
	if rec.Site != "home" || rec.ID != model.ComputeID("home", "_ssh._tcp", "pi") || rec.Port != 22 {
		t.Fatalf("unexpected record: %+v", rec)
	}
	cases := map[string]Observation{
		"unknown type": func() Observation { o := sshObs(); o.Type = "_http._tcp"; return o }(),
		"udp type":     func() Observation { o := sshObs(); o.Type = "_ssh._udp"; return o }(),
		"wrong port":   func() Observation { o := sshObs(); o.Port = 2222; return o }(),
		"public addr": func() Observation {
			o := sshObs()
			o.Addresses = []netip.Addr{netip.MustParseAddr("8.8.8.8")}
			return o
		}(),
		"loopback": func() Observation {
			o := sshObs()
			o.Addresses = []netip.Addr{netip.MustParseAddr("127.0.0.1")}
			return o
		}(),
		"empty inst":   func() Observation { o := sshObs(); o.Instance = ""; return o }(),
		"control inst": func() Observation { o := sshObs(); o.Instance = "bad\x01name"; return o }(),
		"no addrs":     func() Observation { o := sshObs(); o.Addresses = nil; return o }(),
		"too many": func() Observation {
			o := sshObs()
			o.Addresses = []netip.Addr{netip.MustParseAddr("192.168.50.10"), netip.MustParseAddr("192.168.50.11"), netip.MustParseAddr("192.168.50.12"), netip.MustParseAddr("192.168.50.13"), netip.MustParseAddr("192.168.50.14")}
			return o
		}(),
	}
	for name, obs := range cases {
		if _, ok := EvaluateExport("home", obs, sshRule(), testLimits); ok {
			t.Errorf("%s: export allowed, want denied", name)
		}
	}
	// Mapped address canonicalizes and is allowed.
	o := sshObs()
	o.Addresses = []netip.Addr{netip.MustParseAddr("::ffff:192.168.50.10")}
	rec, ok = EvaluateExport("home", o, sshRule(), testLimits)
	if !ok || rec.Addresses[0].String() != "192.168.50.10" {
		t.Fatalf("mapped address: ok=%v rec=%+v", ok, rec)
	}
	// Mixed allowed + disallowed addresses: only allowed ones survive.
	o = sshObs()
	o.Addresses = []netip.Addr{netip.MustParseAddr("192.168.50.10"), netip.MustParseAddr("8.8.8.8")}
	rec, ok = EvaluateExport("home", o, sshRule(), testLimits)
	if !ok || len(rec.Addresses) != 1 || rec.Addresses[0].String() != "192.168.50.10" {
		t.Fatalf("mixed addresses: ok=%v rec=%+v", ok, rec)
	}
}

// POL-02: only configured TXT retained; original observation unmodified.
func TestEvaluateExportStripsTXT(t *testing.T) {
	obs := sshObs()
	rec, ok := EvaluateExport("home", obs, sshRule(), testLimits)
	if !ok {
		t.Fatal("denied")
	}
	if len(rec.TXT) != 2 || rec.TXT["desc"] != "home pi" || rec.TXT["version"] != "1" {
		t.Fatalf("TXT not filtered: %v", rec.TXT)
	}
	if obs.TXT["secret"] != "do-not-export" {
		t.Fatal("original observation was mutated")
	}
	// Invalid value on a retained key denies the service.
	bad := sshObs()
	bad.TXT["desc"] = "bad\x01value"
	if _, ok := EvaluateExport("home", bad, sshRule(), testLimits); ok {
		t.Fatal("invalid retained TXT value allowed")
	}
	// Invalid value on a dropped key does not deny.
	bad2 := sshObs()
	bad2.TXT["secret"] = "bad\x01value"
	if _, ok := EvaluateExport("home", bad2, sshRule(), testLimits); !ok {
		t.Fatal("invalid TXT on non-allowed key denied service")
	}
}

// POL-03: same approved report denied under stricter independent import policy.
func TestEvaluateImportStricter(t *testing.T) {
	exported, ok := EvaluateExport("home", sshObs(), sshRule(), testLimits)
	if !ok {
		t.Fatal("export denied")
	}
	exported.LeaseRemaining = time.Minute
	strict := Policy{Rules: []Rule{{
		ServiceType: "_ssh._tcp", Ports: []int{22},
		AddressCIDRs: []netip.Prefix{netip.MustParsePrefix("192.168.50.0/24")},
		TXTKeys:      []string{"desc"}, // version dropped at import
	}}}
	got, ok := EvaluateImport(exported, "home", strict, testLimits)
	if !ok {
		t.Fatal("stricter import denied allowed record")
	}
	if _, exists := got.TXT["version"]; exists {
		t.Fatalf("import kept unapproved TXT: %v", got.TXT)
	}
	// Wrong port under import policy denies.
	denyPort := Policy{Rules: []Rule{{
		ServiceType: "_ssh._tcp", Ports: []int{2222},
		AddressCIDRs: []netip.Prefix{netip.MustParsePrefix("192.168.50.0/24")},
	}}}
	if _, ok := EvaluateImport(exported, "home", denyPort, testLimits); ok {
		t.Fatal("import allowed wrong-port record")
	}
	// Wrong expected site denies.
	if _, ok := EvaluateImport(exported, "other", strict, testLimits); ok {
		t.Fatal("import allowed record from unexpected site")
	}
	// Tampered ID denies.
	tampered := exported
	tampered.ID = "deadbeefdeadbeefdeadbeefdeadbeef"
	if _, ok := EvaluateImport(tampered, "home", strict, testLimits); ok {
		t.Fatal("import allowed record with tampered ID")
	}
	// Lease above local cap is clamped, not rejected.
	over := exported
	over.LeaseRemaining = time.Hour
	got, ok = EvaluateImport(over, "home", strict, testLimits)
	if !ok || got.LeaseRemaining != testLimits.MaxLease {
		t.Fatalf("lease clamp: ok=%v lease=%v", ok, got.LeaseRemaining)
	}
	// Zero lease denies.
	zero := exported
	zero.LeaseRemaining = 0
	if _, ok := EvaluateImport(zero, "home", strict, testLimits); ok {
		t.Fatal("zero-lease record imported")
	}
}

// POL-05: empty/default policy allows nothing.
func TestEmptyPolicyDeniesAll(t *testing.T) {
	if _, ok := EvaluateExport("home", sshObs(), Policy{}, testLimits); ok {
		t.Fatal("empty export policy allowed")
	}
	rec, _ := EvaluateExport("home", sshObs(), sshRule(), testLimits)
	rec.LeaseRemaining = time.Minute
	if _, ok := EvaluateImport(rec, "home", Policy{}, testLimits); ok {
		t.Fatal("empty import policy allowed")
	}
}

// First matching rule wins (documented precedence).
func TestFirstRuleWins(t *testing.T) {
	p := Policy{Rules: []Rule{
		{ServiceType: "_ssh._tcp", Ports: []int{22}, AddressCIDRs: []netip.Prefix{netip.MustParsePrefix("192.168.50.0/24")}, TXTKeys: []string{"desc"}},
		{ServiceType: "_ssh._tcp", Ports: []int{22}, AddressCIDRs: []netip.Prefix{netip.MustParsePrefix("192.168.50.0/24")}, TXTKeys: []string{"desc", "version"}},
	}}
	rec, ok := EvaluateExport("home", sshObs(), p, testLimits)
	if !ok || len(rec.TXT) != 1 {
		t.Fatalf("first rule should win (desc only): ok=%v txt=%v", ok, rec.TXT)
	}
}
