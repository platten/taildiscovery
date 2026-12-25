package avahi

import (
	"net/netip"
	"reflect"
	"testing"

	"github.com/platten/taildiscovery/internal/discovery"
)

// AV-02: ResolveService return tuple parses into a validated Resolved.
func TestParseResolveBodyValid(t *testing.T) {
	body := []any{
		uint32(3), uint32(4), "pi", "_ssh._tcp", "local.", "home-pi.local.",
		uint16(22),
		[]string{"192.168.50.10", "192.168.50.11"},
		[]string{"desc=home pi", "bare", "k="},
	}
	got, err := parseResolveBody(body)
	if err != nil {
		t.Fatal(err)
	}
	want := discovery.Resolved{
		Addresses: []netip.Addr{netip.MustParseAddr("192.168.50.10"), netip.MustParseAddr("192.168.50.11")},
		Port:      22, IfIndex: 3,
		TXT: map[string]string{"desc": "home pi", "bare": "", "k": ""},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v, want %+v", got, want)
	}
}

func TestParseResolveBodyRejectsMalformed(t *testing.T) {
	cases := []struct {
		name string
		body []any
	}{
		{"too few", []any{uint32(3)}},
		{"bad port type", []any{uint32(3), uint32(4), "pi", "_ssh._tcp", "local.", "h.local.", "22", []string{}, []string{}}},
		{"bad address", []any{uint32(3), uint32(4), "pi", "_ssh._tcp", "local.", "h.local.", uint16(22), []string{"not-an-ip"}, []string{}}},
		{"empty name", []any{uint32(3), uint32(4), "", "_ssh._tcp", "local.", "h.local.", uint16(22), []string{"192.168.50.10"}, []string{}}},
		{"zero ifindex", []any{uint32(0), uint32(4), "pi", "_ssh._tcp", "local.", "h.local.", uint16(22), []string{"192.168.50.10"}, []string{}}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := parseResolveBody(tc.body); err == nil {
				t.Fatalf("body %+v accepted", tc.body)
			}
		})
	}
}

// TXT encoding for AddService: sorted, deterministic.
func TestTXTStringsSorted(t *testing.T) {
	got := txtStrings(map[string]string{"z": "1", "a": "2", "empty": ""})
	want := []string{"a=2", "empty=", "z=1"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	if got := txtStrings(nil); len(got) != 0 {
		t.Fatalf("nil TXT gave %v", got)
	}
}

// Browser signal shape: ItemNew/ItemRemove mapping.
func TestBrowserEventMapping(t *testing.T) {
	e, ok := browserEvent("ItemNew", []any{uint32(2), uint32(4), "nas", "_http._tcp", "local."})
	if !ok || e.Kind != discovery.Added || e.Instance != "nas" || e.IfIndex != 2 || e.Protocol != 4 {
		t.Fatalf("ItemNew mapped to %+v ok=%v", e, ok)
	}
	e, ok = browserEvent("ItemRemove", []any{uint32(2), uint32(4), "nas", "_http._tcp", "local."})
	if !ok || e.Kind != discovery.Removed {
		t.Fatalf("ItemRemove mapped to %+v ok=%v", e, ok)
	}
	if _, ok := browserEvent("Other", []any{}); ok {
		t.Fatal("unknown signal accepted")
	}
	if _, ok := browserEvent("ItemNew", []any{uint32(2)}); ok {
		t.Fatal("short signal accepted")
	}
}
