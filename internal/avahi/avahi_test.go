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
		int32(3), int32(0), "pi", "_ssh._tcp", "local.", "home-pi.local.",
		int32(0), "192.168.50.10", uint16(22),
		[][]byte{[]byte("desc=home pi"), []byte("bare"), []byte("k=")}, uint32(0),
	}
	got, err := parseResolveBody(body)
	if err != nil {
		t.Fatal(err)
	}
	want := discovery.Resolved{
		Addresses: []netip.Addr{netip.MustParseAddr("192.168.50.10")},
		Port:      22, IfIndex: 3,
		TXT: map[string]string{"desc": "home pi", "bare": "", "k": ""},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v, want %+v", got, want)
	}
}

func TestParseResolveBodyRejectsMalformed(t *testing.T) {
	base := []any{int32(3), int32(0), "pi", "_ssh._tcp", "local.", "h.local.", int32(0), "192.168.50.10", uint16(22), [][]byte{}, uint32(0)}
	if _, err := parseResolveBody(base[:1]); err == nil {
		t.Fatal("short reply accepted")
	}
	for _, tc := range []struct {
		name  string
		index int
		value any
	}{
		{"bad port type", 8, "22"}, {"bad address", 7, "not-an-ip"},
		{"empty name", 2, ""}, {"zero ifindex", 0, int32(0)},
		{"non-local domain", 4, "example.com"}, {"IPv6 browser", 1, int32(1)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body := append([]any(nil), base...)
			body[tc.index] = tc.value
			if _, err := parseResolveBody(body); err == nil {
				t.Fatal("invalid reply accepted")
			}
		})
	}
}

// TXT encoding for AddService: sorted, deterministic, aay-typed.
func TestTXTBytesSorted(t *testing.T) {
	got := txtBytes(map[string]string{"z": "1", "a": "2", "empty": ""})
	want := [][]byte{[]byte("a=2"), []byte("empty="), []byte("z=1")}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	if got := txtBytes(nil); len(got) != 0 {
		t.Fatalf("nil TXT gave %v", got)
	}
}

// Browser signal shape: ItemNew/ItemRemove mapping.
func TestBrowserEventMapping(t *testing.T) {
	e, ok := browserEvent("ItemNew", []any{int32(2), int32(0), "nas", "_http._tcp", "local.", uint32(0)})
	if !ok || e.Kind != discovery.Added || e.Instance != "nas" || e.IfIndex != 2 || e.Protocol != 4 {
		t.Fatalf("ItemNew mapped to %+v ok=%v", e, ok)
	}
	e, ok = browserEvent("ItemRemove", []any{int32(2), int32(0), "nas", "_http._tcp", "local.", uint32(0)})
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
