//go:build integration

// Live-daemon acceptance test (AV-07/PUB-07). Requires a running
// Avahi daemon on the host system D-Bus and a real interface:
// TAILDISCOVERY_AVAHI_IFACE=eth0 go test -tags integration ./internal/avahi/ -run TestLivePublishResolveWithdraw -v
// It publishes a probe service, resolves it through the same adapter,
// then withdraws it and asserts resolution fails.
package avahi_test

import (
	"context"
	"net"
	"net/netip"
	"os"
	"testing"
	"time"

	"github.com/platten/taildiscovery/internal/avahi"
	"github.com/platten/taildiscovery/internal/publish"
)

func TestLivePublishResolveWithdraw(t *testing.T) {
	iface := os.Getenv("TAILDISCOVERY_AVAHI_IFACE")
	if iface == "" {
		t.Skip("set TAILDISCOVERY_AVAHI_IFACE to run against a live Avahi daemon")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	eg := avahi.NewEntryGroupTransport()
	defer eg.Close()
	idx, err := eg.Index(iface)
	if err != nil {
		t.Fatalf("interface %s: %v", iface, err)
	}
	ifaceInfo, err := net.InterfaceByIndex(idx)
	if err != nil {
		t.Fatal(err)
	}
	addrs, err := ifaceInfo.Addrs()
	if err != nil {
		t.Fatal(err)
	}
	var ip netip.Addr
	for _, a := range addrs {
		ippn, ok := a.(*net.IPNet)
		if !ok {
			continue
		}
		if addr, err := netip.ParseAddr(ippn.IP.String()); err == nil && addr.Is4() && !addr.IsLoopback() {
			ip = addr
			break
		}
	}
	if !ip.IsValid() {
		t.Fatalf("no IPv4 address on %s", iface)
	}
	pub := publish.Publication{
		ID: "td-it", Type: "_taildiscovery-it._tcp", Instance: "td-it",
		Target: "td-it.local", Addresses: []netip.Addr{ip},
		Port: 51823, TXT: map[string]string{"probe": "1"},
	}
	group, err := eg.Add(ctx, idx, pub)
	if err != nil {
		t.Fatalf("Add: %v", err)
	}
	resolver := avahi.Resolver{}
	var resolved bool
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		r, err := resolver.Resolve(ctx, idx, pub.Type, pub.Instance)
		if err == nil && r.Port == pub.Port && r.TXT["probe"] == "1" && len(r.Addresses) == 1 && r.Addresses[0] == ip {
			resolved = true
			break
		}
		time.Sleep(200 * time.Millisecond)
	}
	if !resolved {
		t.Fatal("published service did not resolve with expected port/address/TXT")
	}
	if err := eg.Remove(ctx, group); err != nil {
		t.Fatalf("Remove: %v", err)
	}
	deadline = time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := resolver.Resolve(ctx, idx, pub.Type, pub.Instance); err != nil {
			return // withdrawn: resolution fails, as required
		}
		time.Sleep(200 * time.Millisecond)
	}
	t.Fatal("withdrawn service still resolves")
}
