//go:build integration

package avahi_test

import (
	"context"
	"net"
	"net/netip"
	"os"
	"testing"
	"time"

	"github.com/platten/taildiscovery/internal/avahi"
	"github.com/platten/taildiscovery/internal/discovery"
	"github.com/platten/taildiscovery/internal/publish"
)

// Live browser acceptance: a published service surfaces as an Added
// event through Transport, and withdrawal surfaces as Removed.
func TestLiveBrowserAddedAndRemoved(t *testing.T) {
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
		if ippn, ok := a.(*net.IPNet); ok {
			if addr, err := netip.ParseAddr(ippn.IP.String()); err == nil && addr.Is4() && !addr.IsLoopback() {
				ip = addr
				break
			}
		}
	}
	if !ip.IsValid() {
		t.Fatalf("no IPv4 address on %s", iface)
	}
	pub := publish.Publication{
		ID: "td-br", Type: "_taildiscovery-br._tcp", Instance: "td-br",
		Target: "td-br.local", Addresses: []netip.Addr{ip},
		Port: 51824, TXT: map[string]string{"probe": "2"},
	}
	events := make(chan discovery.RawEvent, 16)
	startCtx, stop := context.WithCancel(ctx)
	defer stop()
	go func() { _ = avahi.Transport{}.Start(startCtx, idx, []string{pub.Type}, events) }()
	// Publish after the browser is running.
	group, err := eg.Add(ctx, idx, pub)
	if err != nil {
		t.Fatalf("Add: %v", err)
	}
	deadline := time.Now().Add(10 * time.Second)
	seenAdded := false
	for time.Now().Before(deadline) && !seenAdded {
		select {
		case ev := <-events:
			if ev.Kind == discovery.Added && ev.Instance == pub.Instance && ev.ServiceType == pub.Type {
				seenAdded = true
			}
		case <-time.After(200 * time.Millisecond):
		}
	}
	if !seenAdded {
		t.Fatal("browser never reported Added for the published service")
	}
	if err := eg.Remove(ctx, group); err != nil {
		t.Fatalf("Remove: %v", err)
	}
	deadline = time.Now().Add(10 * time.Second)
	seenRemoved := false
	for time.Now().Before(deadline) && !seenRemoved {
		select {
		case ev := <-events:
			if ev.Kind == discovery.Removed && ev.Instance == pub.Instance {
				seenRemoved = true
			}
		case <-time.After(200 * time.Millisecond):
		}
	}
	if !seenRemoved {
		t.Fatal("browser never reported Removed after withdrawal")
	}
}
