package tailnet

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/platten/taildiscovery/internal/catalog"
	"github.com/platten/taildiscovery/internal/policy"
	"github.com/platten/taildiscovery/internal/protocol"
)

type fakeAuthorizer struct {
	mu      sync.Mutex
	allowed map[string]catalog.Scope
	err     error
}

func (f *fakeAuthorizer) Authorize(ctx context.Context, remoteAddr string) (catalog.Scope, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return catalog.Scope{}, f.err
	}
	s, ok := f.allowed[remoteAddr]
	if !ok {
		return catalog.Scope{}, errors.New("unknown peer")
	}
	return s, nil
}

func (f *fakeAuthorizer) revoke(addr string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.allowed, addr)
}

func setup(t *testing.T, ready bool, rpm int) (http.Handler, *catalog.FakeClock, *fakeAuthorizer, *catalog.Registry) {
	t.Helper()
	clk := catalog.NewFakeClock(time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC))
	pol := policy.Policy{Rules: []policy.Rule{{
		ServiceType: "_ssh._tcp", Ports: []int{22},
		AddressCIDRs: []netip.Prefix{netip.MustParsePrefix("192.168.50.0/24")},
		TXTKeys:      []string{"desc"},
	}}}
	reg := catalog.New(catalog.Options{
		Clock: clk, Site: "home", Policy: pol, MaxServices: 10,
		DefaultLease: 120 * time.Second, MaxLease: 300 * time.Second,
		MaxAddresses: 4, MaxTXTBytes: 1024,
	})
	if _, err := reg.Put(catalog.Input{Observation: policy.Observation{
		Type: "_ssh._tcp", Instance: "pi", Addresses: []netip.Addr{netip.MustParseAddr("192.168.50.10")},
		Port: 22, TXT: map[string]string{"desc": "home pi"},
	}, ObservedAt: clk.Now()}); err != nil {
		t.Fatal(err)
	}
	auth := &fakeAuthorizer{allowed: map[string]catalog.Scope{
		"100.64.0.1:1234": {ID: "node-remote-01", Tag: "tag:importer", Site: "home", MaxServices: 100},
	}}
	srv := NewServer(reg, auth, Options{
		Clock: clk, Ready: func() bool { return ready },
		RequestsPerMinute: rpm, MaxResponseBytes: protocol.MaxSnapshotBytes,
	})
	return srv, clk, auth, reg
}

func doReq(h http.Handler, method, path, remoteAddr string, headers map[string]string) *http.Response {
	req := httptest.NewRequest(method, path, nil)
	req.RemoteAddr = remoteAddr
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec.Result()
}

// API-01: authorized GET returns only scoped catalogue; valid JSON/version and no-store.
func TestCatalogAuthorized(t *testing.T) {
	h, _, _, _ := setup(t, true, 120)
	resp := doReq(h, "GET", "/v1/catalog", "100.64.0.1:1234", nil)
	if resp.StatusCode != 200 {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	if resp.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("Cache-Control = %q, want no-store", resp.Header.Get("Cache-Control"))
	}
	if !strings.HasPrefix(resp.Header.Get("Content-Type"), "application/json") {
		t.Fatalf("Content-Type = %q", resp.Header.Get("Content-Type"))
	}
	// Decode via protocol to prove wire validity.
	data := readBody(t, resp)
	got, err := protocol.Decode(data, protocol.MaxSnapshotBytes)
	if err != nil {
		t.Fatalf("snapshot decode: %v", err)
	}
	if got.SchemaVersion != 1 || got.Site != "home" || len(got.Records) != 1 {
		t.Fatalf("snapshot = %+v", got)
	}
}

// API-02: unknown/denied peer receives no catalogue.
func TestCatalogUnauthorized(t *testing.T) {
	h, _, _, _ := setup(t, true, 120)
	for _, addr := range []string{"100.64.0.99:1", "10.0.0.1:1", ""} {
		resp := doReq(h, "GET", "/v1/catalog", addr, nil)
		resp.Body.Close()
		if resp.StatusCode != 403 {
			t.Errorf("addr %q: status = %d, want 403", addr, resp.StatusCode)
		}
	}
}

// API-03: revoked identity denied on next request.
func TestRevocationTakesEffectImmediately(t *testing.T) {
	h, _, auth, _ := setup(t, true, 120)
	resp := doReq(h, "GET", "/v1/catalog", "100.64.0.1:1234", nil)
	if resp.StatusCode != 200 {
		t.Fatalf("initial status = %d", resp.StatusCode)
	}
	resp.Body.Close()
	auth.revoke("100.64.0.1:1234")
	resp = doReq(h, "GET", "/v1/catalog", "100.64.0.1:1234", nil)
	resp.Body.Close()
	if resp.StatusCode != 403 {
		t.Fatalf("after revocation status = %d, want 403", resp.StatusCode)
	}
}

// API-04: header spoof cannot bypass the remote-address check.
func TestHeaderSpoofDoesNotBypassAuth(t *testing.T) {
	h, _, _, _ := setup(t, true, 120)
	resp := doReq(h, "GET", "/v1/catalog", "100.64.0.99:1", map[string]string{
		"X-Forwarded-For": "100.64.0.1", "X-Tailscale-Identity": "node-remote-01",
	})
	resp.Body.Close()
	if resp.StatusCode != 403 {
		t.Fatalf("spoofed request status = %d, want 403", resp.StatusCode)
	}
}

// API-05: unsupported methods/routes denied; health is protected and minimal.
func TestMethodsRoutesAndHealth(t *testing.T) {
	h, _, _, _ := setup(t, true, 120)
	for _, tc := range []struct {
		method, path string
		want         int
	}{
		{"POST", "/v1/catalog", 405}, {"PUT", "/v1/health", 405},
		{"GET", "/v1/admin", 404}, {"GET", "/", 404}, {"GET", "/v1/catalog/", 404},
	} {
		resp := doReq(h, tc.method, tc.path, "100.64.0.1:1234", nil)
		resp.Body.Close()
		if resp.StatusCode != tc.want {
			t.Errorf("%s %s: status = %d, want %d", tc.method, tc.path, resp.StatusCode, tc.want)
		}
	}
	// Health requires auth too.
	resp := doReq(h, "GET", "/v1/health", "100.64.0.99:1", nil)
	resp.Body.Close()
	if resp.StatusCode != 403 {
		t.Fatalf("unauthenticated health status = %d, want 403", resp.StatusCode)
	}
	resp = doReq(h, "GET", "/v1/health", "100.64.0.1:1234", nil)
	body := readBody(t, resp)
	var health map[string]any
	if err := json.Unmarshal(body, &health); err != nil || health["status"] != "ready" {
		t.Fatalf("health = %q, want {\"status\":\"ready\"}", body)
	}
	if strings.Contains(string(body), "192.168") || strings.Contains(string(body), "pi") {
		t.Fatalf("health leaked catalogue data: %q", body)
	}
}

func TestHealthNotReady(t *testing.T) {
	h, _, _, _ := setup(t, false, 120)
	resp := doReq(h, "GET", "/v1/health", "100.64.0.1:1234", nil)
	resp.Body.Close()
	if resp.StatusCode != 503 {
		t.Fatalf("not-ready health status = %d, want 503", resp.StatusCode)
	}
}

// API-06: rate caps and authorizer errors fail closed.
func TestRateLimit(t *testing.T) {
	h, clk, _, _ := setup(t, true, 2)
	for i := 0; i < 2; i++ {
		resp := doReq(h, "GET", "/v1/catalog", "100.64.0.1:1234", nil)
		resp.Body.Close()
		if resp.StatusCode != 200 {
			t.Fatalf("request %d status = %d, want 200", i, resp.StatusCode)
		}
	}
	resp := doReq(h, "GET", "/v1/catalog", "100.64.0.1:1234", nil)
	resp.Body.Close()
	if resp.StatusCode != 429 {
		t.Fatalf("third request status = %d, want 429", resp.StatusCode)
	}
	clk.Advance(61 * time.Second)
	resp = doReq(h, "GET", "/v1/catalog", "100.64.0.1:1234", nil)
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("after window reset status = %d, want 200", resp.StatusCode)
	}
}

func TestAuthorizerErrorFailsClosed(t *testing.T) {
	h, _, auth, _ := setup(t, true, 120)
	auth.err = fmt.Errorf("identity lookup failed")
	resp := doReq(h, "GET", "/v1/catalog", "100.64.0.1:1234", nil)
	resp.Body.Close()
	if resp.StatusCode != 403 {
		t.Fatalf("authorizer error status = %d, want 403", resp.StatusCode)
	}
	// Error body must not leak internal detail.
	if strings.Contains(resp.Header.Get("X-Error"), "identity") {
		t.Fatal("internal error detail leaked in header")
	}
}

func readBody(t *testing.T, resp *http.Response) []byte {
	t.Helper()
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return data
}
