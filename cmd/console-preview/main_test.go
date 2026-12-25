package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/platten/taildiscovery/internal/web"
)

func TestParseAddr(t *testing.T) {
	valid := []string{"127.0.0.1:0", "127.0.0.1:8443", "127.0.0.1:65535"}
	for _, a := range valid {
		if _, err := parseAddr(a); err != nil {
			t.Errorf("%s: %v", a, err)
		}
	}
	invalid := []string{"", "0.0.0.0:8443", "[::1]:8443", "127.0.0.2:8443", "localhost:8443", "127.0.0.1:65536", "127.0.0.1:-1", "127.0.0.1:abc", "127.0.0.1:", ":8443"}
	for _, a := range invalid {
		if _, err := parseAddr(a); err == nil {
			t.Errorf("%q: expected error", a)
		}
	}
}

func TestGeneratePasswordUnique(t *testing.T) {
	a, err := generatePassword()
	if err != nil {
		t.Fatal(err)
	}
	b, _ := generatePassword()
	if a == "" || a == b || len(a) < 20 {
		t.Fatalf("passwords: %q %q", a, b)
	}
}

type capture struct {
	login         string
	host          string
	origin        string
	authorization string
	seen          map[string][]string
}

func previewHandler(creds previewCreds, expectedHost, originHost, origin string, next http.Handler) http.Handler {
	return previewMiddleware(creds, expectedHost, originHost, origin, next)
}

func TestPreviewMiddleware(t *testing.T) {
	creds := previewCreds{username: "console-preview", password: "test-password-value"}
	var capr capture
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		capr.login = r.Header.Get("Tailscale-User-Login")
		capr.host = r.Host
		capr.origin = r.Header.Get("Origin")
		capr.authorization = r.Header.Get("Authorization")
		capr.seen = map[string][]string{}
		for k := range r.Header {
			capr.seen[k] = r.Header.Values(k)
		}
		w.WriteHeader(http.StatusOK)
	})
	h := previewHandler(creds, "127.0.0.1:4567", "console.example.ts.net", "https://console.example.ts.net", next)

	do := func(mut func(*http.Request)) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:4567/", nil)
		req.Host = "127.0.0.1:4567"
		req.RemoteAddr = "127.0.0.1:54321"
		mut(req)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}
	auth := func(req *http.Request) { req.SetBasicAuth(creds.username, creds.password) }

	if rec := do(func(r *http.Request) {
		auth(r)
		r.Header.Set("Tailscale-User-Login", "evil@example.ts.net")
		r.Header.Set("X-Forwarded-For", "203.0.113.1")
	}); rec.Code != 200 {
		t.Fatalf("happy path: %d", rec.Code)
	}
	if capr.login != previewPrincipal {
		t.Fatalf("injected login = %q, want %q", capr.login, previewPrincipal)
	}
	if capr.origin != "https://console.example.ts.net" || capr.host != "console.example.ts.net" || capr.authorization != "" {
		t.Fatalf("rewritten next request: origin=%q host=%q authorization=%q", capr.origin, capr.host, capr.authorization)
	}
	if rec := do(func(r *http.Request) { auth(r); r.Header.Set("Origin", "http://evil.example") }); rec.Code != http.StatusForbidden || rec.Header().Get("Permissions-Policy") == "" || rec.Header().Get("Content-Security-Policy") == "" {
		t.Fatalf("wrong Origin: %d headers=%v", rec.Code, rec.Header())
	}
	if rec := do(func(r *http.Request) {
		auth(r)
		r.Header.Add("Origin", "http://127.0.0.1:4567")
		r.Header.Add("Origin", "http://127.0.0.1:4567")
	}); rec.Code != http.StatusForbidden || rec.Header().Get("Permissions-Policy") == "" {
		t.Fatalf("multiple Origin: %d headers=%v", rec.Code, rec.Header())
	}
	if rec := do(func(r *http.Request) { auth(r); r.Header.Set("Origin", "http://127.0.0.1:4567") }); rec.Code != http.StatusOK || capr.origin != "https://console.example.ts.net" || capr.authorization != "" {
		t.Fatalf("correct Origin: %d next origin=%q authorization=%q", rec.Code, capr.origin, capr.authorization)
	}
	for _, k := range []string{"X-Forwarded-For", "Tailscale-User-Login"} {
		if _, ok := capr.seen["X-Forwarded-For"]; ok && k == "X-Forwarded-For" {
			t.Fatal("X-Forwarded-For not stripped")
		}
	}
	if rec := do(func(r *http.Request) {}); rec.Code != http.StatusUnauthorized {
		t.Fatalf("no auth: %d", rec.Code)
	}
	if rec := do(func(r *http.Request) { r.SetBasicAuth(creds.username, "wrong") }); rec.Code != 401 {
		t.Fatalf("wrong password: %d", rec.Code)
	}
	if rec := do(func(r *http.Request) { auth(r); r.RemoteAddr = "203.0.113.1:1234" }); rec.Code != 403 {
		t.Fatalf("non-loopback remote: %d", rec.Code)
	}
	if rec := do(func(r *http.Request) { auth(r); r.Host = "evil.example" }); rec.Code != 403 {
		t.Fatalf("wrong host: %d", rec.Code)
	}
	// 401 carries WWW-Authenticate.
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Host = "127.0.0.1:4567"
	req.RemoteAddr = "127.0.0.1:54321"
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Header().Get("WWW-Authenticate") == "" || strings.Contains(rec.Body.String(), creds.password) ||
		rec.Header().Get("Permissions-Policy") == "" || rec.Header().Get("Content-Security-Policy") == "" {
		t.Fatal("401 header/body wrong")
	}
	if rec := do(func(r *http.Request) { auth(r); r.Host = "evil.example" }); rec.Code != http.StatusForbidden || rec.Header().Get("Permissions-Policy") == "" {
		t.Fatalf("wrong host headers: %d %v", rec.Code, rec.Header())
	}
	if rec := do(func(r *http.Request) { auth(r); r.RemoteAddr = "203.0.113.1:1234" }); rec.Code != http.StatusForbidden || rec.Header().Get("Permissions-Policy") == "" {
		t.Fatalf("non-loopback headers: %d %v", rec.Code, rec.Header())
	}
}

func TestPreviewPrincipalIsAdminConfig(t *testing.T) {
	cfg, err := web.NewConfig(web.Config{
		Address:    "127.0.0.1:4567",
		Origin:     "https://console.example.ts.net",
		Principals: map[string]web.Role{previewPrincipal: web.RoleAdmin},
		CSRFKey:    []byte("0123456789abcdef0123456789abcdef"),
	})
	if err != nil || cfg.Principals[previewPrincipal] != web.RoleAdmin {
		t.Fatalf("preview config: %v %+v", err, cfg)
	}
}
