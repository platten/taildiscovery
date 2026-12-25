package web

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

const (
	testOrigin   = "https://console.example.ts.net"
	testAdmin    = "admin@example.ts.net"
	testViewer   = "viewer@example.ts.net"
	testAddr     = "127.0.0.1:8443"
	testCSRFKey  = "0123456789abcdef0123456789abcdef"
	testCSRFKey2 = "fedcba9876543210fedcba9876543210"
)

func testConfig(t *testing.T, mutate func(*Config)) *Config {
	t.Helper()
	c := Config{
		Address:    testAddr,
		Origin:     testOrigin,
		Principals: map[string]Role{testAdmin: RoleAdmin, testViewer: RoleViewer},
		CSRFKey:    []byte(testCSRFKey),
	}
	if mutate != nil {
		mutate(&c)
	}
	cfg, err := NewConfig(c)
	if err != nil {
		t.Fatalf("NewConfig: %v", err)
	}
	return cfg
}

func doRequest(t *testing.T, h http.Handler, method, target, login string, headers map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, target, nil)
	req.Host = "console.example.ts.net"
	if login != "" {
		req.Header.Set("Tailscale-User-Login", login)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestNewConfigValidation(t *testing.T) {
	base := func() Config {
		return Config{
			Address:    testAddr,
			Origin:     testOrigin,
			Principals: map[string]Role{testAdmin: RoleAdmin},
			CSRFKey:    []byte(testCSRFKey),
		}
	}
	cases := []struct {
		name    string
		mutate  func(*Config)
		wantErr bool
	}{
		{"valid", func(*Config) {}, false},
		{"valid explicit 443", func(c *Config) { c.Origin = "https://console.example.ts.net:443" }, false},
		{"uppercase origin normalized", func(c *Config) { c.Origin = "https://CONSOLE.EXAMPLE.TS.NET" }, false},
		{"empty address", func(c *Config) { c.Address = "" }, true},
		{"wildcard address", func(c *Config) { c.Address = "0.0.0.0:8443" }, true},
		{"ipv6 loopback", func(c *Config) { c.Address = "[::1]:8443" }, true},
		{"other loopback ipv4", func(c *Config) { c.Address = "127.0.0.2:8443" }, true},
		{"hostname address", func(c *Config) { c.Address = "localhost:8443" }, true},
		{"port zero", func(c *Config) { c.Address = "127.0.0.1:0" }, true},
		{"port too big", func(c *Config) { c.Address = "127.0.0.1:65536" }, true},
		{"port leading zero", func(c *Config) { c.Address = "127.0.0.1:08443" }, true},
		{"http origin", func(c *Config) { c.Origin = "http://console.example.ts.net" }, true},
		{"non ts.net origin", func(c *Config) { c.Origin = "https://console.example.com" }, true},
		{"origin path", func(c *Config) { c.Origin = "https://console.example.ts.net/console" }, true},
		{"origin query", func(c *Config) { c.Origin = "https://console.example.ts.net?x=1" }, true},
		{"origin fragment", func(c *Config) { c.Origin = "https://console.example.ts.net#frag" }, true},
		{"origin userinfo", func(c *Config) { c.Origin = "https://user@console.example.ts.net" }, true},
		{"origin port 8443", func(c *Config) { c.Origin = "https://console.example.ts.net:8443" }, true},
		{"origin trailing dot", func(c *Config) { c.Origin = "https://console.example.ts.net." }, true},
		{"origin empty label", func(c *Config) { c.Origin = "https://console..ts.net" }, true},
		{"origin wildcard", func(c *Config) { c.Origin = "https://*.ts.net" }, true},
		{"origin bare ts.net", func(c *Config) { c.Origin = "https://ts.net" }, true},
		{"origin empty", func(c *Config) { c.Origin = "" }, true},
		{"empty principals", func(c *Config) { c.Principals = map[string]Role{} }, true},
		{"nil principals", func(c *Config) { c.Principals = nil }, true},
		{"bad role", func(c *Config) { c.Principals = map[string]Role{testAdmin: "superuser"} }, true},
		{"principal with whitespace", func(c *Config) { c.Principals = map[string]Role{"a b@example.ts.net": RoleAdmin} }, true},
		{"principal not email", func(c *Config) { c.Principals = map[string]Role{"not-an-email": RoleAdmin} }, true},
		{"short csrf key", func(c *Config) { c.CSRFKey = []byte("short") }, true},
		{"zero value", func(c *Config) { *c = Config{} }, true},
		{"max body too big", func(c *Config) { c.MaxBodyBytes = 2 << 20 }, true},
		{"max body negative", func(c *Config) { c.MaxBodyBytes = -1 }, true},
		{"rate limit zero explicit negative", func(c *Config) { c.RateLimitPerMinute = -1 }, true},
		{"rate limit too big", func(c *Config) { c.RateLimitPerMinute = 1001 }, true},
		{"concurrency too big", func(c *Config) { c.Concurrency = 65 }, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := base()
			tc.mutate(&c)
			_, err := NewConfig(c)
			if tc.wantErr && err == nil {
				t.Fatal("expected error, got nil")
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
		})
	}
}

func TestNewConfigNormalizesAndClones(t *testing.T) {
	src := Config{
		Address:    testAddr,
		Origin:     "https://CONSOLE.EXAMPLE.TS.NET:443",
		Principals: map[string]Role{testAdmin: RoleAdmin},
		CSRFKey:    []byte(testCSRFKey),
	}
	cfg, err := NewConfig(src)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Origin != testOrigin {
		t.Fatalf("Origin = %q, want %q", cfg.Origin, testOrigin)
	}
	if cfg.MaxBodyBytes != 64<<10 || cfg.RateLimitPerMinute != 60 || cfg.Concurrency != 8 {
		t.Fatalf("defaults not applied: %+v", cfg)
	}
	src.Principals[testAdmin] = RoleViewer
	src.CSRFKey[0] = 'X'
	if cfg.Principals[testAdmin] != RoleAdmin || string(cfg.CSRFKey) != testCSRFKey {
		t.Fatal("NewConfig did not clone principals/key")
	}
	cp := cfg.PrincipalsCopy()
	cp[testAdmin] = RoleViewer
	if cfg.Principals[testAdmin] != RoleAdmin {
		t.Fatal("PrincipalsCopy not defensive")
	}
	if cfg.Validate() != nil {
		t.Fatal("constructed config must validate")
	}
	var zero Config
	if zero.Validate() == nil {
		t.Fatal("zero value must be invalid")
	}
}

func TestNewServerSnapshotsConfig(t *testing.T) {
	cfg := testConfig(t, nil)
	h := NewServer(cfg)
	cfg.Principals[testAdmin] = RoleViewer
	delete(cfg.Principals, testViewer)
	cfg.CSRFKey[0] = 'X'
	cfg.Address = "127.0.0.1:9999"
	if rec := doRequest(t, h, http.MethodGet, "/", testViewer, nil); rec.Code != http.StatusOK {
		t.Fatalf("viewer after caller mutation: %d, want 200 (snapshot)", rec.Code)
	}
	rec := doRequest(t, h, http.MethodGet, "/", testAdmin, nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "(admin)") {
		t.Fatalf("admin after caller mutation: %d body=%s, want 200 admin (snapshot)", rec.Code, rec.Body.String())
	}
}

func TestNewServerNilAndInvalid503(t *testing.T) {
	if rec := doRequest(t, NewServer(nil), http.MethodGet, "/", testAdmin, nil); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("nil config: %d, want 503", rec.Code)
	}
	bad := &Config{}
	if rec := doRequest(t, NewServer(bad), http.MethodGet, "/", testAdmin, nil); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("invalid config: %d, want 503", rec.Code)
	}
}

type readFlagBody struct{ read *bool }

func (b readFlagBody) Read([]byte) (int, error) {
	*b.read = true
	return 0, io.EOF
}

func (readFlagBody) Close() error { return nil }

func TestReadOnlyBodiesRejectedWithoutReading(t *testing.T) {
	h := NewServer(testConfig(t, nil))
	newReq := func(method string, body io.ReadCloser, contentLength int64, te []string) *http.Request {
		req := httptest.NewRequest(method, "/", nil)
		req.Host = "console.example.ts.net"
		req.Header.Set("Tailscale-User-Login", testAdmin)
		if body != nil {
			req.Body = io.NopCloser(body)
		}
		req.ContentLength = contentLength
		if te != nil {
			req.TransferEncoding = te
		}
		return req
	}
	do := func(req *http.Request) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}
	if rec := do(newReq(http.MethodGet, io.NopCloser(strings.NewReader("x")), 1, nil)); rec.Code != http.StatusBadRequest {
		t.Fatalf("small declared body: %d, want 400", rec.Code)
	}
	if rec := do(newReq(http.MethodGet, io.NopCloser(strings.NewReader("x")), -1, nil)); rec.Code != http.StatusBadRequest {
		t.Fatalf("chunked (ContentLength -1): %d, want 400", rec.Code)
	}
	if rec := do(newReq(http.MethodGet, nil, 0, []string{"chunked"})); rec.Code != http.StatusBadRequest {
		t.Fatalf("Transfer-Encoding: %d, want 400", rec.Code)
	}
	if rec := do(newReq(http.MethodHead, io.NopCloser(strings.NewReader("x")), 1, nil)); rec.Code != http.StatusBadRequest {
		t.Fatalf("HEAD with body: %d, want 400", rec.Code)
	}
	if rec := do(newReq(http.MethodGet, io.NopCloser(strings.NewReader("x")), 1<<20, nil)); rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized declared body: %d, want 413", rec.Code)
	}
	read := false
	if rec := do(newReq(http.MethodGet, readFlagBody{read: &read}, 5, nil)); rec.Code != http.StatusBadRequest || read {
		t.Fatalf("body must not be read: code=%d read=%v", rec.Code, read)
	}
}

func TestStrictQueryParsing(t *testing.T) {
	h := NewServer(testConfig(t, nil))
	for _, target := range []string{
		"/?%zz", "/services?q=%zz", "/services?q=%", "/services?q=a;b", "/services?%zz=1",
		"/services?id=svc-1&q=ssh", "/services?id=svc-1&page=1", "/services?id=svc-1&per_page=10",
		"/static/console.css?x=1", "/static/console.css?%zz", "/peers?x=1",
	} {
		if rec := doRequest(t, h, http.MethodGet, target, testAdmin, nil); rec.Code != http.StatusBadRequest {
			t.Fatalf("%s: %d, want 400", target, rec.Code)
		}
	}
	if rec := doRequest(t, h, http.MethodGet, "/static/console.css", testAdmin, nil); rec.Code != http.StatusOK {
		t.Fatalf("bare css: %d, want 200", rec.Code)
	}
}

func TestAuth(t *testing.T) {
	h := NewServer(testConfig(t, nil))
	cases := []struct {
		name     string
		login    string
		headers  map[string]string
		wantCode int
	}{
		{"valid admin", testAdmin, nil, 200},
		{"valid viewer", testViewer, nil, 200},
		{"missing login", "", nil, 401},
		{"unknown login", "nobody@example.ts.net", nil, 403},
		{"login whitespace", " admin@example.ts.net", nil, 401},
		{"login not email", "not-an-email", nil, 401},
		{"matching origin", testAdmin, map[string]string{"Origin": testOrigin}, 200},
		{"mismatched origin", testAdmin, map[string]string{"Origin": "https://evil.example.ts.net"}, 403},
		{"forwarded for rejected", testAdmin, map[string]string{"X-Forwarded-For": "1.2.3.4"}, 403},
		{"tailscale header rejected", testAdmin, map[string]string{"X-Tailscale-Ip": "100.64.0.1"}, 403},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := doRequest(t, h, http.MethodGet, "/", tc.login, tc.headers)
			if rec.Code != tc.wantCode {
				t.Fatalf("status = %d, want %d (body %s)", rec.Code, tc.wantCode, rec.Body.String())
			}
		})
	}
	// Multiple Tailscale-User-Login values.
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Host = "console.example.ts.net"
	req.Header.Add("Tailscale-User-Login", testAdmin)
	req.Header.Add("Tailscale-User-Login", testViewer)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 401 {
		t.Fatalf("multi-login status = %d, want 401", rec.Code)
	}
	// Wrong Host.
	req = httptest.NewRequest(http.MethodGet, "/", nil)
	req.Host = "other.example.ts.net"
	req.Header.Set("Tailscale-User-Login", testAdmin)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 403 {
		t.Fatalf("wrong-host status = %d, want 403", rec.Code)
	}
}

func TestMethodsPathsAndHeaders(t *testing.T) {
	h := NewServer(testConfig(t, nil))
	if rec := doRequest(t, h, http.MethodPost, "/", testAdmin, nil); rec.Code != 405 || rec.Header().Get("Allow") != "GET, HEAD" {
		t.Fatalf("POST: %d Allow=%q", rec.Code, rec.Header().Get("Allow"))
	}
	if rec := doRequest(t, h, http.MethodGet, "/nope", testAdmin, nil); rec.Code != 404 {
		t.Fatalf("unknown path: %d", rec.Code)
	}
	if rec := doRequest(t, h, http.MethodGet, "/services/", testAdmin, nil); rec.Code != 404 {
		t.Fatalf("trailing slash: %d", rec.Code)
	}
	if rec := doRequest(t, h, http.MethodGet, "//services", testAdmin, nil); rec.Code != 400 {
		t.Fatalf("double slash: %d", rec.Code)
	}
	if rec := doRequest(t, h, http.MethodGet, "/%2e%2e/services", testAdmin, nil); rec.Code != 400 {
		t.Fatalf("traversal: %d", rec.Code)
	}
	rec := doRequest(t, h, http.MethodGet, "/", testAdmin, nil)
	if rec.Code != 200 {
		t.Fatalf("GET /: %d", rec.Code)
	}
	if got := rec.Header().Get("Content-Security-Policy"); !strings.Contains(got, "default-src 'none'") || !strings.Contains(got, "script-src 'none'") || !strings.Contains(got, "frame-ancestors 'none'") {
		t.Fatalf("CSP: %q", got)
	}
	if rec.Header().Get("X-Content-Type-Options") != "nosniff" || rec.Header().Get("Cache-Control") != "no-store" ||
		rec.Header().Get("Referrer-Policy") != "no-referrer" || rec.Header().Get("X-Frame-Options") != "DENY" {
		t.Fatalf("security headers wrong: %v", rec.Header())
	}
	if rec.Header().Get("Permissions-Policy") != "camera=(), microphone=(), geolocation=(), payment=(), usb=(), bluetooth=(), magnetometer=(), gyroscope=(), accelerometer=()" {
		t.Fatalf("Permissions-Policy wrong: %q", rec.Header().Get("Permissions-Policy"))
	}
	rec = doRequest(t, h, http.MethodHead, "/", testAdmin, nil)
	if rec.Code != 200 || rec.Body.Len() != 0 {
		t.Fatalf("HEAD: %d body=%d bytes", rec.Code, rec.Body.Len())
	}
	// Oversized declared body.
	req := httptest.NewRequest(http.MethodGet, "/", strings.NewReader(strings.Repeat("x", 10)))
	req.Host = "console.example.ts.net"
	req.Header.Set("Tailscale-User-Login", testAdmin)
	req.ContentLength = 1 << 20
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 413 {
		t.Fatalf("oversized body: %d", rec.Code)
	}
}

func TestQueryValidation(t *testing.T) {
	h := NewServer(testConfig(t, nil))
	for _, target := range []string{
		"/?x=1", "/services?bogus=1", "/services?page=0", "/services?page=abc",
		"/services?per_page=0", "/services?per_page=51", "/services?q=" + strings.Repeat("x", 129),
		"/services?page=1&page=2", "/services?id=",
	} {
		if rec := doRequest(t, h, http.MethodGet, target, testAdmin, nil); rec.Code != 400 {
			t.Fatalf("%s: %d, want 400", target, rec.Code)
		}
	}
	if rec := doRequest(t, h, http.MethodGet, "/services?per_page=10&page=99", testAdmin, nil); rec.Code != 400 {
		t.Fatalf("page beyond range: %d, want 400", rec.Code)
	}
	if rec := doRequest(t, h, http.MethodGet, "/services", testAdmin, nil); rec.Code != 200 {
		t.Fatalf("bare /services: %d", rec.Code)
	}
}

func TestServicesPaginationAndSearch(t *testing.T) {
	h := NewServer(testConfig(t, nil))
	rec := doRequest(t, h, http.MethodGet, "/services?per_page=5&page=1", testAdmin, nil)
	if rec.Code != 200 || strings.Count(rec.Body.String(), `<tr`) < 5 {
		t.Fatalf("page 1: %d rows=%d", rec.Code, strings.Count(rec.Body.String(), `<tr`))
	}
	if !strings.Contains(rec.Body.String(), "Page 1 of") {
		t.Fatal("pagination label missing")
	}
	rec = doRequest(t, h, http.MethodGet, "/services?q=ssh", testAdmin, nil)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "ssh") {
		t.Fatalf("search q=ssh: %d", rec.Code)
	}
	rec = doRequest(t, h, http.MethodGet, "/services?id=svc-1", testAdmin, nil)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "svc-1") {
		t.Fatalf("detail svc-1: %d", rec.Code)
	}
	if rec := doRequest(t, h, http.MethodGet, "/services?id=nope", testAdmin, nil); rec.Code != 404 {
		t.Fatalf("detail unknown: %d", rec.Code)
	}
}

func TestRateLimit(t *testing.T) {
	cfg := testConfig(t, func(c *Config) { c.RateLimitPerMinute = 2 })
	h := NewServer(cfg)
	for i := 0; i < 2; i++ {
		if rec := doRequest(t, h, http.MethodGet, "/", testAdmin, nil); rec.Code != 200 {
			t.Fatalf("request %d: %d", i, rec.Code)
		}
	}
	rec := doRequest(t, h, http.MethodGet, "/", testAdmin, nil)
	if rec.Code != 429 || rec.Header().Get("Retry-After") == "" {
		t.Fatalf("limited: %d Retry-After=%q", rec.Code, rec.Header().Get("Retry-After"))
	}
	// Viewer has a separate bucket.
	if rec := doRequest(t, h, http.MethodGet, "/", testViewer, nil); rec.Code != 200 {
		t.Fatalf("viewer first request: %d", rec.Code)
	}
}

func TestNewHTTPServerTimeouts(t *testing.T) {
	cfg := testConfig(t, nil)
	srv := NewHTTPServer(cfg, NewServer(cfg))
	if srv.Addr != testAddr || srv.ReadHeaderTimeout != 5*time.Second || srv.ReadTimeout != 10*time.Second ||
		srv.WriteTimeout != 15*time.Second || srv.IdleTimeout != 60*time.Second || srv.MaxHeaderBytes != cfg.MaxHeaderBytes {
		t.Fatalf("server timeouts wrong: %+v", srv)
	}
}

func TestCSRF(t *testing.T) {
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	csrf, err := NewCSRF([]byte(testCSRFKey), 5*time.Minute, testOrigin)
	if err != nil {
		t.Fatal(err)
	}
	nonce, err := GenerateNonce()
	if err != nil {
		t.Fatal(err)
	}
	if len(nonce) < 32 {
		t.Fatalf("nonce too short: %q", nonce)
	}
	tok, err := csrf.Issue(testAdmin, http.MethodPost, "rotate", nonce, now)
	if err != nil {
		t.Fatal(err)
	}
	if err := csrf.Validate(tok, testAdmin, http.MethodPost, "rotate", nonce, testOrigin, now.Add(time.Minute)); err != nil {
		t.Fatalf("valid token rejected: %v", err)
	}
	if _, err := NewCSRF([]byte("short"), 5*time.Minute, testOrigin); err == nil {
		t.Fatal("short CSRF key accepted")
	}
	if _, err := csrf.Issue(testAdmin, http.MethodPost, "rotate", "", now); err == nil {
		t.Fatal("empty nonce accepted")
	}
	bad := []struct {
		name string
		fn   func() error
	}{
		{"expired", func() error {
			return csrf.Validate(tok, testAdmin, http.MethodPost, "rotate", nonce, testOrigin, now.Add(6*time.Minute))
		}},
		{"wrong principal", func() error { return csrf.Validate(tok, testViewer, http.MethodPost, "rotate", nonce, testOrigin, now) }},
		{"wrong method", func() error { return csrf.Validate(tok, testAdmin, http.MethodGet, "rotate", nonce, testOrigin, now) }},
		{"wrong action", func() error { return csrf.Validate(tok, testAdmin, http.MethodPost, "delete", nonce, testOrigin, now) }},
		{"wrong origin", func() error {
			return csrf.Validate(tok, testAdmin, http.MethodPost, "rotate", nonce, "https://evil.example.ts.net", now)
		}},
		{"malformed", func() error {
			return csrf.Validate("garbage", testAdmin, http.MethodPost, "rotate", nonce, testOrigin, now)
		}},
	}
	for _, tc := range bad {
		t.Run(tc.name, func(t *testing.T) {
			if err := tc.fn(); err == nil {
				t.Fatal("expected validation error")
			}
		})
	}
	// Tamper: flip a payload character.
	tampered := []byte(tok)
	if tampered[0] == 'A' {
		tampered[0] = 'B'
	} else {
		tampered[0] = 'A'
	}
	if err := csrf.Validate(string(tampered), testAdmin, http.MethodPost, "rotate", nonce, testOrigin, now); err == nil {
		t.Fatal("tampered token accepted")
	}
	// Wrong key rejects.
	other, _ := NewCSRF([]byte(testCSRFKey2), 5*time.Minute, testOrigin)
	if err := other.Validate(tok, testAdmin, http.MethodPost, "rotate", nonce, testOrigin, now); err == nil {
		t.Fatal("token accepted under wrong key")
	}
	// Expected nonce must match, constant-time.
	otherNonce, _ := GenerateNonce()
	if err := csrf.Validate(tok, testAdmin, http.MethodPost, "rotate", otherNonce, testOrigin, now); err == nil {
		t.Fatal("token accepted with wrong expected nonce")
	}
	if err := csrf.Validate(tok, testAdmin, http.MethodPost, "rotate", "short", testOrigin, now); err == nil {
		t.Fatal("token accepted with short expected nonce")
	}
	if err := csrf.Validate(strings.Repeat("a", 2049), testAdmin, http.MethodPost, "rotate", nonce, testOrigin, now); err == nil {
		t.Fatal("oversized token accepted")
	}
	if err := csrf.Validate("", testAdmin, http.MethodPost, "rotate", nonce, testOrigin, now); err == nil {
		t.Fatal("empty token accepted")
	}
	if err := csrf.Validate(tok, testAdmin, http.MethodPost, "rotate", strings.Repeat("a", 129), testOrigin, now); err == nil {
		t.Fatal("oversized expected nonce accepted")
	}
	if err := csrf.Validate(tok, testAdmin, strings.Repeat("M", 65), "rotate", nonce, testOrigin, now); err == nil {
		t.Fatal("oversized method accepted")
	}
	if _, err := csrf.Issue(testAdmin, strings.Repeat("M", 65), "rotate", nonce, now); err == nil {
		t.Fatal("Issue accepted oversized method")
	}
	if _, err := csrf.Issue(testAdmin, http.MethodPost, strings.Repeat("a", 65), nonce, now); err == nil {
		t.Fatal("Issue accepted oversized action")
	}
	if _, err := csrf.Issue(testAdmin, http.MethodPost, "rotate", strings.Repeat("a", 129), now); err == nil {
		t.Fatal("Issue accepted oversized nonce")
	}
	if _, err := csrf.Issue(strings.Repeat("a", 129)+"@example.ts.net", http.MethodPost, "rotate", nonce, now); err == nil {
		t.Fatal("Issue accepted oversized principal")
	}
	if err := csrf.Validate(tok, strings.Repeat("a", 129)+"@example.ts.net", http.MethodPost, "rotate", nonce, testOrigin, now); err == nil {
		t.Fatal("Validate accepted oversized principal")
	}
	if err := checkOriginHeader([]string{testOrigin, testOrigin}, testOrigin); err == nil {
		t.Fatal("multiple Origin values accepted")
	}
	if err := checkOriginHeader(nil, testOrigin); err == nil {
		t.Fatal("missing Origin accepted")
	}
}
