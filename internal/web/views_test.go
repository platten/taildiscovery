package web

import (
	"html"
	"io/fs"
	"math"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func TestEncodingSearchValueAndPaginationHref(t *testing.T) {
	special := `a b&"<>`
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/services", nil)
	renderTemplate(rec, req, pageData{
		Page: pageServices, Title: "TailDiscovery Console", Search: special,
		Filtered: 1, Total: 2, PageNum: 1, PerPage: 1, TotalPages: 2, HasNext: true,
		Services: []Service{{ID: "svc-1", Name: "ssh", Type: "_ssh._tcp", Host: "macbook", Port: 22, Status: "fixture"}},
	})
	body := rec.Body.String()
	// (a) Reflected search value attribute escaping, independently.
	if !strings.Contains(body, `value="a b&amp;&#34;&lt;&gt;"`) {
		t.Errorf("search value escaping missing exact form; body:\n%s", body)
	}
	// (b) Decode the rendered Next link as a browser would, then verify each query parameter.
	before, _, found := strings.Cut(body, `">Next</a>`)
	idx := strings.LastIndex(before, `href="`)
	if !found || idx < 0 {
		t.Fatal("missing Next link")
	}
	u, err := url.Parse(html.UnescapeString(before[idx+len(`href="`):]))
	if err != nil {
		t.Fatal(err)
	}
	q, err := url.ParseQuery(u.RawQuery)
	if err != nil || u.Path != "/services" || u.Host != "" || u.Scheme != "" ||
		len(q) != 3 || len(q["q"]) != 1 || len(q["per_page"]) != 1 || len(q["page"]) != 1 ||
		q.Get("q") != special || q.Get("per_page") != "1" || q.Get("page") != "2" {
		t.Errorf("unexpected pagination link: %q (%v)", u, err)
	}
}

func TestPaginateDefensive(t *testing.T) {
	all := fixtureServices() // 12
	if items, tp := paginate(all, 0, 10); len(items) != 0 || tp != 2 {
		t.Errorf("page 0: items=%v totalPages=%d, want empty/2", items, tp)
	}
	if items, tp := paginate(all, -1, 10); len(items) != 0 || tp != 2 {
		t.Errorf("page -1: items=%v totalPages=%d, want empty/2", items, tp)
	}
	if items, tp := paginate(all, 9999, 10); len(items) != 0 || tp != 2 {
		t.Errorf("page 9999: items=%v totalPages=%d, want empty/2", items, tp)
	}
	if items, tp := paginate(all, math.MaxInt, 50); len(items) != 0 || tp != 1 {
		t.Errorf("page MaxInt: items=%v totalPages=%d, want empty/1", items, tp)
	}
	if _, tp := paginate(all, 1, 0); tp != 0 {
		t.Errorf("perPage 0: totalPages=%d, want 0", tp)
	}
	if _, tp := paginate(all, 1, -5); tp != 0 {
		t.Errorf("perPage -5: totalPages=%d, want 0", tp)
	}
	if _, tp := paginate(nil, 1, 10); tp != 0 {
		t.Errorf("empty: totalPages=%d, want 0", tp)
	}
	if items, _ := paginate(all, 2, 10); len(items) != 2 {
		t.Errorf("page 2 per 10: %d items, want 2", len(items))
	}
}

func TestAllPagesRender(t *testing.T) {
	h := NewServer(testConfig(t, nil))
	for _, p := range []string{"/", "/console", "/services", "/peers", "/policies", "/activity", "/diagnostics", "/settings"} {
		rec := doRequest(t, h, http.MethodGet, p, testViewer, nil)
		if rec.Code != 200 {
			t.Fatalf("%s: %d", p, rec.Code)
		}
		body := rec.Body.String()
		if !strings.Contains(body, "SYNTHETIC") {
			t.Fatalf("%s: synthetic banner missing", p)
		}
		if strings.Contains(strings.ToLower(body), "<script") {
			t.Fatalf("%s: script tag present", p)
		}
		if strings.Contains(strings.ToLower(body), `method="post"`) || strings.Contains(strings.ToLower(body), `method='post'`) {
			t.Fatalf("%s: mutating form present", p)
		}
		// Origin values (https://*.ts.net) are expected on settings/
		// diagnostics; plain http links are never allowed.
		if strings.Contains(body, "http://") {
			t.Fatalf("%s: external http URL present", p)
		}
		if !strings.Contains(body, `<main`) || !strings.Contains(body, `aria-current="page"`) {
			t.Fatalf("%s: main/aria-current missing", p)
		}
	}
}

func TestOverviewHonestUnavailable(t *testing.T) {
	h := NewServer(testConfig(t, nil))
	rec := doRequest(t, h, http.MethodGet, "/", testAdmin, nil)
	if !strings.Contains(rec.Body.String(), "Live discovery unavailable") {
		t.Fatal("overview must state live discovery unavailable")
	}
}

func TestSettingsShowsCountsOnly(t *testing.T) {
	h := NewServer(testConfig(t, nil))
	rec := doRequest(t, h, http.MethodGet, "/settings", testAdmin, nil)
	if !strings.Contains(rec.Body.String(), testOrigin) || !strings.Contains(rec.Body.String(), "admin") {
		t.Fatal("settings missing origin/roles")
	}
	if strings.Contains(rec.Body.String(), testCSRFKey) {
		t.Fatal("settings leaks CSRF key")
	}
}

func TestXSSFixtureEscaped(t *testing.T) {
	h := NewServer(testConfig(t, nil))
	rec := doRequest(t, h, http.MethodGet, "/services?q=%3Cscript%3E", testAdmin, nil)
	// Search for the hostile fixture by its plain marker instead: the fixture
	// name contains a script payload; rendering must escape it.
	rec = doRequest(t, h, http.MethodGet, "/services?q=hostile", testAdmin, nil)
	if rec.Code != 200 {
		t.Fatalf("hostile search: %d", rec.Code)
	}
	if strings.Contains(rec.Body.String(), "<script>alert") {
		t.Fatal("fixture script payload rendered unescaped")
	}
	if !strings.Contains(rec.Body.String(), "&lt;script&gt;") {
		t.Fatal("expected escaped script payload in output")
	}
}

func TestLongAndStaleServiceFixtures(t *testing.T) {
	h := NewServer(testConfig(t, nil))
	for _, tc := range []struct{ path, want string }{
		{"/services?id=svc-7", "stale fixture"},
		{"/services?id=svc-9", strings.Repeat("longfixture", 8)},
	} {
		rec := doRequest(t, h, http.MethodGet, tc.path, testViewer, nil)
		if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), tc.want) {
			t.Errorf("%s: status %d, expected %q", tc.path, rec.Code, tc.want)
		}
	}
}

func TestEmbeddedAssetsNoExternalURLs(t *testing.T) {
	for _, name := range []string{"templates/console.html", "static/console.css"} {
		data, err := fs.ReadFile(assets, name)
		if err != nil {
			t.Fatal(err)
		}
		s := string(data)
		if strings.Contains(s, "http://") || strings.Contains(s, "https://") || strings.Contains(s, "@import") {
			t.Fatalf("%s: external reference present", name)
		}
	}
	rec := doRequest(t, NewServer(testConfig(t, nil)), http.MethodGet, "/static/console.css", testAdmin, nil)
	if rec.Code != 200 || !strings.HasPrefix(rec.Header().Get("Content-Type"), "text/css; charset=utf-8") {
		t.Fatalf("css: %d %q", rec.Code, rec.Header().Get("Content-Type"))
	}
	if strings.Contains(rec.Body.String(), "http") {
		t.Fatal("served css contains URL")
	}
}

func TestServiceDetailAndDiagnostics(t *testing.T) {
	h := NewServer(testConfig(t, nil))
	if rec := doRequest(t, h, http.MethodGet, "/services?id=svc-3", testAdmin, nil); rec.Code != 200 {
		t.Fatalf("detail: %d", rec.Code)
	}
	rec := doRequest(t, h, http.MethodGet, "/diagnostics", testAdmin, nil)
	if !strings.Contains(rec.Body.String(), "Go") || !strings.Contains(rec.Body.String(), "unavailable") {
		t.Fatal("diagnostics missing Go version / unavailable state")
	}
}
