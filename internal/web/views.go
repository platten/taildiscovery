package web

import (
	"embed"
	"html/template"
	"net/http"
	"runtime"
	"sort"
	"strings"
	"sync"
)

//go:embed templates/console.html static/console.css
var assets embed.FS

const (
	pageOverview    = "overview"
	pageServices    = "services"
	pagePeers       = "peers"
	pagePolicies    = "policies"
	pageActivity    = "activity"
	pageDiagnostics = "diagnostics"
	pageSettings    = "settings"
)

// Fixture types. All data is synthetic; no live discovery is wired.
type Service struct {
	ID     string
	Name   string
	Type   string
	Host   string
	Port   int
	Status string
}

type Peer struct {
	Login   string
	Host    string
	Address string
	Status  string
}

type Policy struct {
	Name    string
	Effect  string
	Detail  string
	Enabled bool
}

type ActivityEntry struct {
	Time    string
	Actor   string
	Action  string
	Outcome string
}

type Diagnostic struct {
	GoVersion string
	GOOS      string
	GOARCH    string
	Server    string
	Origin    string
	Address   string
	Admins    int
	Viewers   int
	Live      string
}

type pageData struct {
	Title       string
	Page        string
	Principal   string
	Role        string
	Origin      string
	Address     string
	Admins      int
	Viewers     int
	Services    []Service
	Total       int
	Filtered    int
	PageNum     int
	PerPage     int
	TotalPages  int
	Search      string
	HasPrev     bool
	HasNext     bool
	Detail      *Service
	DetailMode  bool
	Peers       []Peer
	Policies    []Policy
	Activity    []ActivityEntry
	Diagnostics Diagnostic
}

func fixtureServices() []Service {
	return []Service{
		{ID: "svc-1", Name: "ssh", Type: "_ssh._tcp", Host: "macbook", Port: 22, Status: "fixture"},
		{ID: "svc-2", Name: "nas", Type: "_smb._tcp", Host: "nas", Port: 445, Status: "fixture"},
		{ID: "svc-3", Name: "plex", Type: "_plex._tcp", Host: "server", Port: 32400, Status: "fixture"},
		{ID: "svc-4", Name: "printer", Type: "_ipp._tcp", Host: "office", Port: 631, Status: "fixture"},
		{ID: "svc-5", Name: "web", Type: "_http._tcp", Host: "server", Port: 80, Status: "fixture"},
		{ID: "svc-6", Name: "secure-web", Type: "_https._tcp", Host: "server", Port: 443, Status: "fixture"},
		{ID: "svc-7", Name: "ssh-alt", Type: "_ssh._tcp", Host: "nas", Port: 2222, Status: "stale fixture"},
		{ID: "svc-8", Name: "chess", Type: "_chess._tcp", Host: "macbook", Port: 5000, Status: "fixture"},
		{ID: "svc-9", Name: "<script>alert(1)</script> hostile " + strings.Repeat("longfixture", 8), Type: "_ssh._tcp", Host: "hostile", Port: 22, Status: "fixture"},
		{ID: "svc-10", Name: "files", Type: "_afp._tcp", Host: "nas", Port: 548, Status: "fixture"},
		{ID: "svc-11", Name: "camera", Type: "_rtsp._tcp", Host: "porch", Port: 554, Status: "fixture"},
		{ID: "svc-12", Name: "database", Type: "_postgresql._tcp", Host: "server", Port: 5432, Status: "fixture"},
	}
}

func fixturePeers() []Peer {
	return []Peer{
		{Login: "admin@example.ts.net", Host: "macbook", Address: "100.64.0.1", Status: "fixture"},
		{Login: "viewer@example.ts.net", Host: "tablet", Address: "100.64.0.2", Status: "fixture"},
		{Login: "server@example.ts.net", Host: "server", Address: "100.64.0.3", Status: "fixture"},
	}
}

func fixturePolicies() []Policy {
	return []Policy{
		{Name: "allow-lan-ssh", Effect: "allow", Detail: "ssh only from LAN fixtures", Enabled: true},
		{Name: "deny-external", Effect: "deny", Detail: "external access disabled in fixtures", Enabled: true},
		{Name: "viewer-readonly", Effect: "allow", Detail: "viewers may view only", Enabled: true},
	}
}

func fixtureActivity() []ActivityEntry {
	return []ActivityEntry{
		{Time: "2026-12-24 11:00 UTC", Actor: "admin@example.ts.net", Action: "viewed services", Outcome: "fixture"},
		{Time: "2026-12-24 10:30 UTC", Actor: "viewer@example.ts.net", Action: "viewed peers", Outcome: "fixture"},
		{Time: "2026-12-24 10:00 UTC", Actor: "system", Action: "fixture set loaded", Outcome: "synthetic"},
		{Time: "2026-12-24 09:00 UTC", Actor: "system", Action: "live discovery attempted", Outcome: "unavailable"},
	}
}

// filterServices returns services whose name, type, or host contains q
// (case-insensitive substring). Empty q returns all.
func filterServices(all []Service, q string) []Service {
	if q == "" {
		return all
	}
	needle := strings.ToLower(q)
	var out []Service
	for _, s := range all {
		if strings.Contains(strings.ToLower(s.Name), needle) ||
			strings.Contains(strings.ToLower(s.Type), needle) ||
			strings.Contains(strings.ToLower(s.Host), needle) {
			out = append(out, s)
		}
	}
	return out
}

func paginate(all []Service, page, perPage int) (pageItems []Service, totalPages int) {
	if len(all) == 0 || perPage < 1 || page < 1 {
		if len(all) > 0 && perPage >= 1 {
			totalPages = (len(all)-1)/perPage + 1
		}
		return nil, totalPages
	}
	// Overflow-safe totalPages: (len-1)/perPage + 1 avoids len+perPage-1.
	totalPages = (len(all)-1)/perPage + 1
	if page > totalPages {
		return nil, totalPages
	}
	start := (page - 1) * perPage
	if start < 0 || start >= len(all) {
		return nil, totalPages
	}
	end := start + perPage
	if end > len(all) {
		end = len(all)
	}
	return all[start:end], totalPages
}

var (
	templateOnce sync.Once
	parsedTmpl   *template.Template
	templateErr  error
)

func loadTemplate() (*template.Template, error) {
	templateOnce.Do(func() {
		parsedTmpl, templateErr = template.New("console.html").
			Funcs(template.FuncMap{
				"add": func(a, b int) int { return a + b },
				"sub": func(a, b int) int { return a - b },
			}).
			ParseFS(assets, "templates/console.html")
	})
	return parsedTmpl, templateErr
}

func roleCounts(cfg *Config) (admins, viewers int) {
	for _, r := range cfg.Principals {
		if r == RoleAdmin {
			admins++
		} else {
			viewers++
		}
	}
	return admins, viewers
}

func renderTemplate(w http.ResponseWriter, r *http.Request, data pageData) {
	tmpl, err := loadTemplate()
	if err != nil {
		http.Error(w, "template unavailable", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if r.Method == http.MethodHead {
		w.WriteHeader(http.StatusOK)
		return
	}
	if err := tmpl.Execute(w, data); err != nil {
		// Headers already sent; nothing more to do safely.
		_ = err
	}
}

func baseData(cfg *Config, p principal, page string) pageData {
	admins, viewers := roleCounts(cfg)
	return pageData{
		Title:     "TailDiscovery Console",
		Page:      page,
		Principal: p.login,
		Role:      string(p.role),
		Origin:    cfg.Origin,
		Address:   cfg.Address,
		Admins:    admins,
		Viewers:   viewers,
	}
}

func (s *Server) renderOverview(w http.ResponseWriter, r *http.Request, p principal) {
	d := baseData(s.cfg, p, pageOverview)
	d.Services = fixtureServices()
	d.Peers = fixturePeers()
	d.Policies = fixturePolicies()
	d.Activity = fixtureActivity()
	renderTemplate(w, r, d)
}

type serviceQuery struct {
	q       string
	page    int
	perPage int
	id      string
}

func (s *Server) renderServices(w http.ResponseWriter, r *http.Request, p principal, q serviceQuery) {
	d := baseData(s.cfg, p, pageServices)
	if q.id != "" {
		for _, svc := range fixtureServices() {
			if svc.ID == q.id {
				cpy := svc
				d.Detail = &cpy
				d.DetailMode = true
				renderTemplate(w, r, d)
				return
			}
		}
		http.NotFound(w, r)
		return
	}
	filtered := filterServices(fixtureServices(), q.q)
	// Validate range before any offset arithmetic in paginate. Overflow-safe
	// totalPages: (len-1)/perPage + 1, no (page-1)*perPage here.
	totalPages := 0
	if len(filtered) > 0 && q.perPage >= 1 {
		totalPages = (len(filtered)-1)/q.perPage + 1
	}
	if totalPages == 0 {
		if q.page != 1 {
			http.Error(w, "page out of range", http.StatusBadRequest)
			return
		}
	} else if q.page < 1 || q.page > totalPages {
		http.Error(w, "page out of range", http.StatusBadRequest)
		return
	}
	items, _ := paginate(filtered, q.page, q.perPage)
	d.Services = items
	d.Search = q.q
	d.Total = len(fixtureServices())
	d.Filtered = len(filtered)
	d.PageNum, d.PerPage, d.TotalPages = q.page, q.perPage, totalPages
	d.HasPrev = q.page > 1
	d.HasNext = totalPages > 0 && q.page < totalPages
	renderTemplate(w, r, d)
}

func (s *Server) renderSimple(w http.ResponseWriter, r *http.Request, p principal, page string) {
	d := baseData(s.cfg, p, page)
	switch page {
	case pagePeers:
		d.Peers = fixturePeers()
	case pagePolicies:
		d.Policies = fixturePolicies()
	case pageActivity:
		d.Activity = fixtureActivity()
	case pageDiagnostics:
		d.Diagnostics = Diagnostic{
			GoVersion: runtime.Version(), GOOS: runtime.GOOS, GOARCH: runtime.GOARCH,
			Server: "TailDiscovery Console (preview foundation)", Origin: s.cfg.Origin,
			Address: s.cfg.Address, Admins: d.Admins, Viewers: d.Viewers,
			Live: "Live discovery unavailable",
		}
	case pageSettings:
		// Counts and endpoints only; no secrets, no mutation controls.
	}
	// Keep fixture slices sorted deterministically for stable rendering.
	sort.Slice(d.Peers, func(i, j int) bool { return d.Peers[i].Login < d.Peers[j].Login })
	renderTemplate(w, r, d)
}
