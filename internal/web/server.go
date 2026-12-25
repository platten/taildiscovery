package web

import (
	"math"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Security headers applied to every response, including errors.
const securityCSP = "default-src 'none'; style-src 'self'; img-src 'none'; font-src 'none'; connect-src 'none'; script-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"

var knownPaths = map[string]bool{
	"/": true, "/console": true, "/services": true, "/peers": true,
	"/policies": true, "/activity": true, "/diagnostics": true,
	"/settings": true, "/static/console.css": true,
}

type tokenBucket struct {
	mu     sync.Mutex
	tokens float64
	last   time.Time
	limit  int // per minute, burst = limit
}

func newBucket(limit int) *tokenBucket {
	return &tokenBucket{tokens: float64(limit), last: time.Now(), limit: limit}
}

func (b *tokenBucket) allow() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	now := time.Now()
	b.tokens += now.Sub(b.last).Minutes() * float64(b.limit)
	if b.tokens > float64(b.limit) {
		b.tokens = float64(b.limit)
	}
	b.last = now
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

func (b *tokenBucket) retryAfterSeconds() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	need := 1 - b.tokens
	if need <= 0 {
		return 1
	}
	secs := int(math.Ceil(need / float64(b.limit) * 60))
	if secs < 1 {
		secs = 1
	}
	return secs
}

// Server is the read-only console handler. It is never wired to a
// listener by production code in this module.
type Server struct {
	cfg     *Config
	sem     chan struct{}
	buckets sync.Map // login -> *tokenBucket
}

// NewServer returns the console handler for cfg. A nil or invalid config
// yields a handler that always returns 503. The config is snapshotted via
// NewConfig, so later mutation of the caller's Config has no effect.
func NewServer(cfg *Config) http.Handler {
	var snapshot *Config
	if cfg != nil {
		snapshot, _ = NewConfig(*cfg)
	}
	if snapshot == nil {
		return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			setSecurityHeaders(w)
			http.Error(w, "console unavailable", http.StatusServiceUnavailable)
		})
	}
	return &Server{cfg: snapshot, sem: make(chan struct{}, snapshot.Concurrency)}
}

// NewHTTPServer builds a hardened server for handler on cfg.Address.
// Callers own ListenAndServe; production code does not call this.
func NewHTTPServer(cfg *Config, handler http.Handler) *http.Server {
	return &http.Server{
		Addr:              cfg.Address,
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    cfg.MaxHeaderBytes,
	}
}

// SetSecurityHeaders applies the shared security headers to w.
func SetSecurityHeaders(w http.ResponseWriter) { setSecurityHeaders(w) }

func setSecurityHeaders(w http.ResponseWriter) {
	h := w.Header()
	h.Set("Content-Security-Policy", securityCSP)
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Cache-Control", "no-store")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=(), usb=(), bluetooth=(), magnetometer=(), gyroscope=(), accelerometer=()")
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	setSecurityHeaders(w)
	// Reject traversal / encoding tricks before routing.
	esc := strings.ToLower(r.URL.EscapedPath())
	if strings.Contains(esc, "%2e") || strings.Contains(esc, "%2f") ||
		strings.Contains(esc, "%5c") || strings.Contains(r.URL.Path, "//") {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !knownPaths[r.URL.Path] {
		http.NotFound(w, r)
		return
	}
	if r.ContentLength > int64(s.cfg.MaxBodyBytes) {
		http.Error(w, "request body too large", http.StatusRequestEntityTooLarge)
		return
	}
	// Read-only GET/HEAD: reject any body without consuming it. ContentLength
	// != 0 covers declared bodies and chunked (-1); Transfer-Encoding covers
	// the remainder.
	if r.ContentLength != 0 || len(r.TransferEncoding) > 0 {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	select {
	case s.sem <- struct{}{}:
		defer func() { <-s.sem }()
	default:
		w.Header().Set("Retry-After", "1")
		http.Error(w, "too many requests", http.StatusServiceUnavailable)
		return
	}
	p, status := s.authenticate(r)
	if status != 0 {
		http.Error(w, "unauthorized", status)
		return
	}
	if !s.rateAllow(p.login) {
		w.Header().Set("Retry-After", strconv.Itoa(s.retryAfter(p.login)))
		http.Error(w, "rate limit exceeded", http.StatusTooManyRequests)
		return
	}
	r = withPrincipal(r, p)
	switch r.URL.Path {
	case "/static/console.css":
		if err := validateNoQuery(r); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		s.serveCSS(w, r)
	case "/":
		fallthrough
	case "/console":
		if err := validateNoQuery(r); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		s.renderOverview(w, r, p)
	case "/services":
		q, err := parseServiceQuery(r)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		s.renderServices(w, r, p, q)
	default:
		if err := validateNoQuery(r); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		s.renderSimple(w, r, p, strings.TrimPrefix(r.URL.Path, "/"))
	}
}

func (s *Server) bucket(login string) *tokenBucket {
	b, _ := s.buckets.LoadOrStore(login, newBucket(s.cfg.RateLimitPerMinute))
	return b.(*tokenBucket)
}

func (s *Server) rateAllow(login string) bool { return s.bucket(login).allow() }
func (s *Server) retryAfter(login string) int {
	return s.bucket(login).retryAfterSeconds()
}

func (s *Server) serveCSS(w http.ResponseWriter, r *http.Request) {
	data, err := assets.ReadFile("static/console.css")
	if err != nil {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "text/css; charset=utf-8")
	if r.Method == http.MethodHead {
		w.WriteHeader(http.StatusOK)
		return
	}
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
}

func parseStrictQuery(r *http.Request) (url.Values, error) {
	qry, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		return nil, errBadQuery
	}
	return qry, nil
}

func singleValue(qry url.Values, key string) (string, bool) {
	vals := qry[key]
	if len(vals) != 1 {
		return "", false
	}
	return vals[0], true
}

func validateNoQuery(r *http.Request) error {
	qry, err := parseStrictQuery(r)
	if err != nil {
		return err
	}
	if len(qry) > 0 {
		return errBadQuery
	}
	return nil
}

var errBadQuery = &badQueryError{"unknown or duplicate query parameters"}

type badQueryError struct{ msg string }

func (e *badQueryError) Error() string { return e.msg }

func parseServiceQuery(r *http.Request) (serviceQuery, error) {
	qry, err := parseStrictQuery(r)
	if err != nil {
		return serviceQuery{}, err
	}
	for key := range qry {
		switch key {
		case "q", "page", "per_page", "id":
		default:
			return serviceQuery{}, errBadQuery
		}
	}
	if _, present := qry["id"]; present {
		for _, k := range []string{"q", "page", "per_page"} {
			if _, present := qry[k]; present {
				return serviceQuery{}, errBadQuery
			}
		}
	}
	q := serviceQuery{page: 1, perPage: 10}
	if v, ok := singleValue(qry, "q"); ok {
		if len(v) > 128 {
			return serviceQuery{}, errBadQuery
		}
		for _, c := range v {
			if c < 0x20 || c == 0x7f {
				return serviceQuery{}, errBadQuery
			}
		}
		q.q = v
	} else if _, present := qry["q"]; present {
		return serviceQuery{}, errBadQuery
	}
	if v, ok := singleValue(qry, "page"); ok {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 {
			return serviceQuery{}, errBadQuery
		}
		q.page = n
	} else if _, present := qry["page"]; present {
		return serviceQuery{}, errBadQuery
	}
	if v, ok := singleValue(qry, "per_page"); ok {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 50 {
			return serviceQuery{}, errBadQuery
		}
		q.perPage = n
	} else if _, present := qry["per_page"]; present {
		return serviceQuery{}, errBadQuery
	}
	if v, ok := singleValue(qry, "id"); ok {
		if v == "" {
			return serviceQuery{}, errBadQuery
		}
		q.id = v
	} else if _, present := qry["id"]; present {
		return serviceQuery{}, errBadQuery
	}
	return q, nil
}
