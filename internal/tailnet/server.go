// Package tailnet implements the authenticated, read-only catalogue HTTP
// server. Authorization is delegated to an Authorizer that resolves the
// actual TCP remote address to a stable peer identity (in production via
// tsnet WhoIs; never via HTTP headers). This package intentionally has
// no listener of its own: the transport (tsnet ListenTLS) is supplied by
// the application, so no public or LAN listener can be created here.
package tailnet

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"sync"
	"time"

	"github.com/platten/taildiscovery/internal/catalog"
	"github.com/platten/taildiscovery/internal/protocol"
)

// ErrDenied indicates the authorizer rejected the peer. Handlers treat
// every authorizer error identically (403, no detail).
var ErrDenied = errors.New("denied")

// Authorizer resolves a remote address to an authorized peer scope.
type Authorizer interface {
	Authorize(ctx context.Context, remoteAddr string) (catalog.Scope, error)
}

// Options configures a Server.
type Options struct {
	Clock             catalog.Clock
	Ready             func() bool
	Concurrency       int
	RequestsPerMinute int
	MaxResponseBytes  int
	AuthorizeTimeout  time.Duration
}

// Server is an http.Handler for /v1/catalog and /v1/health.
type Server struct {
	reg      *catalog.Registry
	auth     Authorizer
	opts     Options
	sem      chan struct{}
	limMu    sync.Mutex
	limitors map[string]*limiter
}

type limiter struct {
	count     int
	windowEnd time.Time
}

func NewServer(reg *catalog.Registry, auth Authorizer, opts Options) *Server {
	if opts.Concurrency <= 0 {
		opts.Concurrency = 4
	}
	if opts.RequestsPerMinute <= 0 {
		opts.RequestsPerMinute = 120
	}
	if opts.MaxResponseBytes <= 0 {
		opts.MaxResponseBytes = protocol.MaxSnapshotBytes
	}
	if opts.AuthorizeTimeout <= 0 {
		opts.AuthorizeTimeout = 5 * time.Second
	}
	if opts.Clock == nil {
		opts.Clock = catalog.RealClock{}
	}
	return &Server{
		reg: reg, auth: auth, opts: opts,
		sem:      make(chan struct{}, opts.Concurrency),
		limitors: make(map[string]*limiter),
	}
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/v1/catalog", "/v1/health":
	default:
		writeError(w, http.StatusNotFound, "not found")
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	select {
	case s.sem <- struct{}{}:
		defer func() { <-s.sem }()
	case <-r.Context().Done():
		return
	}
	// Rate limit before authorization work, keyed by the actual peer.
	if !s.allow(r.RemoteAddr) {
		writeError(w, http.StatusTooManyRequests, "rate limited")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), s.opts.AuthorizeTimeout)
	defer cancel()
	scope, err := s.auth.Authorize(ctx, r.RemoteAddr)
	if err != nil {
		// Fail closed and leak nothing about the identity lookup.
		writeError(w, http.StatusForbidden, "forbidden")
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json")
	if r.URL.Path == "/v1/health" {
		s.handleHealth(w)
		return
	}
	s.handleCatalog(w, scope)
}

func (s *Server) handleHealth(w http.ResponseWriter) {
	ready := s.opts.Ready == nil || s.opts.Ready()
	if ready {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ready"})
		return
	}
	writeJSON(w, http.StatusServiceUnavailable, map[string]string{"status": "not_ready"})
}

func (s *Server) handleCatalog(w http.ResponseWriter, scope catalog.Scope) {
	recs, revision, epoch := s.reg.SnapshotWithRevision(scope)
	snap := protocol.Snapshot{
		SchemaVersion: protocol.SchemaVersion, Site: scope.Site, Epoch: epoch,
		Revision: revision, GeneratedAt: s.opts.Clock.Now(), Records: recs,
	}
	data, err := protocol.Encode(snap)
	if err != nil || len(data) > s.opts.MaxResponseBytes {
		writeError(w, http.StatusBadGateway, "catalogue unavailable")
		return
	}
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
}

func (s *Server) allow(remoteAddr string) bool {
	now := s.opts.Clock.Now()
	s.limMu.Lock()
	defer s.limMu.Unlock()
	// Bounded limiter map: expire idle entries, cap total peers.
	if len(s.limitors) > 1024 {
		for k, l := range s.limitors {
			if !l.windowEnd.After(now) {
				delete(s.limitors, k)
			}
		}
		if len(s.limitors) > 1024 {
			return false
		}
	}
	l, ok := s.limitors[remoteAddr]
	if !ok || !l.windowEnd.After(now) {
		s.limitors[remoteAddr] = &limiter{count: 1, windowEnd: now.Add(time.Minute)}
		return true
	}
	if l.count >= s.opts.RequestsPerMinute {
		return false
	}
	l.count++
	return true
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	data, err := json.Marshal(v)
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	w.WriteHeader(status)
	_, _ = w.Write(data)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json")
	writeJSON(w, status, map[string]string{"error": msg})
}
