package web

import (
	"context"
	"net/http"
	"strings"
)

type principalCtxKey struct{}

type principal struct {
	login string
	role  Role
}

// Principal returns the authenticated principal from request context.
func Principal(r *http.Request) (string, Role, bool) {
	p, ok := r.Context().Value(principalCtxKey{}).(principal)
	return p.login, p.role, ok
}

func withPrincipal(r *http.Request, p principal) *http.Request {
	return r.WithContext(context.WithValue(r.Context(), principalCtxKey{}, p))
}

// authenticate validates Host, identity headers, and the single
// Tailscale-User-Login header. It is fail-closed: any ambiguity denies.
func (s *Server) authenticate(r *http.Request) (principal, int) {
	if r.Host != s.cfg.OriginHost() {
		return principal{}, http.StatusForbidden
	}
	if err := checkOriginHeader(r.Header.Values("Origin"), s.cfg.Origin); err != nil {
		// Absent Origin is allowed for GET; a present-but-wrong one is not.
		if len(r.Header.Values("Origin")) > 0 {
			return principal{}, http.StatusForbidden
		}
	}
	for name := range r.Header {
		lower := strings.ToLower(name)
		switch {
		case lower == "x-forwarded-for" || lower == "x-forwarded-host" || lower == "x-forwarded-proto" || lower == "forwarded":
			return principal{}, http.StatusForbidden
		case strings.HasPrefix(lower, "x-tailscale-"):
			return principal{}, http.StatusForbidden
		case strings.HasPrefix(lower, "tailscale-user-") && lower != "tailscale-user-login":
			return principal{}, http.StatusForbidden
		}
	}
	values := r.Header.Values("Tailscale-User-Login")
	if len(values) != 1 {
		return principal{}, http.StatusUnauthorized
	}
	if err := validateLogin(values[0]); err != nil {
		return principal{}, http.StatusUnauthorized
	}
	role, ok := s.cfg.Principals[values[0]]
	if !ok {
		return principal{}, http.StatusForbidden
	}
	return principal{login: values[0], role: role}, 0
}
