// Package web is a hardened, read-only, production-compatible HTTP
// foundation for the TailDiscovery Console. It is deliberately unwired:
// no command in this module listens on it. Only loopback IPv4, canonical
// .ts.net origins, and explicit principals may be configured.
package web

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode"
)

// Role is a console access role. Only these two values exist.
type Role string

const (
	RoleAdmin  Role = "admin"
	RoleViewer Role = "viewer"
)

// Defaults and caps for non-authorizing limits. Zero numeric fields in a
// Config passed to NewConfig receive the default; explicit out-of-range
// values are rejected.
const (
	DefaultMaxBodyBytes    = 64 << 10
	MaxMaxBodyBytes        = 1 << 20
	DefaultMaxHeaderBytes  = 1 << 20
	MaxMaxHeaderBytes      = 4 << 20
	DefaultRateLimitPerMin = 60
	MaxRateLimitPerMin     = 1000
	DefaultConcurrency     = 8
	MaxConcurrency         = 64
	MinCSRFKeyBytes        = 32
	MaxCSRFKeyBytes        = 256
	DefaultCSRFTTL         = 5 * time.Minute
	MinCSRFTTL             = 1 * time.Minute
	MaxCSRFTTL             = 15 * time.Minute
)

// Config is the validated configuration for the console handler.
type Config struct {
	// Address is exactly 127.0.0.1:<port 1-65535>.
	Address string
	// Origin is a canonical https://<host>.ts.net origin, lowercased,
	// with no path, query, fragment, userinfo, or non-443 port.
	Origin string
	// Principals maps exact Tailscale-User-Login values to roles.
	Principals map[string]Role
	// CSRFKey is HMAC key material, at least MinCSRFKeyBytes.
	CSRFKey []byte
	// Limits.
	MaxBodyBytes       int
	MaxHeaderBytes     int
	RateLimitPerMinute int
	Concurrency        int
}

// NewConfig clones c, applies limit defaults, validates, and returns the
// immutable configuration. The zero value is invalid.
func NewConfig(c Config) (*Config, error) {
	out := Config{
		Address: c.Address,
		Origin:  c.Origin,
	}
	if c.Principals != nil {
		out.Principals = make(map[string]Role, len(c.Principals))
		for k, v := range c.Principals {
			out.Principals[k] = v
		}
	}
	if c.CSRFKey != nil {
		out.CSRFKey = append([]byte(nil), c.CSRFKey...)
	}
	out.MaxBodyBytes = defaultPositive(c.MaxBodyBytes, DefaultMaxBodyBytes)
	out.MaxHeaderBytes = defaultPositive(c.MaxHeaderBytes, DefaultMaxHeaderBytes)
	out.RateLimitPerMinute = defaultPositive(c.RateLimitPerMinute, DefaultRateLimitPerMin)
	out.Concurrency = defaultPositive(c.Concurrency, DefaultConcurrency)
	if err := out.Validate(); err != nil {
		return nil, err
	}
	// Normalize origin after validation (lowercase, drop explicit :443).
	out.Origin = canonicalOrigin(out.Origin)
	return &out, nil
}

func defaultPositive(v, dflt int) int {
	if v == 0 {
		return dflt
	}
	return v
}

// Validate reports the first clear configuration error. It does not apply
// defaults, so a zero Config is invalid.
func (c *Config) Validate() error {
	if c == nil {
		return errors.New("web: nil config")
	}
	if err := validateAddress(c.Address); err != nil {
		return err
	}
	if err := validateOrigin(c.Origin); err != nil {
		return err
	}
	if len(c.Principals) == 0 {
		return errors.New("web: principals must not be empty")
	}
	for login, role := range c.Principals {
		if err := validateLogin(login); err != nil {
			return fmt.Errorf("web: principal %q: %w", login, err)
		}
		if role != RoleAdmin && role != RoleViewer {
			return fmt.Errorf("web: principal %q: invalid role %q", login, role)
		}
	}
	if len(c.CSRFKey) < MinCSRFKeyBytes {
		return fmt.Errorf("web: csrf key must be at least %d bytes", MinCSRFKeyBytes)
	}
	if len(c.CSRFKey) > MaxCSRFKeyBytes {
		return fmt.Errorf("web: csrf key exceeds %d bytes", MaxCSRFKeyBytes)
	}
	switch {
	case c.MaxBodyBytes <= 0 || c.MaxBodyBytes > MaxMaxBodyBytes:
		return fmt.Errorf("web: MaxBodyBytes must be 1..%d", MaxMaxBodyBytes)
	case c.MaxHeaderBytes <= 0 || c.MaxHeaderBytes > MaxMaxHeaderBytes:
		return fmt.Errorf("web: MaxHeaderBytes must be 1..%d", MaxMaxHeaderBytes)
	case c.RateLimitPerMinute <= 0 || c.RateLimitPerMinute > MaxRateLimitPerMin:
		return fmt.Errorf("web: RateLimitPerMinute must be 1..%d", MaxRateLimitPerMin)
	case c.Concurrency <= 0 || c.Concurrency > MaxConcurrency:
		return fmt.Errorf("web: Concurrency must be 1..%d", MaxConcurrency)
	}
	return nil
}

// PrincipalsCopy returns a defensive copy of the principal mapping.
func (c *Config) PrincipalsCopy() map[string]Role {
	out := make(map[string]Role, len(c.Principals))
	for k, v := range c.Principals {
		out[k] = v
	}
	return out
}

// OriginHost returns the host part of the canonical origin.
func (c *Config) OriginHost() string {
	u, err := url.Parse(c.Origin)
	if err != nil {
		return ""
	}
	return u.Hostname()
}

func validateAddress(addr string) error {
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("web: invalid address %q: %w", addr, err)
	}
	if host != "127.0.0.1" {
		return fmt.Errorf("web: address host must be exactly 127.0.0.1, got %q", host)
	}
	if portStr == "" || strconv.Itoa(mustAtoi(portStr)) != portStr {
		return fmt.Errorf("web: invalid address port %q", portStr)
	}
	port := mustAtoi(portStr)
	if port < 1 || port > 65535 {
		return fmt.Errorf("web: address port must be 1..65535, got %d", port)
	}
	return nil
}

func mustAtoi(s string) int {
	n, _ := strconv.Atoi(s)
	return n
}

func validateOrigin(raw string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("web: invalid origin %q: %w", raw, err)
	}
	if u.Scheme != "https" {
		return fmt.Errorf("web: origin scheme must be https, got %q", u.Scheme)
	}
	if u.User != nil {
		return errors.New("web: origin must not contain userinfo")
	}
	if u.Path != "" || u.RawQuery != "" || u.Fragment != "" {
		return errors.New("web: origin must not contain path, query, or fragment")
	}
	if p := u.Port(); p != "" && p != "443" {
		return fmt.Errorf("web: origin port must be absent or 443, got %q", p)
	}
	host := u.Hostname()
	if host == "" {
		return errors.New("web: origin host is empty")
	}
	// Uppercase is accepted and normalized to lowercase in NewConfig.
	host = strings.ToLower(host)
	if strings.HasPrefix(host, "*") || strings.Contains(host, "*") {
		return errors.New("web: origin host must not be a wildcard")
	}
	if strings.HasSuffix(host, ".") {
		return errors.New("web: origin host must not end with a dot")
	}
	if !strings.HasSuffix(host, ".ts.net") {
		return fmt.Errorf("web: origin host must be under .ts.net, got %q", host)
	}
	for _, label := range strings.Split(host, ".") {
		if label == "" {
			return errors.New("web: origin host contains an empty label")
		}
	}
	return nil
}

func canonicalOrigin(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return raw
	}
	return "https://" + strings.ToLower(u.Hostname())
}

// validateLogin enforces an email-like, whitespace/control-free login.
func validateLogin(login string) error {
	if login == "" {
		return errors.New("login is empty")
	}
	for _, r := range login {
		if unicode.IsSpace(r) || unicode.IsControl(r) {
			return errors.New("login contains whitespace or control characters")
		}
	}
	if strings.Count(login, "@") != 1 {
		return errors.New("login must contain exactly one @")
	}
	local, domain, _ := strings.Cut(login, "@")
	if local == "" || domain == "" {
		return errors.New("login must have non-empty local and domain parts")
	}
	if !strings.Contains(domain, ".") {
		return errors.New("login domain must contain a dot")
	}
	for _, label := range strings.Split(domain, ".") {
		if label == "" {
			return errors.New("login domain contains an empty label")
		}
	}
	return nil
}
