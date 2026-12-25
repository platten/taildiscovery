package web

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"
	"unicode"
)

// CSRF is a short-lived, HMAC-signed token primitive. It is not wired to
// any endpoint: the console is read-only GET. Callers supply the clock.
type CSRF struct {
	key    []byte
	ttl    time.Duration
	origin string
}

// NewCSRF builds a primitive from explicit key, TTL, and origin.
// TTL defaults when zero and must be within [MinCSRFTTL, MaxCSRFTTL].
func NewCSRF(key []byte, ttl time.Duration, origin string) (*CSRF, error) {
	if len(key) < MinCSRFKeyBytes || len(key) > MaxCSRFKeyBytes {
		return nil, fmt.Errorf("web: csrf key must be %d..%d bytes", MinCSRFKeyBytes, MaxCSRFKeyBytes)
	}
	if err := validateOrigin(origin); err != nil {
		return nil, err
	}
	if ttl == 0 {
		ttl = DefaultCSRFTTL
	}
	if ttl < MinCSRFTTL || ttl > MaxCSRFTTL {
		return nil, fmt.Errorf("web: csrf ttl must be %s..%s", MinCSRFTTL, MaxCSRFTTL)
	}
	return &CSRF{key: append([]byte(nil), key...), ttl: ttl, origin: origin}, nil
}

// GenerateNonce returns 16 random bytes as lowercase hex.
func GenerateNonce() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

type csrfPayload struct {
	Principal string `json:"p"`
	Method    string `json:"m"`
	Action    string `json:"a"`
	Nonce     string `json:"n"`
	IssuedAt  int64  `json:"iat"`
	ExpiresAt int64  `json:"exp"`
}

// Issue mints a token bound to principal, method, action, nonce, and TTL.
func (c *CSRF) Issue(principal, method, action, nonce string, now time.Time) (string, error) {
	if len(principal) > 128 {
		return "", errors.New("web: csrf principal too long")
	}
	if err := validateLogin(principal); err != nil {
		return "", fmt.Errorf("web: csrf principal: %w", err)
	}
	if method == "" || len(method) > 64 || !validTokenString(method) {
		return "", errors.New("web: csrf method is invalid")
	}
	if action == "" || len(action) > 64 || !validTokenString(action) {
		return "", errors.New("web: csrf action is invalid")
	}
	if len(nonce) < 16 || len(nonce) > 128 || !validTokenString(nonce) {
		return "", errors.New("web: csrf nonce must be 16..128 characters, no control characters")
	}
	p := csrfPayload{Principal: principal, Method: method, Action: action, Nonce: nonce,
		IssuedAt: now.Unix(), ExpiresAt: now.Add(c.ttl).Unix()}
	raw, err := json.Marshal(p)
	if err != nil {
		return "", err
	}
	payload := base64.RawURLEncoding.EncodeToString(raw)
	return payload + "." + base64.RawURLEncoding.EncodeToString(c.sign(payload)), nil
}

func (c *CSRF) sign(payload string) []byte {
	m := hmac.New(sha256.New, c.key)
	_, _ = m.Write([]byte(payload))
	return m.Sum(nil)
}

// Validate checks signature, bindings, origin, and expiry. now is the
// caller's clock; tokens expire at ExpiresAt (now >= exp is rejected)
// and tokens claiming a lifetime beyond TTL plus one minute of skew are
// rejected.
func (c *CSRF) Validate(token, principal, method, action, nonce, origin string, now time.Time) error {
	if len(token) == 0 || len(token) > 2048 {
		return errors.New("web: csrf token length out of bounds")
	}
	if len(principal) == 0 || len(principal) > 128 {
		return errors.New("web: csrf principal length out of bounds")
	}
	if method == "" || len(method) > 64 || !validTokenString(method) {
		return errors.New("web: csrf method is invalid")
	}
	if action == "" || len(action) > 64 || !validTokenString(action) {
		return errors.New("web: csrf action is invalid")
	}
	if len(nonce) < 16 || len(nonce) > 128 || !validTokenString(nonce) {
		return errors.New("web: csrf nonce length out of bounds")
	}
	if err := checkOriginHeader([]string{origin}, c.origin); err != nil {
		return fmt.Errorf("web: csrf origin: %w", err)
	}
	if err := validateLogin(principal); err != nil {
		return fmt.Errorf("web: csrf principal: %w", err)
	}
	parts := strings.Split(token, ".")
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" || len(parts[0]) > 2048 || len(parts[1]) > 2048 {
		return errors.New("web: csrf token is malformed")
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil || len(sig) != sha256.Size {
		return errors.New("web: csrf token signature is malformed")
	}
	if !hmac.Equal(sig, c.sign(parts[0])) {
		return errors.New("web: csrf signature mismatch")
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil || len(raw) > 2048 {
		return errors.New("web: csrf payload is malformed")
	}
	var p csrfPayload
	if err := json.Unmarshal(raw, &p); err != nil {
		return errors.New("web: csrf payload is malformed")
	}
	if p.Principal != principal || p.Method != method || p.Action != action ||
		subtle.ConstantTimeCompare([]byte(p.Nonce), []byte(nonce)) != 1 {
		return errors.New("web: csrf token binding mismatch")
	}
	exp := time.Unix(p.ExpiresAt, 0)
	if !now.Before(exp) {
		return errors.New("web: csrf token expired")
	}
	if exp.Sub(now) > c.ttl+time.Minute {
		return errors.New("web: csrf token expiry exceeds ttl")
	}
	if p.ExpiresAt <= p.IssuedAt {
		return errors.New("web: csrf token has invalid lifetime")
	}
	return nil
}

// ValidateRequest validates a token against the request's single Origin
// header and the configured origin.
func (c *CSRF) ValidateRequest(token, principal, method, action, nonce string, r *http.Request, now time.Time) error {
	origins := r.Header.Values("Origin")
	if len(origins) != 1 {
		return errors.New("web: csrf requires exactly one Origin header")
	}
	return c.Validate(token, principal, method, action, nonce, origins[0], now)
}

func checkOriginHeader(values []string, want string) error {
	if len(values) != 1 {
		return fmt.Errorf("web: origin header must appear exactly once, got %d", len(values))
	}
	if values[0] != want {
		return errors.New("web: origin mismatch")
	}
	return nil
}

func validTokenString(s string) bool {
	for _, r := range s {
		if unicode.IsSpace(r) || unicode.IsControl(r) {
			return false
		}
	}
	return true
}
