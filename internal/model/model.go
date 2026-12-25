// Package model defines the domain types for DNS-SD services that have
// passed validation. Records in this package are canonical: addresses are
// unmapped IPv4, service types are lowercased, TXT keys are lowercased, and
// the ID is derived from (site, type, instance) only — never from addresses,
// ports, TXT, or other untrusted metadata.
package model

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	// MaxInstanceLen is the DNS-SD instance label limit (RFC 6763 §4).
	MaxInstanceLen = 63
	// MaxTXTValueLen is the per-value bound enforced by Validate; total
	// bytes across all TXT entries are bounded separately by Limits.
	MaxTXTValueLen = 255
	// MaxTXTKeyLen bounds a single TXT key.
	MaxTXTKeyLen = 32
	// MaxSiteLen bounds a site identifier.
	MaxSiteLen = 32
	// MaxTargetLen bounds a publication target host name.
	MaxTargetLen = 63
)

// Limits bounds record fields. Zero values are invalid; callers supply
// limits derived from validated configuration.
type Limits struct {
	MaxAddresses int
	MaxTXTBytes  int
	MaxLease     time.Duration
}

// ServiceRecord is a canonical, validated service record.
type ServiceRecord struct {
	ID             string            `json:"id"`
	Site           string            `json:"site"`
	Type           string            `json:"type"`
	Instance       string            `json:"instance"`
	Target         string            `json:"target"`
	Addresses      []netip.Addr      `json:"addresses"`
	Port           int               `json:"port"`
	TXT            map[string]string `json:"txt,omitempty"`
	LeaseRemaining time.Duration     `json:"lease_remaining_ns"`
}

// Clone returns a deep copy; mutating the copy never affects the original.
func (r ServiceRecord) Clone() ServiceRecord {
	c := r
	if r.Addresses != nil {
		c.Addresses = append([]netip.Addr(nil), r.Addresses...)
	}
	if r.TXT != nil {
		c.TXT = make(map[string]string, len(r.TXT))
		for k, v := range r.TXT {
			c.TXT[k] = v
		}
	}
	return c
}

// ComputeID derives a stable ID from length-prefixed (site, type, instance)
// fields, so field boundaries cannot be confused. It does not depend on
// addresses, port, or TXT: an address change does not masquerade as a
// different instance.
func ComputeID(site, serviceType, instance string) string {
	h := sha256.New()
	for _, part := range []string{site, serviceType, instance} {
		fmt.Fprintf(h, "%d:", len(part))
		h.Write([]byte(part))
		h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil))[:32]
}

// ValidateSite reports whether s is a valid site identifier.
func ValidateSite(s string) error {
	if len(s) == 0 || len(s) > MaxSiteLen {
		return fmt.Errorf("site length %d out of range", len(s))
	}
	if s != strings.ToLower(s) {
		return fmt.Errorf("site %q must be lowercase", s)
	}
	if s[0] == '-' || s[len(s)-1] == '-' {
		return fmt.Errorf("site %q must not start or end with '-'", s)
	}
	for _, r := range s {
		if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-') {
			return fmt.Errorf("site %q contains invalid character %q", s, r)
		}
	}
	return nil
}

// NormalizeServiceType lowercases and validates a DNS-SD service type of
// the form _<name>._tcp. Only TCP is supported in v1.
func NormalizeServiceType(in string) (string, error) {
	if in == "" {
		return "", errors.New("service type is empty")
	}
	if !utf8.ValidString(in) {
		return "", errors.New("service type is not valid UTF-8")
	}
	parts := strings.Split(in, ".")
	if len(parts) != 2 {
		return "", fmt.Errorf("service type %q must have form _<name>._<transport>", in)
	}
	name, transport := strings.ToLower(parts[0]), strings.ToLower(parts[1])
	if transport != "_tcp" {
		return "", fmt.Errorf("service type %q: only _tcp is supported", in)
	}
	if len(name) < 3 || len(name) > MaxInstanceLen || !strings.HasPrefix(name, "_") {
		return "", fmt.Errorf("service type %q has invalid service name", in)
	}
	for _, r := range name[1:] {
		if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-') {
			return "", fmt.Errorf("service type %q has invalid character in service name", in)
		}
	}
	if name[1] == '-' || name[len(name)-1] == '-' {
		return "", fmt.Errorf("service type %q: service name must not start or end with '-'", in)
	}
	return name + "." + transport, nil
}

// ValidateInstance checks an instance label: printable, bounded, no
// characters that could be confused with DNS structure or control input.
func ValidateInstance(s string) error {
	if s == "" {
		return errors.New("instance is empty")
	}
	if len(s) > MaxInstanceLen {
		return fmt.Errorf("instance length %d exceeds %d", len(s), MaxInstanceLen)
	}
	if !utf8.ValidString(s) {
		return errors.New("instance is not valid UTF-8")
	}
	for _, r := range s {
		if r < 0x20 || r == 0x7f || r == '/' || r == '\\' || unicode.IsControl(r) {
			return fmt.Errorf("instance contains disallowed character %q", r)
		}
	}
	return nil
}

// ValidateTarget checks a synthetic publication target host name.
func ValidateTarget(s string) error {
	if s == "" || len(s) > MaxTargetLen || !utf8.ValidString(s) {
		return fmt.Errorf("target %q is empty or too long", s)
	}
	for _, label := range strings.Split(s, ".") {
		if label == "" || len(label) > MaxInstanceLen || label[0] == '-' || label[len(label)-1] == '-' {
			return fmt.Errorf("target %q has invalid label %q", s, label)
		}
		for _, r := range label {
			if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-') {
				return fmt.Errorf("target %q has invalid character %q", s, r)
			}
		}
	}
	return nil
}

// ValidatePrivateIPv4 reports whether a (possibly mapped) address is a
// private unicast IPv4 address. IPv6, public, loopback, unspecified,
// multicast, link-local, and broadcast addresses are rejected.
func ValidatePrivateIPv4(a netip.Addr) error {
	if !a.IsValid() {
		return errors.New("address is invalid")
	}
	a = a.Unmap()
	if a.Is6() || a.Is4In6() {
		return fmt.Errorf("address %s: only IPv4 is supported", a)
	}
	if a.IsUnspecified() || a.IsLoopback() || a.IsMulticast() ||
		a.IsLinkLocalUnicast() || a.IsLinkLocalMulticast() || !a.IsPrivate() {
		return fmt.Errorf("address %s is not a private unicast IPv4 address", a)
	}
	if a == netip.MustParseAddr("255.255.255.255") {
		return fmt.Errorf("address %s is the broadcast address", a)
	}
	return nil
}

// ValidateAddress canonicalizes a (possibly IPv4-mapped) address and
// requires it to be a private IPv4 address inside one of allowed.
func ValidateAddress(a netip.Addr, allowed []netip.Prefix) error {
	if err := ValidatePrivateIPv4(a); err != nil {
		return err
	}
	a = a.Unmap()
	for _, p := range allowed {
		if p.Contains(a) {
			return nil
		}
	}
	return fmt.Errorf("address %s is outside approved CIDRs", a)
}

// CanonicalAddress returns the unmapped form of a, or an error if a is
// invalid or IPv6.
func CanonicalAddress(a netip.Addr) (netip.Addr, error) {
	if !a.IsValid() {
		return netip.Addr{}, errors.New("address is invalid")
	}
	a = a.Unmap()
	if a.Is6() {
		return netip.Addr{}, fmt.Errorf("address %s: only IPv4 is supported", a)
	}
	return a, nil
}

// ValidateTXTKey reports whether k is a usable TXT key (canonicalized to
// lowercase by NormalizeTXT).
func ValidateTXTKey(k string) error {
	if k == "" || len(k) > MaxTXTKeyLen {
		return fmt.Errorf("TXT key %q has invalid length", k)
	}
	for _, r := range k {
		if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-' || r == '_') {
			return fmt.Errorf("TXT key %q contains invalid character %q", k, r)
		}
	}
	return nil
}

// NormalizeTXT canonicalizes keys to lowercase and enforces key/value
// validity and the total byte bound. Duplicate keys after normalization
// are an error.
func NormalizeTXT(in map[string]string, maxBytes int) (map[string]string, error) {
	if maxBytes <= 0 {
		return nil, errors.New("TXT byte bound must be positive")
	}
	out := make(map[string]string, len(in))
	total := 0
	for k, v := range in {
		lk := strings.ToLower(k)
		if err := ValidateTXTKey(lk); err != nil {
			return nil, err
		}
		if _, dup := out[lk]; dup {
			return nil, fmt.Errorf("duplicate TXT key %q after normalization", lk)
		}
		if !utf8.ValidString(v) {
			return nil, fmt.Errorf("TXT value for key %q is not valid UTF-8", lk)
		}
		if len(v) > MaxTXTValueLen {
			return nil, fmt.Errorf("TXT value for key %q exceeds %d bytes", lk, MaxTXTValueLen)
		}
		for _, r := range v {
			if r < 0x20 || r == 0x7f || unicode.IsControl(r) {
				return nil, fmt.Errorf("TXT value for key %q contains control character", lk)
			}
		}
		total += len(lk) + len(v)
		if total > maxBytes {
			return nil, fmt.Errorf("total TXT size exceeds %d bytes", maxBytes)
		}
		out[lk] = v
	}
	return out, nil
}

// Validate checks a canonical record against allowed CIDRs and limits.
func (r ServiceRecord) Validate(allowed []netip.Prefix, lims Limits) error {
	if lims.MaxAddresses <= 0 || lims.MaxTXTBytes <= 0 || lims.MaxLease <= 0 {
		return errors.New("invalid limits: all bounds must be positive")
	}
	if err := ValidateSite(r.Site); err != nil {
		return err
	}
	nt, err := NormalizeServiceType(r.Type)
	if err != nil {
		return err
	}
	if nt != r.Type {
		return fmt.Errorf("service type %q is not canonical (want %q)", r.Type, nt)
	}
	if err := ValidateInstance(r.Instance); err != nil {
		return err
	}
	if err := ValidateTarget(r.Target); err != nil {
		return err
	}
	if r.Port < 1 || r.Port > 65535 {
		return fmt.Errorf("port %d out of range", r.Port)
	}
	if len(r.Addresses) == 0 || len(r.Addresses) > lims.MaxAddresses {
		return fmt.Errorf("address count %d out of range 1..%d", len(r.Addresses), lims.MaxAddresses)
	}
	seen := map[netip.Addr]bool{}
	for _, a := range r.Addresses {
		if err := ValidateAddress(a, allowed); err != nil {
			return err
		}
		if seen[a.Unmap()] {
			return fmt.Errorf("duplicate address %s", a)
		}
		seen[a.Unmap()] = true
	}
	if _, err := NormalizeTXT(r.TXT, lims.MaxTXTBytes); err != nil {
		return err
	}
	if r.LeaseRemaining < 0 || r.LeaseRemaining > lims.MaxLease {
		return fmt.Errorf("lease remaining %v out of range 0..%v", r.LeaseRemaining, lims.MaxLease)
	}
	want := ComputeID(r.Site, r.Type, r.Instance)
	if r.ID != want {
		return fmt.Errorf("record ID %q does not match derived ID %q", r.ID, want)
	}
	return nil
}
