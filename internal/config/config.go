// Package config decodes and strictly validates taildiscovery JSON
// configuration. Unknown fields, trailing data, unsupported versions,
// invalid addresses, malformed limits, wildcard or reserved interfaces,
// and ambiguous role configuration are all rejected. Validation has no
// network side effects. Defaults are applied only to safe, non-authorizing
// limits; authorization fields (policies, peers, exporter identity) have
// no defaults.
package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
	"unicode"

	"github.com/platten/taildiscovery/internal/model"
	"github.com/platten/taildiscovery/internal/policy"
)

const (
	SchemaVersion = 1

	DefaultMaxServices     = 200
	DefaultMaxPerPeer      = 100
	DefaultMaxAddresses    = 4
	DefaultMaxTXTBytes     = 1024
	DefaultMaxLease        = 300 * time.Second
	DefaultDefaultLease    = 120 * time.Second
	DefaultPollInterval    = 5 * time.Second
	DefaultSyncLossCutoff  = 30 * time.Second
	DefaultMaxRequestBytes = 1048576
)

type Role string

const (
	RoleExporter Role = "exporter"
	RoleImporter Role = "importer"
)

// Limits are bounded resource and freshness parameters.
type Limits struct {
	MaxServices     int
	MaxPerPeer      int
	MaxAddresses    int
	MaxTXTBytes     int
	MaxLease        time.Duration
	DefaultLease    time.Duration
	PollInterval    time.Duration
	SyncLossCutoff  time.Duration
	MaxRequestBytes int
}

// ModelLimits converts Limits to model.Limits for record validation.
func (l Limits) ModelLimits() model.Limits {
	return model.Limits{MaxAddresses: l.MaxAddresses, MaxTXTBytes: l.MaxTXTBytes, MaxLease: l.MaxLease}
}

// Peer is an authorized importer identity (exporter side).
type Peer struct {
	ID          string
	Tag         string
	Site        string
	MaxServices int
}

// ExporterConfig identifies the exporter's stable hostname and site
// (importer side).
type ExporterConfig struct {
	Hostname string
	Site     string
}

// Config is a validated configuration.
type Config struct {
	Version          int
	Role             Role
	Site             string
	LANInterface     string
	PublishInterface string // importer only
	StateDir         string
	Limits           Limits
	ExportPolicy     policy.Policy  // exporter only
	ImportPolicy     policy.Policy  // importer only
	Peers            []Peer         // exporter only
	Exporter         ExporterConfig // importer only
}

// --- raw decode shapes (pointers detect presence) ---

type rawLimits struct {
	MaxServices           *int `json:"max_services"`
	MaxPerPeer            *int `json:"max_per_peer"`
	MaxAddresses          *int `json:"max_addresses"`
	MaxTXTBytes           *int `json:"max_txt_bytes"`
	MaxLeaseSeconds       *int `json:"max_lease_seconds"`
	DefaultLeaseSeconds   *int `json:"default_lease_seconds"`
	PollIntervalSeconds   *int `json:"poll_interval_seconds"`
	SyncLossCutoffSeconds *int `json:"sync_loss_cutoff_seconds"`
	MaxRequestBytes       *int `json:"max_request_bytes"`
}

type rawRule struct {
	ServiceType  string   `json:"service_type"`
	Ports        []int    `json:"ports"`
	AddressCIDRs []string `json:"address_cidrs"`
	TXTKeys      []string `json:"txt_keys"`
}

type rawPolicy struct {
	Rules []rawRule `json:"rules"`
}

type rawPeer struct {
	ID          string `json:"id"`
	Tag         string `json:"tag"`
	Site        string `json:"site"`
	MaxServices int    `json:"max_services"`
}

type rawExporter struct {
	Hostname string `json:"hostname"`
	Site     string `json:"site"`
}

type rawConfig struct {
	Version          int          `json:"version"`
	Role             string       `json:"role"`
	Site             string       `json:"site"`
	LANInterface     string       `json:"lan_interface"`
	PublishInterface string       `json:"publish_interface"`
	StateDir         string       `json:"state_dir"`
	Limits           *rawLimits   `json:"limits"`
	ExportPolicy     *rawPolicy   `json:"export_policy"`
	ImportPolicy     *rawPolicy   `json:"import_policy"`
	Peers            []rawPeer    `json:"peers"`
	Exporter         *rawExporter `json:"exporter"`
}

// Load reads, strictly decodes, and validates the config file at path.
// It performs no network access and no mutation.
func Load(path string) (Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Config{}, fmt.Errorf("read config: %w", err)
	}
	var raw rawConfig
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&raw); err != nil {
		if errors.Is(err, io.EOF) {
			return Config{}, errors.New("config is empty")
		}
		return Config{}, fmt.Errorf("decode config: %w", err)
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return Config{}, errors.New("config has trailing data after JSON document")
	}
	return validate(raw)
}

func validate(raw rawConfig) (Config, error) {
	if raw.Version != SchemaVersion {
		return Config{}, fmt.Errorf("unsupported config version %d (want %d)", raw.Version, SchemaVersion)
	}
	if raw.Role != string(RoleExporter) && raw.Role != string(RoleImporter) {
		return Config{}, fmt.Errorf("role %q must be %q or %q", raw.Role, RoleExporter, RoleImporter)
	}
	role := Role(raw.Role)
	if err := model.ValidateSite(raw.Site); err != nil {
		return Config{}, fmt.Errorf("site: %w", err)
	}
	if err := validateInterface("lan_interface", raw.LANInterface); err != nil {
		return Config{}, err
	}
	if raw.StateDir == "" || !filepath.IsAbs(raw.StateDir) {
		return Config{}, fmt.Errorf("state_dir %q must be an absolute path", raw.StateDir)
	}
	limits, err := validateLimits(raw.Limits)
	if err != nil {
		return Config{}, err
	}
	cfg := Config{
		Version: SchemaVersion, Role: role, Site: raw.Site,
		LANInterface: raw.LANInterface, PublishInterface: raw.PublishInterface,
		StateDir: raw.StateDir, Limits: limits,
	}
	switch role {
	case RoleExporter:
		if raw.ExportPolicy == nil {
			return Config{}, errors.New("exporter config requires export_policy")
		}
		if raw.ImportPolicy != nil {
			return Config{}, errors.New("exporter config must not set import_policy")
		}
		if raw.Exporter != nil {
			return Config{}, errors.New("exporter config must not set exporter block")
		}
		if raw.PublishInterface != "" {
			return Config{}, errors.New("exporter config must not set publish_interface")
		}
		p, err := validatePolicy(raw.ExportPolicy)
		if err != nil {
			return Config{}, fmt.Errorf("export_policy: %w", err)
		}
		cfg.ExportPolicy = p
		peers, err := validatePeers(raw.Peers, raw.Site, limits.MaxServices)
		if err != nil {
			return Config{}, err
		}
		cfg.Peers = peers
	case RoleImporter:
		if raw.ImportPolicy == nil {
			return Config{}, errors.New("importer config requires import_policy")
		}
		if raw.ExportPolicy != nil {
			return Config{}, errors.New("importer config must not set export_policy")
		}
		if raw.Exporter == nil {
			return Config{}, errors.New("importer config requires exporter block")
		}
		if err := validateInterface("publish_interface", raw.PublishInterface); err != nil {
			return Config{}, err
		}
		if raw.Exporter.Hostname == "" {
			return Config{}, errors.New("importer config requires exporter.hostname")
		}
		if isPlaceholder(raw.Exporter.Hostname) {
			return Config{}, fmt.Errorf("exporter.hostname %q looks like a placeholder", raw.Exporter.Hostname)
		}
		if err := validateHostname(raw.Exporter.Hostname); err != nil {
			return Config{}, fmt.Errorf("exporter.hostname: %w", err)
		}
		if raw.Exporter.Site == "" {
			return Config{}, errors.New("importer config requires exporter.site")
		}
		if err := model.ValidateSite(raw.Exporter.Site); err != nil {
			return Config{}, fmt.Errorf("exporter.site: %w", err)
		}
		if raw.Exporter.Site == raw.Site {
			return Config{}, errors.New("exporter.site must differ from own site")
		}
		if len(raw.Peers) != 0 {
			return Config{}, errors.New("importer config must not set peers")
		}
		p, err := validatePolicy(raw.ImportPolicy)
		if err != nil {
			return Config{}, fmt.Errorf("import_policy: %w", err)
		}
		cfg.ImportPolicy = p
		cfg.Exporter = ExporterConfig{Hostname: raw.Exporter.Hostname, Site: raw.Exporter.Site}
	}
	return cfg, nil
}

func validateInterface(field, name string) error {
	switch name {
	case "", "*", "all", "any", "tailscale0", "lo":
		return fmt.Errorf("%s %q is not allowed", field, name)
	}
	if len(name) > 15 {
		return fmt.Errorf("%s %q exceeds 15 characters", field, name)
	}
	for _, r := range name {
		if unicode.IsSpace(r) || unicode.IsControl(r) {
			return fmt.Errorf("%s %q contains whitespace or control characters", field, name)
		}
	}
	return nil
}

func validateLimits(raw *rawLimits) (Limits, error) {
	lims := Limits{
		MaxServices: DefaultMaxServices, MaxPerPeer: DefaultMaxPerPeer,
		MaxAddresses: DefaultMaxAddresses, MaxTXTBytes: DefaultMaxTXTBytes,
		MaxLease: DefaultMaxLease, DefaultLease: DefaultDefaultLease,
		PollInterval: DefaultPollInterval, SyncLossCutoff: DefaultSyncLossCutoff,
		MaxRequestBytes: DefaultMaxRequestBytes,
	}
	if raw == nil {
		return lims, nil
	}
	if raw.MaxServices != nil {
		lims.MaxServices = *raw.MaxServices
	}
	if raw.MaxPerPeer != nil {
		lims.MaxPerPeer = *raw.MaxPerPeer
	}
	if raw.MaxAddresses != nil {
		lims.MaxAddresses = *raw.MaxAddresses
	}
	if raw.MaxTXTBytes != nil {
		lims.MaxTXTBytes = *raw.MaxTXTBytes
	}
	if raw.MaxLeaseSeconds != nil {
		lims.MaxLease = time.Duration(*raw.MaxLeaseSeconds) * time.Second
	}
	if raw.DefaultLeaseSeconds != nil {
		lims.DefaultLease = time.Duration(*raw.DefaultLeaseSeconds) * time.Second
	}
	if raw.PollIntervalSeconds != nil {
		lims.PollInterval = time.Duration(*raw.PollIntervalSeconds) * time.Second
	}
	if raw.SyncLossCutoffSeconds != nil {
		lims.SyncLossCutoff = time.Duration(*raw.SyncLossCutoffSeconds) * time.Second
	}
	if raw.MaxRequestBytes != nil {
		lims.MaxRequestBytes = *raw.MaxRequestBytes
	}
	check := func(cond bool, msg string) error {
		if !cond {
			return errors.New(msg)
		}
		return nil
	}
	if err := check(lims.MaxServices >= 1 && lims.MaxServices <= 1000, "max_services out of range 1..1000"); err != nil {
		return Limits{}, err
	}
	if err := check(lims.MaxPerPeer >= 1 && lims.MaxPerPeer <= lims.MaxServices, "max_per_peer out of range 1..max_services"); err != nil {
		return Limits{}, err
	}
	if err := check(lims.MaxAddresses >= 1 && lims.MaxAddresses <= 8, "max_addresses out of range 1..8"); err != nil {
		return Limits{}, err
	}
	if err := check(lims.MaxTXTBytes >= 64 && lims.MaxTXTBytes <= 8192, "max_txt_bytes out of range 64..8192"); err != nil {
		return Limits{}, err
	}
	if err := check(lims.MaxLease >= time.Second && lims.MaxLease <= time.Hour, "max_lease_seconds out of range 1..3600"); err != nil {
		return Limits{}, err
	}
	if err := check(lims.DefaultLease >= time.Second && lims.DefaultLease <= lims.MaxLease, "default_lease_seconds out of range 1..max_lease_seconds"); err != nil {
		return Limits{}, err
	}
	if err := check(lims.PollInterval >= time.Second && lims.PollInterval <= 300*time.Second, "poll_interval_seconds out of range 1..300"); err != nil {
		return Limits{}, err
	}
	if err := check(lims.SyncLossCutoff >= 5*time.Second && lims.SyncLossCutoff <= 300*time.Second, "sync_loss_cutoff_seconds out of range 5..300"); err != nil {
		return Limits{}, err
	}
	if err := check(lims.MaxRequestBytes >= 4096 && lims.MaxRequestBytes <= 16777216, "max_request_bytes out of range 4096..16777216"); err != nil {
		return Limits{}, err
	}
	return lims, nil
}

func validatePolicy(raw *rawPolicy) (policy.Policy, error) {
	seenRules := map[string]bool{}
	rules := make([]policy.Rule, 0, len(raw.Rules))
	for i, rr := range raw.Rules {
		nt, err := model.NormalizeServiceType(rr.ServiceType)
		if err != nil {
			return policy.Policy{}, fmt.Errorf("rule %d: %w", i, err)
		}
		if len(rr.Ports) == 0 {
			return policy.Policy{}, fmt.Errorf("rule %d: ports must not be empty", i)
		}
		portSeen := map[int]bool{}
		for _, p := range rr.Ports {
			if p < 1 || p > 65535 {
				return policy.Policy{}, fmt.Errorf("rule %d: port %d out of range", i, p)
			}
			if portSeen[p] {
				return policy.Policy{}, fmt.Errorf("rule %d: duplicate port %d", i, p)
			}
			portSeen[p] = true
		}
		if len(rr.AddressCIDRs) == 0 {
			return policy.Policy{}, fmt.Errorf("rule %d: address_cidrs must not be empty", i)
		}
		cidrs := make([]netip.Prefix, 0, len(rr.AddressCIDRs))
		cidrSeen := map[netip.Prefix]bool{}
		for _, cs := range rr.AddressCIDRs {
			p, err := netip.ParsePrefix(cs)
			if err != nil {
				return policy.Policy{}, fmt.Errorf("rule %d: invalid CIDR %q", i, cs)
			}
			p = p.Masked()
			if p.Addr().Is6() {
				return policy.Policy{}, fmt.Errorf("rule %d: CIDR %q must be IPv4", i, cs)
			}
			if !p.Addr().IsPrivate() || p.Addr().IsMulticast() || p.Addr().IsUnspecified() || p.Addr().IsLoopback() || p.Addr().IsLinkLocalUnicast() {
				return policy.Policy{}, fmt.Errorf("rule %d: CIDR %q is not a private unicast range", i, cs)
			}
			if !cidrSeen[p] {
				cidrSeen[p] = true
				cidrs = append(cidrs, p)
			}
		}
		txtKeys := make([]string, 0, len(rr.TXTKeys))
		keySeen := map[string]bool{}
		for _, k := range rr.TXTKeys {
			lk := strings.ToLower(k)
			if err := model.ValidateTXTKey(lk); err != nil {
				return policy.Policy{}, fmt.Errorf("rule %d: %w", i, err)
			}
			if keySeen[lk] {
				return policy.Policy{}, fmt.Errorf("rule %d: duplicate txt key %q", i, lk)
			}
			keySeen[lk] = true
			txtKeys = append(txtKeys, lk)
		}
		key := ruleKey(nt, rr.Ports, cidrs, txtKeys)
		if seenRules[key] {
			return policy.Policy{}, fmt.Errorf("rule %d: duplicate rule", i)
		}
		seenRules[key] = true
		rules = append(rules, policy.Rule{ServiceType: nt, Ports: append([]int(nil), rr.Ports...), AddressCIDRs: cidrs, TXTKeys: txtKeys})
	}
	return policy.Policy{Rules: rules}, nil
}

func ruleKey(serviceType string, ports []int, cidrs []netip.Prefix, txtKeys []string) string {
	ps := append([]int(nil), ports...)
	sort.Ints(ps)
	cs := make([]string, len(cidrs))
	for i, c := range cidrs {
		cs[i] = c.String()
	}
	sort.Strings(cs)
	ks := append([]string(nil), txtKeys...)
	sort.Strings(ks)
	return strings.Join([]string{serviceType, strings.Join(intsToStrings(ps), ","), strings.Join(cs, ","), strings.Join(ks, ",")}, "|")
}

func intsToStrings(in []int) []string {
	out := make([]string, len(in))
	for i, v := range in {
		out[i] = fmt.Sprintf("%d", v)
	}
	return out
}

func validatePeers(raw []rawPeer, site string, maxServices int) ([]Peer, error) {
	seen := map[string]bool{}
	peers := make([]Peer, 0, len(raw))
	for i, rp := range raw {
		if rp.ID == "" || isPlaceholder(rp.ID) {
			return nil, fmt.Errorf("peer %d: id %q is empty or a placeholder", i, rp.ID)
		}
		if seen[rp.ID] {
			return nil, fmt.Errorf("peer %d: duplicate id %q", i, rp.ID)
		}
		seen[rp.ID] = true
		if !strings.HasPrefix(rp.Tag, "tag:") || len(rp.Tag) == 4 {
			return nil, fmt.Errorf("peer %d: tag %q must have form tag:<name>", i, rp.Tag)
		}
		if isPlaceholder(rp.Tag) {
			return nil, fmt.Errorf("peer %d: tag %q looks like a placeholder", i, rp.Tag)
		}
		if rp.Site != site {
			return nil, fmt.Errorf("peer %d: site %q does not match config site %q", i, rp.Site, site)
		}
		if rp.MaxServices < 1 || rp.MaxServices > maxServices {
			return nil, fmt.Errorf("peer %d: max_services %d out of range 1..%d", i, rp.MaxServices, maxServices)
		}
		peers = append(peers, Peer{ID: rp.ID, Tag: rp.Tag, Site: rp.Site, MaxServices: rp.MaxServices})
	}
	return peers, nil
}

func isPlaceholder(s string) bool {
	low := strings.ToLower(s)
	for _, marker := range []string{"example", "todo", "change_me", "change-me", "replace", "placeholder", "your-", "<", ">"} {
		if strings.Contains(low, marker) {
			return true
		}
	}
	return false
}

func validateHostname(h string) error {
	if len(h) == 0 || len(h) > 253 {
		return fmt.Errorf("hostname %q has invalid length", h)
	}
	for _, label := range strings.Split(h, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return fmt.Errorf("hostname %q has invalid label %q", h, label)
		}
		for _, r := range label {
			if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-') {
				return fmt.Errorf("hostname %q has invalid character %q", h, r)
			}
		}
	}
	if _, err := netip.ParseAddr(h); err == nil {
		return fmt.Errorf("hostname %q must not be an IP address", h)
	}
	return nil
}
