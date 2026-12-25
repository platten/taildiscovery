package policy

import (
	"fmt"
	"net/netip"
	"strings"

	"github.com/platten/taildiscovery/internal/model"
)

// Observation is untrusted discovery input: an address, port, name, or TXT
// field appearing on the LAN is not authorization. Evaluation is the only
// path from an Observation to a ServiceRecord.
type Observation struct {
	Type      string
	Instance  string
	Addresses []netip.Addr
	Port      int
	TXT       map[string]string
}

// matchRule returns the first rule matching type and port, or nil.
func (p Policy) matchRule(serviceType string, port int) *Rule {
	for i := range p.Rules {
		r := &p.Rules[i]
		if r.ServiceType != serviceType {
			continue
		}
		for _, rp := range r.Ports {
			if rp == port {
				return r
			}
		}
	}
	return nil
}

func filterAddresses(addrs []netip.Addr, cidrs []netip.Prefix, max int) ([]netip.Addr, bool) {
	// Bound before copying: an oversized input array is denied outright.
	if len(addrs) == 0 || len(addrs) > max {
		return nil, false
	}
	var out []netip.Addr
	seen := map[netip.Addr]bool{}
	for _, a := range addrs {
		if err := model.ValidateAddress(a, cidrs); err != nil {
			continue
		}
		canon := a.Unmap()
		if seen[canon] {
			continue
		}
		seen[canon] = true
		out = append(out, canon)
	}
	if len(out) == 0 {
		return nil, false
	}
	return out, true
}

func filterTXT(in map[string]string, allowed []string, maxBytes int) (map[string]string, bool) {
	keep := map[string]bool{}
	for _, k := range allowed {
		keep[strings.ToLower(k)] = true
	}
	filtered := make(map[string]string, len(allowed))
	for k, v := range in {
		if keep[strings.ToLower(k)] {
			filtered[k] = v
		}
	}
	out, err := model.NormalizeTXT(filtered, maxBytes)
	if err != nil {
		return nil, false
	}
	return out, true
}

// EvaluateExport applies an export policy to an untrusted observation.
// The returned record carries the server-assigned site and a derived ID;
// LeaseRemaining is left zero for the caller to set from freshness data.
func EvaluateExport(site string, obs Observation, p Policy, lims model.Limits) (model.ServiceRecord, bool) {
	if lims.MaxAddresses <= 0 || lims.MaxTXTBytes <= 0 || lims.MaxLease <= 0 {
		return model.ServiceRecord{}, false
	}
	if err := model.ValidateSite(site); err != nil {
		return model.ServiceRecord{}, false
	}
	nt, err := model.NormalizeServiceType(obs.Type)
	if err != nil {
		return model.ServiceRecord{}, false
	}
	if err := model.ValidateInstance(obs.Instance); err != nil {
		return model.ServiceRecord{}, false
	}
	if obs.Port < 1 || obs.Port > 65535 {
		return model.ServiceRecord{}, false
	}
	rule := p.matchRule(nt, obs.Port)
	if rule == nil {
		return model.ServiceRecord{}, false
	}
	addrs, ok := filterAddresses(obs.Addresses, rule.AddressCIDRs, lims.MaxAddresses)
	if !ok {
		return model.ServiceRecord{}, false
	}
	txt, ok := filterTXT(obs.TXT, rule.TXTKeys, lims.MaxTXTBytes)
	if !ok {
		return model.ServiceRecord{}, false
	}
	id := model.ComputeID(site, nt, obs.Instance)
	rec := model.ServiceRecord{
		ID: id, Site: site, Type: nt, Instance: obs.Instance,
		Target:    fmt.Sprintf("%s-%s.local", site, id[:12]),
		Addresses: addrs, Port: obs.Port, TXT: txt,
	}
	if err := model.ValidateTarget(rec.Target); err != nil {
		return model.ServiceRecord{}, false
	}
	return rec, true
}

// EvaluateImport re-checks an exported record under an independent import
// policy. The record's site must match expectedSite and its ID must be
// derived from its own fields. TXT is stripped to the rule allowlist and
// the lease is clamped to lims.MaxLease. The input record is not modified.
func EvaluateImport(rec model.ServiceRecord, expectedSite string, p Policy, lims model.Limits) (model.ServiceRecord, bool) {
	if lims.MaxAddresses <= 0 || lims.MaxTXTBytes <= 0 || lims.MaxLease <= 0 {
		return model.ServiceRecord{}, false
	}
	if rec.Site != expectedSite {
		return model.ServiceRecord{}, false
	}
	if err := model.ValidateSite(rec.Site); err != nil {
		return model.ServiceRecord{}, false
	}
	nt, err := model.NormalizeServiceType(rec.Type)
	if err != nil || nt != rec.Type {
		return model.ServiceRecord{}, false
	}
	if err := model.ValidateInstance(rec.Instance); err != nil {
		return model.ServiceRecord{}, false
	}
	if err := model.ValidateTarget(rec.Target); err != nil {
		return model.ServiceRecord{}, false
	}
	if rec.Port < 1 || rec.Port > 65535 {
		return model.ServiceRecord{}, false
	}
	if rec.ID != model.ComputeID(rec.Site, rec.Type, rec.Instance) {
		return model.ServiceRecord{}, false
	}
	if rec.LeaseRemaining <= 0 {
		return model.ServiceRecord{}, false
	}
	rule := p.matchRule(rec.Type, rec.Port)
	if rule == nil {
		return model.ServiceRecord{}, false
	}
	addrs, ok := filterAddresses(rec.Addresses, rule.AddressCIDRs, lims.MaxAddresses)
	if !ok {
		return model.ServiceRecord{}, false
	}
	txt, ok := filterTXT(rec.TXT, rule.TXTKeys, lims.MaxTXTBytes)
	if !ok {
		return model.ServiceRecord{}, false
	}
	out := rec.Clone()
	out.Addresses = addrs
	out.TXT = txt
	if out.LeaseRemaining > lims.MaxLease {
		out.LeaseRemaining = lims.MaxLease
	}
	if err := out.Validate(rule.AddressCIDRs, lims); err != nil {
		return model.ServiceRecord{}, false
	}
	return out, true
}
