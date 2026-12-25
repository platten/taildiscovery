// Package policy defines export and import rules and evaluates them.
//
// Export and import policy are independently evaluated: a record the
// exporter allows may still be denied by the importer's own policy.
// Rules are matched in configuration order; the first matching rule wins.
// An empty policy allows nothing. No wildcard service types or address
// lists exist in this package.
package policy

import "net/netip"

// Rule allows one service type, a set of ports, and addresses inside any
// of AddressCIDRs. Only TXTKeys may be retained from an observation.
type Rule struct {
	ServiceType  string
	Ports        []int
	AddressCIDRs []netip.Prefix
	TXTKeys      []string
}

// Policy is an ordered list of rules. First match wins.
type Policy struct {
	Rules []Rule
}

// IsEmpty reports whether the policy has no rules (deny-all).
func (p Policy) IsEmpty() bool { return len(p.Rules) == 0 }

// CIDRs returns the union of all rule CIDRs, deduplicated, in rule order.
func (p Policy) CIDRs() []netip.Prefix {
	seen := map[netip.Prefix]bool{}
	var out []netip.Prefix
	for _, r := range p.Rules {
		for _, c := range r.AddressCIDRs {
			if !seen[c] {
				seen[c] = true
				out = append(out, c)
			}
		}
	}
	return out
}
