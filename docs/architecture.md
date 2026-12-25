# Architecture decisions

## ADR-001 Semantic relay, not multicast forwarding

DNS-SD announcements are decoded, validated, policy-filtered and
republished as new records at the receiving site. Raw mDNS/UDP frames are
never tunneled, bridged, or reflected. This keeps the data plane independent:
actual service traffic uses independently configured Tailscale routes and
service authentication, and a discovery failure cannot leak packets.

## ADR-002 One-way source → receiver

The exporter only collects and serves a catalogue. The importer only
consumes it and publishes locally. Imported records are never re-exported.
There is no transitive federation in v1.

## ADR-003 Two independent trust boundaries

Exporter policy decides what may leave the home LAN. Importer policy is
evaluated independently and can deny what the exporter allowed. Authorization
is applied at both boundaries; neither trusts the other.

## ADR-004 Stable node identity authorization

Peer authorization uses a stable Tailscale node identity (via `WhoIs` on the
accepted remote address), never HTTP headers. Network grants and application
authorization are separate checks; both must pass.

## ADR-005 JSON snapshots

Catalogue exchange is versioned JSON over authenticated HTTPS, bounded in
size, count, and lease. No persistent catalogue: on restart the epoch
changes and the registry starts empty. No live advertisement is rebuilt from
disk state.

## ADR-006 No YAML dependency

Configuration is strict JSON decoded with `DisallowUnknownFields`. Unknown,
trailing, or mistyped fields are rejected.

## ADR-007 Non-overlapping routed addresses required

Publication advertises the original, approved IP. This only works if the
remote client can route to that address independently of discovery. Subnet
overlap must be resolved by configuration before live publication; the
application never changes routes or firewalls.

## ADR-008 No root, no capabilities

The application runs unprivileged with read-only config and protected
identity state. Avahi access is via D-Bus only. Systemd hardening is in
`deploy/systemd/taildiscovery.service`.

## ADR-009 Freshness is conservative

Avahi's D-Bus resolution does not expose remaining DNS TTL. Therefore
observations without freshness evidence never extend an existing lease, and
removal/daemon loss withdraws records. No periodic renewal treats cached
resolver results as fresh.
