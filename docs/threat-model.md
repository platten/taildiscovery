# Threat model

Trust boundaries:

1. **LAN discovery** — untrusted. Any device on the LAN can announce
   anything; announcements never authorize export.
2. **Tailnet catalogue API** — authenticated, read-only, per-peer scoped.
   A public or unapproved peer gets nothing; an authorized importer only
   gets services permitted to that peer.
3. **Remote LAN publication** — only approved, independently re-checked
   records are published, on one explicitly configured interface.
4. **Application data plane** — separate. Discovery metadata alone must
   never grant connectivity; routes and service auth are configured
   independently.

Non-goals (v1): raw UDP tunnels, arbitrary DNS/multicast forwarding,
layer-2 bridging, automatic route/firewall changes, generic proxies,
SSDP/UPnP, web UI, dynamic remote configuration, macOS/Windows publishers,
IPv6.

Key invariants:

- Deny by default: empty policy allows nothing; absence of a rule match
  denies the service.
- All decoding, sizes, queues, caches, timeouts, retries, leases and rate
  limits are bounded.
- Authorization loss or explicit revocation withdraws records immediately;
  transient failures never extend a lease.
- No stale persistence across restarts; epoch changes on startup.
- No root, no capabilities, no secrets in config/logs/artifacts.
- No feature is complete without a positive test and an adjacent
  denial/failure test. Security tests are release-blocking.

Threat → test mapping is maintained in `docs/evidence.md`.
