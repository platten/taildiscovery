# TailDiscovery

A secure, small Go application that discovers explicitly allowed DNS-SD
services on a home LAN, exposes a filtered, authenticated catalogue over
Tailscale, and republishes approved services on an explicitly trusted remote
LAN. It does **not** tunnel raw multicast frames or forward application
traffic. The same executable supports exporter and importer roles.

Design, milestones and acceptance criteria: see the implementation plan
(`docs/evidence.md` tracks test IDs, results and known gaps).
Architecture decisions: `docs/architecture.md`. Threat model:
`docs/threat-model.md`. Runbook: `docs/runbook.md`.

## Status

Standard-library core is implemented and tested: strict JSON config, domain
validation, export/import policy, bounded clock-driven catalogue, versioned
snapshot protocol, authenticated HTTP handler, importer client,
reconciliation engine, and application composition. Real Avahi D-Bus
(`internal/avahi`) and tsnet (`internal/tailnet`) adapters are implemented
and unit-tested at their parsing/authorization boundaries; `run` is wired
to them.

**Not yet verified on real hardware:** live Avahi daemon behavior,
test-tailnet authorization/revocation, and Pi execution (milestones
3/4/6/8 gates). No real tailnet, Avahi daemon, or Pi acceptance has been
claimed — see `docs/evidence.md`.

## Build and test

```sh
make fmt          # gofmt
make test         # go test ./...
make test-race    # go test -race ./...
make vet          # go vet ./...
make build-arm64  # CGO_ENABLED=0 linux/arm64 cross-build
make fuzz-smoke   # 20s fuzz smoke for model and protocol decoders
```

## CLI

```sh
taildiscovery version
taildiscovery validate-config deploy/config/exporter.json
taildiscovery doctor --config deploy/config/exporter.json
taildiscovery run --config deploy/config/exporter.json
```

## Licensing

MIT. See `LICENSE`.
