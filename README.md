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
snapshot protocol, authenticated HTTP handler (authorizer interface),
importer client, reconciliation engine, and Avahi adapters behind transport
interfaces (contract-tested with fakes).

**Not yet verified on real hardware:** the Avahi D-Bus transport and the
`tsnet` transport. `run` therefore fails closed until those integration
adapters land (milestones 3/4 gates). No real tailnet, Avahi daemon, or Pi
acceptance has been claimed — see `docs/evidence.md`.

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
