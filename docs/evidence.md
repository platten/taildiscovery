# Evidence log

Test IDs, invariant mapping, commands and results. A milestone is PASS only
when every listed test passes and the gate conditions in the plan are met.
Rows marked **UNVERIFIED** require hardware/integration evidence that has
not been collected in this environment.

## Milestone 0 — baseline

| ID | Result | Evidence |
|---|---|---|
| BASE-01 | PASS | `go test ./cmd/...` — version prints explicit build version |
| BASE-02 | PASS | unknown command exits nonzero, no server started |
| BASE-03 | PASS | missing/empty config path fails without panic or side effects |
| BASE-04 | PASS (build) | `make build-arm64` cross-builds; CI runs race on linux/amd64 (not executed here — macOS host) |

## Milestone 1 — config, domain, policy

| ID | Result | Evidence |
|---|---|---|
| CFG-01..04 | PASS | `go test ./internal/config/` — strict decode, defaults only for limits, role/interface checks |
| DOM-01..04 | PASS | `go test ./internal/model/` + `FuzzDecodeService` 10s smoke |
| POL-01..05 | PASS | `go test ./internal/policy/` — first-rule-wins, TXT stripping, empty policy denies |

## Milestone 2 — catalogue

CAT-01..08 PASS — `go test -race ./internal/catalog/` (fake clock, caps,
tombstones, per-scope revisions).

## Milestone 3 — Avahi collector

Contract tests with fake transports PASS (`go test -race ./internal/discovery/`).
Real D-Bus adapter implemented in `internal/avahi` (ResolveService parsing,
browser signal mapping unit-tested). Real-daemon acceptance (AV-07/AV-08)
is **UNVERIFIED** — requires Linux + Avahi. Freshness semantics: Avahi
D-Bus exposes no remaining TTL, so collectors claim Freshness=0 and rely
on remove/failure signals; withdrawal on abrupt device failure is
unverified against a real daemon.

## Milestone 4 — authenticated API

Handler tests with fake authorizer PASS (`go test ./internal/tailnet/`);
`PeerAuthorizer` (WhoIs → stable ID + tag + site, fail-closed) and
`ListenTLS`/`DialClient` adapters implemented. Real `tsnet`/`WhoIs`
acceptance (API-08, revocation, TLS hostname) is **UNVERIFIED** — requires
a test tailnet with MagicDNS + HTTPS certificates enabled. `ListenTLS`
fails rather than falling back to plain HTTP.

## Milestone 5 — importer / reconciliation

IMP-01..10 PASS — `go test -race ./internal/importer/ ./internal/reconcile/`
(HTTPS client classification, idempotent reconcile, lease/sync-loss
withdrawal, publisher failure not marked applied).

## Milestone 6 — Avahi publication

Contract tests with fake D-Bus transport PASS (`go test ./internal/publish/`).
Real entry-group adapter implemented in `internal/avahi` (parsers and
signal mapping unit-tested). Feasibility gate PUB-01/PUB-07 (real Avahi
publishing a non-local routed endpoint, real clients) is **UNVERIFIED**.

## Milestone 7 — application integration

APP-01..06 PASS — `go test -race ./internal/app/ ./cmd/...` (role wiring,
collector failure shuts server down, shutdown withdraws, logs contain no
TXT). `run` is wired to real tsnet + Avahi adapters; without a control
server / D-Bus daemon it fails at startup. Live two-LAN E2E is
**UNVERIFIED**.

## Milestone 8 — AMD64 Unraid container

Local `make docker-amd64` and `make docker-smoke` passed. The smoke runs the
AMD64 image under emulation, validates both mounted role configs, checks
rejection without a trusted interface, and exercises real Avahi/D-Bus
startup and the app's UID, capability and state-access boundaries with a
probe in place of tsnet startup. It does not exercise Unraid host networking.
Physical Unraid startup, LAN multicast coexistence and live tailnet
acceptance are **UNVERIFIED**. The previous Pi path is optional.

## Milestone 9 — security acceptance / release

**UNVERIFIED** — fuzz soak, 24h Unraid soak, signing and SBOM pending.
