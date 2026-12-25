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

Filled in after M1 test run.

## Milestone 2 — catalogue

Filled in after M2 test run.

## Milestone 3 — Avahi collector

Contract tests with fake D-Bus transport. Real-daemon acceptance
(AV-07/AV-08) is **UNVERIFIED** — requires Linux + Avahi.

## Milestone 4 — authenticated API

Handler tests with fake authorizer. Real `tsnet`/`WhoIs` acceptance
(API-08) is **UNVERIFIED** — requires a test tailnet.

## Milestone 5 — importer / reconciliation

Filled in after M5 test run.

## Milestone 6 — Avahi publication

Contract tests with fake D-Bus transport. Feasibility gate PUB-01/PUB-07
(real Avahi publishing a non-local routed endpoint, real clients) is
**UNVERIFIED**.

## Milestone 7 — application integration

Filled in after M7 test run.

## Milestone 8 — Pi hardening

**UNVERIFIED** — requires physical Raspberry Pi 4.

## Milestone 9 — security acceptance / release

**UNVERIFIED** — fuzz soak, 24h Pi soak, signing and SBOM pending.
