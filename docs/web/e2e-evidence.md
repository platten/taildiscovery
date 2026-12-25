# TailDiscovery Console — local preview evidence

Date: 24 December 2026. Scope: local development only, synthetic fixtures,
unwired from the exporter/importer. Nothing was committed, pushed, deployed,
or connected to a live tailnet, real configuration, or approval state.

## Code and test evidence

- Baseline before implementation: `go test ./...` passed.
- Final verification (run after the last UI edits):
  - `go test ./...` — all packages pass.
  - `go test -race ./...` — all packages pass.
  - `go vet ./...` — clean.
  - `go mod verify` — all modules verified.
  - `CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build ./cmd/taildiscovery ./cmd/console-preview` — builds.
  - Focused: `go test ./internal/web -run 'TestServiceSearchInterface|TestServicesPaginationAndSearch'` — pass
    (regression test written first, failed, then passed after the fix).
- Dependency scan: initial `govulncheck` found GO-2026-7051 in
  `golang.org/x/net@v0.62.0` (reachable from the tailnet HTTP transport).
  Upgraded to `golang.org/x/net@v0.64.0` (with `golang.org/x/crypto@v0.60.0`);
  re-run after `go mod tidy` reported **No vulnerabilities found**.

## Browser evidence (local preview binary)

Headless Chrome (playwright-core) against freshly built `cmd/console-preview`,
per-launch HTTP Basic credentials, JavaScript enabled, axe-core 4.14.1:

- 1440px, 1024px, 390px × dark and light — all 7 pages return 200.
- No horizontal overflow at any viewport; skip link is the first focus target;
  zero external (non-loopback) requests in every run; **zero axe violations**
  in all six combinations.
- With JavaScript disabled, navigation to Services, keyboard search, service detail,
  empty search results, and clearing the filter passed at all three widths in both
  themes, with no external requests. An initial run reused one preview across
  cases and hit its HTTP 429 throttle; independent preview instances per case
  passed without changing the application limits.
- Screenshots (Overview and Services, 12 files) in the local scratch directory
  `~/.hermes/profiles/coder/cache/scratch/td-browser/*.png`; not committed.
- The final build includes an explicitly stale synthetic service and a long,
  unbroken fixture name. Go tests verify both detail responses; no-JavaScript
  Chrome runs checked both detail views for horizontal viewport overflow at all
  three widths in both themes. The last build also passed fresh, uncached Go
  unit and race tests, vet, module verification, AMD64 builds, and govulncheck.
- These headless Chrome checks are not a full WCAG conformance review or a
  cross-browser test.

## Defensive cloud review and local remediation

An independent cloud reviewer inspected copies of the console and preview Go
source, synthetic tests, and template, and scanned the CSS for external
references. It did not inspect `internal/web/config.go`, run tests, or access
live configuration, credentials, or deployed systems.

- Pagination now checks page bounds before calculating the offset.
- Read-only routes reject request bodies without reading them and enforce
  route-specific query parameters, including on embedded assets.
- The preview validates a supplied browser origin against its actual loopback
  address, removes Basic credentials before forwarding, and sends browser
  security headers on denial responses without dropping the Basic challenge.
- Tests separately verify search-value escaping and pagination URL round trips.
  The handler snapshots its configuration, and the unused CSRF helper checks
  the expected nonce and bounds token size. No write route was added.

After remediation, uncached Go and race tests, vet, module verification, the
Linux/AMD64 build, both local Chrome matrices, and `govulncheck` all passed.
The cloud review was source-only and preceded the fixes; it does not establish
production readiness.

## Not verified (blocked, not claimed)

- Real Tailscale Serve identity forwarding, HTTPS certificate behavior, and
  direct-LAN/Funnel denial on an actual Unraid install.
- Live discovery data, approvals, revocation, peer scoping, approval
  persistence, and two-LAN relay behavior.

These require a dedicated non-production Unraid host and test tailnet.
