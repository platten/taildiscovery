# TailDiscovery Console preview

The console milestone is a local, read-only preview. It uses synthetic records, does not join a tailnet, and does not read TailDiscovery configuration, approval state, or live LAN observations. It does not change the exporter or importer.

## Open locally

From the repository root:

```sh
go run ./cmd/console-preview
```

Open the loopback URL printed in the terminal on the same machine. Use the per-launch preview credentials shown there when the browser prompts. Do not share the terminal output or forward the port. Stop with Ctrl+C; the next launch uses a new credential. The preview is not a reverse-proxy backend or a production image.

## Before enabling a real console

Validate an isolated loopback-only backend on a dedicated non-production Unraid install and tailnet before exposing real records. Verify the canonical HTTPS certificate, correct human identity forwarding, denied unknown users and automation devices, inaccessible LAN port, and Funnel disabled. Use a separate console node and state directory from the embedded exporter. Verify IPvlan multicast and startup privileges on the intended Unraid version without publishing port 8080 or mounting host sockets. Neither a successful local preview nor a synthetic proxy identity test proves these properties.

Approval writes, scoped peer management, and the persistent approval store are subsequent milestones. Do not use this preview to infer anything about real approvals, peer health, or remote publications.
