# Docker deployment (Unraid / AMD64)

One image runs both roles. It bundles `avahi-daemon` and a system
D-Bus, so the container owns all discovery — **do not run
`avahi-daemon` on the host** or services will be published twice.

## Requirements

- **Host networking** (`network_mode: host`). mDNS multicast and Avahi's
  raw sockets need the host's LAN interface; a bridge or macvlan
  container cannot hear the LAN's DNS-SD traffic reliably. This means
  the container shares the host's IP — there is no published port, and
  the catalogue API is only ever reachable over the tailnet.
- Capabilities `NET_ADMIN` and `NET_RAW` (not `--privileged`).
- Config directory mounted read-only at `/config`; state (tsnet node
  identity) at `/state`, persistent and never shared between nodes.

The config's `lan_interface` / `publish_interface` must be the **host's**
interface name (usually `eth0` on Unraid). The Docker-tuned examples in
`docker/config/` already use `state_dir: /state` and `eth0`. Validate
with
`docker run --rm taildiscovery:dev validate-config /config/exporter.json`
before starting the service.

## Build

```sh
make docker-amd64          # linux/amd64 image: taildiscovery:dev-amd64
# or, on an amd64 host:
make docker
```

## Unraid

1. Build the amd64 image (or push it to a registry your Unraid can pull).
2. Add the container manually (or install `deploy/unraid/taildiscovery.xml`
   as a custom template) with:
   - Network: **Host**
   - Capabilities: add `NET_ADMIN` and `NET_RAW` (Edit → Advanced).
   - Config Path (read-only): directory containing `exporter.json`
   - State Path: persistent appdata directory.
   - `TAILDISCOVERY_CONFIG`: `/config/exporter.json` (or `importer.json`).
3. First run: either set `TS_AUTHKEY` (one-time, scoped, short-lived)
   or leave it blank and approve the enrollment URL printed in the
   container log. The state volume then holds the node identity.

## Docker Compose

`docker-compose.yml` defines the exporter; uncomment the importer
block for the remote site. Each site runs its own container with its
own state volume and config file.

## Status

- Live Avahi publish → resolve → withdraw and browser Added/Removed
  pass against a real `avahi-daemon` 0.8 in a container
  (`integration/avahi-docker.sh`).
- The image builds for `linux/amd64` and `linux/arm64`; the native
  (arm64, on this dev Mac) image is smoke-tested. **Unraid host
  deployment and tailnet enrollment are still UNVERIFIED** — no
  tailnet or Unraid server has been touched.
