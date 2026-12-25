# Runbook (draft — hardware steps pending M8)

## Build

```sh
make build-arm64        # linux/arm64, CGO_ENABLED=0
cd dist && shasum -a 256 -c taildiscovery-linux-arm64.sha256
```

## Configure

Start from `deploy/config/exporter.json` / `deploy/config/importer.json`.
Replace every example address, interface and peer identity with real,
site-specific values. Never put secrets in config. Then:

```sh
taildiscovery validate-config deploy/config/exporter.json
taildiscovery doctor --config deploy/config/exporter.json   # read-only
```

## Operate

```sh
systemctl start taildiscovery
systemctl status taildiscovery
journalctl -u taildiscovery -f
systemctl stop taildiscovery    # withdraws owned publications best-effort
```

## Emergency

Disable: stop the service and remove the systemd symlink, or revoke the
tailnet node. Withdrawal after stop is best-effort; leases expire within
the configured maximum regardless.

## Rollback

Stop the service, replace the binary with the previous signed artifact,
validate config, restart. State is not migrated: the epoch changes and the
catalogue rebuilds from live discovery.
