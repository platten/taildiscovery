# Docker deployment on AMD64 Unraid

TailDiscovery builds a `linux/amd64` image for Unraid. The same image runs
both roles; use a separate config and private state directory for each node.
No Raspberry Pi, TUN device, host D-Bus mount, or Docker socket is required.

## Build and transfer

On the development machine:

```sh
make docker-amd64
make docker-smoke
docker save -o taildiscovery-amd64.tar taildiscovery:dev-amd64
```

Transfer the archive to Unraid over a trusted share and run
`docker load -i /path/to/taildiscovery-amd64.tar` in the Unraid terminal.
No registry is required. If using a registry instead, set Repository to the
actual image reference rather than the local `taildiscovery:dev-amd64` tag.

## Prepare and validate

1. Copy the appropriate example from `docker/config/` to your appdata
   config directory. Replace the sample LAN interface, service/IP/port
   allowlists and peer identity with your actual values. Keep `state_dir`
   set to `/state`. The importer needs the exporter’s full MagicDNS HTTPS
   certificate hostname, not the example short hostname. The exporter needs
   MagicDNS and HTTPS certificates enabled in the tailnet.
2. On the NAS, identify the intended trusted IPv4 LAN interface (`ip -br addr`).
   Do not assume it is `eth0`; it may be a bridge, bond or VLAN interface.
   Set `TAILDISCOVERY_AVAHI_IFACE` to that exact name, matching the config’s
   `lan_interface` (and `publish_interface` on the importer). Do not use a
   guest/public interface or enable an mDNS reflector.
3. Create a dedicated state directory on the NAS, owned by UID/GID `65532:65532`,
   mode `0700`. For example, for a **new** exporter installation:

   ```sh
   install -d -m 0700 -o 65532 -g 65532 /mnt/fast/appdata/TailDiscovery/state
   docker run --rm --network none \
     -v /mnt/fast/appdata/TailDiscovery/config:/config:ro \
     taildiscovery:dev-amd64 validate-config /config/exporter.json
   ```

   Ensure the config is readable by UID 65532. Never copy the same state
   directory to another node or store enrollment keys in config.

The multi-arch image is published by CI to
`ghcr.io/platten/taildiscovery:main` (and `:sha-<commit>`) on every push
to `main`, after each architecture passes its smoke test. To deploy
without building, `docker pull ghcr.io/platten/taildiscovery:main` and
use that reference instead of `taildiscovery:dev-amd64`.

## Unraid container settings

Use [`unraid/taildiscovery.xml`](unraid/taildiscovery.xml) as a starter
or enter these settings manually:

- Repository: `taildiscovery:dev-amd64` after loading the image.
- Network: **Host** (needed for this packaging to use the selected LAN NIC).
  No Docker port mappings. The API listens inside embedded Tailscale only.
- Privileged: **Off**. Extra Parameters:
  `--cap-drop ALL --cap-add SETUID --cap-add SETGID --cap-add SETPCAP --security-opt=no-new-privileges:true --stop-timeout=15`.
- Volume mappings: appdata config → `/config` (read-only); private state →
  `/state` (read/write). The bootstrap starts its own D-Bus and Avahi;
  TailDiscovery then runs as UID 65532 with no capabilities.
- Variables: `TAILDISCOVERY_CONFIG=/config/exporter.json` (or `importer.json`),
  plus `TAILDISCOVERY_AVAHI_IFACE` from the preparation step.

Check for an existing mDNS responder before starting. Do not disable or
reconfigure an existing NAS service just to make this image run; verify
coexistence on the target first. The bundled Avahi is scoped to the chosen
interface, with reflection, wide-area DNS-SD and automatic host publication off.

When you are ready to enroll, approve the login URL from the container log,
or use a short-lived, scoped, one-time `TS_AUTHKEY` and remove it from the
container settings after enrollment. Preserve `/state` across recreation.
An importer still needs independent routing to the advertised services;
TailDiscovery does not forward application traffic or change tailnet routes.

Compose uses the same layout. Set `TAILDISCOVERY_AVAHI_IFACE` before
running `docker compose config` or starting the exporter.

**Verification boundary:** This host-network setup is for the alpha relay,
not the isolated production Console. Confirm Avahi responds on its private
bus, then verify enrollment, LAN browse and resolution, peer authorization,
and two-LAN client connectivity on the target. Docker reporting `Up` is
not a readiness check: the relay waits up to 60 seconds for Tailscale at
startup, and a restart policy can retry while enrollment is pending. Use
the latest login URL shown in the container logs.

## Console preview (synthetic only)

The same image carries the loopback-only, read-only console preview
(`cmd/console-preview`): synthetic fixtures, per-launch HTTP Basic
credentials, no tailnet, no live data. It is not the production console.

```sh
docker run -d --name taildiscovery-console --network host \
  --restart unless-stopped \
  --cap-drop=NET_ADMIN --cap-drop=NET_RAW \
  --security-opt=no-new-privileges:true \
  taildiscovery:console-amd64 console-preview -addr 127.0.0.1:8080
```

Read the URL, username, and password from `docker logs taildiscovery-console`
(a new password is generated on every start). Reach it only through an SSH
tunnel, e.g. `ssh -L 8080:127.0.0.1:8080 root@<nas>` then open
`http://127.0.0.1:8080/`. The listener binds host loopback only; direct
LAN access to port 8080 must fail. The production console (separate node,
Tailscale Serve, live data) is not yet built.
