#!/bin/sh
# Exercise the shipped image without joining a tailnet or using host networking.
set -eu
cd "$(dirname "$0")/.."
image=${1:-taildiscovery:dev-amd64}
platform=${PLATFORM:-linux/amd64}
run() {
    docker run --rm --platform "$platform" --cap-drop NET_ADMIN --cap-drop NET_RAW \
        --security-opt=no-new-privileges:true "$@"
}
run --network none "$image" version
run --network none -v "$PWD/docker/config:/config:ro" "$image" validate-config /config/exporter.json
run --network none -v "$PWD/docker/config:/config:ro" "$image" validate-config /config/importer.json
if output=$(run --network none "$image" 2>&1); then
    echo 'expected rejection without a trusted LAN interface' >&2; exit 1
fi
case "$output" in *'set TAILDISCOVERY_AVAHI_IFACE'*) ;; *) printf '%s\n' "$output" >&2; exit 1;; esac
# Console preview: loopback-only, Basic-auth gated, synthetic fixtures.
# The password is generated per launch and printed to the container log.
cid=$(docker run -d --platform "$platform" --network host \
    --cap-drop NET_ADMIN --cap-drop NET_RAW \
    --security-opt=no-new-privileges:true \
    "$image" console-preview -addr 127.0.0.1:18080)
trap 'docker rm -f "$cid" >/dev/null 2>&1 || true' EXIT
code=000
# Probe from inside the host network namespace (on Docker Desktop for Mac
# this is the VM's namespace, not macOS loopback, so host curl cannot see it).
probe() {
    docker run --rm --platform "$platform" --network host \
        curlimages/curl:8.12.1 -s -o /dev/null -w '%{http_code}' "$@"
}
for _ in 1 2 3 4 5 6 7 8 9 10; do
    code=$(probe http://127.0.0.1:18080/ || echo 000)
    [ "$code" != 000 ] && break
    sleep 1
done
[ "$code" = 401 ] || { echo "console preview without credentials: HTTP $code, want 401" >&2; exit 1; }
pw=$(docker logs "$cid" 2>&1 | sed -n 's/^Password: //p' | head -1)
[ -n "$pw" ] || { echo 'console preview: no password in container log' >&2; exit 1; }
code=$(probe -u "console-preview:$pw" http://127.0.0.1:18080/)
[ "$code" = 200 ] || { echo "console preview with credentials: HTTP $code, want 200" >&2; exit 1; }
printf '%s\n' 'Console preview smoke passed: 401 unauthenticated, 200 authenticated'
trap - EXIT
docker rm -f "$cid" >/dev/null

# Substitute only the application so entrypoint startup is exercised without
# auth credentials or control-plane traffic. Keep the real D-Bus and Avahi.
run -e TAILDISCOVERY_AVAHI_IFACE=eth0 \
    -v "$PWD/integration/container-smoke-app.sh:/usr/local/bin/taildiscovery:ro" "$image"
