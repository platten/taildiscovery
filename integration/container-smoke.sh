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
# Substitute only the application so entrypoint startup is exercised without
# auth credentials or control-plane traffic. Keep the real D-Bus and Avahi.
run -e TAILDISCOVERY_AVAHI_IFACE=eth0 \
    -v "$PWD/integration/container-smoke-app.sh:/usr/local/bin/taildiscovery:ro" "$image"
