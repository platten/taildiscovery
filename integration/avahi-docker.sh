#!/bin/sh
# Live Avahi acceptance (AV-07/PUB-07) in a privileged Debian container
# with a real avahi-daemon on the system D-Bus. Requires Docker.
# Usage: integration/avahi-docker.sh
set -eu
cd "$(dirname "$0")/.."
docker run --rm --privileged \
  -v "$PWD:/src" -w /src \
  -e GOTOOLCHAIN=auto \
  debian:stable-slim sh -eu -c '
    apt-get update -qq
    apt-get install -y -qq --no-install-recommends avahi-daemon dbus iproute2 ca-certificates git golang >/dev/null
    mkdir -p /run/dbus
    dbus-daemon --system --fork
    avahi-daemon -D
    sleep 2
    TAILDISCOVERY_AVAHI_IFACE=eth0 go test -tags integration ./internal/avahi/ -run "TestLive(PublishResolveWithdraw|BrowserAddedAndRemoved)" -v -count=1
  '
