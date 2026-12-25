#!/bin/sh
# Starts the container's own system D-Bus and Avahi daemon, then execs
# taildiscovery. With command-line arguments, execs taildiscovery
# directly (version / validate-config / doctor, no daemons).
set -eu

if [ "$#" -gt 0 ]; then
    exec taildiscovery "$@"
fi

mkdir -p /run/dbus /var/lib/avahi
dbus-daemon --system --fork
# Wait for the system bus socket (bounded).
i=0
while [ ! -S /run/dbus/system_bus_socket ] && [ "$i" -lt 50 ]; do
    i=$((i + 1)); sleep 0.1
done
if [ ! -S /run/dbus/system_bus_socket ]; then
    echo "entrypoint: system D-Bus socket did not appear" >&2
    exit 1
fi

avahi-daemon -D &
echo "entrypoint: dbus + avahi-daemon started; running taildiscovery with ${TAILDISCOVERY_CONFIG:-/config/exporter.json}"
exec taildiscovery run --config "${TAILDISCOVERY_CONFIG:-/config/exporter.json}"
