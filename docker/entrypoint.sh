#!/bin/sh
# Bootstrap the private discovery daemons; never run TailDiscovery as root.
set -eu
umask 077

as_app() {
    exec setpriv --reuid=65532 --regid=65532 --clear-groups \
        --bounding-set=-all --no-new-privs taildiscovery "$@"
}

if [ "$#" -gt 0 ] && [ "$1" = console-preview ]; then
    # Loopback-only synthetic preview: no Avahi, D-Bus, or tailnet needed.
    shift
    exec setpriv --reuid=65532 --regid=65532 --clear-groups \
        --bounding-set=-all --no-new-privs console-preview "$@"
fi

if [ "$#" -gt 0 ]; then
    as_app "$@"
fi

iface=${TAILDISCOVERY_AVAHI_IFACE:-}
case "$iface" in
    ''|lo|tailscale0|*[!a-zA-Z0-9_.-]*)
        echo 'entrypoint: set TAILDISCOVERY_AVAHI_IFACE to the trusted LAN interface' >&2
        exit 1 ;;
esac
if [ ! -d "/sys/class/net/$iface" ]; then
    echo "entrypoint: interface $iface is absent" >&2
    exit 1
fi
config=${TAILDISCOVERY_CONFIG:-/config/exporter.json}
setpriv --reuid=65532 --regid=65532 --clear-groups --bounding-set=-all --no-new-privs \
    taildiscovery validate-config "$config"
printf '[server]\nallow-interfaces=%s\nuse-ipv6=no\n[wide-area]\nenable-wide-area=no\n[publish]\npublish-addresses=no\npublish-hinfo=no\npublish-workstation=no\n[reflector]\nenable-reflector=no\n' "$iface" > /run/taildiscovery-avahi.conf
# Avahi chroots after reading this config; its reload is not supported here.
# Clear stale runtime files from any previous run in this writable layer;
# dbus-daemon refuses to start while a pid file exists.
rm -f /run/dbus/pid /run/dbus/system_bus_socket /run/avahi-daemon/pid
dbus-daemon --system --fork
avahi-daemon --no-chroot -f /run/taildiscovery-avahi.conf -D
# Verify the private bus actually serves Avahi before starting tsnet.
dbus-send --system --print-reply --reply-timeout=3000 --dest=org.freedesktop.Avahi \
    / org.freedesktop.Avahi.Server.GetVersionString >/dev/null
as_app run --config "$config"
