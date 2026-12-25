#!/bin/sh
set -eu
[ "$(id -u)" = 65532 ]
[ "$(id -g)" = 65532 ]
awk '/^CapEff:/ { eff=($2 ~ /^0+$/) } /^CapBnd:/ { bnd=($2 ~ /^0+$/) } /^NoNewPrivs:/ { nnp=($2 == 1) } END { exit !(eff && bnd && nnp) }' /proc/self/status
case "$1" in
    validate-config) exit 0 ;;
    run) ;;
    *) exit 1 ;;
esac
test -w /state
dbus-send --system --print-reply --reply-timeout=3000 --dest=org.freedesktop.Avahi / org.freedesktop.Avahi.Server.GetVersionString
printf '%s\n' 'Runtime smoke passed: private Avahi, writable state, unprivileged application'
