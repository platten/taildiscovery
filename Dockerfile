# syntax=docker/dockerfile:1

# TailDiscovery — single binary, both roles. The runtime image bundles
# avahi-daemon + a system D-Bus so the container owns discovery entirely;
# the host must NOT also run avahi-daemon (double publication).
# Requires host networking: mDNS multicast and raw sockets need the
# host's LAN interface. See deploy/DOCKER.md.

FROM golang:1.27-bookworm AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ARG VERSION=dev
RUN CGO_ENABLED=0 go build -trimpath -ldflags "-X main.version=${VERSION}" \
    -o /out/taildiscovery ./cmd/taildiscovery

FROM debian:bookworm-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends avahi-daemon dbus ca-certificates \
 && rm -rf /var/lib/apt/lists/* \
 && mkdir -p /run/dbus /var/lib/avahi /config /state
COPY --from=build /out/taildiscovery /usr/local/bin/taildiscovery
COPY docker/entrypoint.sh /usr/local/bin/entrypoint.sh
RUN chmod +x /usr/local/bin/entrypoint.sh
ENV TAILDISCOVERY_CONFIG=/config/exporter.json
VOLUME ["/config", "/state"]
ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
