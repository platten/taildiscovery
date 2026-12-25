# syntax=docker/dockerfile:1

# TailDiscovery — single binary, both roles. The runtime image bundles
# Avahi and a private system D-Bus. Host networking gives Avahi access
# to the selected LAN interface. Verify coexistence with any host mDNS
# responder before deployment. See deploy/DOCKER.md.

FROM golang:1.27.4-bookworm AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ARG VERSION=dev
RUN CGO_ENABLED=0 go build -trimpath -ldflags "-X main.version=${VERSION}" \
    -o /out/taildiscovery ./cmd/taildiscovery
RUN CGO_ENABLED=0 go build -trimpath -ldflags "-X main.version=${VERSION}" \
    -o /out/console-preview ./cmd/console-preview

FROM debian:bookworm-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends avahi-daemon dbus ca-certificates \
 && rm -rf /var/lib/apt/lists/* \
 && groupadd -g 65532 taildiscovery \
 && useradd -M -u 65532 -g 65532 -s /usr/sbin/nologin taildiscovery \
 && install -d -m 0755 -o avahi -g avahi /run/avahi-daemon \
 && mkdir -p /run/dbus /var/lib/avahi /config \
 && install -d -m 0700 -o 65532 -g 65532 /state
COPY --from=build /out/taildiscovery /usr/local/bin/taildiscovery
COPY --from=build /out/console-preview /usr/local/bin/console-preview
COPY docker/entrypoint.sh /usr/local/bin/entrypoint.sh
RUN chmod +x /usr/local/bin/entrypoint.sh
ENV TAILDISCOVERY_CONFIG=/config/exporter.json
VOLUME ["/config", "/state"]
ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]