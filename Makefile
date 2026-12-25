.PHONY: fmt test test-race vet verify build build-arm64 build-amd64 tidy fuzz-smoke release docker docker-amd64 docker-smoke

VERSION ?= dev
LDFLAGS := -trimpath -ldflags "-X main.version=$(VERSION)"

fmt:
	gofmt -l -w .

test:
	go test ./...

test-race:
	go test -race ./...

vet:
	go vet ./...

verify:
	go mod verify

tidy:
	go mod tidy

# Fuzz smoke tests (plan §2). Fuzzer names are real once their packages land.
fuzz-smoke:
	go test ./internal/model -run '^$' -fuzz=FuzzDecodeService -fuzztime=20s
	go test ./internal/protocol -run '^$' -fuzz=FuzzDecodeSnapshot -fuzztime=20s

build:
	CGO_ENABLED=0 go build $(LDFLAGS) -o dist/taildiscovery ./cmd/taildiscovery

build-arm64:
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build $(LDFLAGS) -o dist/taildiscovery-linux-arm64 ./cmd/taildiscovery

build-amd64:
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build $(LDFLAGS) -o dist/taildiscovery-linux-amd64 ./cmd/taildiscovery

# Docker image (native arch). For Unraid AMD64: make docker-amd64.
docker:
	docker build --build-arg VERSION=$(VERSION) -t taildiscovery:$(VERSION) .

docker-amd64:
	docker buildx build --platform linux/amd64 --build-arg VERSION=$(VERSION) -t taildiscovery:$(VERSION)-amd64 .

# Smoke: entrypoint starts dbus+avahi, then taildiscovery fails fast on
# a missing config — proving the daemon layer came up.
docker-smoke:
	docker run --rm --network host --cap-add NET_ADMIN --cap-add NET_RAW -e TAILDISCOVERY_CONFIG=/config/missing.json taildiscovery:$(VERSION) > /tmp/td-smoke.log 2>&1; test $$? -ne 0 && tail -3 /tmp/td-smoke.log

release: build-arm64
	cd dist && shasum -a 256 taildiscovery-linux-arm64 > taildiscovery-linux-arm64.sha256
