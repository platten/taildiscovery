.PHONY: fmt test test-race vet verify build build-arm64 tidy fuzz-smoke release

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

release: build-arm64
	cd dist && shasum -a 256 taildiscovery-linux-arm64 > taildiscovery-linux-arm64.sha256
