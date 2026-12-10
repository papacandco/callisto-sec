VERSION ?= dev
GO      ?= go
export GOTOOLCHAIN := local
export CGO_ENABLED := 0

LDFLAGS := -s -w -X main.version=$(VERSION)

.PHONY: help build test lint vuln integration snapshot

help:
	@echo "build        static linux binaries in dist/ (amd64, arm64)"
	@echo "test         unit tests, no privilege needed (with and without -tags devkeys)"
	@echo "lint         gofmt, go vet, staticcheck, shellcheck"
	@echo "vuln         govulncheck"
	@echo "integration  nftables integration tests: ONLY in CI or in a throwaway network namespace"
	@echo "snapshot     goreleaser snapshot build (never publishes)"

build:
	GOOS=linux GOARCH=amd64 $(GO) build -trimpath -ldflags="$(LDFLAGS)" -o dist/callisto-sec_linux_amd64 ./cmd/callisto-sec
	GOOS=linux GOARCH=arm64 $(GO) build -trimpath -ldflags="$(LDFLAGS)" -o dist/callisto-sec_linux_arm64 ./cmd/callisto-sec

test:
	$(GO) test ./...
	$(GO) test -tags devkeys ./...

lint:
	@test -z "$$(gofmt -l .)" || (gofmt -l . && exit 1)
	GOOS=linux $(GO) vet ./...
	GOOS=linux $(GO) vet -tags devkeys ./...
	staticcheck ./...
	@if [ -f install.sh ]; then shellcheck install.sh; fi

vuln:
	govulncheck ./...

# Creates and deletes nftables tables: run it only in CI or under
# `sudo unshare -n` on a disposable machine.
integration:
	sudo unshare -n env "PATH=$$PATH" GOTOOLCHAIN=local $(GO) test -tags nftint ./internal/nft/

snapshot:
	goreleaser release --snapshot --clean
