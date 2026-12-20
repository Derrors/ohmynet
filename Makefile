SHELL := /bin/bash

VERSION ?= $(shell git describe --tags --match 'v*' --always --dirty 2>/dev/null || echo "dev")
COMMIT ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo "unknown")
BUILD_TIME ?= $(shell date -u +"%Y-%m-%dT%H:%M:%SZ")

LDFLAGS := -s -w \
	-X github.com/Derrors/ohmynet/internal/core/version.Version=$(VERSION) \
	-X github.com/Derrors/ohmynet/internal/core/version.Commit=$(COMMIT) \
	-X github.com/Derrors/ohmynet/internal/core/version.BuildTime=$(BUILD_TIME)

.PHONY: web-install web-build build-go build-go-arm64 build build-arm64 build-agent build-agent-amd64 build-agent-arm64 build-all test test-ns-runner test-app lint lint-deadcode dev clean

LINT_MODFILE ?= $(CURDIR)/tools/lint/go.mod
DEADCODE_DIR ?= .

web/node_modules: web/package.json web/pnpm-lock.yaml
	cd web && pnpm install --frozen-lockfile
	@touch web/node_modules

web-install:
	cd web && pnpm install --frozen-lockfile
	@touch web/node_modules

web-build: web/node_modules
	cd web && pnpm build
	rm -rf internal/webui/dist/*
	cp -R web/dist/. internal/webui/dist/
	@touch internal/webui/dist/.gitkeep

build-go:
	mkdir -p bin
	CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o bin/ohmynet ./cmd/ohmynet

build-go-arm64:
	mkdir -p bin
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -ldflags "$(LDFLAGS)" -o bin/ohmynet-linux-arm64 ./cmd/ohmynet

build: web-build
	$(MAKE) --no-print-directory build-go

build-arm64: web-build
	$(MAKE) --no-print-directory build-go-arm64

build-agent:
	mkdir -p bin
	CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o bin/ohmynet-agent ./cmd/ohmynet-agent

build-agent-amd64:
	mkdir -p bin
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags "$(LDFLAGS)" -o bin/ohmynet-agent-linux-amd64 ./cmd/ohmynet-agent

build-agent-arm64:
	mkdir -p bin
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -ldflags "$(LDFLAGS)" -o bin/ohmynet-agent-linux-arm64 ./cmd/ohmynet-agent

build-all: web-build
	$(MAKE) --no-print-directory build-go build-go-arm64 build-agent-amd64 build-agent-arm64

test-ns-runner:
	CGO_ENABLED=0 go test -count=1 ./tools

test-app: web/node_modules
	@set -euo pipefail; \
	pkgs=$$(CGO_ENABLED=0 go list ./... | grep -vx 'github.com/Derrors/ohmynet/tools'); \
	CGO_ENABLED=0 go test -count=1 $$pkgs
	cd web && pnpm test

test: test-ns-runner test-app

lint-deadcode:
	@set -euo pipefail; \
	if ! dead=$$(cd "$(DEADCODE_DIR)" && CGO_ENABLED=0 go tool -modfile="$(LINT_MODFILE)" deadcode -test ./...); then \
		exit 1; \
	fi; \
	if [ -n "$$dead" ]; then \
		echo "The following Go functions are unreachable (deadcode -test ./...):"; \
		echo "$$dead"; \
		exit 1; \
	fi
	@set -euo pipefail; \
	allowed=$$(printf '%s\n' \
		'internal/agentd/state.go: unreachable func: StateStore.RotateFRPSCACertForTest' \
		'internal/netx/dial_guard.go: unreachable func: SetOutboundDialGuardForTest' \
		'internal/traffic/importer/importer.go: unreachable func: SetStageHooksForTest'); \
	if ! dead_prod=$$(cd "$(DEADCODE_DIR)" && CGO_ENABLED=0 go tool -modfile="$(LINT_MODFILE)" deadcode ./...); then \
		exit 1; \
	fi; \
	unexpected=""; \
	while IFS= read -r line; do \
		[ -z "$$line" ] && continue; \
		norm=$$(printf '%s' "$$line" | sed -E 's/^([^:]+):[0-9]+:[0-9]+:/\1:/'); \
		file=$${norm%%:*}; \
		dir=$${file%/*}; \
		case "$$dir" in \
			internal/testutil/igdmock|internal/testutil/netxguard|internal/testutil/pbtest) continue ;; \
		esac; \
		case "$$norm" in \
			*ForTest) ;; \
			*) unexpected="$${unexpected}$${line}"$$'\n'; continue ;; \
		esac; \
		if ! printf '%s\n' "$$allowed" | grep -Fxq -- "$$norm"; then \
			unexpected="$${unexpected}$${line}"$$'\n'; \
		fi; \
	done <<< "$$dead_prod"; \
	if [ -n "$$unexpected" ]; then \
		echo "The following Go functions are unreachable from production binaries (deadcode ./...):"; \
		printf '%s' "$$unexpected"; \
		exit 1; \
	fi

lint: web/node_modules
	@set -euo pipefail; \
	unformatted=$$(gofmt -l cmd internal migrations tools); \
	if [ -n "$$unformatted" ]; then \
		echo "The following Go files are not formatted with gofmt:"; \
		echo "$$unformatted"; \
		exit 1; \
	fi
	CGO_ENABLED=0 go mod tidy -diff
	CGO_ENABLED=0 go -C tools/lint mod tidy -diff
	CGO_ENABLED=0 go vet ./...
	CGO_ENABLED=0 go tool -modfile=tools/lint/go.mod staticcheck ./...
	$(MAKE) --no-print-directory lint-deadcode
	bash -n tools/ns-run.sh
	@if command -v shellcheck >/dev/null 2>&1; then shellcheck tools/ns-run.sh; fi
	CGO_ENABLED=0 go run ./tools/check-fixtures .
	cd web && pnpm typecheck && pnpm lint

dev:
	@echo "Start backend and frontend dev servers in two separate terminals:"
	@echo "  Terminal 1 (backend, 127.0.0.1:8787): CGO_ENABLED=0 go run ./cmd/ohmynet serve --dev --dir ./data"
	@echo "  Terminal 2 (frontend, 127.0.0.1:5173): cd web && pnpm dev"
	@echo "Vite automatically proxies /api and /_ requests to http://127.0.0.1:8787."

clean:
	rm -rf bin web/dist internal/webui/dist/*
	@touch internal/webui/dist/.gitkeep
