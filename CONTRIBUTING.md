# Contributing to ohmynet

Thanks for your interest in contributing! Issues and pull requests are welcome in **English or Simplified Chinese** (欢迎用中文或英文提 Issue 与 PR).

Code comments and detailed architecture documentation in this repository are primarily written in Simplified Chinese; identifiers and commit messages are written in English.

## Before you start

- **Bugs:** Please include your `ohmynet --version`, OS/architecture, deployment mode (systemd / Docker / source / `ohmynet-agent`), reproduction steps, and **redacted** logs. Use the [bug report template](.github/ISSUE_TEMPLATE/bug_report.yml).
- **Security issues:** Do **not** open a public issue. Report privately via [SECURITY.md](SECURITY.md).
- **Larger changes:** Read [docs/design.md](docs/design.md) and open an issue first to align on module boundaries and the declarative `Reconciler` workflow.

## Prerequisites

- **Go 1.27** (`CGO_ENABLED=0` for builds; `CGO_ENABLED=1` with a C compiler for `-race` tests)
- **Node.js 24** and **pnpm 10** (`corepack enable`)
- Linux (`amd64` / `arm64`) recommended for full networking and container verification

## Local development & verification

```bash
# 1. Install frontend dependencies
make web-install

# 2. Run all linters, static checks, fixture privacy scanner, TypeScript, ESLint, and i18n parity check
make lint

# 3. Run all Go unit/integration tests (including AST architecture guards) and Vitest frontend tests
#    On Linux, wrap with ./tools/ns-run.sh to verify zero outbound packets (d0 TX delta=0) in an isolated netns.
#    Default local mode uses unprivileged `unshare -rn` only (zero sudo). Note: delta=0 checks d0 TX only,
#    not filesystem/Unix-socket/host-DNS-cache isolation; tests must not rely on host resolver proxies.
./tools/ns-run.sh make test

# 4. Run race detector on packages you touched (also recommended inside ./tools/ns-run.sh on Linux)
./tools/ns-run.sh env CGO_ENABLED=1 go test -race -count=1 ./internal/...

# 5. Build single-binary control plane (with embedded frontend) and VPS agent
make build
make build-agent
```

For local dev servers, database layout, and mock/isolated test setups, see [docs/development.md](docs/development.md).

## Engineering & privacy rules

Every pull request must uphold these invariants (enforced automatically by `make lint` and `make test`):

1. **Privacy first (zero real environment data):** Never commit real public/private IPs, personal domains, hostnames, MAC addresses, tokens, subscription URLs, or private keys.
   - Allowed example addresses: RFC 5737 (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`), RFC 3849 (`2001:db8::/32`), `192.168.1.0/24`, loopback (`127.0.0.1` / `::1`), `example.com`, and sanitized placeholder MACs (`02:00:00:xx:xx:xx` or RFC 7042 `00:00:5e:00:53:xx`).
   - Verified automatically across all non-binary repository text files (Go/frontend source & tests, fixtures, docs, i18n locales, configs, plus private-key scanning on `go.sum` / `pnpm-lock.yaml`) by `CGO_ENABLED=0 go run ./tools/check-fixtures .`.
2. **All outbound network calls go through `internal/netx`:** Never construct raw `http.Client`, `http.Transport`, `net.Dialer`, `net.Resolver`, or `tls.Dialer` outside `internal/netx`. Enforced by `internal/netx/guard_test.go`.
3. **Module boundaries & schema ownership:**
   - All PocketBase collection schemas live strictly in `migrations/`.
   - `_params` SQL access is restricted exclusively to `internal/core/settings/`.
   - Cross-module reads use interfaces wired in `internal/core/server/wiring.go` — never query another module's collections directly.
4. **Declarative external writes:** External mutations (DNS, ACME, ingress, `frp`, `mihomo`, UPnP, agent `frps`) must flow through `Reconciler` (`Preview → Apply → Rollback`) with snapshots and audit records.
5. **Frontend budgets & i18n parity:**
   - `web/src/i18n/locales/zh.json` and `en.json` must maintain 100% key and placeholder parity (`pnpm --dir web check:i18n`).
   - Bundle budgets (`pnpm --dir web check:bundle`) must stay within first-screen (`<= 250 KB` gzip) and lazy-chunk limits.
6. **Commit style:** Use [Conventional Commits](https://www.conventionalcommits.org/) in English (`feat:`, `fix:`, `refactor:`, `perf:`, `test:`, `docs:`, `chore:`). Keep commits atomic and passing `make lint && make test`.

## Pull request checklist

- [ ] `make lint` passes with zero warnings/violations
- [ ] `make test` passes (and `-race` passes on modified Go packages)
- [ ] `git diff` checked for accidental private IPs, domains, tokens, or local paths
- [ ] New behavior includes unit/integration tests and documentation updates where applicable
