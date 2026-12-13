# Changelog

**English** | [简体中文](CHANGELOG.zh-CN.md)

All notable changes to `ohmynet` are documented in this file. This project follows [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.1.2] - 2026-12-13

Device identification, hardware model detection, and quick-edit UX improvements:

### Device Identification & Discovery
- **Smart pending naming & kind inference (`internal/device`):** Automatically upgrades pending discovered devices from `Device-XXXXXX` placeholders to readable hostnames/models (including self-healing existing pending records on the next discovery round) and infers high-confidence device kinds (`router` from default gateway IP or SSDP `InternetGatewayDevice`/`WANDevice`, `host` from NAS/server hostnames or SMB/AFP/NFS services while excluding personal client devices). Strictly preserves D1 protection so confirmed, manual, or user-edited names, kinds, vendors, and models are never overwritten.
- **Model & manufacturer detection (`internal/device/discovery`):** Queries `_device-info._tcp.local.` and `_apple-mobdev2._tcp.local.` and parses strictly allowlisted mDNS TXT keys (`model`, `rpmd`, `am`, `md`, `fn`, `ty`, `product`, `manufacturer`, `mfg`), dropping all non-allowlisted keys at parse time; maps common Apple hardware identifiers to readable model names and infers `Apple` manufacturer without invoking OUI on randomized MACs. Parses SSDP `<modelNumber>`, records `detail["model"]`, and replaces generic UPnP placeholders (such as `UPNP IGD`) with the actual device model.
- **Local gateway PTR reverse lookup (`internal/device/discovery/ptr.go`):** Queries only the physical egress default gateway `:53` via `netx.Resolver.QueryUDPOnly` for private LAN IPs lacking mDNS/SSDP hostnames (bounded to 64 IPs, concurrency 4, 400 ms per query, 2 s budget, sharing the 1/min active discovery rate limit), with hostname precedence `mDNS > SSDP > PTR`.
- **Schema & model CRUD (`migrations/1700000017`, `internal/device`):** Adds `devices.model` / `model_source` and extends `device_observations.source` with `ptr`; exposes `model` / `model_source` on REST and read-only MCP device views, and adds `reset_model_auto` to restore observed model detection.

### Web UI
- **Click-to-edit popover (`web/src/pages/devices`):** Admins can click any confirmed or pending device name to edit its name and model inline (Enter to save, Esc to cancel, plus a shortcut to the full edit dialog), submitting only changed fields so untouched auto-detected models remain auto-managed.
- **Improved device list & dialogs:** Deduplicates the `vendor · model · hostname` subtitle, adds `model` to search and Create/Edit/Detail dialogs (with "Restore auto model" for manually locked models), and adds a direct Edit action button to the Pending tab while preserving one-click Confirm.

## [0.1.1] - 2026-12-13

Maintenance, security, and dependency update release:

### Security & Dependencies
- **Go dependencies:** Upgraded `github.com/go-jose/go-jose/v4` (`4.1.4 → 4.1.6`, resolving 3 security advisories), `pocketbase` (`0.41.1 → 0.43.1`), `dbx` (`1.13.0 → 1.14.0`), `frp` (`0.71.1 → 0.72.0`, after re-auditing `aggregate.EnableMem` and `proxy.RegisterProxyFactory` contracts), `go-toml/v2` (`2.2.0 → 2.4.3`), `golang.org/x/{crypto,mod,sys,text}`, and `modernc.org/sqlite` (`1.60.1 → 1.64.0`).
- **Web dependencies:** Upgraded `vitest` (`3.2.7 → 4.1.12`, resolving 6 security advisories across `tinypool`, `vitest`, and `@vitest/mocker`), `i18next` (`25.10.10 → 27.2.12`, resolving 2 security advisories), `react-i18next` (`15.7.4 → 17.1.13`), `lucide-react` (`0.562.0 → 1.91.0`), `jsdom` (`27.4.0 → 31.3.0`), `@testing-library/user-event` (`14.6.14 → 14.6.15`), and `eslint-plugin-react-refresh` (`0.4.26 → 0.5.8`).

### Fixes & Compatibility
- **MCP authentication on PocketBase v0.43+ (`internal/mcp`):** Explicitly unbound PocketBase's global `pbRejectUnknownToken` middleware on `/api/mcp/v1/*` routes so custom `omn_mcp_*` Bearer tokens continue to be authenticated solely by `requireMCPToken` with `e.Auth == nil`.
- **Frontend i18n typings (`web/src`):** Aligned shared translation helper signatures with `i18next` v27 `TFunction`.
- **Test determinism (`internal/device`, `internal/core/server`):** Injected an overridable test clock into `device` merge tests to prevent 24h TTL wall-clock drift, and ensured `io.Pipe` handles close cleanly when `stdio.Bridge.Run` exits in the MCP SDK E2E test.

### CI & Repository
- Upgraded all GitHub Actions in `ci.yml` and `release.yml` to latest Node 24-compatible major versions and switched `actions/setup-go` to `go-version-file: go.mod`.
- Added `.github/PULL_REQUEST_TEMPLATE.md`, weekly grouped `.github/dependabot.yml`, and a Discussions contact link in `.github/ISSUE_TEMPLATE/config.yml`.

## [0.1.0] - 2026-12-13

Initial public release of `ohmynet` (control plane) and `ohmynet-agent` (optional VPS companion daemon):

### Reachability
- **Unified Exposure orchestration (`internal/exposure`):** Publish local services via `frp`, `ipv6`, `hybrid`, UPnP `port_forward`, or `auto` strategies with coordinated DDNS, ACME TLS, embedded `frpc`, `ingress` reverse proxy, and `mihomo` direct-bypass rules.
- **DDNS (`internal/ddns`):** Cloudflare and Aliyun DNS providers supporting IPv4/IPv6 records and multiple IP sources (`netif`, `http_echo`, `upnp_wan`, `manual`).
- **ACME TLS (`internal/acme`):** Automated DNS-01 issuance, renewal, and pending TXT cleanup via `lego` (routed strictly over `netx`).
- **Unified Ingress (`internal/ingress`):** HTTPS SNI reverse proxy with exact/wildcard host routing, `public` / `lan_only` / `basic_auth` access modes, bounded rate limiting, admin UI dial-time protection, and hot-reloadable certificates.
- **Embedded `frp` & VPS companion (`internal/tunnel`, `internal/agent`, `cmd/ohmynet-agent`):** Embedded `frpc` engine, `podux` config import, and optional VPS `ohmynet-agent` (embedded `frps`, TLS 1.3 + SPKI pinning, one-time pairing, remote `frps` config push, and public inbound probes).

### Proxy & mihomo
- **Managed `mihomo` takeover (`internal/proxy`, `internal/mihomo/managed`):** Subscriptions, node deduplication, policy groups, rules compiler, O(N log N) YAML AST editing, linear-space Myers unified diffs, atomic write/reload with rollback, and encrypted snapshots.
- **Live console & per-device subscriptions:** Node switching, latency testing, provider refresh, active connections, real-time log streaming, and rotatable `/sub/{token}` links with bounded LRU caching and token-scrubbed logging.

### Observability & AI
- **Network & link diagnostics (`internal/netdiag`):** Physical-NIC egress profiling (NAT type, IPv6, router/IGD discovery, candidate inbound ports), periodic direct-vs-proxy link probing, rule-based fault isolation, and hourly rollups.
- **Outbound & inbound traffic analytics (`internal/traffic`, `internal/geoip`):** Standalone `traffic.db` with `PRAGMA auto_vacuum = INCREMENTAL`, 500 ms / 1 s sampling intervals, 3-mode privacy-first GeoIP (`local_first`, `online`, `local`), inbound route/exposure/tunnel counters (never persisting visitor IPs), `neko-master` historical importer, and deduplicated WebSocket updates.
- **LAN devices & logical topology (`internal/device`):** Multi-source discovery (ARP/NDP neighbor table, mDNS, SSDP, traffic), MAC-based deduplication, read-only ONT status adapter, and interactive logical topology.
- **Read-only MCP server (`internal/mcp`, `ohmynet mcp`):** Stateless stdio bridge exposing 15 strictly read-only tools across 6 permission scopes (`diagnostics`, `link`, `traffic`, `devices`, `exposure`, `audit`) for Claude Code and Claude Desktop.

### Security, Packaging & Delivery
- **Core security foundation:** AES-256-GCM secret vault with master key fingerprint protection and cross-module deletion guards, declarative `Reconciler` (`Preview → Apply → Rollback`), immutable audit logs, loopback-only default listener, `setup.token` bootstrap protection, and compile-time Go AST architecture guards.
- **Packaging & signed self-updates (`internal/core/update`, `tools/release`):** Single static `CGO_ENABLED=0` Go binary with embedded React 19 UI (149.5 KB gzip first-screen entry), reproducible dual-arch (`linux_amd64`, `linux_arm64`) Ed25519-signed releases (`ohmynet` + `ohmynet-agent` + standalone `install.sh`), hardened non-root systemd units and Alpine 3.24 Dockerfiles (`CAP_NET_BIND_SERVICE` only, zero setuid/setgid), and atomic WAL-snapshot rollback on failed updates.
