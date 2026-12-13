# Changelog

**English** | [简体中文](CHANGELOG.zh-CN.md)

All notable changes to `ohmynet` are documented in this file. This project follows [Semantic Versioning](https://semver.org/).

## [Unreleased]

Initial unified release of `ohmynet` (control plane) and `ohmynet-agent` (optional VPS companion daemon), covering all core milestones (M0–M9):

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
