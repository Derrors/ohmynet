# Changelog

**English** | [简体中文](CHANGELOG.zh-CN.md)

All notable changes to `ohmynet` are documented in this file. This project follows [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.1.10] - 2026-12-23

Restore the full overview workbench layout density while keeping the persistent topbar version pill removed.

### UI / UX
- **Restore pre-#55 overview and sub-page layout:** Reverted PR #55 across the overview page, sub-pages, and locale files so the overview retains its operational panels (Reachability, LAN Devices, Traffic & Proxy, and System Health & Version) alongside the 5-cell `MetricStrip` and Network Environment Profile.
- **Keep clean topbar header:** Retained the removal of the persistent version pill in the global topbar (`Header` / `AppShell`) so the version is no longer duplicated across every page.

## [0.1.9] - 2026-12-23

Runtime hardening, SQLite write-amplification reduction, built-in container healthchecks, overview/page UI deduplication, and dependency updates (PocketBase 0.43.3 & Vite 8.4.4).

### Runtime Hardening & Operations
- **PocketBase `/_/` admin UI disabled by default:** Disabled the built-in PocketBase `/_/` admin UI and first-run superuser installer (`/_/#/pbinstall/...`) by default, returning `404` for `/_` and `/_/*` unless explicitly enabled via `--enable-pb-admin` or `OHMYNET_ENABLE_PB_ADMIN=1`.
- **Built-in `healthcheck` subcommand & Docker `HEALTHCHECK`:** Added `ohmynet healthcheck` (skips PocketBase bootstrap, probes `/api/health` via `netx` without following redirects, supports `--url` and `OHMYNET_HEALTHCHECK_URL`) and wired `HEALTHCHECK` in `Dockerfile` and `deploy/docker-compose.yml`.
- **Audit noise reduction & 90-day retention:** Scheduled `netdiag.run` audit entries are now recorded only on first run, errors, or key network-profile state changes (manual runs remain audited); added daily 90-day retention pruning for `audit_logs` while keeping HTTP update/delete strictly forbidden.
- **GeoIP timeout & failure observability:** Raised traffic collector `defaultGeoTimeout` from `5s` to `15s` (above the `8s` online lookup HTTP timeout) and added `online_lookup_failures` / collector `geo_failed` counters plus 5-minute rate-limited redacted warnings without logging raw IPs.
- **Agent client response validation:** `Client.doJSON` now rejects empty/whitespace-only HTTP `200` bodies when a JSON response destination is provided (avoiding silent zero-value success and connection reuse on teardown races).

### Storage & Performance
- **`traffic.db` schema v4 index cleanup:** Dropped 8 redundant secondary indexes on `minute_dim_stats` and `hourly_dim_stats` whose leading `(instance_id, minute/hour)` prefix is already covered by the composite primary key, and automatically runs `PRAGMA incremental_vacuum` when upgrading existing databases (reclaiming ~45% database size and cutting B-tree write amplification).
- **Device discovery `last_seen` persistence throttling:** Pure `last_seen` refreshes without substantive field or IP changes are now persisted at most once every 5 minutes (bounded to 1/4 of configured IPv4/IPv6 TTLs), reducing per-minute SQLite WAL churn on `devices` and `device_observations`.

### UI / UX
- **Streamlined overview & deduplicated page chrome:** Removed the persistent header version pill, streamlined `OverviewPage` into a single 5-cell `MetricStrip` paired with a 2:1 Network Environment Profile + Needs Attention row, removed duplicated charts/headers/badges/CTAs across Traffic, Reachability, Proxy, Devices, Diagnostics, and Settings, and pruned 18 orphaned i18n keys.

### Dependencies & Engineering
- Upgraded Go dependencies: `ganigeorgiev.com/pocketbase/pocketbase` `0.43.1 → 0.43.3` (including v0.43.2 file-handling security fix), `github.com/coder/websocket` `1.8.16 → 1.8.17`, and `golang.org/x/crypto` `0.61.0 → 0.62.0`.
- Upgraded frontend toolchain & dependencies: `vite` `7.3.8 → 8.4.4` (Rolldown, migrated `vite.config.ts` from `__dirname` to `import.meta.dirname`), `react-i18next` `18.0.4`, `@types/node` `26.6.12`, `globals` `17.15.0`, minor/patch web dependencies, and GitHub Actions workflows.
- Hardened `TestAgentTransportPoolPreservesPerOperationDeadlines` to abort canceled test requests cleanly with `http.ErrAbortHandler`.

## [0.1.8] - 2026-12-20

A new "precision instrument / NOC" visual system and an overview workbench (the M-UI redesign series), systematically removing the generic AI-admin template look.

### UI / UX
- **Design-system rebuild:** Established an ohmynet-specific visual language — brand orange (`#D93A12` light / `#FF5A33` dark) + cool neutral grays + semantic status colors — an 8px radius scale, unified type scale and density. Removed blue-purple glows, glassmorphism, rainbow icon-tile KPIs, uppercase widened Chinese micro-labels, and non-interactive card lift.
- **Primitives:** Button/Card/Badge/Input aligned to tokens with 34px controls; added `PageHeader` (single H1 per page), `MetricStrip`, and `EmptyState`; Badge gained success/warning/info soft variants; destructive foreground follows the theme.
- **Navigation & IA:** Sidebar active state is now a soft-orange tint with a left indicator bar; top bar became a breadcrumb; all 13 pages use `PageHeader`; desktop duplicate module pill nav removed (retained on mobile); Settings regrouped into four sections with a vertical rail at `xl` and horizontal pills below, fixing 1024px double-column crowding and the clipped last tab.
- **Overview workbench:** A 5-cell `MetricStrip` of headline metrics (control plane / devices / reachability / 24h traffic / connections); the old four tall cards' details moved into compact list panels; network profile flattened from nested tiles to a definition list; removed the duplicate "Core capabilities" tiles that repeated the sidebar; empty states unified via `EmptyState`.
- **Devices:** Added an online-status column (dot + last-seen); row actions collapsed to "Details + ⋯ menu" (traffic/edit/delete via the existing confirm dialog), while pending-queue confirm/merge/ignore stay explicit; randomized MAC is now neutral (no false warning); empty Notes column auto-hidden; below 1024px devices render as cards.
- **Data visualization:** New theme-aware `chart-palette` sourced from CSS tokens (with a contract test); unified download/in = orange and upload/out = teal; de-rainbowed traffic KPI cards; charts follow the dark theme live. Map heat scale and topology status colors remain as data/semantic encodings.
- **Brand & mobile:** Branded login (dove-N mark + ohmynet wordmark, subtle orange glow, redundant lock icon removed); mobile bottom nav supports `env(safe-area-inset-bottom)`, auto-centers the active item, and respects `prefers-reduced-motion`; `theme-color` updated to the new backgrounds.

### Engineering & docs
- Frontend tests grew from 284 to 327 with token/palette contract, component, and interaction regressions; each stage passed independent gates and light/dark/mobile visual acceptance.
- `docs/design.md` §6 rewritten as the authoritative frontend design specification.

## [0.1.7] - 2026-12-20

Simplifies logical topology device cards to name + IP and adds lightweight pure-SVG/CSS motion effects.

### UI / UX
- **Cleaner logical topology device cards:** All device nodes (`ont`, `router`, `nas`, `device`) in `/devices/topology` now display only the status indicator, device name, and primary IP in monospace (preferring IPv4 over non-link-local IPv6, with `meta` fallback), while keeping full vendor/model/dual-stack IP/MAC metadata in the click-to-inspect detail panel.
- **Bus-tree routing & SVG animations:** Added rounded central-corridor bus-tree edge routing for single-subnet grids so links no longer cross behind device cards; added flowing link overlays, glowing `<animateMotion>` packet pulses, concentric online status ripples, staggered tier entry, ancestor/descendant lineage path highlighting on hover/selection, and a motion toggle button respecting `prefers-reduced-motion: reduce`.

## [0.1.6] - 2026-12-20

Adds explicit trusted-proxy support for HTTPS realtime streams, completes device editing fields, and introduces optional low-frequency active LAN subnet discovery.

### Realtime Streams & Reverse Proxy
- **Explicit `--trusted-proxies` / `OHMYNET_TRUSTED_PROXIES`:** Opt-in IP/CIDR allowlist (empty by default; rejects `0.0.0.0/0` and `::/0`) so traffic WebSocket, console live-log WebSocket, tunnel log SSE, and frontend CSP derive the external scheme behind an HTTPS reverse proxy without weakening `/sub/{token}` direct-LAN enforcement.
- **WebSocket origin & diagnostics:** Skipped duplicate `coder/websocket` Origin string checks after `streamguard.VerifySameOrigin` succeeds (preventing default-port `:80`/`:443` rejections), added redacted server warnings on handshake rejection, and added an HTTPS reverse-proxy troubleshooting hint in the proxy console live-log panel.

### Device Inventory & Discovery
- **Manual hostname editing & SSDP cleanup:** Added `hostname` and `reset_hostname_auto` support (`hostname_source = "manual"` protects manual edits and clears across discovery, PTR lookup, and merge), stopped SSDP fallback from copying hardware models into `hostname`, and upgraded `DeviceFormDialog`, `DeviceNameQuickEditCell`, and `DeviceDetailDialog` with hostname editing, `alias_macs` management, `discovered_ips` pinning, field source badges, and restore-auto controls.
- **Controlled low-frequency active subnet discovery:** Added default-off `subnet_scan_enabled` (`subnet_scan_interval_sec >= 600s`, 5-minute manual cooldown) using unprivileged physical-IPv4-bound UDP/9 probes clamped to `/24` (max 254 RFC 1918 hosts) via `netx.Manager.ListenUnicastUDP4` to trigger kernel ARP resolution for silent LAN devices and managed switches.
- **Local host self-discovery & ONT/switch guidance:** Added automatic local physical NIC observation (`kind = "host"`), high-confidence managed switch inference (excluding Nintendo Switch), and a Quick Add ONT workflow (with double-NAT upstream IP prefill) on the Devices page.

## [0.1.5] - 2026-12-20

Patch release fixing long-dialog reachability and refreshing the brand identity.

### UI / UX
- **Long dialogs stay reachable:** the shared `DialogContent` and `AlertDialogContent` are capped at `90vh` and scroll internally, so tall forms no longer clip their top/bottom fields or actions on short and mobile viewports. This fixes the mihomo instance editor and covers the other dialogs that lacked a height guard.
- **mihomo instance dialog redesign:** bounded to `100dvh-2rem` with a fixed header, independently scrolling body and a pinned Cancel/Save footer; widened and grouped into Connection / Config files / Managed writes / Runtime & collection, with a two-column grid on wide screens and a single column on mobile.
- **New brand identity:** applied the new double-dove `ohmynet` mark and favicon across the web UI, login page and sidebar.

### Documentation
- Added a bilingual (zh/en) neo-brutalist product landing page under `site/`, auto-deployed to GitHub Pages at `https://derrors.github.io/ohmynet/`.

### CI / Packaging
- Parallelized CI jobs and optimized Dockerfile layer caching with BuildKit cache mounts.

## [0.1.4] - 2026-12-20

Fixes the `ohmynet-agent` Docker image build so multi-arch container images and signed binary releases are fully aligned:

### Packaging & CI
- **VPS Agent Docker image (`Dockerfile.agent`):** Added the missing `COPY internal/netx/ipclass ./internal/netx/ipclass` step required by `internal/agentd` so multi-arch `ghcr.io/derrors/ohmynet-agent` images (`linux/amd64`, `linux/arm64`) build cleanly.
- **Offline Dockerfile build-context guard (`internal/testutil`):** Added an offline Go AST test verifying that both `Dockerfile` and `Dockerfile.agent` copy `go.mod`, `go.sum`, and every transitive internal Go package required by `./cmd/ohmynet` and `./cmd/ohmynet-agent` without `.dockerignore` exclusion.

## [0.1.3] - 2026-12-20

Control-plane hardening, architecture boundary enforcement, traffic/frontend performance improvements, dependency updates, and documentation alignment:

### Security, RBAC & Reliability
- **Device discovery & ONT hardening:** Added an independent default-off PTR lookup toggle (`ptr_enabled`) with address/host exclusions, preserved manual device kinds and tightened SSDP `serviceType` validation, and hardened ONT session-expiry confirmation, rate-limit backoff, and config/polling serialization.
- **Stream authentication & redaction:** Enforced `Sec-WebSocket-Protocol: ohmynet-ticket.<ticket>` exclusively on traffic and console log WebSockets (scrubbing disallowed URL `?ticket=` / `?token=` from request URIs before logging without consuming tickets on cross-origin or URL-credential rejections), while retaining scrubbed one-time tickets for browser SSE tunnel log streams; hardened log/audit secret redaction across Unicode control characters and custom marshalers.
- **ACME, LAN isolation, `frp` & self-updates:** Enforced symlink-aware uniqueness and crash-leftover recovery for ACME certificate file exports; tightened `/sub` and ingress `lan_only` direct-LAN peer checks (including container fallback-uplink gateway blocking and UI warnings); hardened `frpc` failover/supervision and systemd self-update rollback and signal handling.

### Reachability, Proxy & Module Boundaries
- **Declarative manual `frp` publishing:** Moved manual `frp` server, proxy, and visitor edits to a declarative `Reconciler` workflow (preview/apply, draft discard, and encrypted snapshot rollback) isolated from Exposure-owned proxies and VPS Agent sync, protecting secrets referenced by applied configs.
- **Managed `mihomo` & boundary enforcement:** Hardened config reload error isolation, noop-apply disk rechecks, and static Go AST guards for collection ownership, `_params` access, and outbound dial confinement.

### Storage, Traffic & Performance
- **Traffic retention & accounting:** Added configurable cumulative retention pruning across traffic summary tables and internal bounds for `geoip_cache` (30 days / 100k entries), hardened connection eviction and overflow degradation accounting, and unified `Start` timestamp parsing.
- **Favicon & ingress limiter:** Partitioned backend and browser favicon caches across provider switches with 409 mismatch revalidation, and switched ordinary ingress connection-limiter slot releases and single-evictor wakeups to O(1) FIFO dispatch instead of scanning the wait queue on every close.

### Web UI & Frontend Engineering
- **Unified traffic WebSocket & cache safety:** Consolidated traffic workspace live updates over a single shared WebSocket with server-echoed subscription attribution, fresh-WS precedence over stale in-flight HTTP responses, and safe placeholder retention across instance, range, and filter changes.
- **Console, dialog & formatting UX:** Preserved proxy console tab selections and pre-pause logs, kept dialog drafts and device merge targets intact across background refreshes, restored sub-KB rate precision, unified auth/tunnel API error handling, and fixed UTC timezone offset normalization.
- **Modularization & quality guards:** Split monolithic frontend API clients and heavy pages, decoupled shared D3 utilities from Recharts with static bundle-graph isolation checks, pruned unused exports and orphaned i18n keys, and added an offline TypeScript reachability guard.

### Dependencies
- **Go dependencies:** Upgraded `github.com/fatedier/frp` (`0.72.0 → 0.72.1`, after re-auditing embedded `frps` metrics and proxy hook contracts), `golang.org/x/crypto` (`0.60.0 → 0.61.0`), `golang.org/x/mod` (`0.43.0 → 0.44.0`), and transitive modules (`go-jose/v4` `4.1.6 → 4.1.9`, `go-oidc/v3` `3.21.0 → 3.22.0`, `yamux` `0.3.0 → 0.3.1`, `golang.org/x/net` `0.63.0 → 0.65.0`).

### Engineering, Testing & Documentation
- **Offline test & lint tooling:** Retired one-off evaluation tools from the main tree (keeping read-only history references), hardened the Linux network-namespace test runner (`tools/ns-run.sh`), bounded `tools/check-fixtures` streaming scans, and isolated Go lint tools in `tools/lint/go.mod`.
- **Documentation & attribution alignment:** Aligned design, deployment, agent, exposure, API, development, README, security, and `NOTICE` attribution documentation with current implementation, backed by offline documentation consistency tests.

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
- **DDNS (`internal/ddns`):** Cloudflare and Aliyun DNS providers supporting IPv4/IPv6 records and multiple IP sources (`interface`, `upnp_wan`, `http_echo`, `neighbor`, `static`).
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
- **Core security foundation:** AES-256-GCM secret vault with master key fingerprint protection and cross-module deletion guards, declarative `Reconciler` (`Preview → Apply → Rollback`), immutable audit logs, loopback-only default listener, `setup.token` bootstrap protection, and static Go AST architecture guard tests (enforced by `go test` and CI; plain `go build` does not run test guards).
- **Packaging & signed self-updates (`internal/core/update`, `tools/release`):** Single static `CGO_ENABLED=0` Go binary with embedded React 19 UI (149.5 KB gzip first-screen entry), reproducible dual-arch (`linux_amd64`, `linux_arm64`) Ed25519-signed releases (`ohmynet` + `ohmynet-agent` + standalone `install.sh`), hardened non-root systemd units and Alpine 3.24 Dockerfiles (`CAP_NET_BIND_SERVICE` only, zero setuid/setgid), and atomic WAL-snapshot rollback on failed updates.
