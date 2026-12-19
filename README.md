<div align="center">
  <a href="https://github.com/Derrors/ohmynet">
    <img src="docs/images/banner.svg" alt="ohmynet: One control plane for your home network — Reachability, Proxy, Traffic Analytics, and Read-only MCP" width="100%">
  </a>

  <h3>One control plane for your home network.</h3>

  <p>
    One Go binary for your NAS or Linux box. Unifies service reachability, proxy management, traffic analytics, and diagnostics.<br>
    No ONT cracking, no soft-router flashing, no fighting TUN loops across half a dozen containers.
  </p>

  <p>
    <a href="https://github.com/Derrors/ohmynet/releases/latest"><img src="https://img.shields.io/github/v/release/Derrors/ohmynet?style=flat" alt="Release"></a>
    <img src="https://img.shields.io/badge/Go-1.27-00ADD8?style=flat&logo=go&logoColor=white" alt="Go 1.27">
    <img src="https://img.shields.io/badge/platform-Linux%20amd64%20%C2%B7%20arm64-0063ff?style=flat&logo=linux&logoColor=white" alt="Platform: Linux amd64 and arm64">
    <img src="https://img.shields.io/badge/MCP-15%20read--only%20tools-7b61ff?style=flat" alt="MCP: 15 read-only tools">
    <img src="https://img.shields.io/badge/deploy-systemd%20%C2%B7%20Docker-0ea5e9?style=flat" alt="Deploy: systemd and Docker">
    <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-22c55e?style=flat" alt="License: MIT"></a>
  </p>

  <p>
    <a href="#quick-start"><strong>Quick Start</strong></a> ·
    <a href="#how-it-works"><strong>Architecture</strong></a> ·
    <a href="#mcp-tools"><strong>MCP Tools</strong></a> ·
    <a href="#documentation"><strong>Documentation</strong></a> ·
    <a href="https://github.com/Derrors/ohmynet/releases">Releases</a> ·
    <a href="README.zh-CN.md">简体中文</a>
  </p>
</div>

## Highlights

<p align="center">
  <img src="docs/images/features.svg" alt="Core three pillars: Reachability, Proxy &amp; mihomo, Traffic &amp; diagnostics. Architecture: Physical egress isolation (netx), Preview &amp; rollback, VPS companion agent. AI &amp; delivery: 15 read-only MCP tools, Signed self-updates, Hardened single binary." width="900">
</p>

- **One Exposure instead of six tools.** Publish a local service through `frp`, `ipv6`, `hybrid`, UPnP `port_forward`, or `auto`. `ohmynet` previews the plan and coordinates ACME DNS-01 TLS certificates, `ingress` reverse proxy, embedded `frpc` or UPnP port mapping, and DDNS (Cloudflare / Aliyun) in safe order with automatic reverse compensating rollback (plus post-Apply `mihomo` bypass sync).
- **Full `mihomo` takeover & per-device subscriptions.** Manage subscriptions, node deduplication, policy groups, and rules; preview redacted YAML diffs before atomic apply/rollback; switch nodes and stream logs live; serve per-device `/sub/{token}` links with rotatable tokens (direct LAN connections only).
- **Traffic & link diagnostics that tell you *where* it broke.** Collect outbound traffic (from `mihomo`) and inbound traffic (from `ingress` + embedded `frpc`) in a standalone `traffic.db` without ever persisting visitor IPs. Run periodic direct-vs-proxy link probes to separate ISP faults from proxy or `frp` issues, alongside LAN device discovery, read-only ONT status, and logical topology.
- **Immune to proxy TUN & fake-ip loops.** Direct control-plane probes, DDNS updates, ACME calls, `frp` tunnels, and agent connections bind to the physical NIC and custom DNS via `netx` — enforced by static Go AST guard tests on `go test` and CI (plain `go build` does not run tests). Link-diagnostic proxy comparison intentionally dials the configured loopback proxy, and signed self-update downloads intentionally use system routing via an allowlisted GitHub HTTPS client.
- **Preview before apply, compensating rollback on failure.** External-system workflows (DDNS, ACME, Exposure, manual `frp`, managed `mihomo` configs, UPnP port mappings, and agent `frps`) run through the declarative `Reconciler` (`Preview → Apply → Compensating Rollback`) with AES-256-GCM encrypted secrets, encrypted config snapshots, and an immutable audit log. Documented non-preview write exceptions (opt-in auto-apply, direct ingress listener/route edits, and secret rotation) still write audit logs; live `mihomo` console controls do not modify config files (selector switches, provider refreshes/health checks, and connection closes are audited, while delay probes are rate-limited and logged at debug level only).
- **Optional VPS companion (`ohmynet-agent`).** Deploy one tiny binary on your VPS with embedded `frps`, SPKI-pinned TLS, one-time pairing, remote config push, and public inbound reachability probes.
- **Built for AI — strictly read-only.** Connect Claude Code or Claude Desktop via `ohmynet mcp` (stdio) with 15 scoped read-only tools across 6 categories, automatic secret redaction, rate limits, and zero write surface.
- **Single binary, signed updates.** Ships as one static `CGO_ENABLED=0` Go binary with an embedded React UI. Runs non-root with `CAP_NET_BIND_SERVICE` only, and upgrades safely with Ed25519-signed manifests, WAL snapshots, and 60-second health-checked rollback.

## How it compares

| | **ohmynet** | DIY stack (DDNS + NPM + frpc + neko-master) | OpenWrt / soft-router firmware | Reverse proxy only (NPM / Traefik) |
| --- | :---: | :---: | :---: | :---: |
| Single static binary for NAS / Linux | ✅ | ❌ 4–6 separate services | ❌ dedicated router OS | ⚠️ proxy layer only |
| No router flashing or ONT cracking | ✅ | ✅ | ❌ | ✅ |
| Coordinated DDNS + TLS + frp + IPv6 + UPnP | ✅ one Exposure | ❌ manual wiring | ⚠️ separate plugins | ⚠️ TLS + proxy only |
| Physical-NIC egress (immune to TUN / fake-ip) | ✅ AST test-guarded (`go test` / CI) | ❌ breaks under TUN | ⚠️ manual policy routing | ❌ |
| `mihomo` config takeover + per-device `/sub` (LAN direct) | ✅ | ❌ | ⚠️ partial | ❌ |
| Outbound + inbound traffic & link fault isolation | ✅ | ⚠️ outbound only | ⚠️ coarse stats | ❌ |
| Preview diff, compensating rollback & audit log | ✅ | ❌ | ❌ | ❌ |
| Scoped read-only MCP server for AI clients | ✅ 15 tools | ❌ | ❌ | ❌ |

## How it works

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/images/architecture-dark.svg">
    <img src="docs/images/architecture-light.svg" alt="ohmynet architecture: browsers connect over HTTP/S and WebSocket, AI clients connect via ohmynet mcp stdio bridge, and the single Go binary on the NAS/Linux host unifies Reachability, Proxy, and Observability with netx physical egress, AES-256-GCM vault, and Reconciler." width="900">
  </picture>
</p>

`ohmynet` runs on your NAS or Linux host alongside your existing ISP ONT, home router, and `mihomo` instance. Direct control-plane outbound traffic (DDNS, ACME, direct probes, `frpc`, VPS agent) binds to the physical NIC via `netx` so proxy TUN devices and fake-ip ranges never poison diagnostics or lock you out; link-diagnostic proxy comparison intentionally dials the configured loopback proxy, and signed self-update downloads intentionally use system routing via an allowlisted GitHub HTTPS client. State lives in `<dir>/pb_data` (PocketBase SQLite) and `<dir>/traffic.db` (standalone time-series SQLite), with all credentials encrypted under `<dir>/master.key`.

> [!TIP]
> **Works with stock ISP hardware.** `ohmynet` treats your ONT as strictly read-only and never requires super-admin passwords, router reflashing, or `CAP_NET_ADMIN`.

## Quick Start

> [!NOTE]
> **Published release vs. `main` docs:** The Quick Start below installs the latest published stable release (currently `v0.1.2`), while guides under `docs/` and [SECURITY.md](SECURITY.md) on `main` describe current trunk behavior. See [CHANGELOG.md](CHANGELOG.md) (`[Unreleased]`) for unreleased changes (such as WebSocket subprotocol-only authentication and server-echoed WS subscription attribution), or browse docs at the matching release tag (e.g. `https://github.com/Derrors/ohmynet/tree/v0.1.2`).

You need a Linux machine or NAS (`amd64` or `arm64`). Management listens on `127.0.0.1:8787` by default. To let LAN devices fetch per-device `/sub/{token}` subscriptions, bind the management listener to a LAN address (for example `install.sh --listen 192.168.1.10:8787` on native systemd installs, or `ohmynet serve --http 192.168.1.10:8787` when running the binary or Docker Compose directly); `/sub` cannot be used when listening on `127.0.0.1` alone.

### 1. Install and start

**Option A — Native binary + systemd (recommended for Linux / NAS)**

```bash
# Download the signed installer from Releases (verifies Ed25519 manifest & SHA-256)
curl -fsSLO https://github.com/Derrors/ohmynet/releases/latest/download/install.sh
sudo sh install.sh
```

**Option B — Docker Compose (`network_mode: host`)**

```bash
mkdir -p ohmynet/data && cd ohmynet
# Copy or download deploy/docker-compose.yml; edit the commented /mihomo mount only if you manage mihomo config
curl -fsSLO https://raw.githubusercontent.com/Derrors/ohmynet/main/deploy/docker-compose.yml
sudo chown 1000:1000 ./data
docker compose up -d
```

**Option C — Build from source**

```bash
# Requires Go 1.27+, Node 24+, pnpm 10+
make build
./bin/ohmynet serve --dir ./data
```

<details>
<summary>Deployment &amp; security details</summary>

- **First-run setup token:** On first boot, `ohmynet` writes a one-time token to `<dir>/setup.token` (`0600`) and **never logs it**. Every request — including loopback — must supply this token to create the first admin account.
- **Least privilege:** Runs non-root — system user `ohmynet` (dynamic UID) on native systemd installs, fixed `1000:1000` in the control-plane container, and fixed `65532:65532` in the `ohmynet-agent` container (`root` is used only for install/update, never the running service) — with only `CAP_NET_BIND_SERVICE` (for ingress ports 80/443). The production `Dockerfile` ships zero setuid/setgid binaries and runs with `no-new-privileges:true` and an exec-form `ENTRYPOINT`.
- **Bridge networking (`-p`):** If you map ports with Docker bridge mode instead of `network_mode: host`, pass `serve --http 0.0.0.0:8787 --dir /app/data`.
- **External TLS reverse proxy:** WebSocket and SSE same-origin checks use the server's actual transport scheme and ignore external `X-Forwarded-Proto`. Placing an external TLS-terminating reverse proxy in front of HTTP `ohmynet` causes real-time streams (traffic WS, console logs, tunnel logs) to be rejected; use the built-in `ingress` module for HTTPS access (see [docs/deploy.md](docs/deploy.md)).
- **Signed self-updates:** On systemd installs, run `sudo ohmynet update check` / `sudo ohmynet update apply` (or enable `ohmynet-update.timer`). Failed upgrades roll back both binary and SQLite data atomically.
- **VPS companion (`ohmynet-agent`):** See [docs/agent.md](docs/agent.md) for deploying the optional VPS node (`alpine:3.24` container or systemd) with embedded `frps`.
- Full deployment, `mihomo` drop-in permissions, backup, and uninstall guide: [docs/deploy.md](docs/deploy.md).

</details>

### 2. Read the setup token and sign in

```bash
# systemd install
sudo cat /var/lib/ohmynet/setup.token

# Docker Compose (inside the ohmynet directory)
sudo cat ./data/setup.token

# Local source run
cat ./data/setup.token
```

Open `http://127.0.0.1:8787`, paste the one-time token to create your admin account, and run your first network environment diagnostic from the dashboard.

### 3. Optional: connect an AI client (read-only MCP)

Create a scoped read-only MCP token in the Web UI under **Settings → MCP**, save it to `~/.config/ohmynet/mcp-token` (`chmod 600`), and register `ohmynet mcp` in Claude Code or Claude Desktop (full setup in [docs/mcp.md](docs/mcp.md)):

```json
{
  "mcpServers": {
    "ohmynet": {
      "command": "/usr/local/bin/ohmynet",
      "args": ["mcp", "--server", "http://127.0.0.1:8787", "--token-file", "/path/to/.config/ohmynet/mcp-token"]
    }
  }
}
```

Then ask your AI assistant:

> *"Check my current link diagnostics and last 24h top traffic domains, and tell me if any exposed service is degraded."*

## MCP tools

| Scope | Read-only tools |
| --- | --- |
| `diagnostics` | `get_network_profile` · `list_network_reports` |
| `link` | `get_link_status` · `get_link_samples` |
| `traffic` | `get_traffic_summary` · `get_traffic_top` · `get_traffic_trend` · `get_inbound_traffic` |
| `devices` | `list_devices` · `get_device` · `get_topology` |
| `exposure` | `list_exposures` · `get_exposure` · `get_tunnel_status` |
| `audit` | `list_audit_logs` |

All 15 tools are **strictly read-only**: they query stored snapshots without triggering scans or external writes, hide unauthorized scopes from `tools/list`, redact secrets, enforce 60 calls/min rate limits, cap payloads at 256 KiB, and record every invocation in `audit_logs`. See [docs/mcp.md](docs/mcp.md).

## Common commands

| Command | Purpose |
| --- | --- |
| `ohmynet serve [--http ADDR] [--dir DIR]` | Start the control plane server and embedded Web UI |
| `ohmynet update check \| apply \| status` | Verify Ed25519 manifests and apply/rollback signed updates (root, systemd) |
| `ohmynet mcp [--server URL] [--token-file PATH]` | Run the stateless read-only MCP stdio bridge for AI clients |
| `ohmynet --dir <dir> traffic import-neko --from <stats.db> --backend-id <id> --instance <instance-id> [--force]` | Import historical traffic from a consistent static copy of `neko-master`'s `stats.db` (never a live DB; positive integer `--backend-id`, target `mihomo` `--instance` ID, target data root `--dir`; **stop target `ohmynet serve` first** — holds `<dir>/.ohmynet.lock`; `--force` is optional to overwrite existing traffic rows and not default) |
| `ohmynet superuser upsert <email> <password>` | PocketBase superuser maintenance (**stop the service first**; on systemd, run `sudo systemctl stop ohmynet && sudo -u ohmynet /usr/local/bin/ohmynet superuser upsert ... --dir /var/lib/ohmynet && sudo systemctl start ohmynet` to avoid root-owned files in `pb_data`; on Docker Compose, stop the container and run `docker compose run --rm ohmynet superuser upsert ... --dir /app/data` instead of `docker exec`) |
| `ohmynet-agent serve --data /data --listen 0.0.0.0:9443` | Run the optional VPS companion daemon with embedded `frps` |

## Documentation

[Deployment & Updates](docs/deploy.md) ·
[Service Exposure](docs/exposure.md) ·
[FRP Tunnel](docs/tunnel.md) ·
[VPS Agent](docs/agent.md) ·
[Traffic API](docs/traffic-api.md) ·
[MCP Integration](docs/mcp.md)

For developers & security:
[System Design](docs/design.md) ·
[Development Guide](docs/development.md) ·
[Traffic Collection Evaluation](docs/evaluations/m6d-traffic-collection.md) ·
[Changelog](CHANGELOG.md) ·
[Contributing](CONTRIBUTING.md) ·
[Security Policy](SECURITY.md)

<sub>Note: Detailed guides under <code>docs/</code> are currently written in Simplified Chinese.</sub>

## Privacy & Disclaimer

> [!NOTE]
> - **Public IP echo:** Network diagnostics (`netdiag`) and the `http_echo` IP source query third-party IP echo endpoints by default, which see your public IP during probes. You can customize or self-host the echo list in **Diagnostics → Network Environment → Settings**.
> - **GeoIP privacy (3 modes):** Configurable at any time via `/api/traffic/settings`:
>   - `local_first` (default): queries local MaxMind MMDB first and only falls back to the configured online GeoIP API (`https://api.ipinfo.es/ipinfo` by default) for public destination IPs when local lookup misses.
>   - `online`: queries the configured online GeoIP API for public destination IPs.
>   - `local`: strictly local MMDB only — **never falls back to any external service**.
>   - Private, loopback, link-local, CGNAT (`100.64.0.0/10`), fake-ip (`198.18.0.0/15`), documentation (RFC 5737 / RFC 3849), and multicast addresses are classified locally and **never sent externally**. Automatic MMDB download is off by default (`geoip_auto_download: false`).
> - **No bundled proxy services:** The proxy module manages your own configs and rules only — it does not provide, bundle, or recommend any proxy nodes, subscriptions, or services.
> - **No device cracking:** `ohmynet` provides no ONT or router cracking, privilege escalation, unlocking, or ISP restriction bypass capabilities. Users are responsible for complying with local laws and ISP terms of service.

## Acknowledgements

Built with [PocketBase](https://ganigeorgiev.com/pocketbase/pocketbase), [frp](https://github.com/fatedier/frp), [lego](https://github.com/go-acme/lego), and [modelcontextprotocol/go-sdk](https://github.com/modelcontextprotocol/go-sdk). Traffic analytics and frontend UI components are ported from [neko-master](https://github.com/foru17/neko-master), proxy subscription parsing and compilation workflows are adapted from [neko-cube](https://github.com/serenader2014/neko-cube), and the embedded `frp` engine and tunnel import/conflict logic are adapted from [podux](https://github.com/Derrors/podux); see [NOTICE](NOTICE) for full attributions and license texts.

## License

[MIT](LICENSE). Third-party components and their notices are listed in [NOTICE](NOTICE).
