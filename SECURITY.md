# Security Policy

## Reporting a vulnerability

Please report security vulnerabilities privately through GitHub: **[Report a vulnerability](https://github.com/Derrors/ohmynet/security/advisories/new)** (*Security* tab → *Report a vulnerability*). Do not open a public issue for security defects. Reports in English or Chinese are both welcome.

Please include affected version, deployment mode (systemd / Docker / `ohmynet-agent`), reproduction steps, and any relevant redacted logs. You can expect an acknowledgement within a week.

## Security model and sensitive assets

`ohmynet` is a unified home-network control plane that can manage DNS records, TLS private keys, reverse proxy routes, `frp` tunnels, UPnP port mappings, and `mihomo` configurations. Treat the host running `ohmynet` and its data directory as privileged infrastructure.

| Asset | Location | Protection |
|---|---|---|
| Control plane & Web UI | `127.0.0.1:8787` by default (loopback-only); CORS disabled by default | RBAC (`admin` / `viewer`), IP-bounded login rate limiting, strict CSP (`frame-ancestors 'none'`) |
| First-run setup token | `<dir>/setup.token` (`0600`) | Generated once on first boot, never printed to logs, required even on loopback, constant-time verified, deleted immediately after first admin creation |
| Vault master key | `<dir>/master.key` (`0600`), `OHMYNET_MASTER_KEY_FILE`, or `OHMYNET_MASTER_KEY` | Encrypts all secrets at rest using AES-256-GCM with per-record AAD binding; master key fingerprint mismatch locks secret writes without destroying ciphertext |
| Control-plane database | `<dir>/pb_data/` | PocketBase SQLite storing config metadata, encrypted secret ciphertexts, encrypted snapshots, and immutable `audit_logs` |
| Traffic database | `<dir>/traffic.db` | Standalone SQLite storing outbound/inbound aggregates; visitor source IPs are never persisted |
| Managed `mihomo` config | Opt-in per instance (`manage_config=true`) | Atomic write + rollback via `Reconciler`; systemd unit uses `ProtectSystem=strict` and requires an explicit drop-in `ReadWritePaths` |
| Read-only MCP tokens | Hashed (`SHA-256`) in `mcp_tokens`; client file (`--token-file`, `0600`) | Scoped across 6 read-only categories (`15` read-only tools, zero write tools); `omn_mcp_*` tokens cannot access regular API routes and session JWTs cannot access `/api/mcp/v1/*` |
| VPS companion (`ohmynet-agent`) | `/data` (`0700`, UID/GID `65532:65532`) | HTTPS TLS 1.3 only, ECDSA P-256 cert pinned by SPKI SHA-256, one-time pairing code (15 min TTL, 5 failed attempts revoke), token stored as SHA-256 hash |

## Architectural security boundaries

- **Physical egress isolation (`netx`) + static Go AST guard tests:** Control-plane outbound network probes, DDNS updates, ACME DNS-01 requests, `frp` tunnels, and agent requests go through `internal/netx` bound to the physical NIC and explicit DNS — never raw `http.DefaultClient` or `net.Dial` (only signed self-update downloads intentionally use system routing via an allowlisted GitHub HTTPS client). Static `go/ast` guard tests enforce outbound isolation, module boundaries, `_params` table ownership, UPnP write-action containment, and read-only MCP package isolation on every `go test` and CI run (plain `go build` does not execute test guards).
- **Preview → Apply → Compensating Rollback:** External-system workflows (DNS, ACME, Exposure, manual `frp`, managed `mihomo`, UPnP port mappings, agent `frps`) run through the declarative `Reconciler` with short-lived per-user plans, redacted diffs, automatic reverse compensating rollback on failure, encrypted snapshots, and immutable audit logging (documented exceptions such as opt-in auto-apply, direct ingress edits, secret rotation, and live `mihomo` runtime controls remain audited).
- **Hardened WebSockets, SSE & `/sub/{token}`:** Traffic and console log WebSockets require 30-second one-time tickets passed exclusively via `Sec-WebSocket-Protocol: ohmynet-ticket.<ticket>` (URL `?ticket=` and `?token=` are scrubbed and rejected with `401`), enforce `Origin == Host`, cap concurrent connections per user (`8`) with atomic slot reservation, and immediately close (`4003`) on logout, password change, or user deletion. Tunnel log SSE streams accept authenticated sessions or 30-second one-time `?ticket=` scrubbed prior to logging (never `?token=` JWTs). Per-device subscription endpoints (`/sub/{token}`) are intercepted outside PocketBase routing so raw tokens never enter request logs.
- **Least-privilege runtime:** Both the systemd unit (`ohmynet.service`) and production containers (`Dockerfile`, `Dockerfile.agent`, `alpine:3.24`) run as non-root users, drop all Linux capabilities except `CAP_NET_BIND_SERVICE` (set via exec-form `ENTRYPOINT` + binary `setcap`, with build-time zero setuid/setgid verification), and mount the container root filesystem read-only.
- **Signed self-updates (`ohmynet update`):** Restricted to `root` on systemd hosts (refused inside containers). Verifies Ed25519 signatures over raw manifest bytes before downloading, enforces HTTPS/443 GitHub allowlists on every redirect hop, checks archive size/SHA-256 and safe tar extraction (blocking traversal, symlinks, and zip bombs), snapshots databases via SQLite WAL checkpoints, and rolls back both binary and data atomically if the 60-second post-restart health check fails.
- **Strict repo-wide privacy & key scanner:** `tools/check-fixtures` runs in `make lint` and CI across all non-binary repository text files (Go/frontend source and tests, `testdata/`/`fixtures/`, Markdown docs, i18n locales, deploy/build configs, plus zero-tolerance private-key header scanning on dependency lockfiles `go.sum` and `pnpm-lock.yaml`) using bounded streaming buffers (`64 KiB` window, explicit error on files exceeding `64 MiB` stream or `16 MiB` whole-file test parse limits, and bounded retention of up to `200` cloned diagnostic samples with exact total counts and truncation notice — never silent skip) without following symlinks or opening special files, to block non-reserved IPv4/IPv6 addresses, unsanitized MAC addresses, and PEM/OpenSSH/PGP private key headers from entering the repository.

## Known risks and operator recommendations

- **Back up `master.key` securely offline.** Losing `<dir>/master.key` makes all stored encrypted secrets unrecoverable. Never commit it or include it in untrusted backups.
- **Do not expose the admin UI directly to the public internet.** Keep `--http 127.0.0.1:8787` behind a trusted LAN/VPN or reverse proxy with TLS. Ingress blocks forwarding to the admin port by default unless `allow_admin_ui` is explicitly enabled on a route.
- **Use `network_mode: host` for Docker deployments.** Running behind Docker bridge NAT can rewrite external client source IPs to the bridge gateway address, weakening `lan_only` access control on ingress routes.
- **Public IP echo and online GeoIP privacy:** Network diagnostics and the `http_echo` IP source query third-party IP echo endpoints by default (customizable in **Diagnostics → Network Environment → Settings**). Traffic GeoIP defaults to `local_first` and supports strict `local` mode (never contacts external APIs); private, loopback, CGNAT, fake-ip, documentation, and multicast addresses are always classified locally and never sent externally.
- **UPnP IGD (`port_forward`) scope:** Disabled globally by default and never chosen by `auto`. SSDP discovery verifies `LOCATION` matches both the SSDP packet source IP and the default gateway, and restricts SOAP calls to `AddPortMapping` / `DeletePortMapping` only. On-LAN ARP spoofing is outside this threat model.
- **Read-only MCP transport:** `ohmynet mcp --server http://...` only permits loopback, RFC 1918 / ULA private IPs, or single-label private hostnames. Public IPs and dotted domains require `https://`. Prefer `--token-file` (`0600`) over environment variables.
- **No device cracking or bundled proxies:** `ohmynet` provides read-only ONT status adapters only (no cracking, unlocking, or ISP bypass) and ships no proxy nodes or subscriptions.
