# ohmynet-agent（VPS 端）部署指南

`ohmynet-agent` 是运行在公网 VPS 上的独立单二进制守护进程（无 PocketBase 依赖），内嵌 `frps`（`main` 当前源码随 `go.mod`，现为 `v0.72.1`；已发布的 `ohmynet-agent v0.1.2` 内嵌 `frp v0.72.0`），向家庭侧的 `ohmynet` 提供受控的 frps 配置管理、运行统计与外网入站可达性探测能力。

## 1. 架构与安全模型

- **连接方向**：始终由家庭侧的 `ohmynet` **主动连接** `ohmynet-agent`。agent 永不回连 `ohmynet`，也不保存家庭网络地址。
- **传输加密与双向身份验证**：
  - agent 仅监听 **HTTPS（强制 TLS 1.3）**，不提供明文 HTTP。
  - 首次启动时自动生成独立的 ECDSA P-256 密钥与 10 年自签证书；`ohmynet` 通过 **SPKI SHA-256 公钥指纹固定**认证 agent（指纹不符时在 TLS 握手阶段立即断开，不发送配对码或 token）。
  - 首次配对使用 agent 启动时输出的一次性配对码（160 位随机、15 分钟有效、成功后即作废）换取 32 字节长期随机 token；配对接口在校验配对码前先按来源 IP（IPv6 按 `/64`）限流，不会被来自其他来源的全局失败尝试提前作废；agent 状态文件仅存 token 的 SHA-256 哈希，采用常量时间比对。
- **独立 frps TLS 证书**：agent 另行生成一套与 API 密钥完全隔离的 ECDSA P-256 自签 CA/服务端证书（SAN 固定为 `ohmynet-frps.internal`）专供内嵌 `frps` 使用；`ohmynet` 通过已固定指纹的 `/v1/info` 获取其公开 CA 证书并自动派生给关联的 `frp_server`，使 `frpc` 默认走严格校验的 TLS 连接。
- **最小权限与最小暴露面**：
  - 仅开放受控的 `frps` 配置白名单（`bindPort`、`vhostHTTPPort`、`vhostHTTPSPort`、`subDomainHost`、`auth.token`、`transport.tls.force`、`transport.maxPoolCount`、`allowPorts`、`maxPortsPerClient`、`log.level`）；严禁开放 `webServer`（dashboard）、`httpPlugins`、`sshTunnelGateway`、`enablePrometheus`、`kcpBindPort`、`quicBindPort` 及 `bindAddr`。
  - 入站探测接口（`POST /v1/probe`）默认只允许全局单播公网地址，拒绝回环、私网、链路本地、CGNAT `100.64.0.0/10`、组播、未指定地址、IPv4 映射 IPv6、`fc00::/7` 以及 agent 自身地址，并对每个 token 限制每分钟最多 6 次请求。

## 2. 端口规划与防火墙建议

| 端口（示例） | 协议 | 用途 | 放行建议 |
|---|---|---|---|
| `9443/tcp` | TCP (TLS 1.3) | `ohmynet-agent` HTTPS 管理 API | **仅放行家庭公网出口 IP**（如使用固定出口）；动态 IP 场景建议配合云安全组或非默认高位端口 |
| `7000/tcp` | TCP (frp TLS) | 内嵌 `frps` 控制连接端口（`bindPort`） | 放行家庭侧 `frpc` 来源 |
| `80/tcp`、`443/tcp` | TCP | `frps` `vhostHTTPPort` / `vhostHTTPSPort`（按需） | 仅在托管 HTTP/HTTPS 代理时放行公网 |
| `16000-16100/tcp` | TCP | `frps` `allowPorts` 允许的 TCP 代理端口段（示例） | 仅放行实际规划的 `allowPorts` 范围 |

> 提示：不要在公网放行未使用的端口；建议将 agent API 端口（如 `9443`）与 `frps` 业务端口分开规划。

## 3. 使用 Docker 部署（推荐）

### 3.1 加固镜像特性与构建（支持 `linux/amd64` 与 `linux/arm64`）

仓库提供的 `Dockerfile.agent` 采用最小攻击面加固构建：

- **基础镜像与合规文件**：运行时基于 `alpine:3.24`（仅含 `ca-certificates` 与 `tzdata`），内置 `/usr/local/share/ohmynet-agent/{LICENSE,NOTICE}` 与标准 OCI 镜像标签；
- **固定非 root 运行**：创建系统用户/组 `ohmynet-agent`（固定 UID/GID `65532:65532`），数据目录 `/data` 权限 `0700`；
- **最小文件能力与零 setuid/setgid 校验**：构建阶段对 `/usr/local/bin/ohmynet-agent` 授予 `setcap cap_net_bind_service=+ep`，随后立即卸载临时工具 `libcap-setcap`，并强制校验镜像内零 setuid/setgid 文件（`find / -xdev -perm /6000 -type f` 为空）；
- **exec 形式 `ENTRYPOINT`**：镜像使用 `ENTRYPOINT ["/usr/local/bin/ohmynet-agent"]` 直接启动 PID 1，确保在 `no-new-privileges:true` 下仍可按需继承 `CAP_NET_BIND_SERVICE`。

可直接拉取 GHCR 已发布的多架构镜像 `ghcr.io/derrors/ohmynet-agent:v0.1.2`（`linux/amd64`、`linux/arm64`）。若需在本地源码目录为当前宿主架构构建并加载本地测试镜像（与 GHCR 发布镜像名区分；多架构 `buildx` 仅用于推送到镜像仓库，不会直接加载到本机 Docker daemon），可执行：

```bash
docker build -f Dockerfile.agent -t ohmynet-agent:local .
# 或使用 buildx 为当前宿主架构显式加载到本地 Docker：
# docker buildx build --load -f Dockerfile.agent -t ohmynet-agent:local .
```

### 3.2 准备数据目录并启动容器

容器以非 root 用户（UID/GID `65532:65532`）运行，先确保宿主机挂载目录归属正确且权限为 `0700`：

```bash
mkdir -p /srv/ohmynet-agent/data
chown 65532:65532 /srv/ohmynet-agent/data
chmod 700 /srv/ohmynet-agent/data
```

示例 `docker-compose.yml`（默认使用已发布的 GHCR 多架构镜像，支持通过环境变量 `OHMYNET_VERSION` 覆盖版本；若改为本地构建镜像，请将 `image` 设为 `ohmynet-agent:local`）：

```yaml
services:
  ohmynet-agent:
    image: ghcr.io/derrors/ohmynet-agent:${OHMYNET_VERSION:-v0.1.2}
    container_name: ohmynet-agent
    restart: unless-stopped
    user: "65532:65532"
    read_only: true
    security_opt:
      - no-new-privileges:true
    cap_drop:
      - ALL
    # 若内嵌 frps 需要直接绑定 80 / 443 等 < 1024 特权端口，取消下面两行注释：
    # cap_add:
    #   - NET_BIND_SERVICE
    ports:
      - "9443:9443/tcp"
      - "7000:7000/tcp"
      - "443:443/tcp"
      - "16000-16020:16000-16020/tcp"
    volumes:
      - /srv/ohmynet-agent/data:/data
    command:
      - serve
      - --data=/data
      - --listen=0.0.0.0:9443
      - --frps-bind-addr=0.0.0.0
      - --self-addr=203.0.113.10
      # 若 VPS 同时具有公网 IPv6，请重复传入 --self-addr：
      # - --self-addr=2001:db8::10
```

> **重要（Docker bridge 模式必配 `--self-addr`）**：在容器 bridge 网络中，进程只能看到容器自身的私网网卡地址，无法自动识别宿主机公网 IP。请务必通过 `--self-addr` 传入 VPS 的全部公网 IPv4/IPv6 地址（可重复指定），既用于 `/v1/info` 上报公网能力，也用于防止探测接口经 hairpin 访问宿主机上的其他端口。若容器内未配置 `--self-addr`，启动日志与 `ohmynet` UI 均会给出安全警告。

> **关于低端口（`< 1024`）与 `no-new-privileges:true` 的约束**：如需让内嵌 `frps` 直接监听 `80` / `443`，请仅追加 `cap_add: [NET_BIND_SERVICE]`（绝不要授予 `NET_ADMIN` 或以 `root` 运行），且**务必保持镜像默认的 exec 形式 `ENTRYPOINT`，切勿用 shell 包装（如 `sh -c`）或覆盖 `entrypoint`**。在 Linux `no_new_privs` 机制下，经过不含 `setcap` 的 shell 中转会清空 `CapPrm` 并导致绑定低端口时报 `EACCES`（详见 [docs/deploy.md](deploy.md) §2.2）。

启动后查看首次输出的 SPKI 指纹与一次性配对码：

```bash
docker compose up -d
docker compose logs ohmynet-agent
```

输出示例：

```text
ohmynet-agent v0.1.2 (frp 0.72.0) listening on https://[::]:9443
SPKI_SHA256=sha256:0123456789abcdef...
PAIR_CODE=ABCD-EFGH-IJKL-MNOP-QRST-UVWX-YZ23-4567
PAIR_CODE_EXPIRES_IN=15m
```

## 4. 使用签名发布物与二进制 + systemd 部署

每个官方 GitHub Release（由 `tools/release` 默认 `--with-agent=true` 构建）都会同步发布双平台预编译归档与 Ed25519 签名清单，全部纳入 `SHA256SUMS`：

- `ohmynet-agent_<version>_linux_{amd64,arm64}.tar.gz`（内含 `ohmynet-agent` 二进制、`LICENSE` 与 `NOTICE`）
- `manifest-agent-linux_{amd64,arm64}.json` 与对应的 Ed25519 签名 `manifest-agent-linux_{amd64,arm64}.json.sig`

下载并校验后安装（以 `v0.1.2`、`linux_amd64` 为例）：

```bash
# 1. 下载归档、签名清单与校验和文件
VERSION="v0.1.2"
TARGET="linux_amd64"
BASE="https://github.com/Derrors/ohmynet/releases/download/${VERSION}"
curl -fsSLO "${BASE}/ohmynet-agent_${VERSION}_${TARGET}.tar.gz"
curl -fsSLO "${BASE}/manifest-agent-${TARGET}.json"
curl -fsSLO "${BASE}/manifest-agent-${TARGET}.json.sig"
curl -fsSLO "${BASE}/SHA256SUMS"

# 2. 校验 SHA-256（并可用发布公钥经 OpenSSL 3 校验 manifest-agent-${TARGET}.json.sig）
grep "ohmynet-agent_${VERSION}_${TARGET}.tar.gz" SHA256SUMS | sha256sum -c -
tar -xzf "ohmynet-agent_${VERSION}_${TARGET}.tar.gz"

# 3. 创建专用非 root 用户、数据目录并安装二进制与许可证文件
sudo useradd --system --no-create-home --shell /usr/sbin/nologin ohmynet-agent
sudo install -d -o ohmynet-agent -g ohmynet-agent -m 0700 /var/lib/ohmynet-agent
sudo install -m 0755 ./ohmynet-agent /usr/local/bin/ohmynet-agent
sudo install -d -m 0755 /usr/local/share/ohmynet-agent
sudo install -m 0644 ./LICENSE ./NOTICE /usr/local/share/ohmynet-agent/
```

创建 `/etc/systemd/system/ohmynet-agent.service`：

```ini
[Unit]
Description=ohmynet-agent (VPS companion with embedded frps)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=ohmynet-agent
Group=ohmynet-agent
ExecStart=/usr/local/bin/ohmynet-agent serve --data /var/lib/ohmynet-agent --listen 0.0.0.0:9443 --frps-bind-addr 0.0.0.0
Restart=on-failure
RestartSec=5s
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
ReadWritePaths=/var/lib/ohmynet-agent
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
AmbientCapabilities=CAP_NET_BIND_SERVICE

[Install]
WantedBy=multi-user.target
```

启动并查看指纹与配对码：

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now ohmynet-agent
sudo journalctl -u ohmynet-agent -n 30 --no-pager
```

## 5. 在 ohmynet 中配对与日常运维

1. 打开 `ohmynet` → **设置 → VPS Agent** → 点击「配对 Agent」。
2. 填入名称、Agent 地址（例如 `https://vps.example.com:9443` 或 `https://198.51.100.10:9443`）、上述 `SPKI_SHA256` 指纹与一次性 `PAIR_CODE`。
3. 配对成功后，在 Agent 详情页配置 `frps` 白名单参数与认证密钥，点击「预览变更」核对 diff 后再「应用配置」。
4. 如需重新配对或配对码已过期，可在 VPS 上在线生成新配对码（无需重启服务，旧码立即失效）：
   - Docker：`docker exec ohmynet-agent /usr/local/bin/ohmynet-agent pair-code --data /data`
   - systemd：`sudo -u ohmynet-agent /usr/local/bin/ohmynet-agent pair-code --data /var/lib/ohmynet-agent`

## 6. 安全注意事项

- **状态文件保护**：`<data>/state.json`（权限 `0600`）包含 TLS 私钥与 `frps` 认证 token，请勿上传或共享；文件损坏时 agent 会主动拒绝启动，不会静默重置，避免意外断开现有隧道。
- **切勿在生产环境开启测试开关**：`--allow-private-probe-targets` 仅限离线隔离测试网络使用，生产 VPS 严禁开启；开启后启动日志、`/v1/info` 与 `ohmynet` UI 均会展示显著安全警告。
- **密钥轮换与解除配对**：可在 `ohmynet` UI 中随时执行「换发 Token」（两阶段确认，写库失败不影响旧 token 继续可用）；若因 VPS 离线强制删除了记录，务必在 VPS 上清理旧状态或重新配对并轮换凭据。
