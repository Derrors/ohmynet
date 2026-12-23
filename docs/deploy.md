# ohmynet 部署指南

ohmynet 提供两种功能完全一致的部署方式：

| 方式 | 适用场景 | 升级方式 |
|---|---|---|
| **`install.sh`（原生二进制 + systemd 系统服务）** | Debian / Ubuntu / 常规 Linux 主机与 NAS | `sudo ohmynet update apply`（Ed25519 签名自更新，支持自动回滚） |
| **Docker Compose（`network_mode: host`）** | 习惯容器化运维的 NAS / Linux 主机 | 更换 `ghcr.io/derrors/ohmynet:<version>` 镜像标签并重建容器 |

> 安全默认：两种部署方式默认均仅监听 `127.0.0.1:8787`。**默认仅监听 `127.0.0.1` 时按设备订阅 `/sub/{token}` 不可用**（`/sub` 仅接受局域网设备直连，且会拒绝本机回环或经 ingress/反代转发的请求）；如需在局域网内使用管理界面或 `/sub` 设备订阅，请将控制面监听绑定到局域网地址（例如 `192.168.1.10:8787`），首次初始化时必须凭 `setup.token` 完成管理员创建，详见「[首次设置保护](#3-首次设置保护setuptoken)」。
>
> 容器网络与 `/sub`、ingress `lan_only` 提示：**按设备订阅 `/sub` 与内置 ingress 的 `lan_only` 路由共用同一套局域网直连判定（拒绝回环、本机地址、mihomo fake-ip 网段 `198.18.0.0/15` / `fc00::/18`、虚拟网卡前缀、容器上联默认网关，以及经 ingress `frp` 监听进入的请求），需要可靠使用时请使用本项目自带的 `network_mode: host` Docker Compose 或 `install.sh` 原生安装**。当运行在容器或 LXC 独立网络命名空间（命名空间内无非虚拟网卡，出口回退到 `veth`/`macvlan`/`ipvlan` 上联口）时，ingress 会在启动日志记告警并在界面展示状态横幅：
> - **Docker 桥接 / LXC `veth`**：经宿主机默认网关转发的连接（如 `docker-proxy`、hairpin、宿主机反代）会被拒绝，但**同一桥接网络内的其他容器在拓扑上与局域网设备无法区分，会被当作局域网对端放行**（若同网络内存在转发公网流量的反向代理，直连限制将随之失效）；当 LXC 桥接到局域网时，同网桥上的局域网设备和其他容器都会被放行；
> - **`macvlan`/`ipvlan`**：虽然保留对端原始源 IP、不会改写源地址，但容器命名空间内看不到宿主机网卡与网桥拓扑，同网段对端仅按当前命名空间拓扑判定，且上联口 IPv4/IPv6 默认网关一律拒绝；
> - 另外，WireGuard 等以 `/32` 地址接入并经路由到达的私网对端会按私网规则放行，如需限制请通过宿主防火墙或路由策略自行把控。
>
> 实时流与反代提示：ohmynet 控制面的 WebSocket / SSE 同源校验以服务端实际协议为准，**默认不信任外部 `X-Forwarded-Proto`**。若你在 ohmynet 前方套用外部 HTTPS 反向代理（如 Nginx、Caddy、Traefik、Cloudflare Tunnel 等由外部终止 TLS 后以明文 HTTP 转发至控制面），请显式配置 `--trusted-proxies` 或环境变量 `OHMYNET_TRUSTED_PROXIES`（逗号分隔的精确 IP 或 CIDR，例如 `127.0.0.1,::1,192.168.1.2/32`，禁止通配网段 `0.0.0.0/0` / `::/0`），并确保反代正确转发 `Host`、`X-Forwarded-Proto` 与 WebSocket 升级头（`Upgrade`、`Connection`）；否则实时流量推送、控制台日志与隧道日志流将被同源校验拒绝。需注意：`--trusted-proxies` 仅用于协议推导（实时流同源校验与 CSP），**不会放宽 `/sub/{token}` 的局域网直连校验**。如不希望配置外部反代，也可直接使用内置 `ingress` 模块。

---

## 1. 方式一：`install.sh`（原生二进制 + systemd）

### 1.1 前置依赖

- 权限要求：安装与卸载须以 `root`（`sudo`）执行；运行态主服务以非特权系统用户/组 `ohmynet` 启动（不固定 UID/GID），特权身份仅用于安装与自更新落盘
- 操作系统与架构：Linux `amd64`（`x86_64`）或 `arm64`（`aarch64`）
- 基础工具：POSIX `sh`、**OpenSSL ≥ 3**（用于 Ed25519 签名校验）、`tar`、`gzip`、`sha256sum`；`curl` 或 `wget` 仅在线安装时需要（离线 `--from-dir` 安装不需要）
- 服务管理：`systemd`（未运行 `systemd` 时脚本会自动退回 `--no-start` 模式仅完成二进制、配置与单元文件落盘，不启动服务或定时器；非 systemd 环境不提供全自动定时自更新）

### 1.2 在线安装

仓库根目录下的 `install.sh` 只是占位提示脚本，**不是** Release 安装器。请始终从目标版本的 GitHub Release 下载对应的独立 `install.sh`（内置发布者标识与 Ed25519 公钥）：

```bash
# 下载发布页中的独立 install.sh（内置发布者标识与 Ed25519 公钥）
curl -fsSLO https://github.com/Derrors/ohmynet/releases/latest/download/install.sh

# 默认安装（监听 127.0.0.1:8787，更新策略 check）
sudo sh install.sh

# 指定版本与监听地址
sudo sh install.sh --version v0.1.10 --listen 192.168.1.10:8787 --update-policy check
```

脚本会在安装任何文件前先下载 `manifest-<target>.json` 与 `.sig`，通过 OpenSSL 3 校验 Ed25519 签名、发布者、版本号、平台、文件体积上限及归档 SHA-256；任意一项失败立即退出，不留半成品。

> 说明：每个官方 Release 还会同步发布已签名的 VPS 端 `ohmynet-agent_<version>_linux_{amd64,arm64}.tar.gz` 及其 `manifest-agent-<target>.json{.sig}`（均汇总于 `SHA256SUMS`）；VPS 侧安装与加固容器部署详见 [docs/agent.md](agent.md)。

### 1.3 离线安装（`--from-dir`）

可将发布目录（包含 `install.sh`、`manifest-<target>.json`、`manifest-<target>.json.sig` 与对应 `.tar.gz`）复制到目标机器后离线安装。离线模式下**同样执行完整的 Ed25519 签名与 SHA-256 校验**：

```bash
sudo sh /path/to/release/install.sh \
  --from-dir /path/to/release \
  --listen 127.0.0.1:8787
```

常用参数一览：

- `--version vX.Y.Z`：指定安装的版本（默认拉取最新稳定版）
- `--listen ADDR`：写入 `/etc/ohmynet/ohmynet.env` 的 `OHMYNET_LISTEN`（默认 `127.0.0.1:8787`，仅首次安装写入；由 `ohmynet.service` 传递给 `ohmynet serve --http`，与直接执行二进制时的 `--http` 参数区分）
- `--from-dir DIR`：从本地目录读取已签名发布物
- `--update-policy off|check|auto`：定时更新策略（默认 `check`）
- `--no-start`：仅安装文件与单元，不启动服务
- `--allow-downgrade` / `--restore-snapshot <id>`：重跑安装脚本执行降级时透传给安全迁移路径
- `--force-reinstall`：**仅当** `/usr/local/bin/ohmynet` 已存在但无法读取其版本号（如旧二进制损坏）时，允许在不创建旧版本快照的情况下覆盖二进制；**绝不跳过 Ed25519 签名 / SHA-256 校验，也不放宽任何降级检查**

### 1.4 目录布局与权限

| 路径 | 属主 | 权限 | 说明 |
|---|---|---|---|
| `/usr/local/bin/ohmynet` | `root:root` | `0755` | 主二进制 |
| `/var/lib/ohmynet` | `ohmynet:ohmynet` | `0700` | 数据根目录（含 `pb_data/`、`traffic.db`、`snapshots/`、`update-status.json`） |
| `/var/lib/ohmynet/master.key` | `ohmynet:ohmynet` | `0600` | 密钥库主加密密钥（仅首次安装生成，重跑/升级绝不覆盖；**请妥善离线备份**） |
| `/etc/ohmynet/ohmynet.env` | `root:ohmynet` | `0640` | 运行环境配置（`OHMYNET_LISTEN`、`OHMYNET_UPDATE_POLICY`，重跑/升级不覆盖） |
| `/etc/ohmynet/install-receipt.txt` | `root:root` | `0644` | 安装回执，记录所安装文件与单元供卸载使用 |
| `/usr/local/share/ohmynet/` | `root:root` | `0755` | 开源许可与声明文件目录 |
| `/usr/local/share/ohmynet/{LICENSE,NOTICE,THIRD_PARTY_LICENSES}` | `root:root` | `0644` | 随发布包分发的开源许可与第三方声明文件 |
| `/etc/systemd/system/ohmynet.service` | `root:root` | `0644` | 主服务单元（以系统用户 `ohmynet` 运行，不固定 UID） |
| `/etc/systemd/system/ohmynet-update.{service,timer}` | `root:root` | `0644` | 每日定时更新检查/应用单元（以 `root` 运行） |

### 1.5 服务加固与托管 mihomo 配置目录授权

`ohmynet.service` 以非 root 系统用户 `ohmynet` 运行，启用了 `NoNewPrivileges=yes`、`ProtectSystem=strict`、`ProtectHome=read-only`、`PrivateTmp=yes`、`PrivateDevices=yes` 等加固选项，并仅授予 `CAP_NET_BIND_SERVICE`（不需要 `CAP_NET_RAW` 或 `NET_ADMIN`）。默认情况下，服务仅对 `/var/lib/ohmynet` 拥有写权限。单元显式配置了 `TimeoutStopSec=60s`（不依赖不同发行版的默认超时），以完整覆盖停机阶段的 Exposure 关停回滚（最长 35 秒）、实时流并发关闭以及 `traffic.db` 最终刷盘。

`install.sh` 不会修改 mihomo 的任何文件或权限。如果您在 ohmynet 中启用了「托管 mihomo 配置」功能，需要手工完成以下两步授权：

1. **添加 systemd drop-in 放行写路径**（可参考仓库中的 `deploy/systemd/mihomo.conf.example`）：

```bash
sudo mkdir -p /etc/systemd/system/ohmynet.service.d
sudo tee /etc/systemd/system/ohmynet.service.d/mihomo.conf >/dev/null <<'EOF'
[Service]
ReadWritePaths=/path/to/mihomo/config
EOF
sudo systemctl daemon-reload
```

2. **授予 `ohmynet` 用户对该目录的最小文件系统读写权限**（二选一）：

- **方式 A（POSIX ACL，推荐，不改变原有属主/属组）**：
  ```bash
  sudo setfacl -R -m u:ohmynet:rwX /path/to/mihomo/config
  sudo setfacl -d -m u:ohmynet:rwX /path/to/mihomo/config
  ```
- **方式 B（共享属组）**：将 `ohmynet` 加入 mihomo 配置目录所属用户组（假设为 `mihomo`），并确保目录及文件具有组读写权限（`0770` / `0660`）：
  ```bash
  sudo usermod -aG mihomo ohmynet
  ```

完成后重启服务生效：

```bash
sudo systemctl restart ohmynet.service
```

### 1.6 ACME 证书文件导出目录授权（可选，`OHMYNET_CERT_EXPORT_ROOT`）

`OHMYNET_CERT_EXPORT_ROOT` 默认为空——**留空仅关闭证书文件导出功能，绝不影响 ACME 证书签发/续签或内置 `ingress` 直接加载证书**。仅当需要将签发/续签的证书同步导出到本机目录供外部程序读取时，才在 `/etc/ohmynet/ohmynet.env`（Docker 部署则在 `docker-compose.yml` 环境变量中）将其设为已存在的授权根目录（如 `/path/to/export-root`）。证书配置中的 `export_dir` 必须为该授权根目录下的相对子目录（禁止绝对路径、`..` 与符号链接逃逸），且不同证书不可指向同一个真实导出目录：创建与更新时均按符号链接解析后的真实路径判重（目录尚不存在时按最长已存在前缀解析），冲突返回 `409 Conflict`；实际导出前还会在真实目录锁内再次复核唯一性，若检测到保存后才建立的符号链接别名冲突，会拒绝写入并产生 `acme.export_failed` 告警。服务启动时也会扫描全部证书配置，若发现存量重复目录（含符号链接别名），将仅记录告警日志并跳过冲突证书的自动残留恢复与重导——**已有的重复配置会导致涉及的这几张证书全部停止导出**，需要运维手动修正 `export_dir` 或清理冲突的符号链接后重新导出。正常导出后在该子目录下固定成对原子替换为 `fullchain.pem` 与 `privkey.pem`（权限 `0600`），任一步失败自动恢复原配对并做目录 `fsync`；若进程在两次替换之间异常中断遗留 `.ohmynet-fullchain-*.{tmp,bak}` 或 `.ohmynet-privkey-*.{tmp,bak}` 残留文件（绝不触碰目录内其他用户文件），服务启动时与下次导出前都会自动执行残留恢复：存在旧 `fullchain` 备份时恢复原一致配对；若原导出前不存在 `fullchain.pem`（无 `fullchain` 备份，即使目录内原本已有旧 `privkey.pem`），则会删除半成品 `fullchain.pem`，绝不留下「新证书 + 旧私钥」的不配对组合；若该证书当前已有有效签发材料且未处于并发签发中，启动恢复还会自动重新成对导出最新文件。

在 systemd `ProtectSystem=strict` 加固下，除设置 `OHMYNET_CERT_EXPORT_ROOT` 外，还需确保授权根目录已存在、为服务单元放行写路径并授予 `ohmynet` 系统用户读写权限：

```bash
sudo mkdir -p /path/to/export-root /etc/systemd/system/ohmynet.service.d
sudo tee /etc/systemd/system/ohmynet.service.d/acme-export.conf >/dev/null <<'EOF'
[Service]
ReadWritePaths=/path/to/export-root
EOF
sudo setfacl -R -m u:ohmynet:rwX /path/to/export-root
sudo setfacl -d -m u:ohmynet:rwX /path/to/export-root
sudo systemctl daemon-reload
sudo systemctl restart ohmynet.service
```

在 Docker Compose 部署下，除在 `environment` 中设置 `OHMYNET_CERT_EXPORT_ROOT=/app/cert-export` 外，还须在 `volumes` 中添加可写挂载（如 `- /path/to/export-root:/app/cert-export`）并确保宿主机目录对容器运行身份 `1000:1000` 可写（`sudo chown 1000:1000 /path/to/export-root`）。

> 维护子命令提示：`superuser` 等 PocketBase 管理子命令同样持有数据目录独占锁，**执行前必须先停止主服务**。在 systemd 部署下请务必以 `ohmynet` 系统用户身份执行，避免在 `/var/lib/ohmynet/pb_data` 下留下 `root` 属主的文件导致服务重启后无法写入：
>
> ```bash
> sudo systemctl stop ohmynet
> sudo -u ohmynet /usr/local/bin/ohmynet superuser upsert admin@example.com '<strong-password>' --dir /var/lib/ohmynet
> sudo systemctl start ohmynet
> ```
>
> 请勿通过 PocketBase 超级管理员后台直接删除 `mihomo_instances` 记录：直接操作底层集合会绕过 ohmynet 的实例删除生命周期钩子（停止流量采集、清理流量历史及级联清理托管配置与代理数据），不受支持；删除 mihomo 实例请始终通过 ohmynet Web 控制台或 `DELETE /api/mihomo/instances/{id}` 接口执行。

---

## 2. 方式二：Docker Compose（`network_mode: host`）

### 2.1 准备与启动

`deploy/docker-compose.yml` 提供了推荐的加固配置（镜像以非 root 用户 `1000:1000` 运行，启用 `read_only: true`、`cap_drop: [ALL]`、`cap_add: [NET_BIND_SERVICE]`、`security_opt: [no-new-privileges:true]` 及 `tmpfs: [/tmp]`）：

```bash
mkdir -p ohmynet/data
cd ohmynet
# 确保宿主机数据目录可被容器内 UID/GID 1000 读写
sudo chown 1000:1000 ./data
```

复制仓库中的 `deploy/docker-compose.yml`（默认已注释可选的 `/mihomo` 挂载行；如需托管 mihomo 配置，再取消注释并改为宿主机真实配置目录）：

```yaml
services:
  ohmynet:
    image: ghcr.io/derrors/ohmynet:${OHMYNET_VERSION:-v0.1.10}
    container_name: ohmynet
    network_mode: host
    restart: unless-stopped
    stop_grace_period: 60s
    read_only: true
    cap_drop:
      - ALL
    cap_add:
      - NET_BIND_SERVICE
    security_opt:
      - no-new-privileges:true
    tmpfs:
      - /tmp:size=64m,noexec,nosuid,nodev
    volumes:
      - ./data:/app/data
      # 托管 mihomo 配置（可选：取消注释并修改为宿主机真实配置目录）
      # - /path/to/mihomo/config:/mihomo
    environment:
      - OHMYNET_MASTER_KEY_FILE=/app/data/master.key
    command: ["serve", "--http", "127.0.0.1:8787", "--dir", "/app/data"]
```

启动服务：

```bash
docker compose up -d
```

> 停机宽限期说明：Compose 模板中显式设置了 `stop_grace_period: 60s`（Docker 默认仅 10 秒）。ohmynet 在收到 `SIGTERM` 后需按依赖顺序完成在途 Exposure 关停回滚（最长 35 秒）、并发关闭活跃 WebSocket/SSE 流以及 `traffic.db` 最终刷盘；若保持默认 10 秒，回滚与刷盘可能被 `SIGKILL` 截断。请勿将该值下调至 45 秒以下。
>
> 维护子命令提示：`superuser` 等 PocketBase 管理子命令同样持有数据目录独占锁，**执行前必须先停止主服务**。在 Docker Compose 部署下，切勿对运行中的容器执行 `docker exec`（会因锁冲突失败），应先停止容器再用一次性容器执行：`docker compose stop ohmynet && docker compose run --rm ohmynet superuser upsert <email> '<password>' --dir /app/data && docker compose up -d`。

### 2.2 关于容器内低端口（`< 1024`）监听与 `ENTRYPOINT` 要求

镜像内 `/usr/local/bin/ohmynet` 已设置文件能力 `cap_net_bind_service=+ep`，构建阶段同时强制检查镜像不含任何 setuid/setgid 文件（`find / -xdev -perm /6000 -type f` 为空），并通过 **exec 形式**的 `ENTRYPOINT ["/usr/local/bin/ohmynet"]` 直接启动 PID 1（VPS 端的 `Dockerfile.agent` 同样基于 `alpine:3.24` 遵循相同的 `setcap` + exec `ENTRYPOINT` + 零 setuid/setgid 加固规范，详见 [docs/agent.md](agent.md)）。

**重要约束**：请保持镜像默认的 exec 形式 `ENTRYPOINT`，**切勿在 Compose 或命令行中使用 shell 包装（如 `sh -c 'exec ...'`）或覆盖 `entrypoint`**。在 Linux 内核 `no_new_privs` 机制下，进程执行 `execve` 时的新 permitted 能力集合会被截断为「文件能力 ∩ 旧 permitted」：

| 运行方式（UID `1000`，`cap_drop: [ALL]` + `cap_add: [NET_BIND_SERVICE]`，`ip_unprivileged_port_start=1024`） | `CapPrm` / `CapEff` | `NoNewPrivs` | ingress 绑定 `443` |
|---|---|---|---|
| **默认配置**：exec 形式 `ENTRYPOINT`，二进制带 `setcap`，开启 `no-new-privileges:true` | `0x400` | `1` | **成功** |
| 经 `sh -c 'exec ...'` 中转，开启 `no-new-privileges:true` | `0` | `1` | **失败（EACCES）** |
| 经 `sh` 中转，关闭 `no-new-privileges` | `0x400` | `0` | 成功 |

标准 Docker（`runc`）在直接 `execve` PID 1 之前会保留 `cap_add` 授予的 `permitted=0x400`，因此默认配置在保持 `NoNewPrivs=1` 的同时可直接监听 `80` / `443`；若中间经过不含 `setcap` 的 `sh`，旧 `permitted` 会被清零，随后的 `ohmynet` 在 `NoNewPrivs=1` 下便无法恢复 `CAP_NET_BIND_SERVICE`。

> **排障说明**：如果日志提示绑定 `< 1024` 端口收到 `EACCES`，请先检查 Compose 配置是否包含 `cap_add: [NET_BIND_SERVICE]` 且未覆盖/用 shell 包装 `entrypoint`。如受限于个别非 `runc` 容器运行时仍无法在 `no-new-privileges:true` 下获得文件能力，可作为排障手段二选一：（1）在宿主机放宽 `sysctl -w net.ipv4.ip_unprivileged_port_start=443`（继续保留 `no-new-privileges:true`）；或（2）在 Compose 中去掉 `security_opt: [no-new-privileges:true]`（此时仍受 `cap_drop: [ALL]`、只读根文件系统及构建期零 setuid/setgid 约束保护）。

### 2.3 容器升级方式

容器内设置了 `OHMYNET_IN_CONTAINER=1`，在容器内运行 `ohmynet update` 会被明确拒绝。升级容器请直接更新版本号并重建：

```bash
# 升级前建议先备份 ./data 目录（停止容器后复制 pb_data 与 traffic.db）
# 示意：请将 v0.2.0 替换为 GitHub Releases / GHCR 中已发布的目标版本号
OHMYNET_VERSION=v0.2.0 docker compose pull
OHMYNET_VERSION=v0.2.0 docker compose up -d
```

---

## 3. 首次设置保护（`setup.token`）

当系统中尚无管理员账号时，控制面会在首次启动时自动在数据根目录生成一次性初始化令牌文件 `setup.token`（24 字节十六进制、权限 `0600`）。

- **所有来源（包括本机回环地址 `127.0.0.1` / `::1`）在调用 `POST /api/auth/setup` 时均必须提供该令牌**，防止经 ingress、frpc 或本机探测进程绕过；
- 令牌明文**绝不会输出到日志、API 响应或审计日志中**；
- 首次创建管理员成功后，令牌文件会被自动删除；已初始化系统启动时也会自动清理任何残留的 `setup.token`；
- 错误令牌校验采用常量时间比较并受登录限流保护。

读取初始化令牌的命令：

- **systemd 部署**：
  ```bash
  sudo cat /var/lib/ohmynet/setup.token
  ```
- **Docker Compose 部署**：
  ```bash
  sudo cat ./data/setup.token
  # 或在容器内读取
  docker exec ohmynet cat /app/data/setup.token
  ```

随后在浏览器打开控制面 `/setup` 页面填入令牌并创建管理员即可。

---

## 4. 签名自更新、自动回滚与降级（systemd 部署）

`ohmynet update` 只能以 `root` 身份在原生部署主机上执行（容器内会拒绝），所有出站请求走系统默认路由、仅允许 HTTPS 与 GitHub 官方发布域名白名单，且仅使用通用 `User-Agent`，不发送任何本机信息。

### 4.1 常用命令

```bash
# 查看当前版本、更新策略及最近一次检查/升级记录
sudo ohmynet update status

# 手动检查最新签名版本并写入 /var/lib/ohmynet/update-status.json
sudo ohmynet update check

# 应用最新签名版本（或指定 --version / 离线 --from-dir；示意中的 v0.2.0 请替换为已发布的目标版本）
sudo ohmynet update apply
sudo ohmynet update apply --version v0.2.0
sudo ohmynet update apply --from-dir /path/to/release --version v0.2.0
```

Web 控制台的「设置 → 关于与更新」页面（管理员与只读用户均可见）会只读展示当前版本、提交哈希、部署方式与 `update-status.json` 状态，并在发现新版本时提示对应的终端升级命令。Web 端不联网检查更新，也不提供任何触发更新的按钮。

### 4.2 定时更新策略

在 `/etc/ohmynet/ohmynet.env` 中配置 `OHMYNET_UPDATE_POLICY`（环境文件解析兼容标准 systemd `EnvironmentFile` 语法，支持 `#`/`;` 注释、行尾 `\` 续行、单/双引号及双引号转义）：

- `check`（默认）：`ohmynet-update.timer` 每日定时拉取并验签最新清单，仅写入状态文件提示，不自动安装；
- `auto`：发现更高语义化版本时自动执行 `apply`（含快照与失败自动回滚）；
- `off`：关闭定时检查（可同时执行 `sudo systemctl disable --now ohmynet-update.timer`）。

### 4.3 安全升级流程与失败自动回滚

每次执行 `ohmynet update apply` 按以下顺序运行，全程由排他锁防止并发执行：

1. 拉取并校验清单 Ed25519 签名、发布者、目标平台、体积上限与归档 SHA-256；校验版本与数据结构迁移规则；
2. 停止 `ohmynet.service`；
3. 检查磁盘剩余空间，对 `traffic.db` 与 `pb_data/` 数据库执行 WAL checkpoint 后，将其完整复制到 `/var/lib/ohmynet/snapshots/<from-version>-<time>/`（最多保留 2 份；跨数据结构降级时**显式保护 `--restore-snapshot` 指定的目标快照不被自动清理**；空间不足时立即中止并恢复启动原服务，不替换二进制）；
4. 原子替换 `/usr/local/bin/ohmynet`，同时将旧二进制保留为 `/usr/local/bin/ohmynet.prev`；
5. 启动 `ohmynet.service` 并在 **60 秒**内轮询 `/api/health`，确认返回 HTTP 200 且版本等于目标版本；
6. **若启动或健康检查失败**：自动停止服务、恢复 `ohmynet.prev` 并通过**两阶段原子切换（`RestoreSnapshot`）**恢复升级前数据快照：
   - 第一阶段先将快照中的 `traffic.db`（含 `-wal`/`-shm`）与 `pb_data/` 完整暂存校验，绝不触碰线上文件；
   - 第二阶段依次备份并原子 `rename` 切换；若任一步失败则自动将已切换部分回滚至原状，且绝不修改 `master.key`、`setup.token`、`update-status.json` 或 `snapshots/`；
   - 仅当二进制与数据快照均恢复成功时才重新拉起旧版本服务；任一恢复失败则**拒绝盲目启动服务**以防版本与 schema 错配损坏数据库，并将详细错误写入 `update-status.json` 提示人工干预；
7. 服务重启完成后，自动将本次升级或回滚记录从 `update-audit-pending.json` 独占认领并补写入不可变审计日志（`system.update.apply`）。若进程在认领补写期间意外崩溃留下 `update-audit-pending.json.draining-<pid>-*` 残留文件，服务启动时的孤儿审计恢复流程（`RecoverOrphanDrainingAudits`）会在检测到原 PID 已退出或文件陈旧超过 5 分钟后将其安全并回待处理队列，避免更新审计丢失。

### 4.4 降级与跨数据结构恢复

- 默认禁止降级；同数据结构版本降级必须显式指定 `--allow-downgrade`（以下以回退到历史版本 `v0.1.0` 为例）：
  ```bash
  sudo ohmynet update apply --version v0.1.0 --allow-downgrade
  ```
- 如果目标版本的 `traffic_db_schema` 或 PocketBase 迁移编号旧于当前数据，必须同时指定升级前自动创建的对应快照 ID（位于 `/var/lib/ohmynet/snapshots/`）。执行过程中，即使触发快照上限清理，用户通过 `--restore-snapshot` 指定的这份快照也会受到保护免被裁剪，随后通过两阶段原子切换完整恢复：
  ```bash
  ls -la /var/lib/ohmynet/snapshots/
  sudo ohmynet update apply \
    --version v0.1.0 \
    --allow-downgrade \
    --restore-snapshot v0.1.0-20261213T040000Z
  ```

> 注意：开发构建（如 `dev`、`m7` 等非 semver 版本）不参与自动版本比较，执行 `apply` 时必须显式传入 `--version vX.Y.Z`。

---

## 5. 卸载与清理（systemd 部署）

使用发布包附带的 `install.sh` 执行卸载：

```bash
# 仅卸载二进制、systemd 单元与文档；保留 /var/lib/ohmynet 数据、/etc/ohmynet 配置与 ohmynet 用户
sudo sh install.sh --uninstall

# 彻底清理：同时删除数据目录（含 master.key 与数据库）、配置目录及 ohmynet 系统用户
# 交互模式下需手动输入 DELETE 确认；非交互脚本必须加 --yes
sudo sh install.sh --uninstall --purge
sudo sh install.sh --uninstall --purge --yes
```

---

## 6. 开源许可与 GeoIP MMDB 说明

- 每个官方发行压缩包内均包含 `LICENSE`、`NOTICE` 与 `THIRD_PARTY_LICENSES`（完整列出 Go 标准库、已编译 Go 依赖模块、前端生产依赖及随包分发的非 npm 静态资源如 `countries-110m.json`）；
- **GeoIP MMDB 数据库不随 ohmynet 发行包或容器镜像分发**。如您启用了本地 GeoIP 模式并通过配置 URL 自动下载或手动放置 MMDB 数据库（例如 MaxMind GeoLite2），请自行查阅并遵守相应数据库提供方的许可协议与使用条款。
