<div align="center">
  <a href="https://github.com/Derrors/ohmynet">
    <img src="docs/images/banner.zh-CN.svg" alt="ohmynet：家庭网络的统一控制面，单 Go 二进制集成可达性、代理、流量分析与只读 MCP" width="100%">
  </a>

  <h3>一个控制面，管好整个家庭网络。</h3>

  <p>
    一个 Go 二进制，跑在你的 NAS 或 Linux 主机上，统一管好服务暴露、代理配置、流量分析与网络诊断。<br>
    不破解光猫、不刷软路由，也不用在五六个零散容器之间手搓联动和排查 TUN 环路。
  </p>

  <p>
    <a href="https://github.com/Derrors/ohmynet/releases/latest"><img src="https://img.shields.io/github/v/release/Derrors/ohmynet?style=flat" alt="Release"></a>
    <img src="https://img.shields.io/badge/Go-1.27-00ADD8?style=flat&logo=go&logoColor=white" alt="Go 1.27">
    <img src="https://img.shields.io/badge/%E5%B9%B3%E5%8F%B0-Linux%20amd64%20%C2%B7%20arm64-0063ff?style=flat&logo=linux&logoColor=white" alt="平台：Linux amd64 与 arm64">
    <img src="https://img.shields.io/badge/MCP-15%20%E4%B8%AA%E5%8F%AA%E8%AF%BB%E5%B7%A5%E5%85%B7-7b61ff?style=flat" alt="MCP：15 个只读工具">
    <img src="https://img.shields.io/badge/%E9%83%A8%E7%BD%B2-systemd%20%C2%B7%20Docker-0ea5e9?style=flat" alt="部署：systemd 与 Docker">
    <a href="LICENSE"><img src="https://img.shields.io/badge/%E8%AE%B8%E5%8F%AF%E8%AF%81-MIT-22c55e?style=flat" alt="许可证：MIT"></a>
  </p>

  <p>
    <a href="#快速开始"><strong>快速开始</strong></a> ·
    <a href="#工作原理"><strong>工作原理</strong></a> ·
    <a href="#mcp-工具"><strong>MCP 工具</strong></a> ·
    <a href="#文档"><strong>文档</strong></a> ·
    <a href="https://github.com/Derrors/ohmynet/releases">版本发布</a> ·
    <a href="README.md">English</a>
  </p>
</div>

## 亮点

<p align="center">
  <img src="docs/images/features.zh-CN.svg" alt="核心三大支柱：一站式可达性编排、代理托管与按设备订阅、流量分析与链路诊断。架构与运维：物理出口隔离（netx）、预览应用与自动回滚、VPS 伴生节点。AI 与安全交付：15 个只读 MCP 工具、签名自更新与回滚、加固单二进制。" width="900">
</p>

- **一条 Exposure 替代五六个工具**：把内网服务按 `frp`、`ipv6`、`hybrid`、UPnP `port_forward` 或 `auto` 策略发布到公网，经差异预览后按安全顺序联动 ACME DNS-01 证书、`ingress` 反代、内嵌 `frpc` 或 UPnP 端口映射与 DDNS（Cloudflare / 阿里云），失败自动逆序补偿回滚（Apply 成功后同步 `mihomo` 直连旁路规则）。
- **完整的 `mihomo` 代理接管与按设备订阅**：统一管理订阅、节点去重、策略组与规则；写入前先展示脱敏 Diff，原子应用且支持一键回滚；自带实时切换/测速/日志控制台，并为每台设备生成可轮换的 `/sub/{token}` 订阅链接（仅支持局域网直连）。
- **出站 + 入站流量分析与链路故障定位**：独立 `traffic.db` 同时记录经过 `mihomo` 的出站流量以及 `ingress` / `frpc` 的入站流量（绝不持久化访客 IP）；周期对比直连与代理路径，直接区分宽带故障、代理节点问题还是 `frp` 断连，并自动发现局域网设备、采集只读光猫状态与绘制逻辑拓扑。
- **天生免疫代理 TUN 与 fake-ip 环路**：直连诊断探测、DDNS、ACME、`frp` 与 Agent 等控制面直连出站流量均经由 `netx` 强制绑定物理网卡并使用自建 DNS，由 `go test` / CI 执行的 Go AST 静态守卫测试锁死（普通 `go build` 不运行测试守卫）。链路诊断的代理对照路径按设计经由已配置的本地回环代理转发，签名自更新下载则按设计通过受限 GitHub HTTPS 白名单客户端走系统路由。
- **变更先预览、失败补偿回滚**：涉及外部系统的配置变更（DDNS、ACME、服务暴露、手动 `frp`、托管 `mihomo` 配置、UPnP 端口映射与 Agent `frps`）走声明式 `Reconciler`（预览 → 应用 → 逆序补偿回滚），凭据全部用 AES-256-GCM 加密存库，配置自动保留加密快照并写入不可变审计日志。按需开启的自动应用、手动 ingress 监听/路由维护与密钥轮换不经预览但仍写审计；`mihomo` 控制台运行期操作不改写配置文件，其中切换节点、刷新/健康检查 provider 与关闭连接写审计，测速受限流保护并仅记调试日志。
- **可选的 VPS 伴生节点（`ohmynet-agent`）**：VPS 上只跑一个轻量二进制，内嵌 `frps`，用 SPKI 公钥固定 TLS + 一次性配对码建立信任，支持从控制面推送 `frps` 配置并做公网入站可达性探测。
- **给 AI 用的只读 MCP 接口**：通过 `ohmynet mcp`（stdio 薄桥）接入 Claude Code 或 Claude Desktop，提供 6 大类 15 个只读工具，按类授权令牌、自动脱敏、60 次/分钟限流、零写工具，放心让 AI 帮你排查家庭网络。
- **单二进制与签名自更新**：`CGO_ENABLED=0` 静态单二进制内嵌 React 前端，非 root 仅保留 `CAP_NET_BIND_SERVICE`；原生部署支持 Ed25519 验签自更新、WAL 快照与 60 秒健康检查失败自动回滚。

## 方案对比

| | **ohmynet** | 零散自拼（DDNS + NPM + frpc + neko-master） | 软路由固件（OpenWrt 等） | 单纯反代（NPM / Traefik） |
| --- | :---: | :---: | :---: | :---: |
| NAS / Linux 单二进制开箱即用 | ✅ | ❌ 4–6 个独立容器/服务 | ❌ 需独立路由器系统 | ⚠️ 仅负责反代层 |
| 免刷路由器、免破解光猫 | ✅ | ✅ | ❌ | ✅ |
| DDNS + 证书 + frp + IPv6 + UPnP 联动 | ✅ 单条 Exposure | ❌ 手工拼接维护 | ⚠️ 各插件分散 | ⚠️ 仅证书与反代 |
| 物理网卡出口隔离（不受 TUN / fake-ip 干扰） | ✅ AST 静态测试守卫（`go test` / CI） | ❌ 开 TUN 容易环路 | ⚠️ 需手配策略路由 | ❌ |
| `mihomo` 配置接管 + 按设备订阅（局域网直连） | ✅ | ❌ | ⚠️ 部分支持 | ❌ |
| 出站 + 入站流量分析与链路故障定位 | ✅ | ⚠️ 仅出站 | ⚠️ 粗粒度统计 | ❌ |
| 变更差异预览、补偿回滚与审计日志 | ✅ | ❌ | ❌ | ❌ |
| 面向 AI 客户端的只读 MCP Server | ✅ 15 个只读工具 | ❌ | ❌ | ❌ |

## 工作原理

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/images/architecture-zh-dark.svg">
    <img src="docs/images/architecture-zh-light.svg" alt="ohmynet 架构图：浏览器经 HTTP/S 与 WebSocket 访问控制面，AI 客户端经 ohmynet mcp stdio 薄桥只读访问；NAS 或 Linux 宿主机内的单 Go 二进制集成可达性、代理托管与观测诊断三大支柱，共享 netx 物理出口、AES-256-GCM 密钥库与 Reconciler，对内联动本机 mihomo、家用路由器、只读光猫与局域网设备，可选连接 VPS 端 ohmynet-agent（内嵌 frps），对外直连物理网卡访问 DNS 与 ACME 服务。" width="900">
  </picture>
</p>

`ohmynet` 运行在家庭 NAS 或 Linux 主机上，直接兼容现有的「运营商光猫 + 家用路由器 + 本机 `mihomo`」网络。控制面直连出站流量（DDNS、ACME、直连探测、`frpc`、VPS Agent）均通过 `netx` 走物理网卡与自建 DNS，绕开本机代理 TUN；链路诊断的代理对照路径按设计经由已配置的本地回环代理转发，签名自更新下载则按设计通过受限 GitHub HTTPS 白名单走系统路由。持久化数据分别保存在 `<dir>/pb_data`（PocketBase SQLite）与 `<dir>/traffic.db`（独立时序 SQLite），密钥由 `<dir>/master.key` 加密保护。

> [!TIP]
> **原生适配运营商原厂设备。** `ohmynet` 对光猫只做只读采集，无需超级管理员破解、无需刷写路由器固件，也无需 `CAP_NET_ADMIN`。

## 快速开始

> [!NOTE]
> **已发布版本与 `main` 文档范围说明**：下方「快速开始」默认安装最新已发布的稳定版本（当前为 `v0.1.2`），而 `main` 分支下的 `docs/` 文档与 [SECURITY.md](SECURITY.md) 描述当前主干实现。尚未发布的行为差异（例如仅子协议传票的 WebSocket 鉴权与服务端回显的 WS 订阅归属字段）请参见 [CHANGELOG.zh-CN.md](CHANGELOG.zh-CN.md) 的 `[Unreleased]` 节，或切换至对应发行标签查看同版本文档（如 `https://github.com/Derrors/ohmynet/tree/v0.1.2`）。

准备一台 Linux 主机或 NAS（`amd64` 或 `arm64`），控制面默认仅监听 `127.0.0.1:8787`。如需让局域网设备拉取按设备订阅 `/sub/{token}`，必须将控制面监听绑定到局域网地址（原生安装通过 `install.sh --listen 192.168.1.10:8787`，直接运行二进制或 Docker Compose 通过 `ohmynet serve --http 192.168.1.10:8787`）；默认仅监听 `127.0.0.1` 时 `/sub` 不可用。

### 1. 安装并启动

**方式一：原生二进制 + systemd（推荐用于常规 Linux / NAS）**

```bash
# 从 Releases 下载内嵌 Ed25519 公钥信任根的独立安装脚本
curl -fsSLO https://github.com/Derrors/ohmynet/releases/latest/download/install.sh
sudo sh install.sh
```

**方式二：Docker Compose（`network_mode: host`）**

```bash
mkdir -p ohmynet/data && cd ohmynet
# 复制或下载 deploy/docker-compose.yml；如需托管 mihomo 配置再取消注释并修改 /mihomo 挂载路径
curl -fsSLO https://raw.githubusercontent.com/Derrors/ohmynet/main/deploy/docker-compose.yml
sudo chown 1000:1000 ./data
docker compose up -d
```

**方式三：从源码构建运行**

```bash
# 需要 Go 1.27+、Node 24+、pnpm 10+
make build
./bin/ohmynet serve --dir ./data
```

<details>
<summary>部署与安全细节</summary>

- **首次初始化令牌**：首次启动仅在 `<dir>/setup.token`（权限 `0600`）生成一次性令牌，**绝不打印到日志**；所有请求（含回环地址）创建首个管理员时均须提供该令牌。
- **最小权限加固**：运行态全程非 root——原生 systemd 部署使用系统用户 `ohmynet`（不固定 UID），控制面容器固定 `1000:1000`，`ohmynet-agent` 容器固定 `65532:65532`（`root` 仅用于安装与自更新落盘，不作为服务运行身份）——仅授予 `CAP_NET_BIND_SERVICE`（用于 `ingress` 绑定 80/443）。生产 `Dockerfile` 镜像内零 setuid/setgid 文件，配合 `no-new-privileges:true` 与 exec 形式 `ENTRYPOINT`。
- **容器桥接网络（`-p`）**：若不使用 `network_mode: host`，请显式传入 `serve --http 0.0.0.0:8787 --dir /app/data`。
- **外部 TLS 反向代理限制**：WebSocket / SSE 同源校验以服务端实际协议为准，不信任外部 `X-Forwarded-Proto`。若在 ohmynet 前套用外部 TLS 终止反代（以 HTTP 转发），实时流量推送、控制台日志与隧道日志流会被同源校验拒绝；如需 HTTPS 访问控制面，请使用内置 `ingress` 模块（详见 [docs/deploy.md](docs/deploy.md)）。
- **签名自更新**：systemd 部署可直接执行 `sudo ohmynet update check` / `sudo ohmynet update apply`（或启用 `ohmynet-update.timer`），失败自动原子回滚二进制与数据快照。
- **VPS 伴生节点（`ohmynet-agent`）**：需要 `frp` 穿透或公网入站探测时，参见 [docs/agent.md](docs/agent.md) 在 VPS 上部署内嵌 `frps` 的加固容器或 systemd 服务。
- 完整安装、托管 `mihomo` 权限配置、备份、回滚与卸载见 [docs/deploy.md](docs/deploy.md)。

</details>

### 2. 读取一次性初始化令牌并登录

```bash
# systemd 安装
sudo cat /var/lib/ohmynet/setup.token

# Docker Compose（在 ohmynet 目录内执行）
sudo cat ./data/setup.token

# 从源码本地运行
cat ./data/setup.token
```

浏览器打开 `http://127.0.0.1:8787`，粘贴一次性令牌创建管理员账号，即可在控制台运行首次网络环境诊断。

### 3. 可选：接入 AI 客户端（只读 MCP）

在 Web UI 的 **设置 → MCP** 创建按类授权的只读令牌，写入 `~/.config/ohmynet/mcp-token`（`chmod 600`），然后在 Claude Code 或 Claude Desktop 中配置 `ohmynet mcp`（完整指南见 [docs/mcp.md](docs/mcp.md)）：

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

接着就可以直接问你的 AI 助手：

> *「帮我看看当前链路诊断状态和过去 24 小时流量最高的域名，再检查一下有没有降级或异常的暴露服务。」*

## MCP 工具

| 授权类别 | 只读工具 |
| --- | --- |
| `diagnostics` | `get_network_profile` · `list_network_reports` |
| `link` | `get_link_status` · `get_link_samples` |
| `traffic` | `get_traffic_summary` · `get_traffic_top` · `get_traffic_trend` · `get_inbound_traffic` |
| `devices` | `list_devices` · `get_device` · `get_topology` |
| `exposure` | `list_exposures` · `get_exposure` · `get_tunnel_status` |
| `audit` | `list_audit_logs` |

全部 15 个工具**严格只读**：只查询已存储快照、不主动发包或修改配置，未授权类别在 `tools/list` 自动隐藏，输出自动脱敏并限制 256 KiB，默认限流 60 次/分钟，每次调用均记入 `audit_logs`。详见 [docs/mcp.md](docs/mcp.md)。

## 常用命令

| 命令 | 作用 |
| --- | --- |
| `ohmynet serve [--http ADDR] [--dir DIR]` | 启动控制面服务与内嵌 Web UI |
| `ohmynet update check \| apply \| status` | 检查、验签并执行自更新或回滚（root / systemd） |
| `ohmynet mcp [--server URL] [--token-file PATH]` | 启动无状态只读 MCP stdio 薄桥供 AI 客户端连接 |
| `ohmynet --dir <dir> traffic import-neko --from <stats.db> --backend-id <id> --instance <instance-id> [--force]` | 从一致性静态拷贝的 `neko-master` 数据库导入历史流量（禁止直指运行中库；`--backend-id` 为源正整数 ID、`--instance` 为目标 `mihomo` 实例 ID、`--dir` 为目标数据根；**执行前须先停止目标 `ohmynet serve`**，全过程持有 `<dir>/.ohmynet.lock` 独占锁；`--force` 仅用于显式覆盖已有流量，不作默认） |
| `ohmynet superuser upsert <email> <password>` | PocketBase 超级管理员维护命令（**执行前须先停止服务**；systemd 部署须执行 `sudo systemctl stop ohmynet && sudo -u ohmynet /usr/local/bin/ohmynet superuser upsert ... --dir /var/lib/ohmynet && sudo systemctl start ohmynet`，避免在 `pb_data` 下留下 root 属主文件；Docker Compose 部署须先停容器再执行 `docker compose run --rm ohmynet superuser upsert ... --dir /app/data`，运行中容器内 `docker exec` 会因数据目录锁失败） |
| `ohmynet-agent serve --data /data --listen 0.0.0.0:9443` | 启动 VPS 端伴生守护进程（内嵌 `frps`） |

## 文档

[安装与自更新](docs/deploy.md) ·
[服务暴露策略](docs/exposure.md) ·
[frp 穿透](docs/tunnel.md) ·
[VPS 伴生节点](docs/agent.md) ·
[流量查询 API](docs/traffic-api.md) ·
[只读 MCP 接入](docs/mcp.md)

开发者与安全：[系统架构设计](docs/design.md) ·
[开发指南](docs/development.md) ·
[流量采集方案评估](docs/evaluations/m6d-traffic-collection.md) ·
[更新日志](CHANGELOG.zh-CN.md) ·
[参与贡献](CONTRIBUTING.md) ·
[安全政策](SECURITY.md)

## 隐私与免责声明

> [!NOTE]
> - **第三方公网 IP 回显说明**：网络诊断（`netdiag`）与 `http_echo` IP 来源默认使用第三方公网 IP 回显服务，探测期间这些服务会看到你的公网 IP。你可以在「诊断 → 网络环境 → 诊断设置」中随时修改或替换为自建回显源。
> - **GeoIP 查询隐私（三种模式）**：可在 `/api/traffic/settings` 中随时切换：
>   - `local_first`（默认）：优先查本地 MaxMind MMDB，仅未就绪或未命中时才会将**公网目标 IP**发往配置的在线 GeoIP API（默认 `https://api.ipinfo.es/ipinfo`）。
>   - `online`：仅使用配置的在线 GeoIP API 查询公网目标 IP。
>   - `local`：严格仅查本地 MMDB，**未命中绝不回退到任何外部服务**。
>   - 所有私有地址、回环、链路本地、CGNAT（`100.64.0.0/10`）、fake-ip（`198.18.0.0/15`）、文档保留段（RFC 5737 / RFC 3849）与组播地址均在本地直接归类，**绝不发往外部**；MMDB 自动下载默认关闭（`geoip_auto_download: false`）。
> - **不提供任何代理服务**：代理模块仅提供配置文件与规则管理能力，不提供、不内置、不推荐任何代理节点、订阅链接或代理服务。
> - **不提供设备破解手段**：本项目不提供任何光猫或路由器的破解、提权、解锁或绕过限制手段；使用者需自行遵守所在国家与地区的法律法规及运营商服务协议。

## 致谢

基于 [PocketBase](https://ganigeorgiev.com/pocketbase/pocketbase)、[frp](https://github.com/fatedier/frp)、[lego](https://github.com/go-acme/lego) 与 [modelcontextprotocol/go-sdk](https://github.com/modelcontextprotocol/go-sdk) 构建。流量采集分析与前端界面组件移植自 [neko-master](https://github.com/foru17/neko-master)，代理订阅解析与编译流程参考改编自 [neko-cube](https://github.com/serenader2014/neko-cube)，内嵌 `frp` 引擎与隧道导入/冲突校验逻辑改编自 [podux](https://github.com/Derrors/podux)；完整署名与许可文本见 [NOTICE](NOTICE)。

## 许可证

[MIT](LICENSE)。第三方组件与声明见 [NOTICE](NOTICE)。
