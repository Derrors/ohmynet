# 开发指南

本文档说明 ohmynet 的本地开发环境配置、目录结构、常用命令、鉴权与主密钥约定以及远程 arm64 测试部署流程。

## 1. 环境准备

### 安装 Go 1.27（用户目录，无需 root）

```bash
GO_VERSION="1.27.5"
mkdir -p /tmp/go-dl
curl -fSL -o "/tmp/go-dl/go${GO_VERSION}.linux-amd64.tar.gz" \
  "https://go.dev/dl/go${GO_VERSION}.linux-amd64.tar.gz"
rm -rf ~/.local/go
tar -C ~/.local -xzf "/tmp/go-dl/go${GO_VERSION}.linux-amd64.tar.gz"
rm -rf /tmp/go-dl

# 确保 ~/.local/bin 在 PATH 中，并创建软链
mkdir -p ~/.local/bin
ln -sf ~/.local/go/bin/go ~/.local/bin/go
ln -sf ~/.local/go/bin/gofmt ~/.local/bin/gofmt

go version
```

### 前端工具链

- Node.js 24+
- pnpm 10（`corepack enable && corepack prepare pnpm@10 --activate` 或通过 npm 全局安装）

## 2. 常用命令

| 命令 | 说明 |
|---|---|
| `make web-install` | 安装前端依赖（`cd web && pnpm install --frozen-lockfile`） |
| `make web-build` | 构建前端（含 `tsc --noEmit`、`vite build` 与 `check-bundle-size.mjs`）并同步产物到 `internal/webui/dist/` |
| `make build` | 构建控制面单二进制（含嵌入前端）→ `bin/ohmynet` |
| `make build-arm64` | 交叉编译 `linux/arm64` 控制面单二进制 → `bin/ohmynet-linux-arm64` |
| `make build-agent` | 构建本机架构 VPS Agent 单二进制 → `bin/ohmynet-agent` |
| `make build-agent-amd64` | 交叉编译 `linux/amd64` VPS Agent → `bin/ohmynet-agent-linux-amd64` |
| `make build-agent-arm64` | 交叉编译 `linux/arm64` VPS Agent → `bin/ohmynet-agent-linux-arm64` |
| `make build-all` | 仅构建一次前端，再依次编译全部 4 个目标二进制（`ohmynet` 与 `ohmynet-agent` 的 `amd64`/`arm64`） |
| `make test` | 运行全量 Go 测试（`CGO_ENABLED=0 go test -count=1 ./...`）与前端 Vitest（`cd web && pnpm test`）；在 Linux 上推荐通过 `./tools/ns-run.sh make test` 在无外网隔离命名空间运行 |
| `./tools/ns-run.sh <cmd>` | 非交互测试运行器（Linux 先决条件：`unshare`、`ip`、`python3` 以隔离模式 `-I` 仅用标准库运行，`rootns` 模式另需 `setpriv`）：在仅有 `lo` 与假网卡 `d0` 的隔离网络命名空间、独立会话（`os.setsid`）及内核子进程收割器（`PR_SET_CHILD_SUBREAPER` + 自管道信号唤醒 + `poll` 等待 + `waitpid(-1)` 回收至 `ECHILD`）下监督运行命令（启动负载前先验证 `/proc/self/task/<tid>/children` 枚举能力可用），恢复子进程标准信号处置（含 `SIGPIPE`/`SIGXFSZ`），保留调用方标准输入（含管道与终端 FD 0，不触发后台进程组 `SIGTTIN`）；默认 `userns` 模式同时保留继承的额外文件描述符（FD 3+），而受限 CI `rootns` 模式经 `sudo` 默认 `--close-from` 策略仅保证标准流（FD 0/1/2），不放宽 `sudo` 策略透传额外 FD。嵌套深度仅接受精确字面量 `0`、`1`、`2`（非法文本或超限在启动任何负载前以退出码 `2` 拒绝），受支持的嵌套层在属主私有 `0700` 会话目录（`NS_RUN_SESSION_DIR`）内按祖先令牌直接寻址的 `0700` 子目录（`a.<token>/`）独占创建有界 `0600` 非秘密完成标记并保留专用 `O_CLOEXEC` 回执描述符（流式枚举不扫描无关兄弟，超限时报告 `unknown` 而非无后代；协调状态无法初始化或核验时在启动负载前明确失败，绝不静默降级）。离开回环的 IP 流量计入 `d0` TX（不离开宿主机），`delta != 0` 硬失败；严格区分取消信号「送达」「本地消费」与「逐祖先回执」：单调取消状态贯穿探测、启动、等待、TX 校验与清理（在清理完成后裁定最终退出状态），同一取消请求在单个 runner 实例内只消费一次、重复送达不触发二次清理；嵌套子 runner 消费取消后通过本次独占创建的专用描述符并核验对象身份向各祖先分别追加单字节幂等回执（不可分割写，遇瞬时失败仅在安全兜底上限内重试未成功祖先，永久失败或对象失效停止重试）；正常与异常收尾共用同一以 `ECHILD` 为终点的所有权回收循环，单轮发信号先确定所有已覆盖归属组各送达一次，再仅向未被覆盖的自有 PID 单发送达（已回收组长绝不复用旧缓存组号，失败送达不计入已送达），2s 协作宽限期（如检测到更深层受支持子 runner 已发布回执、已被接管为直接子进程或目录枚举超限则在安全兜底上限内保留有界协作窗口；若回执晚于首轮组播送达，接管后可补发一次定向送达并由内层幂等消费一次）超时后仅对归属本次作业的活跃目标升级 `SIGKILL` 并回收到 `ECHILD`，再校验最终 TX 计数。默认/本机模式只使用无特权 `unshare -rn`（零 `sudo`，失败即退出）；仅显式传入 `OHMYNET_NS_RUN_ALLOW_SUDO=1`（专用于无特权 userns 受限的 CI Runner）时才允许 `sudo -n` 创建隔离 netns，并在配置完成后通过 `setpriv` 一次性降权；调用方白名单环境变量（含 `*_PROXY`）经 `tempfile.mkdtemp` 创建的 `0700` 目录内 `0600` `child.env` 仅在降权后的 `exec_child` 中打开并加载，特权阶段绝不打开 `env_dir` 内任何文件（非秘密会话协调目录路径与祖先令牌直接经可信参数通道传入并在启动前完成 FD 级所有权与权限核验），任何秘密或代理值绝不进入命令行参数或日志。注意：`delta=0` 仅证明观察到的 `d0` 外发包增量为 0，不代表文件系统、宿主 Unix socket 或本地 DNS 缓存服务隔离，测试不得依赖宿主解析代理 |
| `make lint` | 依次执行 `gofmt` 检查、`go mod tidy -diff`、`go vet`、`staticcheck`、`lint-deadcode`（`deadcode -test ./...` 与全模块生产 `deadcode ./...`）、`tools/ns-run.sh` 语法/shellcheck、`tools/check-fixtures` 隐私/私钥扫描、`pnpm typecheck` 与 `pnpm lint`（含 `check-i18n.mjs`）。在无外网 `./tools/ns-run.sh` 环境下运行前，需先在联网环境预缓存工具依赖（`go mod download && go -C tools/lint mod download`） |
| `make dev` | 打印前后端联合开发启动说明 |
| `make clean` | 清理 `bin/`、`web/dist/` 与 `internal/webui/dist/` |

### 本地联合开发

在两个终端中分别启动：

```bash
# 终端 1：后端（默认仅监听 127.0.0.1:8787，默认不启用 CORS）
CGO_ENABLED=0 go run ./cmd/ohmynet serve --dev --dir ./data

# 终端 2：前端（Vite 开发服务器 127.0.0.1:5173，自动代理 /api 与 /_）
cd web && pnpm dev
```

`ohmynet serve` 仅提供 HTTP 控制面监听（不支持域名参数、不提供 `--https` 与自动签发证书；TLS 终止与公网入口由 `ingress` 模块负责）。默认关闭 CORS，仅在确有跨源调试需求时通过 `--origins http://127.0.0.1:5173` 显式开启。

### 调试环境变量（默认均关闭）

- `OHMYNET_ENABLE_FAKE_DNS=1`（或启动时传入 `--dev`）：注册内存模拟 DDNS 服务商 `fake`，用于离线端到端演示与测试；生产默认配置下不可见。
- `OHMYNET_NET_TRACE=1`：输出 `internal/netx` 底层建立连接后的内核实际 `LocalAddr` / `RemoteAddr` 与 DNS 查询追踪日志（不含 URL query 与凭据），用于核验出站绑定与无 fake-ip 泄露。

### `internal/netx` 出网与 DNS 解析约定

所有控制面业务模块（`netdiag`、`ddns`、`acme`、`mihomo`、`proxy`、`traffic`、`geoip`、`device`、`tunnel`、`agent`、`mcp/stdio` 等）的出站 HTTP/WebSocket 与 DNS 解析均统一通过 `internal/netx` 发起（由 `internal/netx/guard_test.go` 的 AST 静态守卫强约束）：

- **常规域名（包含点号 `.`，无论公网域名或 `.local` 等多标签域名）**：强制通过绑定物理出口源地址的自建并行 DNS 解析器向公共 DNS 上游直连查询，不走系统 `resolv.conf` 或 mihomo TUN，且自动拒绝 `198.18.0.0/15` fake-ip 劫持结果；HTTP 客户端复用出口绑定的池化 `http.Transport` 并带出口信息缓存。
- **单标签本地主机名例外（不含点号，如 `localhost` 或 Docker Compose 桥接网络内的容器服务名）**：为了支持容器内通过服务名访问同网络中的 mihomo / 模拟节点，仅此类无点号主机名允许回退至系统/容器内嵌 DNS（`net.DefaultResolver`）；该路径同样写入 `OHMYNET_NET_TRACE`（`kind=dns proto=system-local`），并在拨号前强制拦截任何解析到 fake-ip（`198.18.0.0/15`）的结果。
- **系统路由例外**：仅 `internal/core/update` 在执行签名自更新时允许调用 `netx.NewSystemHTTPClient`（由 AST 守卫限制调用方隔离）。

### 密钥库 `kind` 枚举与凭据格式

通过 `/api/secrets` 管理密钥时，`kind` 仅接受 `internal/core/secret` 定义的以下 **14 种**枚举值（由 `GET /api/secrets` 的 `allowed_kinds` 返回；新建留空默认归入 `generic`）：

| `kind` | 用途 | 作用域与限制 |
|---|---|---|
| `mihomo` | 受管 mihomo controller secret | 仅 `mihomo` 模块可解密 |
| `geoip` | 在线/自定义 GeoIP 服务或下载凭据 | 仅 `geoip` 模块可解密 |
| `maxmind` | MaxMind License Key | 仅 `geoip` 模块可解密 |
| `cloudflare` | Cloudflare DNS API Token | DDNS 与 ACME DNS-01 共用 |
| `aliyun` | 阿里云 DNS OpenAPI 凭据 | DDNS 与 ACME DNS-01 共用 |
| `dnspod` | 预留的 DNSPod 密钥种类（当前**未实现** DNSPod DDNS/ACME 服务商适配） | 密钥库 `kind` 枚举保留；当前可用的 DDNS/ACME 服务商为 Cloudflare 与阿里云 |
| `acme_account` | ACME 账户私钥 | **系统托管**（自动生成，禁止经外部 API 手动新建或修改） |
| `tls_key` | TLS 证书私钥 | **系统托管**（自动生成，禁止经外部 API 手动新建或修改） |
| `basic_auth` | `ingress` Basic Auth 凭据 | 仅 `ingress` 模块可解密 |
| `frp` | `frp` 服务器认证 Token | 仅 `tunnel` / `agent` 模块可解密 |
| `agent` | `ohmynet-agent` 配对换取的长期认证 Token | **系统托管**（自动生成，禁止经外部 API 手动新建或修改） |
| `proxy` | 代理订阅源或上游凭据 | 仅 `proxy` 模块可解密 |
| `device` | 设备适配器凭据（如光猫只读登录凭据） | 仅 `device` 模块可解密 |
| `generic` | 通用凭据 | 默认缺省类型 |

> **引用保护**：删除密钥前会通过各业务模块注入的 `RefChecker`（含 `mihomo`、`ddns`、`acme`、`ingress`、`tunnel`、`agent`、`proxy`、`device`、`traffic` 等）检查活跃引用；仍被引用的密钥禁止删除并返回 `409 Conflict` 及引用清单。

DDNS / ACME DNS-01 凭据值格式（当前实现的正式服务商为 Cloudflare 与阿里云；`fake` 为通过 `OHMYNET_ENABLE_FAKE_DNS=1` / `--dev` 显式启用的开发期内存模拟服务商；`dnspod` 仅作为密钥库预留 `kind`，当前未实现对应服务商适配）：

- **Cloudflare**：直接填写 Bearer API Token 字符串，或 JSON `{"api_token":"..."}`。
- **阿里云 DNS（OpenAPI V3 `ACS3-HMAC-SHA256`）**：填写 JSON `{"access_key_id":"...","access_key_secret":"..."}`（或简写 `access_key_id:access_key_secret`）。

## 3. 目录结构

### 仓库结构

```text
ohmynet/
├── cmd/
│   ├── ohmynet/           # 控制面入口（serve / traffic / mcp / update / superuser）
│   └── ohmynet-agent/     # VPS 端独立守护进程（内嵌 frps，无 PocketBase 依赖）
├── internal/
│   ├── core/              # 核心地基：audit, auth, collections（零依赖集合名常量与边界守卫）, datalock（数据目录独占锁）, notify, planstore, reconcile, redact,
│   │                      # schedule, secret, server (server/wiring/hooks/routes/lifecycle),
│   │                      # settings, snapshot (Myers diff), streamguard（实时流鉴权/同源/吊销/保活）, tlsutil, update, version
│   ├── netx/              # 物理出口绑定、池化 Transport、并行 DNS 解析、追踪、出网 AST 守卫与 ipclass/ 公网地址分类
│   ├── netdiag/           # 网络环境诊断（TUN 检测、只读 UPnP、多源回显、IPv6）与 linkprobe 链路探测
│   ├── ddns/              # DDNS 服务商适配（Cloudflare / 阿里云 / 显式启用的内存 fake）、IP 来源与 Reconciler
│   ├── acme/              # lego DNS-01 证书签发、自动续签与文件导出
│   ├── ingress/           # 统一 TLS 终止与反向代理（direct / frp 监听 + 入站原子计数）
│   ├── tunnel/            # 内嵌 frpc 引擎（frpengine）、隧道编排与入站计数
│   ├── exposure/          # Service 与 Exposure（auto/frp/ipv6/hybrid/port_forward）编排层
│   ├── mihomo/            # managedspec（中性规格）、managed（YAML AST 索引）、runtime 控制台与共享 Hub
│   ├── proxy/             # 代理订阅抓取与解析、编译发布、按设备订阅 /sub/{token}（仅局域网直连）与缓存
│   ├── traffic/           # 独立 traffic.db 采集器、入站流量统计、聚合查询、保留清理、WS 推送与导入
│   ├── geoip/             # 三模式 GeoIP 查询（local_first / local / online）、有界工作池与 MMDB 热加载
│   ├── upnp/              # 中性 UPnP IGD 协议层（SSDP + SOAP）
│   ├── device/            # 设备发现（ARP/NDP、mDNS、SSDP、OUI）、光猫只读适配、UPnP 端口映射与拓扑
│   ├── mcp/               # 只读 MCP 服务端（15 工具、Token、限流、脱敏）与 stdio/ 薄桥
│   ├── agent/             # 控制面侧 VPS Agent 客户端、配对与 frps Reconciler
│   ├── agentd/            # VPS 端 agent HTTPS 服务、内嵌 frps 与入站探测实现
│   ├── agentproto/        # 控制面 ↔ Agent 通信协议与 SPKI 公钥指纹校验
│   └── webui/             # embed.FS 嵌入的前端静态产物目录
├── migrations/            # PocketBase 集合迁移（表结构唯一来源）
├── tools/
│   ├── release/           # 可复现双平台签名发布构建（ohmynet + ohmynet-agent + install.sh + SHA256SUMS）
│   ├── check-fixtures/    # 隐私 IP/MAC 与 PEM/OpenSSH/PGP 私钥头扫描工具
│   ├── lint/              # 独立静态检查工具模块（staticcheck、deadcode）
│   ├── ns-run.sh          # 隔离网络命名空间测试运行器（外发零包门禁）
│   ├── mock-mihomo/       # 合成流量模拟 mihomo controller（压测与精确对账）
│   └── gen-oui/           # IEEE OUI 厂商前缀生成工具
├── web/                   # Vite + React 19 + TypeScript + Tailwind 4 前端与质量校验脚本
├── deploy/                # docker-compose.yml、systemd 单元模板与 arm64 隔离测试脚本
├── Dockerfile             # 控制面容器镜像
├── Dockerfile.agent       # VPS Agent 加固镜像（alpine:3.24 + setcap + 零 setuid/setgid）
└── docs/                  # 设计、部署、开发、暴露、frp 穿透、Agent、流量 API、MCP 与评估文档
```

### 数据库迁移命名约定

`migrations/` 目录是 PocketBase 集合结构的唯一来源。新增迁移文件统一采用如下命名规范：

- 文件名格式：`<序号>_<英文功能描述>.go`（例如 `1700000020_proxy_instance_settings.go`、`1700000021_frp_pending_changes.go`），**不得在文件名中包含内部阶段编号或评审编号**。
- 历史迁移文件保持原文件名不变，避免影响已部署实例的迁移记录匹配。
- 新增迁移必须同时实现可逆的 `up` 与 `down` 函数，并在 `migrations/migrations_test.go` 中覆盖存量数据迁移与回退测试；同时同步更新 `internal/core/update/manifest.go` 中的 `CurrentPBMigration`。
- 业务模块引用集合名称统一导入零依赖包 `internal/core/collections`，禁止在非测试业务代码中直接导入 `migrations`（由 `internal/core/collections/migrations_guard_test.go` 与 `boundary_guard_test.go` 静态守卫强约束）。

### 运行时数据目录布局

通过 `--dir <dir>` 指定数据根目录（默认 `./data`，systemd 部署默认 `/var/lib/ohmynet`）：

```text
<dir>/
├── pb_data/                   # PocketBase 主库与内部文件（data.db / auxiliary.db）
├── master.key                 # 默认主密钥文件（base64 编码的 32 字节，权限 0600）
├── setup.token                # 仅在未初始化期间存在的一次性初始化令牌（权限 0600，初始化后自动删除）
├── geoip/                     # 本地 MaxMind MMDB 文件目录（GeoLite2-City.mmdb / GeoLite2-ASN.mmdb）
├── traffic.db                 # 流量分析（出站 + 入站）独立 WAL 模式 SQLite 文件（不放进 pb_data）
├── snapshots/                 # 签名自更新前自动创建的数据库快照目录（最多保留 2 份）
├── update-status.json         # 自更新最近检查/应用状态（供 Web 只读展示）
└── update-audit-pending.json  # 自更新待补写进 audit_logs 的记录（服务重启后认领落库）
```

## 4. 鉴权、初始化令牌与 PocketBase 管理后台 `/_/`

### 首次初始化令牌（防抢先初始化）

首次以空数据库启动 `ohmynet serve` 时，服务端会生成一次性随机 `setup token`：
- 写入 `<dir>/setup.token`（权限 `0600`），**启动日志仅输出令牌文件路径与读取提示，绝不输出令牌明文或带令牌 URL**；
- systemd 部署可通过 `sudo cat /var/lib/ohmynet/setup.token` 读取，容器部署可通过挂载的 data 目录或 `docker exec <container> cat /app/data/setup.token` 读取。

无论来源是否为回环地址，调用 `POST /api/auth/setup`（或前端 `/setup` 页面）都必须提交该令牌（使用常量时间比较并受按 IP 限流保护）；创建首个管理员成功后，内存令牌与磁盘文件都会立即删除，后续任何初始化调用均被永久拒绝。

### 两套身份与角色控制

ohmynet 严格隔离两套认证身份：

1. **ohmynet 业务用户（`users` 集合）**：面向控制面 Web UI 与业务 API（`/api/secrets`、`/api/audit` 等）。
   - 支持 `admin` 与 `viewer` 两种角色；角色字段为空或未知时按最小权限（`viewer`）处理；
   - 所有写操作（如密钥的创建、更新、删除）均要求 `admin` 角色；
   - 原生 PocketBase `users` 密码登录接口已关闭，统一通过 `/api/auth/login`（带原子账号/IP 限流与审计）登录；
   - 令牌有效期 24 小时；调用 `/api/auth/logout` 时会轮换该用户的 `tokenKey`，因此会**使该用户在所有设备上的全部现有会话同时失效**（不仅限于当前请求携带的令牌）。
2. **PocketBase Superuser（`_superusers` 集合）**：仅用于运维调试访问 PocketBase 内置管理后台 `/_/`，**不可调用 ohmynet 业务 API**（返回 403）。生产与常规运行默认关闭 `/_/` 路由与首次超管安装链接（需显式传入 `--enable-pb-admin` 或 `OHMYNET_ENABLE_PB_ADMIN=1` 才放行）。日常使用无需创建 superuser；由于管理子命令与 `ohmynet serve` 共享数据目录独占锁，**执行 `superuser` 等管理命令前必须先停止运行中的服务**：

```bash
# 本地开发部署：先停服务，再执行维护命令
./bin/ohmynet superuser upsert admin@example.com '<strong-password>' --dir ./data

# systemd 部署：先停服务，并以 ohmynet 系统用户身份执行（避免在 pb_data 下留下 root 属主文件），完成后再启动服务
sudo systemctl stop ohmynet
sudo -u ohmynet /usr/local/bin/ohmynet superuser upsert admin@example.com '<strong-password>' --dir /var/lib/ohmynet
sudo systemctl start ohmynet

# Docker Compose 部署：不能对运行中容器执行 docker exec（会因数据目录锁失败），
# 需先停止容器再通过一次性容器执行
docker compose stop ohmynet
docker compose run --rm ohmynet superuser upsert admin@example.com '<strong-password>' --dir /app/data
docker compose up -d
```

> 禁止在 `/_/` 管理后台中手工修改集合字段或 API 规则；所有表结构变更必须通过 `migrations/` 管理。

## 5. 主密钥管理与混合密钥防护

主密钥按以下优先级加载：

1. 环境变量 `OHMYNET_MASTER_KEY`（base64 编码的 32 字节）；
2. 环境变量 `OHMYNET_MASTER_KEY_FILE` 指向的文本文件（首尾空白自动忽略，文件权限不得宽于 `0600`）；
3. `<dir>/master.key`；**仅当 `secrets` 集合为空时**才会以 `O_CREATE|O_EXCL` 和 `0600` 权限自动生成，并在日志中告警提醒备份路径（绝不打印密钥内容）。

保护机制：
- **主密钥丢失保护**：若 `secrets` 集合中已存在加密记录但找不到任何主密钥来源，服务端将**直接报错退出**，提示需要恢复 `<dir>/master.key` 或环境变量，绝不静默生成新密钥。
- **主密钥指纹校验**：首次加载主密钥时会将其单向指纹（`HMAC-SHA256` 前 16 字节 hex）持久化在内部 `_params` 表中。后续启动若加载了与指纹不一致的主密钥，服务不崩溃且保留全部原密文，但会进入「主密钥不匹配」保护态：拒绝新建密钥或修改密文值，`/api/health` 返回 `secrets_key_mismatch: true`，前端密钥库页面展示警告横幅。

> **重要提示**：请务必妥善备份主密钥，丢失后无法解密历史凭据。

## 6. 容器运行说明

- 根目录 `Dockerfile` 与 `deploy/arm-test/Dockerfile.runtime` 均以非 root 用户 `1000:1000` 运行。若以宿主机目录 bind-mount 挂载 `/app/data`，请确保宿主机目录对 UID/GID `1000:1000` 可写。
- 根目录 `Dockerfile` 使用 exec 形式 `ENTRYPOINT ["/usr/local/bin/ohmynet"]` 与默认 `CMD ["serve", "--http", "127.0.0.1:8787", "--dir", "/app/data"]`，默认仅监听容器内 `127.0.0.1:8787`，适用于 `network_mode: host` 生产部署。如果在默认桥接网络或隔离测试环境中配合 `-p 127.0.0.1:8787:8787` 端口映射，请显式覆写命令为 `serve --http 0.0.0.0:8787 --dir /app/data`（不要将 `0.0.0.0` 设为生产默认值）。

## 7. 远程 arm64 隔离部署测试

`deploy/arm-test/` 提供用于在远程 arm64 主机上进行隔离验证的 Compose 与脚本：

- 项目名固定为 `ohmynet-test`，容器、卷、网络均以 `ohmynet-test` 为前缀；
- 不使用 `host` 网络，不接触宿主机其他容器、反向代理或防火墙；
- 端口仅绑定 `127.0.0.1`（默认 `18787`），通过 SSH 隧道访问；
- 目标主机**没有默认值**，需通过环境变量或命令行参数传入（可将真实主机保存在不入库的 `.local/arm.env` 中）。

```bash
# 示例（使用占位主机名；实际测试时请传入真实 SSH 配置名）
TARGET_HOST=user@example.com OHMYNET_PORT=18787 ./deploy/arm-test/deploy.sh

# 读取一次性初始化令牌（首次部署时）
ssh user@example.com 'sudo docker exec ohmynet-test-app cat /app/data/setup.token'

# 通过本地隧道访问
ssh -N -L 18787:127.0.0.1:18787 user@example.com
# 浏览器打开 http://127.0.0.1:18787

# 验证完成后清理隔离环境
ssh user@example.com 'cd ~/ohmynet-test && sudo docker compose -p ohmynet-test down -v && cd ~ && rm -rf ~/ohmynet-test'
```

## 8. 流量历史导入、并行对照与模拟压测

流量模块 API 与 WebSocket 契约、以及与 `neko-master@a45e01de4f78` 的行为差异清单见 [docs/traffic-api.md](traffic-api.md)。

### 8.1 从 neko-master 历史库导入（`import-neko`）

> **重要安全警告**：**严禁将 `--from` 直接指向正在运行的 `neko-master` 数据库文件**。必须先停止 `neko-master`，或先用 `cp` 同时复制 `stats.db`、`stats.db-wal` 和 `stats.db-shm` 到静态快照目录并对副本执行完整性校验后再导入。作为纵深防御，`ohmynet traffic import-neko` 内部还会把源文件只读暂存到目标数据目录下的 `<dir>/.import-tmp-*`（避免占用小型 tmpfs），在复制前后比对 `db` 和 `-wal` 的 `stat`（size、mtime、inode，不一致重试最多 3 次，仍不一致则报错）并执行 `PRAGMA integrity_check`；同时导入全过程持有 `<dir>/.ohmynet.lock` 排他锁（防止 `ohmynet serve` 运行中导入或在导入中途启动）；共享缓存表 `geoip_cache` 使用 `INSERT OR IGNORE` 不覆盖目标库已有缓存（目标库已退役独立 `asn_cache` 表；若源库包含 `asn_cache`，仅只读补齐新导入 `geoip_cache` 行的缺失 ASN 字段，不导入纯 ASN 行）；累计表与 `rule_proxy_map` 的 `last_seen` 统一规整为规范 UTC，缺失或损坏时间赋予导入时刻一次性宽限。

```bash
# 1. 复制完整 WAL 文件三件套到独立副本目录
mkdir -p /tmp/neko-snapshot
cp /path/to/neko-master/data/stats.db /tmp/neko-snapshot/
cp /path/to/neko-master/data/stats.db-wal /tmp/neko-snapshot/ 2>/dev/null || true
cp /path/to/neko-master/data/stats.db-shm /tmp/neko-snapshot/ 2>/dev/null || true

# 2. 对副本执行完整性校验（必须返回 ok，否则重新复制）
sqlite3 /tmp/neko-snapshot/stats.db "PRAGMA integrity_check;"

# 3. 查出副本中的 backend_id，并导入到 ohmynet 指定的受管实例 ID
sqlite3 /tmp/neko-snapshot/stats.db "SELECT id, name FROM backend_configs;"
./bin/ohmynet --dir ./data traffic import-neko \
  --from /tmp/neko-snapshot/stats.db \
  --backend-id 1 \
  --instance <ohmynet-instance-id>
# 若目标实例已有历史流量，默认拒绝覆盖；确需覆盖时显式传 --force
```

### 8.2 历史并行对照与评估工具（本地归档标签 `archive/eval-tools` / 公开提交 `ac6ecf72f80d08ddcd21c4225cb3306f5e4e0bf2`）

原用于并行对照与流量采集评估的一次性工具（`tools/traffic-compare`、`tools/collect-bench`、`tools/inbound-bench`）已随评估结项从主干移除；生产流量采集、500 ms 采样与入站计数实现位于 `internal/traffic/`、`internal/ingress/` 与 `internal/tunnel/`。

- **本地复现入口**：如本地仓库保留了仅本地归档标签 `archive/eval-tools`，可直接基于该标签创建临时只读工作树；
- **公众克隆只读检出替代**：该归档标签不随远端公开，公众克隆可直接检出已在 `main` 历史中的同一提交 `ac6ecf72f80d08ddcd21c4225cb3306f5e4e0bf2`（内含全部三个工具目录）：

```bash
# 本地归档标签（仅本地存在）：
# git worktree add --detach /tmp/ohmynet-eval archive/eval-tools

# 公众克隆（main 历史中同一提交）：
git worktree add --detach /tmp/ohmynet-eval ac6ecf72f80d08ddcd21c4225cb3306f5e4e0bf2
cd /tmp/ohmynet-eval
go run ./tools/traffic-compare --help
# 使用完毕后清理工作树
git worktree remove /tmp/ohmynet-eval
```

> **隐私提示**：真实环境下的对照报告包含真实域名与 IP，只允许保存在仓库外临时目录中，绝不可提交进仓库。

### 8.3 模拟 mihomo 压力测试（`tools/mock-mihomo`）

`tools/mock-mihomo` 仅生成合成连接（`example.com` 子域名、RFC 5737 / RFC 3849 文档地址段与 `192.168.1.0/24`），提供 `/version`、`/connections`（WebSocket 每秒推送）、`/stats`（精确累计统计与理论关闭损失）以及 `POST /freeze`（冻结流量便于采集端刷盘后精确对账）。

在远程 arm64 隔离环境配合 `deploy/arm-test/Dockerfile.mock` 与 `deploy/arm-test/docker-compose.mock.yml` 使用时，需先在开发机交叉编译并将产物命名为 `mock-mihomo` 上传到同一构建上下文目录，再与基础 `docker-compose.yml` 叠加启动（mock 端口**不发布**到宿主机，仅在 `ohmynet-test-net` 桥接网络内供 `ohmynet-test-app` 连接）：

```bash
# 1. 本地交叉编译 arm64 二进制（输出文件名须与 Dockerfile.mock 中的 COPY mock-mihomo 一致）
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -o mock-mihomo ./tools/mock-mihomo

# 2. 将 mock-mihomo 与 deploy/arm-test/Dockerfile.mock、deploy/arm-test/docker-compose.mock.yml
#    上传到目标主机同一隔离测试构建上下文目录（例如 ~/ohmynet-test/，该目录已有基础 docker-compose.yml）
scp mock-mihomo deploy/arm-test/Dockerfile.mock deploy/arm-test/docker-compose.mock.yml user@example.com:~/ohmynet-test/

# 3. 在目标主机将 docker-compose.mock.yml 叠加到基础 docker-compose.yml 上构建并启动
ssh user@example.com 'cd ~/ohmynet-test && sudo docker compose -p ohmynet-test -f docker-compose.yml -f docker-compose.mock.yml up -d --build'
```

## 9. 质量守卫与本地签名发版构建

### 9.1 架构 AST 静态守卫

ohmynet 使用 `go/ast` 单元测试在每次 `go test` 时强约束关键安全与模块边界：

- **统一出网与协议隔离（`internal/netx/guard_test.go`）**：
  - 禁止控制面生产代码与严格业务包绕过 `internal/netx` 直接构造 `http.Client`/`http.Transport`/`net.Dialer`/`net.Resolver`/`tls.Dialer` 或调用 `net/http` 默认出网入口；
  - 禁止 `internal/netx` 生产代码使用 `SOCK_RAW` 或原始 ICMP 套接字；
  - 限制 `netx.NewSystemHTTPClient` 仅允许 `internal/core/update` 调用；
  - 限制全仓库 UPnP 写动作（`AddPortMapping` / `DeletePortMapping`）仅允许出现在 `internal/device/adapter/upnpigd/`，其余禁止动作全仓禁用。
- **模块边界守卫**：
  - `internal/mcp/guard_test.go`：禁止 `internal/mcp` 导入任何业务写路径包、强校验 `*Reader` 方法仅以 `Get`/`List`/`Query` 开头，且 `internal/mcp/stdio` 禁止导入 PocketBase / `dbx` 或业务包；
  - `internal/exposure/ast_guard_test.go`、`internal/agent/ast_guard_test.go`、`internal/tunnel/ast_guard_test.go`、`internal/proxy/ast_guard_test.go`、`internal/mihomo/runtime/ast_guard_test.go`、`internal/device/adapter/{upnpigd,zteont}/guard_test.go`、`internal/netdiag/linkprobe/guard_test.go`：各自守卫对应模块的只读/写路径隔离与跨模块依赖边界。

### 9.2 全仓隐私与私钥头扫描（`tools/check-fixtures`）

```bash
CGO_ENABLED=0 go run ./tools/check-fixtures .
```

该工具已集成到 `make lint` 与 CI 中，采用有界滑动窗口（`64 KiB`）流式扫描全仓库所有非二进制文本文件（Go 生产与测试源码、前端源码/测试/i18n/脚本、`testdata/`/`fixtures/`、Markdown 文档以及部署/构建配置；跳过 `.git` 目录与 worktree `.git` 指针文件、构建产物；不跟随符号链接、不打开 FIFO/设备等特殊文件；无单行长度截断）。单文件显式资源上限为：通用/fixture/锁文件流式扫描 `64 MiB`、需整文件 AST/词法解析的 `*_test.go` / `*.test.ts(x)` 文件 `16 MiB`——超过上限时工具直接返回显式错误（退出码非 0），绝不静默跳过；诊断输出仅独立拷贝并保留最多 `200` 条短样本，同时统计精确总违规数，超限时打印明确截断提示并保持非 0 退出。按分层策略强拦截：
- **测试固件与结构化内联 fixture**（`testdata/`、`fixtures/`，以及 `*_test.go`、`*.test.ts`、`*.test.tsx` 中的多行/对象内联 fixture）：执行最严格允许名单，仅放行 RFC 5737（`192.0.2.0/24`、`198.51.100.0/24`、`203.0.113.0/24`）、RFC 3849（`2001:db8::/32`）、`192.168.1.0/24`、回环、知名公共 DNS 以及占位 MAC（`02:00:00:xx:xx:xx`、RFC 7042 `00:00:5e:00:53:xx`、全零/广播）；**绝不接受整行 `check-fixtures:ignore` 豁免**；
- **单行测试向量**（`*_test.go`、`*.test.ts`、`*.test.tsx`）：额外放行 IANA 特殊用途协议边界段（含 `100.64.0.0/10`、`192.88.99.0/24`、`198.18.0.0/15`、`fc00::/7`、`fe80::/10` 等）及同行 `check-fixtures:ignore` 显式豁免注释；
- **生产源码、文档、i18n 语言包与配置**：除严格允许名单外，仅放行标准协议规范中带 CIDR 前缀长度的保留网段基址（如 `100.64.0.0/10`、`198.18.0.0/15`、`192.88.99.0/24`、`fc00::/7`、`fe80::/10`）、标准组播协议地址（SSDP `239.255.255.250`/`ff02::c`/`ff05::c`、mDNS `224.0.0.251`/`ff02::fb`）与固定协议常量（云元数据 SSRF 阻断地址及默认公共 DNS IPv6 上游），任何具体主机地址、非保留公网 IP 或非占位 MAC 一律报错；
- **依赖锁文件（`go.sum`、`pnpm-lock.yaml`）**：跳过哈希值引发的 IP/MAC 误报，但**保留完整的私钥头零容忍检查**并计入已扫描文件数；
- **私钥头零容忍**：全仓文本文件（含锁文件）严禁任何 PEM / OpenSSH / PGP 私钥头（防误提交真实私钥）。

### 9.3 前端质量守卫（`web/scripts/`）

- **i18n 严格对齐（`web/scripts/check-i18n.mjs`）**：已集成至 `cd web && pnpm lint`（可单独运行 `pnpm check:i18n`），校验 `zh.json` 与 `en.json` 的键集合完全一致且 `{{var}}` 插值占位符一一匹配，并静态扫描源码中的 `t(...)` 调用防止缺失键。
- **可达性与死代码守卫（`web/scripts/check-unused.mjs`）**：已集成至 `cd web && pnpm lint`（可单独运行 `pnpm check:unused`），基于 TypeScript 编译器 AST 与 `tsconfig.json` 路径解析，从 `src/main.tsx`、环境类型声明（`*.d.ts` / `*.d.mts`）、`vite.config.ts` 及测试入口出发，区分运行时模块求值边与按需导出符号消费，拦截不可达文件、仅测试可达的业务文件、未引用导出与未登记的仅测试导出；白名单强制按精确 `<路径>::<符号>` 逐项登记且要求存在真实测试消费者，自动校验过时或失效条目。
- **Bundle 体积与依赖图守卫（`web/scripts/check-bundle-size.mjs`）**：已集成至 `cd web && pnpm build`（可单独运行 `pnpm check:bundle`），结合 Vite 构建产出的 `bundle-graph.json` 静态依赖图与内容/包指纹强校验：
  - 首屏 JS（入口 shell、登录页、概览页）gzip ≤ 250 KB；
  - 单 chunk gzip ≤ 300 KB 且未压缩 raw ≤ 500 kB；
  - 单路由静态懒加载增量 gzip ≤ 300 KB（其中 `link-diagnostics-page` 自身 chunk ≤ 30 KB；路由内按需动态懒加载子模块如规则流向图在真实触发加载时单独计入按需增量）；
  - 重型特性块（`recharts` / `xyflow` / `world-map` / `country-flags`）绝不静态进入首屏，且非图表重型块（`xyflow` / `world-map` / `d3-zoom-kit`）的完整静态传递闭包绝不依赖 Recharts 专属代码或包（与 Recharts 解耦后的共享 `d3` 基础工具与 React 除外）。

### 9.4 本地构建签名发布物（`tools/release`）

`tools/release` 用于构建可复现的双平台（`linux_amd64`、`linux_arm64`）Ed25519 签名发布物（默认 `--with-agent=true`，同时打包并签名 `ohmynet` 与 `ohmynet-agent`）：

```bash
# 生成测试用 Ed25519 私钥（切勿放入仓库目录或提交到 git！）
openssl genpkey -algorithm ED25519 -out /tmp/ohmynet-test-release.pem
chmod 600 /tmp/ohmynet-test-release.pem

# 构建本地签名发布物到临时目录
CGO_ENABLED=0 go run ./tools/release \
  --version v0.1.4 \
  --key /tmp/ohmynet-test-release.pem \
  --out /tmp/ohmynet-release-out
```

输出目录将包含：
- `ohmynet_<version>_linux_{amd64,arm64}.tar.gz`、`manifest-linux_{amd64,arm64}.json` 及 `.sig`；
- `ohmynet-agent_<version>_linux_{amd64,arm64}.tar.gz`、`manifest-agent-linux_{amd64,arm64}.json` 及 `.sig`（传入 `--with-agent=false` 可跳过）；
- 绑定发布者与公钥的独立 `install.sh` 与汇总校验文件 `SHA256SUMS`。

`go run ./tools/release` 参数说明（完整列表可运行 `go run ./tools/release --help` 查看）：

| 参数 | 必填 / 默认值 | 说明 |
|---|---|---|
| `--version` | **必填** | 带 `v` 前缀的 SemVer 发布标签（如 `v0.1.4`） |
| `--key` | **必填** | Ed25519 私钥文件路径（仅存本地临时或 CI Secret，绝不提交进仓库） |
| `--out` | **必填** | 发布产物输出目录（存放归档、清单、`.sig`、`install.sh` 与 `SHA256SUMS`） |
| `--publisher` | 可选，默认 `Derrors/ohmynet` | 写入清单与 `install.sh` 的发布者 `owner/repo` 标识 |
| `--repo-root` | 可选，默认 `.` | 源码仓库根目录（定位源码、`web/`、`LICENSE`/`NOTICE` 等输入文件，与 `--out` 输出目录不同） |
| `--targets` | 可选，默认 `linux_amd64,linux_arm64` | 逗号分隔的目标平台列表 |
| `--pubkeys` | 可选，默认空 | 密钥轮换过渡期附加的 64 位十六进制 Ed25519 公钥 CSV |
| `--min-supported-from` | 可选，默认空 | 允许自动升级至该版本的最低起点版本号 |
| `--commit` | 可选，默认当前 `HEAD` 短哈希 | 注入构建版本的提交哈希 |
| `--build-time` | 可选，默认 `HEAD` 提交时间 | 确定性 RFC3339 构建时间戳 |
| `--skip-web-build` | 可选，默认 `false` | 跳过前端构建，直接复用现有 `internal/webui/dist` |
| `--with-agent` | 可选，默认 `true` | 同时构建并签名 `ohmynet-agent` 归档与清单 |

### 9.5 GitHub Actions 自动签名发版与 GHCR 镜像发布（`.github/workflows/release.yml`）

推送符合 `vX.Y.Z`（或预发布 `vX.Y.Z-rc.1`）格式的 Git 标签后，`.github/workflows/release.yml` 会按顺序执行四阶段流程（发布新稳定版前同步将 `deploy/docker-compose.yml`、`docs/deploy.md` 与 `docs/agent.md` 中的示例默认镜像标签更新至同一稳定版，仓库离线文档一致性测试会校验其保持一致）：

1. **`verify`**：校验 SemVer 标签格式、核对 `CHANGELOG.md` 与 `CHANGELOG.zh-CN.md` 均包含对应的 `## [X.Y.Z]` 章节，并运行完整的 `make lint` 与 `make test`；
2. **`release-build`**：读取仓库 Secret `OHMYNET_RELEASE_SIGNING_KEY`（推荐使用 `openssl genpkey -algorithm ED25519` 生成的离线 Ed25519 私钥，绝不提交进仓库），调用 `tools/release` 构建双平台 `ohmynet` + `ohmynet-agent` 签名发布物、`install.sh` 与 `SHA256SUMS`，在 Runner 内独立完成 `sha256sum -c`、OpenSSL 3 `-rawin` 验签与 `shellcheck` 检查、清理临时私钥文件，并将校验通过的发布包暂存为短期工作流制品（不提前公开 GitHub Release）；
3. **`docker`**：在 `release-build` 成功后并行构建并推送 `linux/amd64` + `linux/arm64` 多架构镜像至 `ghcr.io/<owner>/ohmynet` 与 `ghcr.io/<owner>/ohmynet-agent`（仅稳定版更新 `:latest` 与 `:vX.Y` 标签）；
4. **`publish`**：仅在签名制品与双架构镜像全部成功后，下载暂存制品并再次校验 `SHA256SUMS`，随后正式创建公开 GitHub Release（避免镜像构建失败时留下残缺的公开发布）。

可选仓库变量（Repository Variables）：
- `OHMYNET_EXTRA_PUBLIC_KEYS`：密钥轮换过渡期附加的 64 位十六进制 Ed25519 公钥 CSV（透传给 `--pubkeys`）；
- `OHMYNET_MIN_SUPPORTED_FROM`：可选最低升级起点版本号（透传给 `--min-supported-from`）。

## 10. 安全边界说明

- **SSDP / UPnP IGD 发现与端口映射边界**：`netdiag` 与 `upnp_wan` 仅执行只读 UPnP SOAP 动作，`port_forward` 端口映射写动作严格限定在 `internal/device/adapter/upnpigd/`（受全局开关与 AST 守卫双重约束），并严格校验 `LOCATION` 必须为等于 SSDP 应答发送方地址的 IP 字面量（且位于出口子网内；`upnp_wan` 与端口映射额外要求等于默认网关）、`controlURL` 必须与 `LOCATION` 同源并禁用 HTTP 重定向。需明确：**SSDP 发送方地址可被伪造，但劫持需要 ARP 欺骗，超出防护边界**。
- **mihomo 控制器访问边界**：`internal/mihomo` 的默认控制器客户端内置只读白名单（仅允许 `GET` 与 WebSocket `GET /connections`），强制通过 `Authorization: Bearer <secret>` 请求头传递密钥；配置写入（`internal/mihomo/managed`）与控制台运行时操作（`internal/mihomo/runtime`）各自走独立受控白名单接口，要求管理员权限、显式配置开关（写配置需开启 `manage_config`）、限速与完整审计。
- **实时流鉴权边界（`internal/core/streamguard`）**：流量 WebSocket（`/api/traffic/ws`）、代理控制台日志 WebSocket 与隧道日志 SSE 统一采用短期（30 秒）一次性会话绑定票据；WebSocket 票据仅通过 `Sec-WebSocket-Protocol` 子协议传递，SSE 查询串票据在日志记录前强制擦除；同源校验以服务端实际协议（TLS、本机 ingress 覆写的内部协议头，或命中管理员显式配置的 `--trusted-proxies` / `OHMYNET_TRUSTED_PROXIES` 白名单时的外部 `X-Forwarded-Proto`）为准，默认绝不信任未授权来源的 `X-Forwarded-Proto` 或 `Origin` 自身协议；用户登出、改密或被删除时立即吊销票据并以 `4003`（WS）或关闭流（SSE）断开活跃连接，并限制单用户并发槽位与定期服务端 Ping/心跳保活。注意：**若通过外部 TLS 反向代理以明文 HTTP 转发访问 ohmynet，需显式配置 `--trusted-proxies` / `OHMYNET_TRUSTED_PROXIES` 仅放行真实反代来源 IP/CIDR（拒绝 `0.0.0.0/0` / `::/0`），并确保反代转发 `Upgrade`/`Connection`/`Host`/`X-Forwarded-Proto` 请求头；该白名单仅作用于协议推导，不影响 `/sub` 局域网直连校验**。
- **按设备订阅 `/sub/{token}` 直连边界**：设备订阅接口只在控制面管理监听上提供，**只支持局域网设备直连**；对端 TCP 地址为回环地址、本机任一网卡实时地址（链路本地 IPv6 按网卡 zone 精确比较）、mihomo fake-ip 网段（`198.18.0.0/15` 与 `fc00::/18`）、缺少真实对端地址（如经 ingress、内嵌 `frpc`、本机反代转发进入），或落在任何虚拟网卡（TUN/TAP、WireGuard 等隧道、veth、未挂接物理网卡的网桥）的在链前缀内时一律返回 `403 Forbidden`，不解析 token、不计入失败限速并记录去重告警；挂接物理网卡的网桥按真实拓扑视为物理网卡；仅当网络命名空间内不存在任何非虚拟网卡（LXC/容器独立网络命名空间，不看是否 UP）时，`netx` 物理出口才会回退到持有默认路由的 `veth`/`macvlan`/`ipvlan` 上联口（不含网桥及任何 TUN/WireGuard 隧道），该回退上联口在 `/sub` 判定中视为物理网卡，但其 IPv4/IPv6 默认网关地址一律拒绝（从而拦截经宿主机 `docker-proxy`、hairpin 或宿主机反向代理转发的流量）；其余请求仅在属于 RFC 1918 私网 IPv4、IPv6 ULA、物理网卡 zone 的链路本地地址或物理网卡在链前缀内的全局 IPv6 时放行（公网 IPv4 与 CGNAT 一律拒绝）；网卡拓扑无法可靠读取时（例如 sysfs 不可读，或一块物理网卡都识别不到）仅在本判定中整体闭环拒绝并记录告警，不影响出口选择、设备发现与链路诊断等其他网络探测；绝不读取或信任 `X-Forwarded-*` 请求头，token 明文不进入任何日志。**默认仅监听 `127.0.0.1:8787` 时 `/sub` 不可用**，需将管理监听绑定在局域网地址上并由局域网设备直连访问。**需特别注意：在 Docker 桥接网络中，同一桥接网络内的其他容器在拓扑上无法与局域网设备区分，会被当作局域网对端放行；如果同网络内存在转发公网流量的反向代理，直连限制随之失效，因此需要 `/sub` 时应使用 `network_mode: host` Compose 或 `install.sh` 原生安装。** 此外，WireGuard 等以 `/32` 地址接入并经路由到达的私网对端会按第 2 步私网规则放行，需由用户结合防火墙/路由策略自行把控。
- **控制面默认绑定**：`ohmynet serve` 默认仅监听 `127.0.0.1:8787` 且默认关闭 CORS，不支持自动申请公网证书或自动绑定 `80/443`。
- **ACME 边界与 CNAME 委托限制**：`internal/acme` 在进程内设置 `LEGO_DISABLE_CNAME_SUPPORT=true`，确保 lego 在 DNS-01 流程中不发起任何未绑定 `netx` 的系统 DNS 查询；因此**不支持通过 CNAME 委托 `_acme-challenge` 记录**。另外，自定义 ACME CA 的 `directory_url` 仅允许 `https://`，管理员可指向内网地址（例如隔离测试中的 Pebble）；请仅配置受信任的 CA 目录地址。
- **统一入口（Ingress）`lan_only` 与网络模式**：`lan_only` 与 `/sub` 共用 `netx.Manager.CheckDirectLANPeer` 局域网直连判定（拒绝回环地址、本机任一网卡地址、mihomo fake-ip 网段 `198.18.0.0/15` 与 `fc00::/18`、虚拟网卡在链前缀、容器回退上联口的默认网关地址，且网卡拓扑不可读时整体闭环拒绝）；经 `frp` 监听进入的请求一律不算局域网并无条件拒绝。当 ohmynet 运行在容器或 LXC 独立网络命名空间中（出口选择走了 `veth`/`macvlan`/`ipvlan` 上联口回退）时，ingress 会在启动时记录一条 `Warn` 日志，并在 `/api/ingress/status` 返回 `fallback_uplink_warning`、在入口页面展示对应告警：对 `veth` 桥接网络提示默认网关流量（如 `docker-proxy`、宿主机反代）会被拒绝，但同桥接网络内的其他容器无法与局域网设备区分（当 LXC 桥接到局域网时，同网桥上的局域网设备和其他容器都会被放行）；对 `macvlan`/`ipvlan` 提示其虽保留对端原始源 IP 不改写源地址，但容器内看不到宿主机网卡与网桥拓扑且上联默认网关会被拒绝。生产部署请使用 `network_mode: host` 或 `install.sh` 原生安装（参见 `docs/design.md §5.5、§7、§8`）。
- **只读 MCP 边界**：`ohmynet mcp` 与 `/api/mcp/v1/*` 严格只读且仅接受专用 `omn_mcp_*` Token，不接受会话 JWT，绝不暴露 `setup.token` 或密钥明文，详见 [docs/mcp.md](mcp.md)。

