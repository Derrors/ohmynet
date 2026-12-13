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

```bash
make web-install   # 安装前端依赖（pnpm --frozen-lockfile）
make web-build     # 构建前端并同步产物到 internal/webui/dist/
make build         # 构建单二进制（含嵌入前端）-> bin/ohmynet
make build-arm64   # 交叉编译 linux/arm64 单二进制 -> bin/ohmynet-linux-arm64
make test          # 运行 Go 单元测试 + 前端 Vitest
make lint          # 检查 gofmt、go vet、TypeScript 类型检查与 ESLint
make dev           # 查看前后端联合开发启动说明
```

### 本地联合开发

在两个终端中分别启动：

```bash
# 终端 1：后端（默认仅监听 127.0.0.1:8787，默认不启用 CORS）
CGO_ENABLED=0 go run ./cmd/ohmynet serve --dev --dir ./data

# 终端 2：前端（Vite 开发服务器 127.0.0.1:5173，自动代理 /api 与 /_）
cd web && pnpm dev
```

`ohmynet serve` 仅提供 HTTP 控制面监听（不支持域名参数、不提供 `--https` 与自动签发证书；TLS 与公网入口由后续 M3 `ingress` 模块负责）。默认关闭 CORS，仅在确有跨源调试需求时通过 `--origins http://127.0.0.1:5173` 显式开启。

### M1 调试环境变量（默认均关闭）

- `OHMYNET_ENABLE_FAKE_DNS=1`（或启动时传入 `--dev`）：注册内存模拟 DDNS 服务商 `fake`，用于离线端到端演示与测试；生产默认配置下不可见。
- `OHMYNET_NET_TRACE=1`：输出 `internal/netx` 底层建立连接后的内核实际 `LocalAddr` / `RemoteAddr` 与 DNS 查询追踪日志（不含 URL query 与凭据），用于核验出站绑定与无 fake-ip 泄露。

### `internal/netx` 出网与 DNS 解析约定

所有业务模块（`netdiag`、`ddns`、`mihomo`、`traffic`、`geoip`）的出站 HTTP/WebSocket 与 DNS 解析均统一通过 `internal/netx` 发起（由 `internal/netx/guard_test.go` 的 AST 静态守卫强约束）：

- **常规域名（包含点号 `.`，无论公网域名或 `.local` 等多标签域名）**：强制通过绑定物理出口源地址的自建 DNS 解析器向公共 DNS 上游直连查询，不走系统 `resolv.conf` 或 mihomo TUN，且自动拒绝 `198.18.0.0/15` fake-ip 劫持结果。
- **单标签本地主机名例外（不含点号，如 `localhost` 或 Docker Compose 桥接网络内的容器服务名）**：为了支持容器内通过服务名访问同网络中的 mihomo / 模拟节点，仅此类无点号主机名允许回退至系统/容器内嵌 DNS（`net.DefaultResolver`）；该路径同样写入 `OHMYNET_NET_TRACE`（`kind=dns proto=system-local`），并在拨号前强制拦截任何解析到 fake-ip（`198.18.0.0/15`）的结果。

### 密钥库 `kind` 枚举与凭据格式

通过 `/api/secrets` 创建或修改密钥时，`kind` 仅接受以下枚举值（由 `GET /api/secrets` 的 `allowed_kinds` 返回；新建留空默认归入 `generic`）：

- `mihomo`：受管 mihomo controller secret（仅 `mihomo` 模块可解密）
- `geoip` / `maxmind`：MaxMind License Key（仅 `geoip` 模块可解密）
- `cloudflare` / `aliyun` / `dnspod` / `generic`：DDNS 服务商或通用凭据

DDNS 凭据值格式：

- **Cloudflare**：直接填写 Bearer API Token 字符串，或 JSON `{"api_token":"..."}`。
- **阿里云 DNS（OpenAPI V3 `ACS3-HMAC-SHA256`）**：填写 JSON `{"access_key_id":"...","access_key_secret":"..."}`（或简写 `access_key_id:access_key_secret`）。

## 3. 目录结构

### 仓库结构

```text
ohmynet/
├── cmd/ohmynet/           # 控制面入口
├── internal/
│   ├── core/              # 核心地基（audit, auth, reconcile, secret, server, settings, snapshot, version）
│   ├── netx/              # 物理出口选择、绑定源地址 Dialer/HTTP 客户端、自建 DNS 解析器与追踪
│   ├── netdiag/           # 网络环境诊断（TUN 检测、只读 UPnP IGD、多源回显共识、IPv6 与规则引擎）
│   ├── ddns/              # DDNS 服务商适配（Cloudflare / 阿里云 / dev fake）、IP 来源与 Reconciler
│   ├── mihomo/            # 受管 mihomo 实例管理、只读 GET controller 客户端与共享 /connections Hub
│   ├── geoip/             # 三模式 GeoIP 查询（local_first / local / online）、纯 Go MMDB 热加载与校验下载
│   ├── traffic/           # 独立 traffic.db 采集器、防丢刷盘、聚合查询、保留清理、WS 实时推送与导入
│   └── webui/             # embed.FS 嵌入的前端产物目录
├── migrations/            # PocketBase 集合迁移（表结构唯一来源）
├── tools/
│   ├── traffic-compare/   # neko-master 与 ohmynet 并行对照工具（不打进镜像）
│   └── mock-mihomo/       # 合成流量模拟 mihomo controller（仅用于压测与精确对账）
├── web/                   # Vite + React 19 + TypeScript + Tailwind 4 前端
├── deploy/                # 示例 docker-compose 与 arm64 隔离测试部署脚本
└── docs/                  # 设计文档、开发指南与流量 API 契约（traffic-api.md）
```

### 运行时数据目录布局

通过 `--dir <dir>` 指定数据根目录（默认 `./data`）：

```text
<dir>/
├── pb_data/               # PocketBase 主库与内部文件（data.db / auxiliary.db）
├── master.key             # 默认主密钥文件（base64 编码的 32 字节，权限 0600）
├── setup.token            # 仅在未初始化期间存在的一次性初始化令牌（权限 0600，初始化后自动删除）
├── geoip/                 # 本地 MaxMind MMDB 文件目录（GeoLite2-City.mmdb / GeoLite2-ASN.mmdb）
└── traffic.db             # M2 流量分析模块的独立 WAL 模式 SQLite 文件（不放进 pb_data）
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
2. **PocketBase Superuser（`_superusers` 集合）**：仅用于运维调试访问 PocketBase 内置管理后台 `/_/`，**不可调用 ohmynet 业务 API**（返回 403）。日常使用无需创建 superuser；如确需访问 `/_/`，可通过命令行创建：

```bash
./bin/ohmynet superuser upsert admin@example.com '<strong-password>' --dir ./data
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
- 根目录 `Dockerfile` 的默认 `CMD` 为 `serve --dir /app/data`，默认监听容器内 `127.0.0.1:8787`，仅适用于 `network_mode: host` 部署场景。如果使用默认桥接网络配合 `-p 127.0.0.1:8787:8787` 端口映射，请显式覆写命令为 `serve --http 0.0.0.0:8787 --dir /app/data`。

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

> **重要安全警告**：**严禁将 `--from` 直接指向正在运行的 `neko-master` 数据库文件**。必须先停止 `neko-master`，或先用 `cp` 同时复制 `stats.db`、`stats.db-wal` 和 `stats.db-shm` 到静态快照目录并对副本执行完整性校验后再导入。作为纵深防御，`ohmynet traffic import-neko` 内部还会把源文件只读暂存到目标数据目录下的 `<dir>/.import-tmp-*`（避免占用小型 tmpfs），在复制前后比对 `db` 和 `-wal` 的 `stat`（size、mtime、inode，不一致重试最多 3 次，仍不一致则报错）并执行 `PRAGMA integrity_check`；同时导入全过程持有 `<dir>/.ohmynet.lock` 排他锁（防止 `ohmynet serve` 运行中导入或在导入中途启动）；共享缓存表 `geoip_cache`/`asn_cache` 使用 `INSERT OR IGNORE`，不覆盖目标库已有缓存。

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

### 8.2 与 neko-master 并行对照（`tools/traffic-compare`）

`tools/traffic-compare` 用于将 `neko-master` 副本数据库与 `ohmynet` 的 `traffic.db` 按指定时区窗口（默认 `Asia/Shanghai`）逐项比对，输出总上传/总下载/连接数、六大维度（`domain`、`ip`、`chain`、`rule`、`source_ip`、`country`）Top 50 重合率与主要项偏差、国家维度「未知国家」占比及剔除未知 IP 后的偏差，以及小时级参考表：

```bash
# 按完整自然日（Asia/Shanghai）对照
go run ./tools/traffic-compare \
  --neko /tmp/neko-snapshot/stats.db \
  --backend-id 1 \
  --ohmynet ~/ohmynet-compare/traffic.db \
  --instance <ohmynet-instance-id> \
  --date 2026-12-10 \
  --tz Asia/Shanghai \
  --out-json .local/compare-2026-12-10.json \
  --out-text .local/compare-2026-12-10.txt

# 或按显式起止时间（例如 6 小时窗口）对照
go run ./tools/traffic-compare \
  --neko /tmp/neko-snapshot/stats.db \
  --backend-id 1 \
  --ohmynet ~/ohmynet-compare/traffic.db \
  --instance <ohmynet-instance-id> \
  --start 2026-12-10T04:00:00+08:00 \
  --end 2026-12-10T10:00:00+08:00
```

> **隐私提示**：真实环境下的对照报告包含真实域名与 IP，只允许保存在 `.local/` 或宿主机临时目录中，绝不可提交进仓库。对照时应先确保双方已连续运行至少 1 小时（跨过预存连接基线窗口），且窗口内双方无重启。

### 8.3 模拟 mihomo 压力测试（`tools/mock-mihomo`）

`tools/mock-mihomo` 仅生成合成连接（`example.com` 子域名、RFC 5737 / RFC 3849 文档地址段与 `192.168.1.0/24`），提供 `/version`、`/connections`（WebSocket 每秒推送）、`/stats`（精确累计统计与理论关闭损失）以及 `POST /freeze`（冻结流量便于采集端刷盘后精确对账）：

```bash
# 在远程 arm64 隔离环境中配合 deploy/arm-test/docker-compose.mock.yml 启动压测
# mock-mihomo 不映射任何宿主机端口，仅在 ohmynet-test-net bridge 内供 ohmynet-test-app 连接
sudo docker compose -p ohmynet-test -f docker-compose.yml -f docker-compose.mock.yml up -d --build
```

## 9. 安全边界说明

- **SSDP / UPnP IGD 发现边界**：`netdiag` 与 `upnp_wan` 仅执行只读 UPnP SOAP 动作，并严格校验 `LOCATION` 必须为等于 SSDP 应答发送方地址的 IP 字面量（且位于出口子网内；`upnp_wan` 额外要求等于默认网关）、`controlURL` 必须与 `LOCATION` 同源并禁用 HTTP 重定向。需明确：**SSDP 发送方地址可被伪造，但劫持需要 ARP 欺骗，超出防护边界**。
- **mihomo 控制器只读限制**：`internal/mihomo` 的控制器客户端内置 HTTP 方法白名单，仅允许 `GET`（含 WebSocket `GET /connections`），并强制通过 `Authorization: Bearer <secret>` 请求头传递密钥；M2a 阶段不向 mihomo 发起任何写操作。
- **WebSocket 鉴权边界**：`/api/traffic/ws` 使用短期（30 秒）一次性票据完成握手，并强制严格同源校验（仅允许与请求 `Host` 同源的 `Origin`）；长期 JWT 绝不出现在 URL query 中；用户登出时会立即以关闭码 `4003` 踢掉其所有活跃 WebSocket 连接。
- **控制面默认绑定**：`ohmynet serve` 默认仅监听 `127.0.0.1:8787` 且默认关闭 CORS，不支持自动申请公网证书或自动绑定 `80/443`。
- **ACME 边界与 CNAME 委托限制**：`internal/acme` 在进程内设置 `LEGO_DISABLE_CNAME_SUPPORT=true`，确保 lego 在 DNS-01 流程中不发起任何未绑定 `netx` 的系统 DNS 查询；因此**不支持通过 CNAME 委托 `_acme-challenge` 记录**。另外，自定义 ACME CA 的 `directory_url` 仅允许 `https://`，管理员可指向内网地址（例如隔离测试中的 Pebble）；请仅配置受信任的 CA 目录地址。
- **统一入口（Ingress）`lan_only` 与网络模式**：`lan_only` 依赖客户端真实源 IP 判定是否来自局域网或本机当前物理出口 IPv6 前缀。生产部署必须使用 `network_mode: host`（参见 `docs/design.md §8`）；若运行在 Docker 桥接网络下并通过端口映射暴露，外部访客源 IP 可能被改写为网桥网关地址（如 `172.x`），导致 `lan_only` 隔离失效。

