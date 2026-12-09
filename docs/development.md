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

### DDNS 凭据格式（存入密钥库）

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
│   └── webui/             # embed.FS 嵌入的前端产物目录
├── migrations/            # PocketBase 集合迁移（表结构唯一来源）
├── web/                   # Vite + React 19 + TypeScript + Tailwind 4 前端
├── deploy/                # 示例 docker-compose 与 arm64 隔离测试部署脚本
└── docs/                  # 设计文档与开发指南
```

### 运行时数据目录布局

通过 `--dir <dir>` 指定数据根目录（默认 `./data`）：

```text
<dir>/
├── pb_data/               # PocketBase 主库与内部文件（data.db / auxiliary.db）
├── master.key             # 默认主密钥文件（base64 编码的 32 字节，权限 0600）
├── setup.token            # 仅在未初始化期间存在的一次性初始化令牌（权限 0600，初始化后自动删除）
└── traffic.db             # 预留给 M2 流量分析模块的独立 SQLite 文件（不放进 pb_data）
```

## 4. 鉴权、初始化令牌与 PocketBase 管理后台 `/_/`

### 首次初始化令牌（防抢先初始化）

首次以空数据库启动 `ohmynet serve` 时，服务端会生成一次性随机 `setup token`：
- 打印在启动日志中（附带 `/setup?token=...` 链接）；
- 同时写入 `<dir>/setup.token`（权限 `0600`），容器部署时可通过 `docker exec <container> cat /app/data/setup.token` 读取。

调用 `POST /api/auth/setup`（或前端 `/setup` 页面）必须提交该令牌；创建首个管理员成功后，内存令牌与磁盘文件都会立即删除，后续任何初始化调用均被永久拒绝。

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
