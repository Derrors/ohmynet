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
# 终端 1：后端（默认监听 127.0.0.1:8787）
CGO_ENABLED=0 go run ./cmd/ohmynet serve --dev --dir ./data

# 终端 2：前端（Vite 开发服务器 127.0.0.1:5173，自动代理 /api 与 /_）
cd web && pnpm dev
```

## 3. 目录结构

### 仓库结构

```text
ohmynet/
├── cmd/ohmynet/           # 控制面入口
├── internal/
│   ├── core/              # 核心地基（audit, auth, reconcile, secret, server, snapshot, version）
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
└── traffic.db             # 预留给 M2 流量分析模块的独立 SQLite 文件（不放进 pb_data）
```

## 4. 鉴权与 PocketBase 管理后台 `/_/`

ohmynet 区分两套认证身份：

1. **ohmynet 业务用户（`users` 集合）**：面向控制面 Web UI 与业务 API（`/api/secrets`、`/api/audit` 等）。首次访问时通过 `/setup`（`POST /api/auth/setup`）创建首个管理员；一旦存在用户，初始化接口将永久拒绝调用。普通用户无法通过 PocketBase 集合接口直接读写 `users`、`secrets`、`audit_logs` 或 `snapshots`。
2. **PocketBase Superuser（`_superusers` 集合）**：仅用于运维调试访问 PocketBase 内置管理后台 `/_/`。日常使用 ohmynet 无需创建 superuser；如确需访问 `/_/`，可通过命令行创建：

```bash
./bin/ohmynet superuser upsert admin@example.com '<strong-password>' --dir ./data
```

> 禁止在 `/_/` 管理后台中手工修改集合字段或 API 规则；所有表结构变更必须通过 `migrations/` 管理。

## 5. 主密钥管理

主密钥按以下优先级加载：

1. 环境变量 `OHMYNET_MASTER_KEY`（base64 编码的 32 字节）；
2. 环境变量 `OHMYNET_MASTER_KEY_FILE` 指向的文本文件（首尾空白自动忽略，文件权限不得宽于 `0600`）；
3. `<dir>/master.key`；若均不存在则以 `O_CREATE|O_EXCL` 和 `0600` 权限自动生成，并在日志中告警提醒备份路径（绝不打印密钥内容）。

> **重要提示**：请务必妥善备份主密钥。丢失主密钥将无法解密密钥库中已保存的外部凭据；更换为错误主密钥重启时，服务仍可启动且不会破坏原密文，但任何读取解密操作都会返回明确错误。

## 6. 远程 arm64 隔离部署测试

`deploy/arm-test/` 提供用于在远程 arm64 主机上进行隔离验证的 Compose 与脚本：

- 项目名固定为 `ohmynet-test`，容器、卷、网络均以 `ohmynet-test` 为前缀；
- 不使用 `host` 网络，不接触宿主机其他容器、反向代理或防火墙；
- 端口仅绑定 `127.0.0.1`（默认 `18787`），通过 SSH 隧道访问；
- 目标主机**没有默认值**，需通过环境变量或命令行参数传入（可将真实主机保存在不入库的 `.local/arm.env` 中）。

```bash
# 示例（使用占位主机名；实际测试时请传入真实 SSH 配置名）
TARGET_HOST=user@example.com OHMYNET_PORT=18787 ./deploy/arm-test/deploy.sh

# 通过本地隧道访问
ssh -N -L 18787:127.0.0.1:18787 user@example.com
# 浏览器打开 http://127.0.0.1:18787

# 验证完成后清理隔离环境
ssh user@example.com 'cd ~/ohmynet-test && sudo docker compose -p ohmynet-test down -v && cd ~ && rm -rf ~/ohmynet-test'
```
