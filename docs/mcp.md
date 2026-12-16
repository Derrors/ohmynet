# ohmynet 只读 MCP Server 使用指南

> 本文档示例均使用回环地址（`127.0.0.1`）、内网示例段（`192.168.1.0/24`）、RFC 5737 文档地址段（`192.0.2.0/24`）与示例域名 `example.com`。

`ohmynet mcp` 为本地 AI 客户端（如 Claude Desktop、Claude Code 及其他兼容 MCP stdio 协议的客户端）提供**严格只读**的家庭网络诊断、链路状态、流量分析、设备拓扑、服务暴露与审计查询能力。

---

## 1. 架构概览

ohmynet 的 MCP 能力由「本地 stdio 薄桥 + 服务端受控只读接口」两部分协作完成：

```text
AI 客户端（Claude Desktop / Claude Code）
   │  stdio（JSON-RPC，仅 MCP 协议帧；运行日志输出至 stderr）
   ▼
ohmynet mcp（无状态 stdio 薄桥，基于官方 MCP Go SDK）
   │  HTTP（仅回环/局域网私网）或 HTTPS（远程/域名）
   │  Authorization: Bearer omn_mcp_<...>（经 internal/netx，禁止重定向，30s 超时）
   ▼
ohmynet 控制面服务端
   ├── GET  /api/mcp/v1/tools              拉取当前 Token 类别白名单内可见的只读工具清单
   └── POST /api/mcp/v1/tools/{name}/call  执行只读查询 → 递归脱敏 → 256 KiB 裁剪 → 写审计日志
```

- **无状态本地薄桥**：`ohmynet mcp` 进程本身**不打开 SQLite 数据库、不读取数据目录、不监听任何网络端口、不导入 PocketBase 或任何业务模块写路径**（由 `internal/mcp/guard_test.go` 的 AST 静态守卫强约束）。
- **服务端唯一事实来源**：全部 15 个只读工具的定义、鉴权、类别裁剪、限流、脱敏与审计均在 `ohmynet serve` 进程内统一执行。AI 客户端可以运行在 NAS 本机，也可以在任意办公电脑上放置同架构的 `ohmynet` 二进制，通过网络远程连接家中的 ohmynet 控制面。
- **管理员生命周期接口**：Token 的创建、编辑、启停与撤销仅对已登录的 `admin` 会话开放（`GET/POST /api/mcp/tokens`、`PATCH/DELETE /api/mcp/tokens/{id}`），与 `/api/mcp/v1/*` 严格隔离。

---

## 2. 安全与隐私边界

### 2.1 严格只读（零写工具、零外部探测）

- 全部 15 个 MCP 工具在协议元数据上强制标注 `readOnlyHint: true`、`destructiveHint: false`、`idempotentHint: true`、`openWorldHint: false`，**不提供任何修改配置、重启服务、写入规则或删除数据的写工具**。
- 所有工具仅读取服务端已持久化的数据库与内存状态，**调用期间不会触发**新的网络环境诊断、链路探测、局域网扫描、光猫登录、UPnP SOAP 请求、Favicon 抓取或第三方在线 GeoIP 查询。
- 服务端 `internal/mcp` 包仅依赖窄只读 `*Reader` 接口（所有方法名均限制为 `Get*` / `List*` / `Query*`），并由 `internal/mcp/guard_test.go` 在测试期静态校验，严禁引入任何业务写路径。

### 2.2 专用只读 Token 隔离与权限收敛

- **格式与存储**：专用 Token 固定以 `omn_mcp_` 为前缀，包含 32 字节加密随机熵（Base64URL 编码）；服务端仅存储 SHA-256 哈希并以常量时间比对，明文仅在创建成功时返回一次。
- **身份严格隔离**：
  - `/api/mcp/v1/*` 仅接受合法、启用且未过期的 `omn_mcp_*` Token，**明确拒绝普通管理员/查看者的 PocketBase 会话 JWT（返回 `401`）**；
  - MCP Token 也**不可用于**任何 `/api/mcp/v1/*` 之外的控制面接口；
  - 绝不读取或暴露 `setup.token`、密钥库主密钥或用户密码哈希。
- **按类别授权与随时撤销**：支持按 6 个工具类别细粒度勾选（至少选择 1 个），可设置 RFC3339 过期时间，并支持随时停用开关或永久撤销。

### 2.3 隐私保护、响应脱敏与数据外发提示

- **数据共享显式确认**：创建 Token 时必须显式确认 `acknowledge_data_sharing: true`——AI 客户端读取到的域名、设备名称、服务暴露结构与审计摘要可能会随对话上下文发送给外部 AI 模型服务商，请按最小必要原则勾选工具类别。
- **敏感字段递归清洗**：工具返回结果在序列化前统一先经 JSON 归一（确保任意嵌套结构体与带类型切片均无遗漏），再由 `sanitizeResult` 递归剔除包含 `password`、`secret`、`credential`、`private_key`、`token_hash`、`plaintext_token`、`auth_config`、`auth_token`、`access_token`、`refresh_token`、`subscription_url`、`upstream_url`、`basic_auth`、`tls_client_key`、`cookie`、`authorization`、`ciphertext`、`nonce` 等关键字的字段，并将字符串中可能出现的 URL 凭据/query、PEM 块、`omn_mcp_*`/`omn_sub_*` 及 `Bearer`/`Basic` 头进行脱敏替换；超限文本裁剪按 Unicode 字符（rune）截断，不会破坏多字节字符。
- **零访客 IP 持久化**：`get_inbound_traffic` 仅返回按路由、服务暴露或隧道维度聚合的请求与字节统计，绝不记录或返回访客 IP。

### 2.4 限流、体积裁剪、传输约束与审计

| 保护项 | 规则与默认值 |
|---|---|
| **调用限流** | 每个 Token 滑动 1 分钟窗口最多 **60 次**请求，同时覆盖 `GET /api/mcp/v1/tools` 与 `POST /api/mcp/v1/tools/{name}/call`，且在类别授权检查之前执行；超限返回 HTTP `429` 与 `Retry-After` 秒数 |
| **输入边界** | 请求体上限 `64 KiB`；未知 JSON 字段严格拒绝；列表 `limit` 默认 `50`、上限 `500`；时间范围上限 **31 天**（入站流量同时受保留期约束） |
| **响应裁剪** | 单次工具返回 JSON 严格不超过 **`256 KiB`**（stdio 端单次 HTTP 读取上限 `512 KiB`）；超限时自动二分截断主列表并在顶层标注 `"truncated": true` 与 `"truncation_hint"` |
| **传输安全** | 薄桥强制同源请求、**禁止跟随 3xx 重定向**、默认超时 **30 秒**；`http://` 仅允许回环地址、RFC 1918 私网 IP、IPv6 ULA 或解析到上述地址段的单标签主机名，带点号域名或公网 IP 必须使用 `https://` |
| **凭据传递** | CLI 刻意**不提供 `--token` 参数**（防止通过进程列表泄露）；仅支持 `--token-file`（强校验权限 ≤ `0600`）或环境变量 `OHMYNET_MCP_TOKEN`；stderr 日志仅打印前 12 位 `token_prefix` |
| **审计追踪** | 每次工具调用写入 `mcp.tool_call`（actor 为 `mcp:<token_name>`，记录 `token_prefix`、`arg_keys`、`item_count`、`truncated` 与 `error_code`）；限流（`rate_limited`）与未授权类别拒绝（`forbidden_category`）按 Token + 来源 IP 1 分钟去重；鉴权失败按来源 IP 1 分钟去重写 `mcp.auth.failure`；Token 变更记录 `mcp.token.create` / `update` / `delete` |

---

## 3. 前置条件与在 Web UI 创建 Token

1. 使用 **`admin`** 角色登录 ohmynet Web UI（`viewer` 角色无权访问 MCP 设置页）。
2. 进入 **设置 → MCP**（`/settings/mcp`）。
3. 点击 **创建 Token**：
   - 填写唯一名称（1–64 字符，例如 `claude-desktop-mac`）；
   - 按需勾选允许的工具类别（默认全选 6 类，建议仅勾选所需类别）；
   - 可选设置过期时间；
   - 阅读隐私提示并勾选 **我已了解 AI 客户端可能会将查询数据发送给外部 AI 服务商**。
4. 创建成功后立即复制只显示一次的 `omn_mcp_...` 明文 Token，并以 `0600` 权限保存到客户端本机文件（推荐做法）：

```bash
mkdir -p ~/.config/ohmynet
chmod 700 ~/.config/ohmynet
umask 077 && printf '%s\n' '<your-mcp-token>' > ~/.config/ohmynet/mcp-token
chmod 600 ~/.config/ohmynet/mcp-token
```

5. 确保运行 AI 客户端的机器上已安装 `ohmynet` 二进制（例如在 `/usr/local/bin/ohmynet`；若客户端与 NAS 不在同一台主机，从 Release 下载对应系统/架构的二进制或本地执行 `make build` 即可，无需在客户端运行 `ohmynet serve`）。

> 在 `/settings/mcp` 页面下方，还可以直接复制当前站点对应的客户端配置片段，以及查看最近 50 条 `mcp.tool_call` 审计调用记录。

---

## 4. `ohmynet mcp` CLI 用法与环境变量

```bash
ohmynet mcp [--server URL] [--token-file PATH]
```

> `ohmynet mcp` 不接受任何位置参数；启动后通过标准输入输出（stdio）与 MCP 客户端通信，正常使用时不要直接在终端交互键入内容。

### 命令行参数

| 参数 | 默认值 | 说明 |
|---|---|---|
| `--server` | `http://127.0.0.1:8787` | ohmynet 服务端基础 URL。仅允许 `http://` 或 `https://`，禁止包含 userinfo、query 或 fragment。`http://` 仅允许回环地址、局域网私网 IP（RFC 1918 / IPv6 ULA）或解析为私网/回环的单标签主机名；公网 IP 与带点号域名必须使用 `https://`。 |
| `--token-file` | （空） | 存放 MCP Token 明文的本地文件路径（自动去除首尾空白）。文件权限必须为 `0600` 或更严（group/other 位必须全为 `0`），不能为目录。配置后优先于环境变量。 |

### 环境变量

| 环境变量 | 默认值 | 说明 |
|---|---|---|
| `OHMYNET_MCP_TOKEN` | （空） | 未传入 `--token-file` 时从此环境变量读取 MCP Token。优先推荐使用 `--token-file`，避免 Token 随共享配置文件或进程环境变量暴露。 |
| `OHMYNET_NET_TRACE` | `0` | 设为 `1` 时向 `stderr` 输出 `internal/netx` 底层连接与 DNS 追踪日志（不含 Token 明文），用于排查链路问题。 |

---

## 5. 全部 15 个只读 MCP 工具清单

下表按 6 个授权类别列出服务端当前注册的全部 15 个只读工具。某 Token 调用未授权类别的工具会返回 `403 Forbidden`，且在 `tools/list` 阶段即已自动隐藏未授权工具。

### 5.1 `diagnostics`（网络环境诊断）

| 工具名 | 参数 | 说明 | 数据来源 |
|---|---|---|---|
| `get_network_profile` | 无 | 获取最新已存储网络诊断画像（NAT 类型、出口、IPv6、可用暴露路径、优化建议与生成时间）；不触发新诊断 | `netdiag` 最新存储报告 |
| `list_network_reports` | `limit`（整数 `1–500`，默认 `50`） | 列出历史网络诊断报告摘要（时间、触发方式、耗时、NAT 类型、关键标志位与建议） | `netdiag` 报告历史表 |

### 5.2 `link`（链路质量诊断）

| 工具名 | 参数 | 说明 | 数据来源 |
|---|---|---|---|
| `get_link_status` | 无 | 获取各探测目标当前状态、近期窗口丢包率与延迟分位数、综合故障定位结论与规则号，以及已存储的 `frpc` 状态；不发送探测包 | `netdiag/linkprobe` 与 `tunnel` 状态快照 |
| `get_link_samples` | `target_id`（**必填**）；`path`（`direct` \| `proxy`，默认 `direct`）；`from` / `to`（RFC3339，默认最近 24h，跨度上限 31 天） | 查询指定目标与路径的原始样本或按小时聚合桶（自动选择粒度） | `linkprobe` 样本存储 |

### 5.3 `traffic`（出站与入站流量分析）

| 工具名 | 参数 | 说明 | 数据来源 |
|---|---|---|---|
| `get_traffic_summary` | `instance`（可选实例 ID 或名称）；`from` / `to`（RFC3339，上限 31 天） | 获取出站流量汇总（总上传/下载、总字节、连接数、独立域名与 IP 数） | `traffic.db` + 实时增量 |
| `get_traffic_top` | `dimension`（**必填**：`domain` \| `ip` \| `device` \| `proxy` \| `rule` \| `country`）；`instance`；`from` / `to`；`limit`（`1–500`，默认 `50`） | 按维度查询 Top N 出站流量排行；当 `dimension=device` 时自动结合设备清单补齐设备名与类型 | `traffic.db` + `devices` 清单 |
| `get_traffic_trend` | `instance`；`from` / `to`（默认最近 24h，上限 31 天） | 查询自动分桶粒度的出站流量时序趋势点 | `traffic.db` |
| `get_inbound_traffic` | `scope`（**必填**：`route` \| `exposure` \| `tunnel`）；`id`（可选：`route_id` / `exposure_id` / `server_id`）；`from` / `to`（默认最近 24h，受流量保留期与 31 天双重限制）；`limit`（`1–500`，默认 `50`） | 查询入站流量聚合统计；绝不持久化或返回访客 IP；XTCP 代理自动标注 `p2p_not_counted=true` | `traffic.db` 入站表 + PocketBase 标签解析 |

### 5.4 `devices`（设备清单与拓扑）

| 工具名 | 参数 | 说明 | 数据来源 |
|---|---|---|---|
| `list_devices` | `confirmed`（`all` \| `confirmed` \| `pending`，默认 `all`）；`limit`（`1–500`，默认 `50`） | 列出已存储局域网设备（名称、类型、MAC、IP、厂商、来源、确认状态、最后在线时间）；不主动扫描局域网 | `devices` 集合 |
| `get_device` | `device_id`（**必填**）；`observations_limit`（`1–500`，默认 `50`） | 获取单台已存储设备及其近期观测记录；绝不返回适配器凭据 | `devices` 与观测记录表 |
| `get_topology` | 无 | 获取已存储的逻辑网络拓扑与最近一次光猫只读状态（PON、光功率、WAN、在线时长）；绝不主动登录光猫 | `device` 拓扑与光猫状态快照 |

### 5.5 `exposure`（服务暴露与隧道）

| 工具名 | 参数 | 说明 | 数据来源 |
|---|---|---|---|
| `list_exposures` | `status`（`all` \| `active` \| `degraded` \| `pending` \| `disabled` \| `draft` \| `error`，默认 `all`）；`limit`（`1–500`，默认 `50`） | 列出已存储服务暴露（域名、策略、`resolved_strategy`、状态与访客 URL）；不触发健康刷新 | `exposures` 集合 |
| `get_exposure` | `exposure_id`（**必填**） | 获取单条已存储暴露及其 `status_detail`（证书、入口、隧道、DNS、端口映射、mihomo 组件状态）；不发 SOAP 请求 | `exposures` 集合 |
| `get_tunnel_status` | 无 | 获取已发布（`applied`）`frp` 服务器与代理连接状态、脱敏后的近期错误及待发布变更标记（`published`、`pending_action`、`has_pending_changes`、`pending_changes_count`；不暴露未发布草稿为在线配置，不含 token 与配置导出） | `tunnel` 已发布状态与运行状态 |

### 5.6 `audit`（审计日志）

| 工具名 | 参数 | 说明 | 数据来源 |
|---|---|---|---|
| `list_audit_logs` | `module`（可选模块前缀，如 `exposure`、`device`、`mcp`、`auth`）；`action_prefix`（可选动作前缀，如 `mcp.tool_call`）；`from` / `to`（上限 31 天）；`limit`（`1–500`，默认 `50`） | 查询已存储的不可变审计日志 | `audit_logs` 集合 |

---

## 6. 客户端配置示例

### 6.1 Claude Desktop（`claude_desktop_config.json`）

在 Claude Desktop 配置文件（macOS 位于 `~/Library/Application Support/Claude/claude_desktop_config.json`，Linux 位于 `~/.config/Claude/claude_desktop_config.json`）中添加 `mcpServers.ohmynet`：

**场景 A：客户端与 ohmynet 运行在同一主机（回环地址）**

```json
{
  "mcpServers": {
    "ohmynet": {
      "command": "/usr/local/bin/ohmynet",
      "args": [
        "mcp",
        "--server",
        "http://127.0.0.1:8787",
        "--token-file",
        "/path/to/.config/ohmynet/mcp-token"
      ]
    }
  }
}
```

**场景 B：跨主机经 HTTPS 接入（使用反向代理域名或文档示例公网地址）**

```json
{
  "mcpServers": {
    "ohmynet": {
      "command": "/usr/local/bin/ohmynet",
      "args": [
        "mcp",
        "--server",
        "https://ohmynet.example.com",
        "--token-file",
        "/path/to/.config/ohmynet/mcp-token"
      ]
    }
  }
}
```

> 若在纯家庭局域网内直连 NAS，可使用 RFC 1918 私网地址（例如 `http://192.168.1.10:8787`）；若指向公网 IP（如 `192.0.2.10:8787`）或任意带点号域名（如 `ohmynet.example.com`），则必须使用 `https://`。

### 6.2 Claude Code

**方式一：使用 `claude mcp add` 命令（推荐 `--token-file`）**

```bash
# 本机连接
claude mcp add --transport stdio ohmynet -- \
  ohmynet mcp --server http://127.0.0.1:8787 --token-file ~/.config/ohmynet/mcp-token

# 远程 HTTPS 连接（例如经反向代理域名或 https://192.0.2.10:8787）
claude mcp add --transport stdio ohmynet -- \
  ohmynet mcp --server https://ohmynet.example.com --token-file ~/.config/ohmynet/mcp-token
```

备选（使用环境变量传递 Token；注意不要将真实 Token 提交到版本库）：

```bash
claude mcp add --transport stdio -e OHMYNET_MCP_TOKEN="<your-mcp-token>" ohmynet -- \
  ohmynet mcp --server http://127.0.0.1:8787
```

**方式二：项目级 `.mcp.json` 配置**

```json
{
  "mcpServers": {
    "ohmynet": {
      "command": "ohmynet",
      "args": [
        "mcp",
        "--server",
        "https://192.0.2.10:8787",
        "--token-file",
        "/path/to/.config/ohmynet/mcp-token"
      ]
    }
  }
}
```

配置完成后重启客户端（或在 Claude Code 中检查 `/mcp` 连接状态），即可在对话中直接让模型查询家庭网络诊断、链路波动、流量排行、设备列表或暴露状态。

---

## 7. 故障排查

| 现象 / 报错关键词 | 常见原因 | 处理方式 |
|---|---|---|
| `HTTP 401: Invalid or missing MCP token` | 未提供 Token、误填了 Web 登录 JWT、Token 已被停用/撤销/过期，或明文粘贴时截断 | 在 `/settings/mcp` 确认 Token 状态为启用且未过期；确认内容以 `omn_mcp_` 开头；若遗失明文请新建 Token 并撤销旧 Token |
| `HTTP 403: mcp tool category not allowed for token` | Token 未勾选目标工具所属类别，或在 Token 被收窄权限后客户端未重连 | 在 `/settings/mcp` 编辑该 Token 勾选对应类别，并在 AI 客户端中重新连接 MCP Server（`tools/list` 在薄桥启动时拉取一次） |
| `HTTP 429: MCP token rate limit exceeded (60 calls/minute)` | 单 Token 1 分钟内调用超过 60 次 | 等待响应中的 `retry_after` 秒数后再试；避免在自动化脚本中高频轮询 MCP |
| `invalid mcp server URL: plaintext http:// ... is not allowed` | 对带点号域名（如 `ohmynet.example.com`）或公网 IP（如 `192.0.2.10`）使用了 `http://` | 改用 `https://`，或仅在同局域网内使用回环（`127.0.0.1`）/ RFC 1918 私网 IP（如 `192.168.1.10`） |
| `invalid mcp token file: file mode ... is too permissive` | `--token-file` 文件权限宽于 `0600`（group 或 other 存在权限位） | 执行 `chmod 600 ~/.config/ohmynet/mcp-token` 后重试 |
| TLS 证书校验失败（`x509: certificate signed by unknown authority`） | 远端 HTTPS 使用了自签名或私有 CA 证书 | `ohmynet mcp` 刻意不提供跳过 TLS 校验开关；请为反代配置由公共 CA（如 ACME）签发的有效证书，或将私有根 CA 导入客户端操作系统信任库 |
| `redirects are not allowed for MCP client` | `--server` 地址返回了 301/302/307/308 重定向（如 `http://` 跳转 `https://` 或路径补斜杠） | 直接将 `--server` 修改为跳转后的最终 `https://` 源地址，避免 Token 在重定向链中泄露 |
| 请求超时（30 秒）或连接被拒 | 服务端未启动、防火墙阻断或大跨度历史查询耗时过长 | 确认 `ohmynet serve` 正在运行且端口可达；可加 `OHMYNET_NET_TRACE=1` 手工试跑排查；对大范围查询缩小 `from`/`to` |
| 返回 JSON 中出现 `"truncated": true` | 单次工具响应超过 `256 KiB` 上限，服务端已自动截断主列表 | 缩小 `from`/`to` 时间范围或调低 `limit` 参数后分批查询 |
| 工具缺失（客户端看不到某个工具） | 该 Token 未勾选对应类别，或服务端对应模块未启用 | 在 `/settings/mcp` 检查 Token 的类别白名单并重启/重连客户端 |
