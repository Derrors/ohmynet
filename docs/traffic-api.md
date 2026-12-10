# 流量统计 API 与 WebSocket 协议参考（M2a）

本文档定义 ohmynet 流量后端（`/api/traffic/*` 与 `/api/mihomo/*`）的全部 HTTP 接口、WebSocket 协议、参数校验、响应结构以及与基准版本 `foru17/neko-master@a45e01de4f78` 的全部差异。后续 M2b 移植前端流量页面时以本文档为准。

---

## 1. 与 neko-master 的差异总览

ohmynet 在采集语义与查询结构上与 `neko-master@a45e01de4f78` 保持高度一致，以下为全部有意差异：

| 差异点 | neko-master | ohmynet | 说明 |
|---|---|---|---|
| **URL 路径前缀** | `/api/stats/*` | `/api/traffic/*` | 与 ohmynet 控制面模块划分一致 |
| **实例标识参数** | `backendId`（整型 ID） | `instance`（字符串 ID 或唯一名称） | 未传 `instance` 时默认选择第一个 `enabled && collect_traffic` 的实例（按 `created ASC, id ASC`）；无匹配时返回 `404` |
| **汇总响应实例字段** | `backend: { id, name, isActive, listening }` | `instance: { id, name, enabled, collect_traffic }` | 对应 `mihomo_instances` 集合结构 |
| **全局汇总计数键** | `backendCount` | `instanceCount` | 统计受管 mihomo 实例总数 |
| **鉴权与 RBAC** | 单一口令 / Cookie / Showcase 模式 | PocketBase `users` JWT；读接口需登录（`admin`/`viewer`），管理接口仅 `admin` | 不支持无鉴权模式与 Showcase 模式 |
| **WebSocket 认证与防滥用** | URL `?token=` 或 Cookie | `POST /api/traffic/ws-ticket`（30 秒一次性、绑定 `userID` + `tokenKey`，每用户最多 10 张待用/30 次每分钟）+ `?ticket=`（记录请求日志前剥离）或 `Sec-WebSocket-Protocol: ohmynet-ticket.<ticket>` + 同源 `Origin` 校验 + 每用户最多 8 条并发 WS + subscribe 250ms 节流 | **严禁在 URL 中传递长期 JWT**；跨站 `Origin` 在消耗票据前返回 `403`；用户登出、改密或删除后活跃 WS 立即收到 `4003` 断开且旧票据失效 |
| **GeoIP `local` 模式（有意偏离采集行为）** | MMDB 未就绪或未命中时**会回退在线查询**（`geo.service.ts:242-258`） | `local` 模式**严格只查本地 MMDB**，绝不向任何第三方发送 IP（切到 `local` 时立即清空已排队在线请求并取消在途请求）；未命中记为 `Unknown`。另补充 IPv6 过渡/保留段（`::/96`、`64:ff9b::/96`、`64:ff9b:1::/48`、`2002::/16`、`2001::/32`、`fec0::/10`）归 `RESERVED` | 需先本地后在线回退时请选择 `local_first`（新安装默认值）；纯在线为 `online` |
| **响应附加字段** | 概览无 `activeConnections`；单规则流向无 `maxLayer`/`layer` | `GET /api/traffic/summary` 附带 `activeConnections`（当前追踪活动连接数）；规则流向图节点含 `layer`、顶层含 `maxLayer` | 便于 M2b 前端直接渲染连接数与多层流向图，向后兼容 |
| **实时分页合并与排序口径** | `stats.service.ts:470-490` & `realtime.store.ts:823-950`；JS `localeCompare` | `/api/traffic/domains` 与 `/api/traffic/ips` 按调用方实际 `offset`/`limit` 查库，实时增量合入当页匹配键，仅在第 0 页注入实时新键，`total = dbTotal + addedCount`（**与 neko-master 一致，包含其已知两个边界缺陷**：库中排在后续页但有实时增量的键会以增量值注入第 0 页并在后续页再次出现；按 `asc` 或名称排序时第 0 页注入的新键会把当页末尾行挤出展示窗口，上述均不影响落库准确性，留待 M2b 决定是否改为补查库值）；字符串排序与并列次序采用 Go UTF-8 字节序（留待 M2b 前端核对） | `/api/traffic/global`、`/api/traffic/hourly` 与 `summary.hourlyStats` 与 neko-master 一致，仅读库不合并实时增量；刷盘提交与清空实时增量受每实例读写锁保护，消除并发双计/漏计窗口 |
| **实时 IP 的 `domains` 占位值** | 实时层当域名为空时会向 IP 的 `domains` 列表加入 `"unknown"` | 实时层忽略空域名，不写入 `"unknown"`（与数据库 `ip_stats` 表保持一致） | 避免未刷盘期间出现与落库后不一致的 `"unknown"` 占位域名 |
| **分层保留清理周期与方式** | 每 24 小时执行一次，整表删除 | 每 6 小时执行一次；按 `rowid` 每批 5,000 行分批删除（批间释放写锁），以被动 WAL checkpoint + `PRAGMA optimize` 替代写锁下整库 `VACUUM` | 缩短磁盘回收延迟，同时避免大批量清理阻塞采集刷盘 |
| **活动连接表上限与驱逐保护** | `activeConnections` Map 无上限 | 单实例上限 `50,000` 条活动连接；超限时驱逐最旧一条并记录被驱逐 ID（带代数的有界 FIFO），若该连接仍存活再次出现时按基线处理不重复计数；累计驱逐次数通过 `/api/traffic/status` 的 `capacity_evictions` 暴露 | 防止异常洪峰下内存无限增长，同时避免被驱逐长连接重复计入累计流量 |
| **`connection_logs` 废弃表** | schema 仍保留旧表，已停写，`/connections` 返回 `[]` | `traffic.db` 不创建 `connection_logs` 表，`/api/traffic/connections` 固定返回 `[]` | 保持前端接口兼容而不浪费表结构 |
| **多引擎 / 代理范围** | 支持 ClickHouse、Surge、Agent | 仅 SQLite（`traffic.db` WAL）与 mihomo controller | 聚焦家庭网络 mihomo 场景 |
| **mihomo 访问权限与密钥作用域** | 可访问任意 controller 路径 | M2a 阶段仅允许只读 `GET`（方法白名单）、`Authorization: Bearer` 头传 secret，HTTP 与 WS 均禁用重定向；密钥库 `kind` 改为枚举（`mihomo`/`geoip`/`maxmind`/`cloudflare`/`aliyun`/`dnspod`/`generic`，由 `GET /api/secrets` 的 `allowed_kinds` 返回）并按模块隔离作用域（mihomo 仅限 `mihomo`，GeoIP 仅限 `geoip`/`maxmind`）；若类型不符，在 Hub 状态与 `/api/traffic/status` 返回 `last_error_code: "secret_scope_mismatch"` 及明确指引 | 禁止写配置、切节点等写操作，防止凭据跨模块或经重定向泄露 |
| **`/connections` 1s 轮询相位与关闭损失** | 独立 WS 连接按 1s 轮询，关闭前不足 1s 的末段流量自然损失 | 与 neko-master 保持相同采集语义（不人为对齐相位、不做额外补采） | 两个独立订阅客户端之间存在毫秒级采样相位差，对 1 秒内完成并关闭的高速短连接会在单个分钟上造成采集差异，属于 mihomo `/connections` 轮询固有特性 |

---

## 2. 通用约定

### 2.1 实例选择参数（`instance`）

所有单实例查询接口均支持可选查询参数 `instance`：

- 传入非空值：先按 `mihomo_instances.id` 精确匹配，未命中再按唯一 `name` 匹配。
- 省略或为空：按 `created ASC, id ASC` 选取首个 `enabled = true && collect_traffic = true` 的实例；若不存在则回退到首个实例；仍无实例时返回 `404 Not Found`。

### 2.2 时间范围参数（`start`、`end`）

- 两者同时省略：查询全量累计表（`domain_stats`、`ip_stats`、`proxy_stats` 等），并自动合并内存实时未刷盘增量。
- 两者同时提供：必须为合法 ISO 8601 / RFC3339 时间且 `start <= end`，否则返回 `400 Bad Request`。仅传其一返回 `400`。
- **事实表自动路由**：
  - 跨度 `<= 6h` 且 `start` 处于分钟表保留窗口内（默认 7 天）：读 `minute_dim_stats` / `minute_country_stats` / `minute_stats`。
  - 跨度 `> 6h` 或 `start` 早于分钟表保留窗口：自动切换至 `hourly_dim_stats` / `hourly_country_stats` / `hourly_stats`。
- **实时增量合并**：当未指定时间范围，或 `end >= now - 120s` 时，自动叠加 `RealtimeStore` 中尚未刷盘的内存增量。

### 2.3 鉴权要求

- **所有只读查询接口与 `POST /api/traffic/ws-ticket`**：需携带已登录 `users` 的 `Authorization: <JWT>`（`admin` 与 `viewer` 均可）。未登录返回 `401`。
- **管理接口**（`/api/traffic/settings`、`/api/traffic/geoip/download`、`/api/traffic/status` 以及 `/api/mihomo/instances` 的写与测试接口）：仅 `admin` 角色可访问；`viewer` 返回 `403`。

---

## 3. 受管 mihomo 实例接口（`/api/mihomo/instances`）

| 方法与路径 | 权限 | 说明 |
|---|---|---|
| `GET /api/mihomo/instances` | 登录用户 | 列出全部受管 mihomo 实例（按 `created ASC, id ASC`），不返回 secret 明文 |
| `GET /api/mihomo/instances/{id}` | 登录用户 | 查询单个实例元数据 |
| `POST /api/mihomo/instances` | admin | 创建实例；`controller_url` 仅允许 `http/https`，禁止内嵌 userinfo 或 `?token=`/`?secret=`；`secret` 引用的密钥必须为 `kind="mihomo"` |
| `PUT /api/mihomo/instances/{id}` | admin | 更新实例配置并触发 Hub 自动重连或启停采集；未传 `secret`/`config_path` 字段时保留原值，显式传 `""` 或 `null` 才清空 |
| `DELETE /api/mihomo/instances/{id}?delete_traffic=true\|false` | admin | 删除实例（默认 `delete_traffic=false`）。先停止订阅与采集并等待最后一次刷盘完成，再按 `delete_traffic` 在单个事务内清理 `traffic.db` 中该实例全部表记录 |
| `POST /api/mihomo/instances/{id}/test` | admin | 只读调用 `GET /version` 验证连通性、返回版本信息与延迟毫秒数 |

创建/更新请求体示例：

```json
{
  "name": "home-mihomo",
  "controller_url": "http://127.0.0.1:9090",
  "secret": "secret_record_id_from_vault",
  "config_path": "",
  "enabled": true,
  "collect_traffic": true
}
```

---

## 4. 流量查询接口（`/api/traffic/*`）

### 4.1 概览与全局汇总

#### `GET /api/traffic/summary`

- 参数：`instance?`, `start?`, `end?`
- 响应示例：

```json
{
  "instance": {
    "id": "inst_01",
    "name": "home-mihomo",
    "enabled": true,
    "collect_traffic": true
  },
  "totalUpload": 1048576,
  "totalDownload": 8388608,
  "totalConnections": 142,
  "totalDomains": 48,
  "totalIPs": 39,
  "totalProxies": 4,
  "totalRules": 6,
  "todayUpload": 524288,
  "todayDownload": 4194304,
  "activeConnections": 25,
  "topDomains": [
    {
      "domain": "api.example.com",
      "ips": [],
      "totalUpload": 200000,
      "totalDownload": 1500000,
      "totalConnections": 18,
      "lastSeen": "2026-12-10T02:00:00Z",
      "rules": [],
      "chains": []
    }
  ],
  "topIPs": [
    {
      "ip": "203.0.113.10",
      "domains": [],
      "totalUpload": 200000,
      "totalDownload": 1500000,
      "totalConnections": 18,
      "lastSeen": "2026-12-10T02:00:00Z",
      "asn": "AS64500",
      "geoIP": {
        "countryCode": "US",
        "countryName": "United States",
        "city": "",
        "asOrganization": "Example Net"
      },
      "chains": []
    }
  ],
  "proxyStats": [
    {
      "chain": "NodeUS",
      "totalUpload": 800000,
      "totalDownload": 6000000,
      "totalConnections": 95,
      "lastSeen": "2026-12-10T02:00:00Z"
    }
  ],
  "ruleStats": [
    {
      "rule": "Proxy",
      "finalProxy": "NodeUS",
      "totalUpload": 800000,
      "totalDownload": 6000000,
      "totalConnections": 95,
      "lastSeen": "2026-12-10T02:00:00Z"
    }
  ],
  "hourlyStats": [
    {
      "hour": "2026-12-10T02:00:00",
      "upload": 524288,
      "download": 4194304,
      "connections": 60
    }
  ]
}
```

#### `GET /api/traffic/global`

- 参数：无
- 响应示例：

```json
{
  "totalUpload": 1048576,
  "totalDownload": 8388608,
  "totalConnections": 142,
  "uniqueDomains": 48,
  "uniqueIPs": 39,
  "instanceCount": 1
}
```

### 4.2 域名与目标 IP 分页及下钻接口

| 路径 | 必填参数 | 可选参数 | 返回类型 |
|---|---|---|---|
| `GET /api/traffic/domains` | 无 | `instance`, `start`, `end`, `offset`(0), `limit`(50, max 200), `sortBy`(`domain`\|`totalDownload`\|`totalUpload`\|`totalTraffic`\|`totalConnections`\|`lastSeen`), `sortOrder`(`asc`\|`desc`), `search` | `{ "data": DomainStats[], "total": number }` |
| `GET /api/traffic/domains/proxy-stats` | `domain` | `instance`, `start`, `end`, `sourceIP`, `sourceChain` | `ProxyTrafficStats[]` |
| `GET /api/traffic/domains/ip-details` | `domain` | `instance`, `start`, `end`, `sourceIP`, `sourceChain`, `limit`(100, max 2000) | `DomainIPDetail[]`（`ip`, `totalUpload`, `totalDownload`, `totalConnections`, `lastSeen`, `asn?`, `geoIP?`, `chains?`） |
| `GET /api/traffic/ips` | 无 | `instance`, `start`, `end`, `offset`(0), `limit`(50, max 200), `sortBy`(`ip`\|`totalDownload`\|`totalUpload`\|`totalTraffic`\|`totalConnections`\|`lastSeen`), `sortOrder`, `search` | `{ "data": IPStats[], "total": number }` |
| `GET /api/traffic/ips/proxy-stats` | `ip` | `instance`, `start`, `end`, `sourceIP`, `sourceChain` | `ProxyTrafficStats[]` |
| `GET /api/traffic/ips/domain-details` | `ip` | `instance`, `start`, `end`, `sourceIP`, `sourceChain`, `limit`(100, max 2000) | `IPDomainDetail[]`（`domain`, `totalUpload`, `totalDownload`, `totalConnections`, `lastSeen`, `chains?`, `rules?`） |

### 4.3 代理链、规则、流向图与规则映射

| 路径 | 必填参数 | 可选参数 | 返回类型 |
|---|---|---|---|
| `GET /api/traffic/proxies` | 无 | `instance`, `start`, `end` | `ProxyStats[]`（按首跳聚合） |
| `GET /api/traffic/proxies/domains` | `chain` | `instance`, `start`, `end`, `limit`(5000, max 20000) | `DomainStats[]` |
| `GET /api/traffic/proxies/ips` | `chain` | `instance`, `start`, `end`, `limit`(5000, max 20000) | `IPStats[]` |
| `GET /api/traffic/rules` | 无 | `instance`, `start`, `end` | `RuleStats[]` |
| `GET /api/traffic/rules/domains` | `rule` | `instance`, `start`, `end`, `limit`(5000, max 20000) | `DomainStats[]` |
| `GET /api/traffic/rules/ips` | `rule` | `instance`, `start`, `end`, `limit`(5000, max 20000) | `IPStats[]` |
| `GET /api/traffic/rules/domains/proxy-stats` | `rule`, `domain` | `instance`, `start`, `end` | `ProxyTrafficStats[]` |
| `GET /api/traffic/rules/domains/ip-details` | `rule`, `domain` | `instance`, `start`, `end`, `limit`(100, max 2000) | `DomainIPDetail[]` |
| `GET /api/traffic/rules/ips/proxy-stats` | `rule`, `ip` | `instance`, `start`, `end` | `ProxyTrafficStats[]` |
| `GET /api/traffic/rules/ips/domain-details` | `rule`, `ip` | `instance`, `start`, `end`, `limit`(100, max 2000) | `IPDomainDetail[]` |
| `GET /api/traffic/rules/chain-flow` | `rule` | `instance`, `start`, `end` | `{ "nodes": [...], "links": [...], "maxLayer": number }` |
| `GET /api/traffic/rules/chain-flow-all` | 无 | `instance`, `start`, `end` | `{ "nodes": [...], "links": [...], "rulePaths": { [rule]: { nodeIndices, linkIndices } }, "maxLayer": number }` |
| `GET /api/traffic/rule-proxy-map` | 无 | `instance` | `Array<{ "rule": string, "proxies": string[] }>` |

### 4.4 国家、设备、时序趋势与兼容连接接口

| 路径 | 必填参数 | 可选参数 | 返回类型与说明 |
|---|---|---|---|
| `GET /api/traffic/countries` | 无 | `instance`, `start`, `end`, `limit`(50, max 2000) | `CountryStats[]`（含两级回退：`*_country_stats` -> `*_dim_stats LEFT JOIN geoip_cache` -> `minute_stats` 归 `UNKNOWN`） |
| `GET /api/traffic/devices` | 无 | `instance`, `start`, `end`, `limit`(50, max 2000) | `DeviceStats[]`（按 `source_ip` 聚合，M2b 补充设备名关联） |
| `GET /api/traffic/devices/domains` | 无 | `instance`, `sourceIP`, `start`, `end`, `limit`(5000, max 20000) | `DomainStats[]`（`sourceIP` 为空时返回 `[]`） |
| `GET /api/traffic/devices/ips` | 无 | `instance`, `sourceIP`, `start`, `end`, `limit`(5000, max 20000) | `IPStats[]` |
| `GET /api/traffic/hourly` | 无 | `instance`, `start`, `end`, `hours`(24, max 720) | `HourlyStats[]`（按 `hour DESC`） |
| `GET /api/traffic/trend` | 无 | `instance`, `start`, `end`, `minutes`(30, max 10080) | `TrafficTrendPoint[]`（按 `time ASC`） |
| `GET /api/traffic/trend/aggregated` | 无 | `instance`, `start`, `end`, `minutes`(30, max 10080), `bucketMinutes`(1, max 1440), `tzOffsetMinutes`([-840, 840], 默认 0) | `TrafficTrendPoint[]`。当 `bucketMinutes >= 1440` 且 `tzOffsetMinutes != 0` 时按本地日界对齐并返回对应 UTC 起点；当起点早于分钟保留期导致实际桶从 `<60` 自动升档至 `60` 时，每个点额外带 `"bucketMinutes": 60`，否则省略该字段 |
| `GET /api/traffic/connections` | 无 | `instance`, `limit`(100, max 2000) | 固定返回 `[]`（`connection_logs` 已废弃） |

---

## 5. WebSocket 实时推送协议

### 5.1 握手流程（一次性票据 + 同源校验）

1. 前端携带常规 `Authorization: <JWT>` 调用 `POST /api/traffic/ws-ticket`：
   ```json
   {
     "ticket": "64_char_random_hex_string",
     "expires_in": 30
   }
   ```
2. 前端在 30 秒内使用该一次性票据发起 WebSocket 连接（支持查询参数或子协议头两种传参方式，推荐子协议头以避免 URL 含票据）：
   ```
   ws://<host>/api/traffic/ws?ticket=<ticket>
   # 或使用 Sec-WebSocket-Protocol: ohmynet-ticket.<ticket>
   ```
3. 安全规则：
   - 票据仅可使用一次，消费后立即失效，超时 30 秒自动失效；服务端处理 `?ticket=` 时会先将其从 `r.URL`/`r.RequestURI` 中剥离，防止落入 PocketBase 请求日志。
   - 票据按用户限流（单用户待用上限 10 张、每分钟最多签发 30 次），单用户并发 WS 连接数上限 8 条，`subscribe` 同步推送最小间隔 250ms。
   - 票据与活跃连接均绑定签发用户的 `userID` 与 `tokenKey`；用户调用 `/api/auth/logout`、改密或被删除时，活跃 WS 立即以 Close Code `4003` 断开且旧票据失效。
   - 浏览器携带 `Origin` 请求头时必须与 `Host` 同源，跨站请求在消耗票据前直接返回 `403 Forbidden`。
   - 绝不接受 `?token=<JWT>`，缺少或无效 `ticket` 一律返回 `401 Unauthorized`。

### 5.2 消息格式

- **心跳**：
  - 客户端发送：`{"type": "ping"}`
  - 服务端回复：`{"type": "pong", "timestamp": "2026-12-10T02:00:00Z"}`
- **订阅切换**（客户端 -> 服务端）：
  ```json
  {
    "type": "subscribe",
    "instance": "inst_01",
    "start": "2026-12-09T18:00:00Z",
    "end": "2026-12-10T02:00:00Z",
    "minPushIntervalMs": 1000,
    "includeSummary": true,
    "summaryFields": ["totals", "topDomains", "topIPs", "proxyStats", "countryStats", "deviceStats", "ruleStats", "hourlyStats"],
    "includeTrend": true,
    "trendMinutes": 60,
    "trendBucketMinutes": 1,
    "tzOffsetMinutes": 480,
    "includeRuleChainFlow": false
  }
  ```
  同样支持 `includeDeviceDetails`/`deviceSourceIP`/`deviceDetailLimit`、`includeProxyDetails`/`proxyChain`/`proxyDetailLimit`、`includeRuleDetails`/`ruleName`/`ruleDetailLimit`、`includeDomainsPage`/`domainsPage*`、`includeIPsPage`/`ipsPage*`。
- **统计推送**（服务端 -> 客户端）：
  ```json
  {
    "type": "stats",
    "instance": "inst_01",
    "data": { "...StatsSummary..." },
    "timestamp": "2026-12-10T02:00:01Z"
  }
  ```
  服务端对每个客户端使用 1-slot 最新覆盖缓冲，慢消费者自动跳过旧帧而不阻塞其他连接或增长内存。

---

## 6. 管理接口（仅 admin）

### `GET /api/traffic/settings` / `PUT /api/traffic/settings`

持久化存储于 PocketBase `_params` 表的 `ohmynet.traffic.settings` 键。

```json
{
  "retention_minute_days": 7,
  "retention_hourly_days": 30,
  "auto_cleanup": true,
  "geoip_mode": "local_first",
  "geoip_mmdb_dir": "/app/data/geoip",
  "geoip_online_api_url": "https://api.ipinfo.es/ipinfo",
  "geoip_auto_download": false,
  "geoip_download_source": "maxmind",
  "geoip_maxmind_account_id": "",
  "geoip_maxmind_license_secret": "",
  "geoip_custom_city_url": "",
  "geoip_custom_asn_url": "",
  "geoip_custom_country_url": "",
  "geoip_status": {
    "configured_mode": "local_first",
    "effective_mode": "local",
    "mmdb_dir": "/app/data/geoip",
    "local_mmdb_ready": true,
    "missing_mmdb_files": [],
    "online_api_url": "https://api.ipinfo.es/ipinfo",
    "auto_download": false
  }
}
```

- 校验规则：
  - `retention_minute_days` ∈ `[1, 90]`，`retention_hourly_days` ∈ `[1, 365]`，且 `retention_hourly_days >= retention_minute_days`。
  - 切换 `geoip_mode` 为 `"local"` 时，若 `geoip_mmdb_dir` 缺少必需的 MMDB 文件，返回 `400 Bad Request` 与 `missing_mmdb_files` 列表；切换生效后立即清空在途与排队的在线查询。
  - `geoip_online_api_url` 与自定义 MMDB 下载 URL 严禁包含 userinfo（`user:pass@`）或凭据查询参数（按精确参数名或 `_`/`-` 分词匹配 `token`/`key`/`secret`/`license`/`auth`/`password`/`sig` 等，避免误伤 `design`/`author` 等无害参数）；自定义下载源仅允许 `https://`；若历史配置中存在不安全 URL，启动加载时会输出告警且在 GET 响应中自动打码。
  - `geoip_maxmind_license_secret` 仅保存密钥库记录 ID（且密钥 `kind` 必须为 `geoip` 或 `maxmind`），不接受也不保存明文 License Key。密钥库 `kind` 允许枚举值：`mihomo`、`geoip`、`maxmind`、`cloudflare`、`aliyun`、`dnspod`、`generic`（由 `GET /api/secrets` 的 `allowed_kinds` 字段返回；新建留空默认 `generic`）。

### `POST /api/traffic/geoip/download`

按当前配置从 MaxMind 或自定义 HTTPS URL 下载 MMDB：MaxMind 源先校验官方 `.tar.gz.sha256` 校验和并限制 tar 条目数（最多 64 项、仅提取 `.mmdb`、拒绝路径穿越），校验 MMDB 文件头与元数据有效后再原子替换并热加载，结果写入审计日志。

### `GET /api/traffic/status`

返回各受管 mihomo 实例的连接状态、跟踪连接数、待刷盘缓冲大小、Hub 快照覆盖丢弃计数（`dropped_snapshots`）、重连次数、错误码与详情（`last_error_code` / `last_error`，如密钥类型不符返回 `secret_scope_mismatch`）、计数器回退/基线/容量驱逐计数（`counter_resets`/`baselined_connections`/`capacity_evictions`）、刷盘指标（总次数、失败次数、最近/P95/最大刷盘耗时、超 5s 慢刷盘计数、以及提交锁等待的最近/P95/最大耗时 `last_lock_wait_ms`/`p95_lock_wait_ms`/`max_lock_wait_ms`）、GeoIP 状态及活跃 WS 客户端数。
