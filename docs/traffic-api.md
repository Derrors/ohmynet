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
| **WebSocket 认证** | URL `?token=` 或 Cookie | `POST /api/traffic/ws-ticket`（30 秒一次性、用户绑定票据）+ `GET /api/traffic/ws?ticket=...` + 同源 `Origin` 校验 | **严禁在 URL 中传递长期 JWT**；跨站 `Origin` 在消耗票据前返回 `403` |
| **GeoIP `local` 模式（唯一有意偏离采集行为处）** | MMDB 未就绪或未命中时**会回退在线查询**（`geo.service.ts:242-258`） | `local` 模式**严格只查本地 MMDB**，绝不向任何第三方发送 IP；未命中记为 `Unknown` | 需先本地后在线回退时请选择 `local_first`（新安装默认值）；纯在线为 `online` |
| **`connection_logs` 废弃表** | schema 仍保留旧表，已停写，`/connections` 返回 `[]` | `traffic.db` 不创建 `connection_logs` 表，`/api/traffic/connections` 固定返回 `[]` | 保持前端接口兼容而不浪费表结构 |
| **多引擎 / 代理范围** | 支持 ClickHouse、Surge、Agent | 仅 SQLite（`traffic.db` WAL）与 mihomo controller | 聚焦家庭网络 mihomo 场景 |
| **mihomo 访问权限** | 可访问任意 controller 路径 | M2a 阶段仅允许只读 `GET`（方法白名单）与 `Authorization: Bearer` 头传 secret | 禁止任何写配置、切节点等写操作 |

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
| `POST /api/mihomo/instances` | admin | 创建实例；`controller_url` 仅允许 `http/https`，禁止内嵌 userinfo 或 `?token=`/`?secret=` |
| `PUT /api/mihomo/instances/{id}` | admin | 更新实例配置并触发 Hub 自动重连或启停采集 |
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
2. 前端在 30 秒内使用该一次性票据发起 WebSocket 连接：
   ```
   ws://<host>/api/traffic/ws?ticket=<ticket>
   ```
3. 安全规则：
   - 票据仅可使用一次，消费后立即失效，超时 30 秒自动失效；绑定签发用户，用户注销或会话吊销时实时断开活跃连接（Close Code `4003`）。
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
  - 切换 `geoip_mode` 为 `"local"` 时，若 `geoip_mmdb_dir` 缺少必需的 MMDB 文件，返回 `400 Bad Request` 与 `missing_mmdb_files` 列表。
  - `geoip_maxmind_license_secret` 仅保存密钥库记录 ID，不接受也不保存明文 License Key。

### `POST /api/traffic/geoip/download`

按当前配置从 MaxMind 或自定义 URL 下载 MMDB，先校验有效性再原子替换并热加载，结果写入审计日志。

### `GET /api/traffic/status`

返回各受管 mihomo 实例的连接状态、跟踪连接数、待刷盘缓冲大小、Hub 快照覆盖丢弃计数（`dropped_snapshots`）、重连次数、计数器回退/基线计数、刷盘 P95 耗时、GeoIP 状态及活跃 WS 客户端数。
