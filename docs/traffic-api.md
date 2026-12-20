# 流量统计 API、WebSocket 协议与前端偏差参考

本文档定义 ohmynet 流量后端（`/api/traffic/*`、`/api/traffic/inbound/*`、`/api/mihomo/*`）、设备清单与发现接口（`/api/devices*`、`/api/device/port-*`）、WebSocket 协议、参数校验、响应结构以及与基准版本 `foru17/neko-master@a45e01de4f78` 的全部后端与前端 UI 差异。

> **版本范围说明**：本文档对应当前 `main` 分支实现（与 `v0.1.4` 对齐）。若你运行的是更早的发行版本（例如 `v0.1.2` 及之前，尚未包含仅子协议传票的 WebSocket 鉴权或 WS 订阅归属回显字段），请参见 [CHANGELOG.zh-CN.md](../CHANGELOG.zh-CN.md) 或对应 Git 标签下的文档。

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
| **WebSocket 认证与防滥用** | URL `?token=` 或 Cookie | `POST /api/traffic/ws-ticket`（30 秒一次性、绑定 `userID` + `tokenKey`，单用户待用上限 10 张且超限淘汰最旧、每分钟最多签发 30 次）+ 仅 `Sec-WebSocket-Protocol: ohmynet-ticket.<ticket>`（不支持 URL `?ticket=` / `?token=`）+ 同源 `Origin` 校验 + 每用户最多 8 条并发 WS + subscribe 250ms 节流 | 仅允许通过子协议传票，严禁在 URL 中携带 `?ticket=` / `?token=`（收到时会先从 `r.URL` / `r.RequestURI` 擦除防落日志并拒绝）；跨站 `Origin`（`403`）或禁用 URL 传票（`401`）被拒绝时均**不消费**一次性票据；用户登出、改密或删除后活跃 WS 立即收到 `4003` 断开且旧票据失效（注：隧道日志 SSE 因浏览器 `EventSource` 限制另走一次性 `?ticket=` 并先行擦除，见 §5.1） |
| **GeoIP `local` 模式（有意偏离采集行为）** | MMDB 未就绪或未命中时**会回退在线查询**（`geo.service.ts:242-258`） | `local` 模式**严格只查本地 MMDB**，绝不向任何第三方发送 IP（切到 `local` 时立即清空已排队在线请求并取消在途请求）；未命中记为 `Unknown`。另补充 IPv6 过渡/保留段（`::/96`、`64:ff9b::/96`、`64:ff9b:1::/48`、`2002::/16`、`2001::/32`、`fec0::/10`）归 `RESERVED` | 需先本地后在线回退时请选择 `local_first`（新安装默认值）；纯在线为 `online` |
| **响应附加字段** | 概览无 `activeConnections`；单规则流向无 `maxLayer`/`layer` | `GET /api/traffic/summary` 附带 `activeConnections`（当前追踪活动连接数）；规则流向图节点含 `layer`、顶层含 `maxLayer` | 便于前端直接渲染连接数与多层流向图，向后兼容 |
| **实时分页合并与排序口径** | `stats.service.ts:470-490` & `realtime.store.ts:823-950`；JS `localeCompare` | `/api/traffic/domains` 与 `/api/traffic/ips` 按调用方实际 `offset`/`limit` 查库，实时增量合入当页匹配键，仅在第 0 页注入实时新键，`total = dbTotal + addedCount`（与 neko-master 行为保持一致，库中排在后续页但有实时增量的键会以增量值注入第 0 页，不影响落库准确性）；字符串排序与并列次序采用 Go UTF-8 字节序 | `/api/traffic/global`、`/api/traffic/hourly` 与 `summary.hourlyStats` 与 neko-master 一致，仅读库不合并实时增量；刷盘提交与清空实时增量受每实例读写锁保护，消除并发双计/漏计窗口 |
| **实时 IP 的 `domains` 占位值** | 实时层当域名为空时会向 IP 的 `domains` 列表加入 `"unknown"` | 实时层忽略空域名，不写入 `"unknown"`（与数据库 `ip_stats` 表保持一致） | 避免未刷盘期间出现与落库后不一致的 `"unknown"` 占位域名 |
| **分层保留清理与空间回收** | 每 24 小时执行一次，整表删除 | 每 6 小时执行一次（覆盖出站时序表、入站分钟/小时表以及 13 张累计计数表 + `rule_proxy_map` 关系表，并独立收敛磁盘 `geoip_cache`）；按 `rowid` 每批 5,000 行分批删除（批间释放写锁），配合保留期时间索引、被动 WAL checkpoint、`PRAGMA auto_vacuum = INCREMENTAL` 增量空间回收与 `PRAGMA optimize`，替代写锁下整库 `VACUUM` | 缩短磁盘回收延迟并稳定回收已删除页面，避免大批量清理阻塞采集刷盘；累计行按 `last_seen` 清理（默认 90 天，`0` 永久），不改变已启用的时序保留期 |
| **采样间隔与入站维度** | 固定 1000 ms，仅统计经 mihomo 的出站流量 | 受管 mihomo 实例支持 `sample_interval_ms` 两档可选（默认 `1000` ms，可选 `500` ms 以提升短连接捕获率）；另新增独立入站流量统计（`ingress` + 内嵌 `frpc`，`/api/traffic/inbound/*`），绝不持久化访客 IP | 覆盖出站与家庭服务入站两个方向，且口径严格分离 |
| **活动连接表上限与驱逐保护** | `activeConnections` Map 无上限 | 单实例上限 `50,000` 条活动连接；每帧先清理正常关闭连接并优先结算已跟踪连接增量，重基线连接无确认增量不占活跃位；合并后仍超限时按 `(lastSeenMS, lastActivityMS, id)` 单次批量裁剪并记录被驱逐 ID（带代数的有界 FIFO，容量与上限一致），仍存活连接再次出现时按基线处理不重复计数；当单帧驱逐量超出有界驱逐记忆容量时进入可观测超限降级（无法确认是新开的连接按基线建档而不重复全量累计，待单帧存活量重新落入跟踪表与驱逐记忆覆盖范围后自动退出）；通过 `/api/traffic/status` 暴露 `capacity_evictions`、`overflow_degraded` 与 `overflow_baselined` | 防止异常洪峰下内存无限增长，消除超限恒定帧重复累计，并避免无界历史表 |
| **`connection_logs` 废弃表** | schema 仍保留旧表，已停写，`/connections` 返回 `[]` | `traffic.db` 不创建 `connection_logs` 表，亦不保留 `/api/traffic/connections` 空桩接口 | 避免维护已废弃表结构与无用空接口 |
| **多引擎 / 代理范围** | 支持 ClickHouse、Surge、Agent | 仅 SQLite（`traffic.db` WAL）与 mihomo controller | 聚焦家庭网络 mihomo 场景 |
| **mihomo 访问权限与密钥作用域** | 可访问任意 controller 路径 | 流量采集与 Gateway 代理仅允许只读 `GET`（方法白名单）、`Authorization: Bearer` 头传 secret，HTTP 与 WS 均禁用重定向；密钥库 `kind` 使用 14 种严格枚举（详见 [docs/development.md](development.md)）并按模块隔离作用域（mihomo 仅限 `mihomo`，GeoIP 仅限 `geoip`/`maxmind`）；若类型不符，在 Hub 状态与 `/api/traffic/status` 返回 `last_error_code: "secret_scope_mismatch"` 及明确指引 | 流量与只读代理路径禁止写操作，防止凭据跨模块或经重定向泄露 |
| **`/connections` 1s 轮询相位与关闭损失** | 独立 WS 连接按 1s 轮询，关闭前不足 1s 的末段流量自然损失 | 与 neko-master 保持相同采集语义（不人为对齐相位、不做额外补采） | 两个独立订阅客户端之间存在毫秒级采样相位差，对 1 秒内完成并关闭的高速短连接会在单个分钟上造成采集差异，属于 mihomo `/connections` 轮询固有特性 |

---

## 2. 通用约定

### 2.1 实例选择参数（`instance`）

所有单实例查询接口均支持可选查询参数 `instance`：

- 传入非空值：先按 `mihomo_instances.id` 精确匹配，未命中再按唯一 `name` 匹配。
- 省略或为空：按 `created ASC, id ASC` 选取首个 `enabled = true && collect_traffic = true` 的实例；若不存在则回退到首个实例；仍无实例时返回 `404 Not Found`。

### 2.2 时间范围参数（`start`、`end`）

- 两者同时省略：查询累计统计表（`domain_stats`、`ip_stats`、`proxy_stats`、`rule_stats`、`country_stats`、`device_stats`、`device_domain_stats`、`device_ip_stats`、`domain_proxy_stats`、`ip_proxy_stats`、`rule_chain_traffic`、`rule_domain_traffic`、`rule_ip_traffic` 及 `rule_proxy_map`），并自动合并内存实时未刷盘增量。无时间范围查询返回当前**保留行的历史累计值**（并非滚动最近 N 天的流量）：仅当某一行最后活动时间（`last_seen`）严格早于累计保留截止点（默认 90 天，`0` 表示永久）时整行清理，仍活跃的行不会扣减早期流量。
- 两者同时提供：必须为合法 ISO 8601 / RFC3339 时间且 `start <= end`，否则返回 `400 Bad Request`。仅传其一返回 `400`。
- **事实表自动路由**（按接口区分）：
  - **维度统计、汇总区间（`todayUpload`/`todayDownload`）与原始趋势（`GET /api/traffic/trend`）**：跨度 `<= 6h` 且 `start` 处于分钟表保留窗口内（默认 7 天）时读 `minute_dim_stats` / `minute_country_stats` / `minute_stats`；跨度 `> 6h` 或 `start` 早于分钟表保留窗口时自动切换至 `hourly_dim_stats` / `hourly_country_stats` / `hourly_stats`。
  - **聚合趋势（`GET /api/traffic/trend/aggregated` 与 WebSocket `includeTrend`）**：按有效分桶粒度路由——当 `start` 处于分钟表保留窗口内且请求 `bucketMinutes < 60`（例如 8 小时范围请求 5 分钟桶）时读 `minute_stats` 并按请求粒度聚合；当请求 `bucketMinutes < 60` 但 `start` 早于分钟表保留窗口时切至 `hourly_stats`，将实际桶自动升档为 `60m` 并在响应点标注 `"bucketMinutes": 60`；当请求原本为 `bucketMinutes >= 60`（例如 14 天范围请求 `1440m` 日桶）时直接读 `hourly_stats` 并按**请求的**分桶粒度聚合（不改写为 `60m`，响应点亦不附加升档 `bucketMinutes` 字段）。
- **实时增量合并与时间窗口径**：
  - 未指定时间范围，或 `end >= refNow - 120s` 时，自动叠加 `RealtimeStore` 中尚未刷盘的内存增量。其中顶层维度排行、总计与分页等字段沿用原有近实时整表增量合并语义；下方「单次时钟采样与同一闭区间」契约特指已收口的 `todayUpload`/`todayDownload` 与趋势字段：
  - **`todayUpload`/`todayDownload` 与趋势（REST `summary`/`trend`/`trend/aggregated` 与 WebSocket `stats`）**：每次查询只采样一次参考时钟 `refNow`（UTC），统一驱动 `ShouldIncludeRealtimeAt`、SQLite 查询与 `RealtimeStore` 合并使用同一闭区间与分钟/小时桶口径，避免刷盘前后或跨分钟边界出现跳变：
    - **默认今日（未传 `start`/`end` 时的 `todayUpload`/`todayDownload`）**：统一按 UTC 闭区间 `[00:00, refNow_minute]` 计算（SQLite 通过主键范围 `hourly_stats [00:00, currentHour)` + `minute_stats [currentHour, currentMin]` 拼接，实时增量匹配同一 `[00:00, currentMin]` 区间，排除同小时或跨日未来行）。在正常配置（`retention_minute_days >= 1`）下当前小时分钟明细始终留存；若极端历史/裁剪状态下仅存 `hourly_stats` 而对应小时的分钟行物理不存在，则无法从小时汇总逆向重构小时内分钟子区间，接口仅按现有落库表事实如实返回，不将缺失伪称确认无流量。
    - **显式范围的 `todayUpload`/`todayDownload`**：按上述汇总区间路由——路由至 `minute_stats` 时将起止时刻向下取整为 UTC 分钟键并在 SQLite 与实时侧共享含两侧边界桶的闭区间 `[startMin, endMin]`；路由至 `hourly_stats`（跨度 `> 6h` 或起点早于分钟保留期）时将起止时刻向下取整为 UTC 小时键并共享含两侧边界桶的闭区间 `[startHour, endHour]`。
    - **趋势（原始趋势 `trend`、聚合趋势 `trend/aggregated` 与 WebSocket `includeTrend`）**：未传 `start`/`end` 时以单次采样的 `st = refNow - minutes`、`et = refNow` 作为窗口起止，传入 `start`/`end` 时以请求起止时刻作为窗口起止；两者均按上述各自实际路由将 `(st, et)` 向下取整为对应表精度键并在 SQLite 与实时侧共享含两侧边界桶的闭区间（读 `minute_stats` 用 `[startMin, endMin]`，读 `hourly_stats` 用 `[startHour, endHour]`），并非按精确秒级时刻切分字节。

### 2.3 鉴权要求

- **所有只读查询接口与 `POST /api/traffic/ws-ticket`**：需携带已登录 `users` 的 `Authorization: <JWT>`（`admin` 与 `viewer` 均可）。未登录返回 `401`。
- **管理接口**（`/api/traffic/settings`、`/api/traffic/geoip/download`、`/api/traffic/status` 以及 `/api/mihomo/instances` 的写与测试接口）：仅 `admin` 角色可访问；`viewer` 返回 `403`。

---

## 3. 受管 mihomo 实例接口（`/api/mihomo/instances`）

| 方法与路径 | 权限 | 说明 |
|---|---|---|
| `GET /api/mihomo/instances` | 登录用户 | 列出全部受管 mihomo 实例（按 `created ASC, id ASC`），不返回 secret 明文 |
| `GET /api/mihomo/instances/{id}` | 登录用户 | 查询单个实例元数据 |
| `POST /api/mihomo/instances` | admin | 创建实例；`controller_url` 仅允许 `http/https`，禁止内嵌 userinfo 或 `?token=`/`?secret=`；`secret` 引用的密钥必须为 `kind="mihomo"`；`sample_interval_ms` 仅允许 `1000`（默认）或 `500` |
| `PUT /api/mihomo/instances/{id}` | admin | 更新实例配置并触发 Hub 自动重连或启停采集；修改 `sample_interval_ms`（`1000` ↔ `500`）会自动重连 `/connections` WebSocket 生效；未传 `secret`/`config_path`/`reload_path` 字段时保留原值，显式传 `""` 或 `null` 才清空 |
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
  "collect_traffic": true,
  "sample_interval_ms": 1000
}
```

> **采样间隔说明（`sample_interval_ms`）**：仅接受 `1000`（默认，与 `neko-master` 一致）与 `500`（高频采样，可提升短连接捕获率）两档，传入其他值返回 `400 Bad Request`；存量空值或 `0` 读出时自动归一化为 `1000`。评估依据见 [docs/evaluations/m6d-traffic-collection.md](evaluations/m6d-traffic-collection.md)。
>
> **代理接管设置分离说明**：`GET/POST/PUT /api/mihomo/instances` 仅管理 mihomo 实例本身的连接、路径、采集与托管开关，不再返回或接受代理配置接管相关字段（`proxy_mode`、`auto_apply_subscriptions`、`speedtest_url`、`last_proxy_apply_sha256`、`last_proxy_apply_state`、`proxy_import_layout`）。请求体若包含上述任意字段（不区分大小写）将返回 `400 Bad Request`，请改用 `GET /api/proxy/instances/{id}/status`、`PUT /api/proxy/instances/{id}/mode` 与 `PUT /api/proxy/instances/{id}/settings`。此外，通过 `PUT /api/mihomo/instances/{id}` 关闭 `manage_config` 或修改 `config_path`/`reload_path` 时，系统会在同一数据库事务内原子复位该实例的代理接管状态：关闭 `manage_config` 时复位 `proxy_mode` 与 `auto_apply_subscriptions` 并清除持久化应用告警；修改 `config_path` 或 `reload_path` 时同时复位 `proxy_mode` 与 `auto_apply_subscriptions`、清空已部署状态（`last_apply_sha256` 与 `last_apply_state` 并清理关联的已部署加密记录与历史应用告警）、清空导入布局（`import_layout`），并使既有导入记录失效（`round_trip_ok=false`）。

### 3.1 代理接管状态与持久化告警字段（`GET /api/proxy/instances/{id}/status`）

`GET /api/proxy/instances/{id}/status` 返回指定 mihomo 实例的代理接管模式、导入校验状态、统计计数以及最近一次应用产生的结构化告警（来自后台自动应用或手动应用）：

- `last_apply_warnings`（`[]StepWarning`，无告警时省略）：结构化步骤告警数组，每项包含 `code`（如 `mihomo.proxy_apply_state_save_failed`、`mihomo.proxy_apply_state_read_failed`、`mihomo.selector_restore_failed`、`proxy.deployed_artifact_save_failed`）与 `params`（脱敏后的上下文参数映射）。
- `last_apply_warnings_at`（RFC3339 时间戳字符串，无告警时省略）：最近一次记录上述告警的 UTC 时间。
- **生命周期**：当该实例完成一次无告警的手动或自动应用（含 `proxy_mode=full` 代理应用及 `proxy_mode=off` 托管块应用）、切换至 `proxy_mode=off`、关闭 `manage_config`、修改 `config_path`/`reload_path` 或删除实例时，`last_apply_warnings` 与 `last_apply_warnings_at` 均同步清除。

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
| `GET /api/traffic/domains` | 无 | `instance`, `start`, `end`, `offset`(0), `limit`(50, max 200), `sortBy`(`domain`\|`totalDownload`\|`totalUpload`\|`totalTraffic`\|`totalConnections`\|`lastSeen`), `sortOrder`(`asc`\|`desc`), `search`, `own_service`(`true`\|`1`) | `{ "data": DomainStats[], "total": number }`（传 `own_service=true` 仅筛选已暴露的自有服务域名） |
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
| `GET /api/traffic/devices` | 无 | `instance`, `start`, `end`, `limit`(50, max 2000) | `DeviceStats[]`（按 `source_ip` 聚合，前端结合 `/api/devices` 清单展示设备名） |
| `GET /api/traffic/devices/domains` | 无 | `instance`, `sourceIP`, `start`, `end`, `limit`(5000, max 20000) | `DomainStats[]`（`sourceIP` 为空时返回 `[]`） |
| `GET /api/traffic/devices/ips` | 无 | `instance`, `sourceIP`, `start`, `end`, `limit`(5000, max 20000) | `IPStats[]` |
| `GET /api/traffic/hourly` | 无 | `instance`, `start`, `end`, `hours`(24, max 720) | `HourlyStats[]`（按 `hour DESC`） |
| `GET /api/traffic/trend` | 无 | `instance`, `start`, `end`, `minutes`(30, max 10080) | `TrafficTrendPoint[]`（按 `time ASC`） |
| `GET /api/traffic/trend/aggregated` | 无 | `instance`, `start`, `end`, `minutes`(30, max 10080), `bucketMinutes`(1, max 1440), `tzOffsetMinutes`([-840, 840], 默认 0) | `TrafficTrendPoint[]`。当 `bucketMinutes >= 1440` 且 `tzOffsetMinutes != 0` 时按本地日界对齐并返回对应 UTC 起点；当起点早于分钟保留期导致实际桶从 `<60` 自动升档至 `60` 时，每个点额外带 `"bucketMinutes": 60`，否则省略该字段 |

### 4.5 入站流量查询接口（`/api/traffic/inbound/*`）

入站流量统计由进程内 `ingress` 与内嵌 `frpc` 经无锁原子计数采集，每 **30 秒**（及优雅关闭前）同步刷盘到 `traffic.db` 的独立分钟级与小时级入站表（不与出站 `minute_stats`/`hourly_stats` 混表），保留天数沿用 `/api/traffic/settings` 中的 `retention_minute_days` / `retention_hourly_days`。

**核心约定与隐私边界**：

- **仅读接口与权限**：全部 5 个接口仅支持 `GET`，要求登录用户（`RequireUser`，`admin`/`viewer` 均可），无任何写方法。
- **绝不持久化访客 IP**：数据库只存按 `(route_id, exposure_id, listener_type)` 与 `(server_id, proxy_name, proxy_type)` 聚合的请求/连接与字节统计；域名、暴露名称与代理名称在查询时从 PocketBase 实时解析（对应记录已删除时返回 `"deleted": true`）。
- **路由层与隧道层口径分离**：`strategy=frp` 的暴露流量同时经过内嵌 `frpc`（隧道层）与 `ingress` 的 `frp` 监听（路由层），**两者分开展示、绝不相加**（总览响应附带 `overlap_note` 提醒）。
- **XTCP 与线缆字节说明**：`xtcp` 为 P2P 直连，数据面不经过 `frpc` `workConn`，因此 `/api/traffic/inbound/tunnels` 对所有 `xtcp` 代理（含零计数的已配置代理）均标注 `"p2p_not_counted": true`；对开启加密或压缩的代理标注 `"wire_bytes_note": true` 提示统计值为隧道线缆字节。
- **通用窗口与粒度参数**：
  - `start`、`end`：ISO 8601 / RFC3339 时间戳，须成对提供且 `end >= start`；
  - `window`：仅当 `start` 与 `end` 均为空时生效，支持 `1h`、`6h`、`24h`（默认，别名 `1d`）、`7d`、`30d`；
  - `granularity`：`minute` 或 `hourly`（别名 `hour`）；留空时若跨度 ≤ 24h 且起点在分钟保留期内自动选择 `minute`，否则选择 `hourly`；
  - **保留期强校验**：请求的起止时间与跨度超出目标粒度保留期时返回 `400 Bad Request`；响应均携带 `retention_minute_days` 与 `retention_hourly_days` 供前端禁用超限选项；
  - 列表类接口的 `limit` 默认 `100`，上限 `500`（超限返回 `400`）。

| 路径 | 可选参数 | 返回结构与说明 |
|---|---|---|
| `GET /api/traffic/inbound/summary` | `start`, `end`, `window`, `granularity` | `{ granularity, start, end, routes: { ...InboundRouteMetrics, by_listener: { direct, frp }, unmatched }, tunnels: { conns, bytes_in, bytes_out }, overlap_note, retention_minute_days, retention_hourly_days }` |
| `GET /api/traffic/inbound/trend` | `scope`(`all` 默认 \| `route` \| `exposure` \| `tunnel`), `id`(作用域对应 ID), `listener`(`direct` \| `frp`), `start`, `end`, `window`, `granularity` | `{ granularity, start, end, scope, retention_minute_days, retention_hourly_days, route_points: [{ time, ...InboundRouteMetrics }], tunnel_points: [{ time, conns, bytes_in, bytes_out }] }` |
| `GET /api/traffic/inbound/routes` | `route_id`, `exposure_id`, `listener`(`direct` \| `frp`), `include_unmatched`(`true` 默认 \| `false` / `0`), `limit`, `start`, `end`, `window`, `granularity` | `{ granularity, start, end, retention_minute_days, retention_hourly_days, total, items: [{ route_id, exposure_id?, listener_type, unmatched?, route_label?, exposure_name?, strategy?, deleted?, ...InboundRouteMetrics }] }` |
| `GET /api/traffic/inbound/exposures` | `exposure_id`, `limit`, `start`, `end`, `window`, `granularity` | `{ granularity, start, end, retention_minute_days, retention_hourly_days, total, items: [{ exposure_id, exposure_name?, hostname?, strategy?, deleted?, total, direct, frp }] }`（按总入站+WebSocket 字节降序，拆分 `total`/`direct`/`frp` 三组 `InboundRouteMetrics`） |
| `GET /api/traffic/inbound/tunnels` | `server_id`, `proxy_name`, `limit`, `start`, `end`, `window`, `granularity` | `{ granularity, start, end, retention_minute_days, retention_hourly_days, total, items: [{ server_id, server_name?, server_deleted?, proxy_id?, proxy_name, proxy_type, deleted?, p2p_not_counted?, wire_bytes_note?, conns, bytes_in, bytes_out }] }` |

其中 `InboundRouteMetrics` 包含以下聚合字段（不含任何访客 IP）：

```json
{
  "requests": 1280,
  "bytes_in": 524288,
  "bytes_out": 10485760,
  "status_2xx": 1240,
  "status_3xx": 24,
  "status_4xx": 14,
  "status_5xx": 2,
  "ws_upgrades": 5,
  "ws_bytes_in": 65536,
  "ws_bytes_out": 131072
}
```

> 对应的只读 MCP 工具为 `get_inbound_traffic`（归属 `traffic` 类别），详见 [docs/mcp.md](mcp.md)。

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
2. 前端在 30 秒内使用该一次性票据发起 WebSocket 连接，**仅支持**通过 `Sec-WebSocket-Protocol` 子协议传递票据（URL 查询参数 `?ticket=` 不受支持）：
   ```
   GET /api/traffic/ws HTTP/1.1
   Sec-WebSocket-Protocol: ohmynet-ticket.<ticket>
   ```
   浏览器端通过 `new WebSocket(wsUrl, ["ohmynet-ticket." + ticket])` 发起握手，服务端校验通过后在响应头回显匹配的子协议。
3. 安全规则与流式通道区分：
   - 票据仅可使用一次，消费后立即失效，超时 30 秒自动失效。
   - **同源校验与禁止 URL 传票据**：流量 WS（`/api/traffic/ws`）与代理控制台日志 WS（`/api/proxy/instances/{id}/console/logs/ws`）均仅通过 `Sec-WebSocket-Protocol: ohmynet-ticket.<ticket>` 接收票据，且浏览器携带 `Origin` 请求头时必须与 `Host` 同源；若请求 URL 中携带被禁用的 `?ticket=` 或 `?token=`，服务端第一时间从 `r.URL` / `r.RequestURI` 中剥离以防落入请求日志。跨站请求（`403 Forbidden`）或携带禁用 URL 票据的请求（`401 Unauthorized`）均会被拒绝，且**不会消费**一次性票据（流量 WS 对同源请求拒绝 URL 传票与缺失/无效票据均返回 `401`）。
   - **与隧道日志 SSE 的区别**：隧道实时日志接口 `GET /api/tunnel/servers/{id}/logs/stream` 使用浏览器原生 `EventSource`（无法自定义请求头），因此允许已认证会话或通过 `POST /api/tunnel/logs/ticket` 获取的 30 秒一次性 `?ticket=` 鉴权（服务端在鉴权前第一时间从 `r.URL` / `r.RequestURI` 提取并擦除 `?ticket=`），同样严禁传入长期 `?token=<JWT>`。
   - **待用容量与签发限流区分**：单用户同时保留的未消费票据上限为 `10` 张（超出时自动淘汰该用户最早的未消费票据，全局上限 `1000` 张，不触发 `429`）；签发频率按用户限流为每分钟最多 `30` 次，超出该签发配额时返回 `429 Too Many Requests` 并通过标准 HTTP `Retry-After` 响应头返回剩余等待秒数；单用户并发 WS 连接数上限 `8` 条，`subscribe` 同步推送最小间隔 `250ms`。
   - 前端重连采用带 full jitter 的指数退避（区间 `[250ms, min(30s, 1s * 2^attempt)]`），遇到 `429` 时严格遵循 `Retry-After` 响应头等待，且连接稳定打开 5 秒后才重置退避计数。
   - 票据与活跃连接均绑定签发用户的 `userID` 与 `tokenKey`；用户调用 `/api/auth/logout`、改密或被删除时，活跃 WS 立即以 Close Code `4003` 断开且旧票据失效。
   - 缺少或提供无效子协议 `ticket` 的同源请求返回 `401 Unauthorized`。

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
    "start": "2026-12-09T18:00:00Z",
    "end": "2026-12-10T02:00:00Z",
    "trendMinutes": 60,
    "trendBucketMinutes": 1,
    "tzOffsetMinutes": 480,
    "data": { "...StatsSummary..." },
    "timestamp": "2026-12-10T02:00:01Z"
  }
  ```
  信封中的可选回显字段均取自实际生成该帧的订阅快照，用于前端精确归属校验：
  - 当该帧在有界时间窗口上计算时，同时回显规范化 UTC `start` 与 `end`；无界快照（含建立连接后、首条 `subscribe` 前立即推送的默认快照）省略这两个字段。
  - 当该帧成功执行趋势查询时，同时回显本次订阅采用的 `trendMinutes`、**请求桶宽** `trendBucketMinutes` 与 `tzOffsetMinutes`（UTC 时显式回显 `0`）；未订阅趋势或趋势查询未成功时省略这三项。
  - 若起点早于分钟保留期触发自动升档（如请求 `10` 分钟桶而实际按 `60` 分钟小时表聚合），信封 `trendBucketMinutes` 仍回显请求桶宽 `10`，同时 `data.trendStats[]` 各点携带有效桶 `"bucketMinutes": 60`，二者职责分离。
  服务端对每个客户端使用 1-slot 最新覆盖缓冲（并对相同订阅参数的活跃连接进行广播查询结果去重），慢消费者自动跳过旧帧而不阻塞其他连接或增长内存。

---

## 6. 管理接口（仅 admin）

### `GET /api/traffic/settings` / `PUT /api/traffic/settings`

持久化存储于 PocketBase `_params` 表的 `ohmynet.traffic.settings` 键。

```json
{
  "retention_minute_days": 7,
  "retention_hourly_days": 30,
  "retention_cumulative_days": 90,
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
  "favicon_provider": "off",
  "favicon_cache_clear_pending": false,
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

- 校验规则与保留语义：
  - `retention_minute_days` ∈ `[1, 90]`（默认 `7`），`retention_hourly_days` ∈ `[1, 365]`（默认 `30`），且 `retention_hourly_days >= retention_minute_days`。
  - `retention_cumulative_days` ∈ `[0, 3650]`（整数，默认 `90`，与分钟/小时级保留期独立）：按各行 `last_seen` 严格早于截止点清理 13 张累计计数表与 `rule_proxy_map` 关系表（每条 `(instance_id, rule, proxy)` 独立记录 `last_seen`，同规则下多个出口可分别过期）；设为 `0` 表示永久保留累计行，不影响已启用的分钟/小时级时序清理；`auto_cleanup=false` 时不自动清理任何时序或累计统计表。旧版主库 JSON 缺失该字段时首次加载默认 `90`；显式保存 `0` 重启后仍为 `0`；旧客户端 `PUT` 省略该字段时保留当前值（不因零值误设为永久或改回默认）。修改设置即时热生效，不隐式同步执行长时间全库清理。
  - **GeoIP 磁盘缓存（`geoip_cache`）**：按 IP 合并批量落盘，独立于上述流量保留设置，采用内部有界上限（30 天、最多 100,000 个 IP，先清过期再按 `(queried_at ASC, ip ASC)` 淘汰最旧）；已退役只写不读的 `asn_cache` 表，ASN 字段统一归入 `geoip_cache`。缓存缺失仅导致当次展示暂无归属信息，不影响统计行留存，也不会在 `local` 模式下触发在线查询。
  - **历史导入（`ohmynet traffic import-neko`）**：源库保持严格只读；若源库含旧 `asn_cache`，仅用于补齐新导入 `geoip_cache` 行的缺失 ASN/机构名（不覆写目标已有缓存，不导入纯 ASN 行）；导入的累计表与 `rule_proxy_map` 时间统一规整为规范 UTC，缺失/NULL/损坏时间及旧版无时间列的映射边赋予本次导入时刻的一次性宽限。
  - 切换 `geoip_mode` 为 `"local"` 时，若 `geoip_mmdb_dir` 缺少必需的 MMDB 文件，返回 `400 Bad Request` 与 `missing_mmdb_files` 列表；切换生效后立即清空在途与排队的在线查询。
  - `geoip_online_api_url` 与自定义 MMDB 下载 URL 严禁包含 userinfo（`user:pass@`）或凭据查询参数（按精确参数名或 `_`/`-` 分词匹配 `token`/`key`/`secret`/`license`/`auth`/`password`/`sig` 等，避免误伤 `design`/`author` 等无害参数）；自定义下载源仅允许 `https://`；若历史配置中存在不安全 URL，启动加载时会输出告警且在 GET 响应中自动打码。
  - `geoip_maxmind_license_secret` 仅保存密钥库记录 ID（且密钥 `kind` 必须为 `geoip` 或 `maxmind`），不接受也不保存明文 License Key；删除该密钥前会经 `FindSecretReferences` 阻断引用删除。全部 14 种密钥库 `kind` 枚举请参见 [docs/development.md](development.md)。

### `POST /api/traffic/geoip/download`

按当前配置从 MaxMind 或自定义 HTTPS URL 下载 MMDB：MaxMind 源先校验官方 `.tar.gz.sha256` 校验和并限制 tar 条目数（最多 64 项、仅提取 `.mmdb`、拒绝路径穿越），校验 MMDB 文件头与元数据有效后再原子替换并热加载，结果写入审计日志。

### `GET /api/traffic/status`

返回各受管 mihomo 实例的连接状态、跟踪连接数、待刷盘缓冲大小、Hub 快照覆盖丢弃计数（`dropped_snapshots`）、重连次数、错误码与详情（`last_error_code` / `last_error`，如密钥类型不符返回 `secret_scope_mismatch`）、计数器回退/基线/容量驱逐与超限降级指标（`counter_resets`/`baselined_connections`/`capacity_evictions`/`overflow_degraded`/`overflow_baselined`）、刷盘指标（总次数、失败次数、最近/P95/最大刷盘耗时、超 5s 慢刷盘计数、以及提交锁等待的最近/P95/最大耗时 `last_lock_wait_ms`/`p95_lock_wait_ms`/`max_lock_wait_ms`）、GeoIP 状态及活跃 WS 客户端数。

---

## 7. 扩展接口（Gateway 只读代理、Favicon 后端代理、设备清单）

### 7.1 mihomo Gateway 只读代理（`RequireUser`）

用于支撑代理页节点/分组信息展示与规则页活跃策略链高亮，仅允许 `GET` 方法（沿用只读白名单，严禁发写请求），并在服务端按 `(instanceID, endpoint)` 缓存 **10 秒**（内置 singleflight 并发未命中合并与实例代数计数，实例或关联密钥更新/删除时立即失效且阻止旧在途请求回填缓存），仅透传前端所需字段，剥离 `secret`、`config_path`、上游 URL 与本地文件路径等敏感信息：

- 当目标实例 `enabled=false` 时直接返回 `409 Conflict`（`mihomo instance is disabled`），不向 controller 发起任何网络请求。
- 上游 controller 不可达或返回错误时返回 `502 Bad Gateway` 固定脱敏文案（`mihomo controller gateway request failed`），详细原因写入服务端告警日志。

| 路径 | 权限 | 说明 |
|---|---|---|
| `GET /api/mihomo/instances/{id}/gateway/proxies` | `RequireUser` | 返回 `{ "proxies": { [name]: { name, type, alive, now?, all?, history?: [{ time, delay }] } } }` |
| `GET /api/mihomo/instances/{id}/gateway/rules` | `RequireUser` | 返回 `{ "rules": [{ type, payload, proxy, size? }] }` |
| `GET /api/mihomo/instances/{id}/gateway/providers/proxies` | `RequireUser` | 返回 `{ "providers": { [name]: { name, type, vehicleType, proxies: [...] } } }` |

### 7.2 网站图标（Favicon）后端代理（`RequireUser`）

| 路径 | 权限 | 说明 |
|---|---|---|
| `GET /api/traffic/favicon/config` | `RequireUser` | 零出网轻量配置视图，返回 `{ "enabled": boolean, "provider": "off" \| "faviconim" \| "google", "cache_clear_pending": boolean }`（供 `viewer` 与 `admin` 读取当前开关状态，不暴露 admin 流量设置） |
| `GET /api/traffic/favicon?domain=<host>[&provider=<provider>]` | `RequireUser` | 后端代理拉取域名图标，返回二进制位图/ico 响应、`X-Favicon-Provider: <effective_provider>`、`Cache-Control: private, max-age=86400`、`Content-Disposition: inline`、`X-Content-Type-Options: nosniff` 与 `Content-Security-Policy: default-src 'none'; sandbox`；可选 `provider` 参数仅用于缓存分区校验而非选择出站服务商，与服务端实际生效服务商不符时直接返回 `409 Conflict`（`code: "favicon_provider_mismatch"`、`Cache-Control: no-store`，零出网且不附图片） |

安全与隐私约束：
- **默认关闭与清理状态语义**（`favicon_provider: "off"`）：关闭时配置与代理生效状态原子同步生效，`GET /api/traffic/favicon` 立即返回 `403 Forbidden`（零出网），同时取消旧代次已登记或尚在途的上游请求并清空 `<dir>/favicons/` 磁盘缓存与内存失败冷却表。接口通过 `enabled`、`provider` 与 `cache_clear_pending`（以及 `/api/traffic/settings` 的 `favicon_cache_clear_pending`）显式区分三种状态：
  1. **已启用**：`enabled: true`、`provider: "faviconim" | "google"`、`cache_clear_pending: false`；
  2. **已禁用且物理清空完成**：`enabled: false`、`provider: "off"`、`cache_clear_pending: false`；
  3. **已禁用或启动暂不可用（清理/核验/确认待完成）**：`enabled: false`、`provider: "off"`、`cache_clear_pending: true`（例如缓存目录临时只读或 I/O 异常导致删除失败、初次核验 `.clear-pending` 标记因 I/O 故障未能确认，或物理删除完成后清除 `traffic.db` 中旧待清理意图的持久确认写暂未成功时，代理运行态处于停用且拒绝一切旧缓存命中，绝不谎报物理清空完成，也不得带着仍可生效的旧清理意图打开新缓存；已提交的关闭/清理意图同步保存在独立于 `<dir>/favicons/` 的 `traffic.db` 与持久 `off` 设置中并在重启后延续；若管理员持久设置原为已启用服务商但启动核验/清理暂不可用，`GET /api/traffic/settings` 仍如实保留已提交的 `favicon_provider` 并附带 `favicon_cache_clear_pending: true`，避免误将临时暂停当作正式关闭持久化；后台单实例可取消恢复协程按退避自动重试物理清理、标记核验或仅重试持久确认（含未配置磁盘缓存目录时的确认专用重试，零目录重扫），在有效 provider 与已提交设置原子同步恢复前对外始终维持 `cache_clear_pending: true` 不提前退警，收敛后若未发生新的设置更新则按原设置代次自动恢复启用并退警；待完成期间尝试重新启用将返回 `503 Service Unavailable`（`code: "favicon_cache_clear_pending"`）；关闭或从一个已启用服务商切换至另一服务商时立即递增代次，取消旧代未发出的在途请求并阻断主请求与单飞等待者交付旧代已排队结果）。
- 管理员在 `/settings/traffic` 开启前必须经过二次确认弹窗明确告知「开启后，访问过的域名会发送给 `<服务商>`」。
- 开启后仅由后端通过 `netx` 出网请求所选服务商（`https://favicon.im/<domain>?larger=true` 或 `https://www.google.com/s2/favicons?domain=<domain>&sz=128`），**绝不直接访问目标域名**（无 SSRF）。
- 域名校验严格拒绝 IP 字面量、URL/路径、单标签主机、尾标签全为数字的地址片段（如 `192.168.1`、`127.1`）及 `.local`/`.lan`/`.arpa`/`.internal`/`.localhost`/`.localdomain` 等内网与基础设施后缀；国际化域名（IDN）需由调用方先转为 punycode（`xn--...`）后再请求。
- 强制关闭 HTTP 重定向（`DisableRedirect: true`）、响应体上限 **64 KiB**、仅接受常见位图与 ico 类型白名单（`image/png`、`image/x-icon`、`image/vnd.microsoft.icon`、`image/jpeg`、`image/gif`、`image/webp`、`image/bmp`、`image/avif`，显式拒绝 `image/svg+xml` 并通过内容嗅探拒绝 HTML/XML/SVG 伪装）。
- 本地磁盘缓存于 `<dir>/favicons/`（文件名按 `sha256(provider + "\x00" + domain)` 哈希防路径穿越，TTL 7 天，总容量上限 **50 MiB**，超出时按写入时间淘汰最早条目）；单域名失败冷却 **10 分钟**（限流检查时顺带清理过期冷却项）；上游抓取全局限流 **60 次/分钟**（所有用户共享，含 viewer 亦计入同一配额；触发 `429 Too Many Requests` 时通过标准 HTTP `Retry-After` 响应头返回剩余等待秒数）。
- 前端使用 `Authorization: Bearer <JWT>` 调用 `GET /api/traffic/favicon?domain=...&provider=<effective_provider>`（票据与 JWT 绝不放进 URL；可选的 `provider` 参数仅用于浏览器按实际生效服务商分区私有 HTTP 缓存与防错归属校验，后端始终按服务端生效配置代理，失配时返回 `409 Conflict` + `Cache-Control: no-store` 且零出网，前端对 `409`、不匹配的 `X-Favicon-Provider` 或 `Cache-Control: no-store` 的正常与错误响应均直接丢弃且不写入正/负内存缓存；若仍属于当前代次的请求收到明确 `409` `favicon_provider_mismatch`，同一代次内合并触发一次权威 `GET /api/traffic/favicon/config` 重验以收敛至最新生效配置而不采信错误体中的 `provider`；若该次冲突重验失败（含空响应或缺少合法配置字段的异常响应），则在基于页面内单调计时的 60 秒有界冷却期内抑制同代新增行订阅的自动挂载重拉而不覆写已缓存配置，收到合法配置、冷却期满或本地设置发布后即结束恢复归属并恢复正常生命周期重验）并转为 `data:` URI 渲染（满足严格 CSP `img-src 'self' data:`），配备有界 LRU 内存缓存（上限 200 条 / 4 MiB）、同域名并发去重及 60 秒失败缓存（`409`、`429` 与 `5xx` 永不缓存，允许后续重试）；共享只读配置查询 `GET /api/traffic/favicon/config` 不参与前端 URL 级 GET 去重并在 `cache_clear_pending: true` 期间自动定时重新验证，恢复生效或正式关闭收敛后立即停止轮询。

### 7.3 设备清单、自动发现与端口映射接口（`/api/devices*` 与 `/api/device/port-*`）

由独立模块 `internal/device` 管理 PocketBase `devices`、`device_observations` 与 `device_ignored_macs` 集合（及 UPnP 端口映射状态）。`traffic` 模块不读 `devices` 表，两类“设备”接口职责明确分离：

- `/api/traffic/devices`：返回 `traffic.db` 中按来源 IP（`sourceIP`）聚合的出站流量统计行；
- `/api/devices`：返回 `internal/device` 维护的受管设备实体（`DeviceDTO`），由前端按 RFC 5952 / `netip` 规范化规则（IPv4 拒绝前导零、IPv6 压缩/展开与 `::ffff:` 映射等价）与流量来源 IP 在本地合并展示设备名。

#### 数据校验、型号来源与自动发现语义

- **IP 与字段校验**：表单与后端写入校验（`isValidIP` / Go `NormalizeIP`）严格拒绝包含 `%zone` 标识的 IPv6 地址；前端流量查找归一化（`normalizeIP`）会剥离流量记录中可能出现的 `%zone` 后缀以便匹配设备名。若设备清单中存在相同规范化 IP 的重复项，前端映射表以先出现的设备为准并在控制台输出警告。字段长度按 Unicode 字符数（rune）计算（`name` / `vendor` / `model` ≤ 128、`hostname` ≤ 255、`notes` ≤ 2000、`site` ≤ 64），单台设备静态 IP 上限 128 条（解析前校验）、`alias_macs` 上限 16 条、`discovered_ips` 上限 64 条。
- **`model` / `hostname` 与来源标记规则**：`model_source`（`manual` / `mdns` / `ssdp`）与 `hostname_source`（`manual` / `mdns` / `ssdp` / `ptr`）均由服务端自动记录，在 `DeviceDTO` 中标注 `omitempty`，未设置时 JSON 省略该字段（**不是**可由客户端自由写入的枚举字段）。
  - 在 `PUT` / `PATCH /api/devices/{id}` 中显式提交 `model` 或 `hostname`（包括显式清空为 `""`）时，服务端分别将 `model_source` / `hostname_source` 标记为 `manual`，后续自动发现不会覆盖用户手动清空或修改的值。
  - 提交 `reset_model_auto: true` / `reset_hostname_auto: true` 时，服务端仅从已持久化的 `device_observations` 中按优先级（型号 `mDNS → SSDP`、主机名 `mDNS → SSDP → PTR`）查找最近观测值并回填（无可用观测时清空，JSON 中省略对应字段），**不会**触发主动网络探测。类似地，`reset_vendor_auto: true` 将 `vendor_source` 恢复为 `oui` 并仅按当前非随机 MAC 查本地 OUI 表。
- **自动发现与主动查询边界**：
  - `DiscoverySettings` 默认关闭总开关（`enabled: false`）、反向 DNS 查询（`ptr_enabled: false`）与低频主动子网发现（`subnet_scan_enabled: false`，间隔 `subnet_scan_interval_sec` 默认 `1800` 秒、硬下限 `600` 秒、上限 `86400` 秒）。
  - 仅在管理员显式启用 `ptr_enabled: true` 时，才通过 `netx` 物理出口向本地默认网关 `:53` 发起受限只读 UDP PTR 反向查询；**PTR 仅补充主机名（`hostname`），绝不提供设备型号**。
  - 仅在管理员显式启用 `subnet_scan_enabled: true` 时，才绑定物理出口 IPv4 以非特权 UDP/9 分批限速探测当前私网 IPv4 在链网段（掩码上限钳制到 `/24`、最多 254 个主机，排除本机/网络/广播与 fake-ip），借由内核 ARP 解析填充邻居表，并在同一轮邻居表读取中纳入发现；手动触发冷却 5 分钟。同时每轮邻居表采集会附带本机物理网卡自身观测（识别为 `host`）。
  - mDNS 一次性查询（`internal/device/discovery/mdns.go` 的 `DefaultMDNSServiceTypes`，含 `_services._dns-sd._udp.local.`、`_device-info._tcp.local.`、`_apple-mobdev2._tcp.local.` 等 15 项常见服务类型）仅按白名单提取非敏感 TXT 键：型号按 `model > rpmd > am > md > ty > product` 优先级提取，厂商按 `manufacturer` / `mfg`，友好名按 `fn`，其余未知或潜在敏感 TXT 键一律丢弃；SSDP 设备描述 XML 从 `<modelName>` / `<modelNumber>` 提取型号，且当 `<friendlyName>` 缺失或为泛化占位时不再把硬件型号回填到 `hostname`。
- **权限与脱敏边界**：`viewer` 在 `GET /api/devices` 与 `GET /api/devices/{id}` 中可以查看设备基础信息与只读状态摘要，但 `adapter_config` 中的 `address`、`username`、`account_type` 均被服务端脱敏置空（`redactAdapterConfigForViewer`）；适配器密码仅保存在密钥库（`kind=device`），永不通过 API 回传，仅返回 `password_set` 布尔标记。

#### 受管设备与自动发现路由（`/api/devices*`，共 21 条注册路由：5 条已登录 + 16 条管理员）

> 下表中 `PUT /api/devices/{id}` 与 `PATCH /api/devices/{id}` 共享同一更新处理器，按 HTTP 方法计为 2 条注册路由。

##### 1) 查询与拓扑

| 路径 | 权限 | 说明 |
|---|---|---|
| `GET /api/devices` | `RequireUser` | 列出全部受管设备，返回 `200 OK`：`{ "items": DeviceDTO[], "allowed_kinds": ["ont","router","switch","host","client"], "unmatched_traffic_ips": string[] }`；对 `viewer` 脱敏 `adapter_config.{address,username,account_type}` |
| `GET /api/devices/{id}` | `RequireUser` | 获取单台设备详情，返回 `200 OK` `DeviceDTO`；对 `viewer` 同样脱敏 `adapter_config.{address,username,account_type}` |
| `GET /api/devices/{id}/observations` | `RequireUser` | 列出该设备最近的发现观测记录（可选 `?limit=`，默认 `50`），返回 `200 OK`：`{ "items": ObservationDTO[] }` |
| `GET /api/devices/topology` | `RequireUser` | 返回基于受管设备角色与关联状态构建的家庭网络逻辑拓扑，`200 OK` `TopologyDTO`（`{ "generated_at", "nat_type", "nodes", "edges", "subnets", "summary" }`） |

##### 2) 设备增删改

| 路径 | 权限 | 说明 |
|---|---|---|
| `POST /api/devices` | admin | 新建设备，返回 `201 Created` `DeviceDTO`（`name` 必填，`kind` 默认 `client`，`mac` 可选规范化小写冒号格式且非空唯一，`ips` 按 `netip` 规范化且跨设备唯一，冲突返回 `409 Conflict`），写入 `device.create` 审计日志 |
| `PUT /api/devices/{id}` / `PATCH /api/devices/{id}` | admin | 更新设备字段（支持 `alias_macs`、`hostname`、`model`、`reset_hostname_auto`、`reset_vendor_auto`、`reset_model_auto` 等；`PUT` 与 `PATCH` 均为已注册方法），返回 `200 OK` 更新后的 `DeviceDTO`，写入 `device.update` 审计日志 |
| `DELETE /api/devices/{id}` | admin | 删除设备，返回 `204 No Content`，写入 `device.delete` 审计日志 |

##### 3) 待确认设备处理

| 路径 | 权限 | 说明 |
|---|---|---|
| `POST /api/devices/{id}/confirm` | admin | 确认自动发现的待确认设备（可选 JSON 请求体含可选字段 `"name"`、`"kind"`、`"model"`），返回 `200 OK` 确认后的 `DeviceDTO`，写入 `device.confirm` 审计日志 |
| `POST /api/devices/{id}/merge` | admin | 将待确认设备的 MAC、IP 与历史观测合并至目标已确认设备（请求体 `{ "target_device_id": "<id>" }`），返回 `200 OK` 合并后的**目标** `DeviceDTO`，写入 `device.merge` 审计日志 |
| `POST /api/devices/{id}/ignore` | admin | 将待确认设备的主 MAC 加入忽略名单并移除该待确认记录（可选 JSON 请求体 `{ "note": "..." }`，`"note"` 字段可选），返回 `200 OK` 新建的 `IgnoredMACDTO`，写入 `device.ignore` 审计日志 |

##### 4) 忽略 MAC 名单

| 路径 | 权限 | 说明 |
|---|---|---|
| `GET /api/devices/discovery/ignored-macs` | `RequireUser` | 列出已忽略的 MAC 列表，返回 `200 OK`：`{ "items": IgnoredMACDTO[] }` |
| `POST /api/devices/discovery/ignored-macs` | admin | 手动添加忽略 MAC（请求体 `{ "mac": "02:00:00:00:00:01", "note": "..." }`，`"note"` 字段可选），返回 `201 Created` `IgnoredMACDTO`，写入 `device.ignore` 审计日志 |
| `DELETE /api/devices/discovery/ignored-macs/{id}` | admin | 移除忽略条目，返回 `204 No Content`（路径参数 `{id}` 为**忽略记录 ID**，并非 MAC 地址），写入 `device.unignore` 审计日志 |

##### 5) 自动发现配置、运行状态与手动触发（全部仅管理员）

| 路径 | 权限 | 说明 |
|---|---|---|
| `GET /api/devices/discovery/settings` | admin | 获取当前设备发现全局配置，返回 `200 OK` `DiscoverySettings` |
| `PUT /api/devices/discovery/settings` | admin | 更新设备发现配置（强制校验主动查询周期下限 ≥ `60` 秒、主动子网扫描周期下限 ≥ `600` 秒），返回 `200 OK` 保存后的 `DiscoverySettings`，写入 `device.discovery.settings` 审计日志 |
| `GET /api/devices/discovery/status` | admin | 获取自动发现运行状态，返回 `200 OK` `DiscoveryStatusDTO`（包含 `settings`、`running`、`last_run`、`available_interfaces`、`default_egress_interface` 与源错误明细，因此收紧为管理员专用） |
| `POST /api/devices/discovery/run` | admin | 手动触发一轮发现，返回 `200 OK` `DiscoveryRunSummary`（总开关未启用时返回 `409 Conflict`；mDNS/SSDP 主动查询受每分钟 1 次速率限制），写入 `device.discovery.run` 审计日志 |

##### 6) 光猫 / 设备只读适配器（全部仅管理员）

| 路径 | 权限 | 说明 |
|---|---|---|
| `PUT /api/devices/{id}/adapter` | admin | 配置或更新设备只读适配器（`ONTAdapterConfigInput`；密码写入密钥库 `kind=device` 永不回传，更新其他字段时可省略密码复用已有密钥），返回 `200 OK` 更新后的 `DeviceDTO`，写入 `device.adapter.configure` 审计日志 |
| `DELETE /api/devices/{id}/adapter` | admin | 解绑并清理设备适配器配置及关联密钥，返回 `200 OK` 更新后的 `DeviceDTO`，写入 `device.adapter.configure` 审计日志 |
| `POST /api/devices/{id}/adapter/refresh` | admin | 手动按需只读刷新适配器状态，返回 `200 OK`：`{ "status": AdapterStatus, "cached": bool }`，写入 `device.adapter.refresh` 审计日志 |

#### UPnP 端口映射管理路由（单数前缀 `/api/device/port-*`，另行 4 条，全部仅管理员）

以下 4 条路由独立于上述 21 条 `/api/devices*` 设备清单路由，由 `internal/device/port_mapping_http.go` 注册并全部要求管理员权限：

| 路径 | 权限 | 说明 |
|---|---|---|
| `GET /api/device/port-mapping/settings` | admin | 获取 UPnP 端口映射全局设置（默认关闭），返回 `200 OK` `PortMappingSettings` |
| `PUT /api/device/port-mapping/settings` | admin | 更新 UPnP 端口映射全局设置（首次开启需二次确认 `confirm: true`，租期限制 `1800–86400` 秒），返回 `200 OK` 更新后的 `PortMappingSettings` |
| `GET /api/device/port-mappings` | admin | 列出托管的 UPnP 端口映射及最近一次孤儿扫描缓存，返回 `200 OK`：`{ "items": PortMappingDTO[], "router_orphans": PortMappingOrphanEntry[], "last_orphan_scan_at": string }` |
| `POST /api/device/port-mappings/scan-orphans` | admin | 主动扫描路由器 IGD 表中可能残留的孤儿映射（以 `ohmynet:` 描述前缀识别），返回 `200 OK` `OrphanPortMappingScanResult`（`{ "scanned_count", "orphans", "scanned_at" }`） |

> **关于 IPv6 隐私地址的说明**：终端设备的 IPv6 临时隐私地址会定期轮换；ohmynet 的设备发现模块会通过局域网 ARP/NDP 邻居表按 MAC 自动发现并归并设备的多组 IPv4/IPv6 地址（`discovered_ips`），同时也支持在 `/devices` 或 `/traffic/devices` 手动维护静态 IP 列表。

---

## 8. 前端 UI 与 neko-master 的全部有意偏差表

ohmynet 流量前端基于 `foru17/neko-master@a45e01de4f78`（MIT）的视觉设计与交互逐组件移植（含 3 列洞察卡片、Top 4 排名徽标图例、双色进度条与百分比列表项、带坐标轴与网格的热门域名柱状图、完整 `UnifiedRuleChainFlow` 规则链路流向图及底部精简标签页/明细表），以下列出全部有意保留的偏差及理由：

| 项目 | neko-master | ohmynet | 理由 |
|---|---|---|---|
| **网站图标（Favicon）** | 默认 `faviconim`，浏览器直接请求第三方 `favicon.im/<domain>` | 默认关闭（首字母占位）；管理员确认隐私提示后方可开启，且改为后端代理 + 磁盘/内存有界缓存，关闭时清空磁盘缓存 | 防止浏览器默认将全部访问过的域名泄露给第三方；满足运行时第三方请求为 0 |
| **字体与静态资源** | Next.js `next/font/google` + 本地 topojson + React 打包全部 265 个国旗组件 | `@fontsource-variable/geist` 与 `geist-mono`、`/topojson/countries-110m.json` 本地打包；`country-flag-icons/3x2/*.svg` 在构建时输出至同源 `/flags/<CODE>.svg` 并以 `<img>` 按需加载 | 零外网静态依赖、离线可用，同时将国旗 JS 体积从 51 KB gzip 降至 0.6 KB gzip，为规则页留出充足路由增量预算 |
| **内容安全策略（CSP）** | 未下发严格 HTML CSP | Go 静态服务对全部 HTML 响应下发严格 CSP（`default-src 'self'; img-src 'self' data:; connect-src 'self' ws://<host> wss://<host>; style-src 'self' 'unsafe-inline'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'`，不含 `unsafe-eval`）并附带 `X-Content-Type-Options: nosniff` 与 `Referrer-Policy: no-referrer`。注：若通过裸 IPv6 字面量地址访问，部分浏览器中 `ws://[...]` host-source 不可匹配，此时依赖 `'self'` 放行同源 WebSocket | 纵深防御 XSS 与意外第三方外发 |
| **健康页（`health`）** | 独立健康页依赖 `backend_health_logs` | 不移植健康页；mihomo 实例连接状态、重连次数、丢帧数与脱敏错误整合至 `/settings/mihomo`，采集器与写库状态整合至 `/settings/traffic` | 按 design §5.10 不移植 `backend_health_logs`；运维状态集中在管理员设置页 |
| **网络页（`network`）** | 占位 coming soon 页面 | 不移植 | 避免无实际功能的占位标签 |
| **PWA / Service Worker** | 启用 `@ducanh2912/next-pwa` 与 `sw.js` | 不移植 | 按 design §6，避免离线缓存干扰控制面版本更新与安全策略 |
| **版本检查与 About 外链** | 启动后请求 GitHub API / `raw.githubusercontent.com` 检查新版本 | 不移植 | 满足运行时零第三方请求（实测隔离对照中拦截了 neko 8 次 GitHub 请求与 51 次 `favicon.im` 请求） |
| **语言支持** | 中文 / 英文 / 俄文 | 中文 / 英文（中英文键集合与插值占位符由 `web/scripts/check-i18n.mjs` 严格对齐；中文包按需懒加载） | 聚焦中英文双语体验，不做俄文 |
| **信息架构与路由** | 顶层单栏平铺流量各标签 + `[locale]` 路由前缀 | 侧边栏一级菜单按 design §6 划分（「概览 / 流量（含 7 个子页：概览、域名、地区、代理、规则、设备、入站）/ 可达性 / 代理 / 设备 / 诊断 / 设置」），语言存为前端设置项 | 承载家庭网络统一控制面的多模块导航与独立入站视图 |
| **设备名增强** | 设备页与详情仅显示原始 `sourceIP`，设备列表无搜索框 | 新增 `/devices` 受管设备清单（viewer 只读、admin 增删改，并支持自动发现归并）；`/traffic/devices` 列表卡片顶部保留「管理设备清单」跳转与「按设备名或来源 IP 搜索」框，设备项及明细表按规范化 IPv4/IPv6 前端合并显示设备名，管理员可在未命名设备行点击标签图标快捷「命名此设备」 | 让家庭网络成员可读设备而非记忆 IP |
| **代理与设备页签「IP 地址」文案** | neko 的代理页与设备页在中文下硬编码英文 `"IP Addresses"` | 统一走 i18n（中文显示「IP 地址」，英文显示 `"IP Addresses"`） | 修正上游硬编码英文，保持全站中英文一致 |
| **登录、后端与设置页** | neko 内置登录/Showcase/后端配置对话框/Agent 安装 | 由 ohmynet Core 登录与 RBAC 取代；设置页新增仅 admin 可见的 `/settings/mihomo`（含删除流量二次确认、密钥仅引用不回显）与 `/settings/traffic`（含在线 GeoIP 醒目隐私提示、MMDB 下载与 Favicon 代理），viewer 隐藏入口且直访显示 403 | 统一安全边界与凭据管理 |
| **离线/停用实例的 Gateway 查询** | 仍发 `/api/gateway/*` 请求导致 502，且 gateway 不可用时规则链路流向图返回 null | 实例 `enabled=false` 时后端返回 `409 Conflict` 且不出网；前端自动跳过实时 `/gateway/*` 查询，且流向图在 gateway 不可用时自动回退渲染服务端 `ruleChainFlowAll` 拓扑 | 提升历史数据浏览体验，消除控制台 502 噪声并避免流向图空白 |
| **前端构建与拆包** | Next.js App Router | Vite + React 19 + 全路由 `React.lazy` + `manualChunks`（`recharts`、`@xyflow/react`、`world-map`、`country-flags` 独立拆包并配严格体积守卫 `check-bundle-size.mjs`：首屏 ≤ 250KB、单 chunk ≤ 300KB、单路由懒加载增量 ≤ 300KB，缺 chunk 直接失败） | 静态产物直接嵌入 Go 单二进制，首屏与按路由加载均受控 |

