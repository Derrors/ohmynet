# frp 穿透（Tunnel）使用与 API 说明

> 本文档示例均使用保留地址（`198.51.100.0/24`、`203.0.113.0/24`、`192.168.1.0/24`）与示例域名 `example.com`。

`tunnel` 模块内置 PocketBase 无关的 `frpengine`（内嵌 `frpc`），在控制面统一管理 `frp_servers`、`frp_proxies`、`frp_visitors`、podux 导入导出与实时日志流。所有出站连接均经由 `internal/netx` 强制解析并绑定物理出口源地址，拒绝 fake-ip 与未绑定路径。

---

## 1. 期望配置与发布机制（Reconciler）

### 1.1 手动配置的编辑与发布分离

所有手动维护的 `frp_servers`、`frp_proxies`、`frp_visitors` 写操作（新增、修改、删除、批量启停、podux 导入）**仅写入期望配置，不直接变更运行中的 `frpc`、DNS 解析或 mihomo TUN 排除条目**。

每条记录维护两个发布状态字段：

- `applied`：JSON，记录最近一次已发布生效的规范化配置；为空表示从未发布。
- `pending_delete`：布尔值。删除从未发布的行（`applied` 为空）会立即物理删除；删除已发布的行仅标记 `pending_delete=true`，应用发布后才物理删除（发布前 `frpc` 仍按 `applied` 照常运行）。

满足以下任一条件时，该行处于待发布状态：
- `applied` 为空（`pending_action = "create"`）；
- `pending_delete` 为 `true`（`pending_action = "delete"`）；
- 期望配置规范化结果与 `applied` 不一致（`pending_action = "update"`）。

### 1.2 预览、应用与回滚

1. **预览（Preview）**：为每台存在待发布变更的服务器生成一个 `reconcile.Change`（`Module = "tunnel"`，`Target = "frp_server:<id>"`），逐项列出服务器、代理、访问者的新增、修改（字段级前后对比，凭据仅展示密钥 ID，证书仅展示摘要）、删除与启停差异；同时在 `core/planstore` 中缓存该 Plan（有效期 10 分钟）并记录每台服务器的「期望状态 + 已发布状态」双指纹。
2. **应用（Apply）**：
   - 应用前核对操作者身份、有效期与每台服务器的双指纹；若预览后配置发生漂移，返回 `409 Conflict`（`reason = "plan_drifted"`），前端提示重新预览。
   - 在同一把按服务器锁（与 Exposure owned 路径共用）内二次核对双指纹并完整校验期望配置；单事务原子写入该服务器全部手动行的 `applied` 并物理删除 `pending_delete` 行（不触碰 `owned_by != ""` 代理）；锁外同步 `frpc` 热重载 / DNS 解析 / TUN 排除；生成只含密钥 ID 的配置快照（`module = "tunnel"`，`target = "frp_server:<id>"`）并写入审计日志。
   - 若执行阶段失败，Reconciler 自动触发逆序回滚，将数据库 `applied`、`pending_delete`（含恢复被删除的待删行）与运行中 `frpc` 引擎配置完整恢复至变更前状态。
3. **放弃（Discard）**：删除所有 `applied` 为空的未发布行，并将已发布手动行恢复为 `applied`、清除 `pending_delete`，同时清理产生的孤儿密钥；受管 `owned` 代理不受影响。
4. **快照与回滚（Snapshots & Rollback）**：每次发布自动为服务器保存配置快照（不含明文凭据）。在服务器详情的 **快照** 标签页可浏览历史快照并执行「回滚至此快照」：回滚仅将快照内容载入手动行的期望配置（不动 `applied`，不动 `owned` 代理），若快照中的名称或域名与现有 `owned` 代理冲突则返回 `409` 并拒绝载入；载入后照常通过「预览并应用」确认发布。

### 1.3 系统受管路径隔离

- **Exposure 受管代理（`owned_by = "exposure:<id>"`）**：在 Exposure Plan 步骤中由 `UpsertOwnedProxy` / `DeleteOwnedProxy` 持有同一把 per-server 锁，同时写入期望配置与 `applied` 并热重载 `frpc`，**不会**顺带发布其他手动行的待发布变更，也不会干扰并发手动预览/应用。
- **VPS Agent 联动（`OnAgentFRPSConfigApplied`）**：当 Agent 的 `frps` 配置或 CA 证书变更时，仅将地址、端口、认证密钥与受信任 CA 等派生字段同步写入关联服务器的期望列与 `applied` 对应字段，同样不会顺带发布无关的手动待发布修改。

### 1.4 密钥引用保护

密钥引用检查同时覆盖期望配置与 `applied` 配置中的全部 7 个凭据字段。已被运行中 `applied` 配置引用的密钥即使在未发布的编辑中被替换或标记待删除，在正式发布前仍受保护不可删除。

---

## 2. 页面操作指引（可达性 → frp 穿透）

- **顶部待发布提示条**：存在任意待发布手动变更时展示「当前有 N 项待发布的 frp 配置变更」，管理员可点击 **预览并应用** 查看逐项差异并发布，或点击 **放弃更改** 一键恢复。
- **行级待发布标记**：服务器卡片、代理表格行与访问者表格行均以徽章标出 `待新增`、`待更新`、`待删除`；未发布或待删除的服务器不可直接启动/解析，待删除行不可继续编辑。
- **快照与回滚**：在选中服务器详情卡片的 **快照** 标签页中查看历史发布快照，并可将指定快照载入期望配置。

---

## 3. HTTP API 概览

只读接口需登录用户（`RequireUser`）；写操作、运行控制、含密导出及 Plan 预览/应用/放弃/回滚需管理员权限（`RequireRole("admin")`）。

| 方法与路径 | 说明 |
|---|---|
| `GET /api/tunnel/servers` | 列出所有 frp 服务器，返回 `items`（含 `published`、`published_enabled`、`published_unsupported_reason`、`pending_action`、`pending_changes_count`、`unsupported_reason`）与全局 `pending_changes_count` |
| `GET /api/tunnel/servers/{id}` | 获取单个服务器详情（字段同上，区分期望态 `enabled`/`unsupported_reason` 与已发布态 `published_enabled`/`published_unsupported_reason`） |
| `POST /api/tunnel/servers` | 创建服务器期望配置（待发布） |
| `PUT /api/tunnel/servers/{id}` | 更新服务器期望配置（待发布） |
| `DELETE /api/tunnel/servers/{id}` | 未发布服务器立即删除；已发布服务器标记 `pending_delete` |
| `POST /api/tunnel/servers/{id}/start\|stop\|restart\|resolve` | 按已发布 `applied` 配置控制运行实例或手动解析（未发布服务器返回 `409`） |
| `GET /api/tunnel/servers/{id}/proxies` | 列出服务器下代理（含 `published`、`pending_action`、`owned_by`） |
| `POST /api/tunnel/servers/{id}/proxies`、`PUT\|DELETE /api/tunnel/proxies/{id}`、`POST /api/tunnel/proxies/batch` | 维护手动代理期望配置与批量启停（`owned_by` 代理只读） |
| `GET /api/tunnel/servers/{id}/visitors` | 列出服务器下访问者（含 `published`、`pending_action`） |
| `POST /api/tunnel/servers/{id}/visitors`、`PUT\|DELETE /api/tunnel/visitors/{id}`、`POST /api/tunnel/visitors/batch` | 维护访问者期望配置与批量启停 |
| `POST /api/tunnel/import/preview`、`POST /api/tunnel/import/confirm` | podux `.toml`/`.zip` 导入预览与确认（导入结果处于待发布状态） |
| `POST /api/tunnel/plans/preview` | 预览全部（或通过 `?server_id=...` 查询参数 / 请求体 `{"server_id": "..."}` 指定单台）服务器的待发布变更并缓存 Plan；请求体非法、含未知字段或与查询参数 `server_id` 冲突时返回 `400` |
| `POST /api/tunnel/plans/{id}/apply` | 应用指定 Plan；指纹漂移返回 `409`（`reason: "plan_drifted"`），过期返回 `409`（`reason: "plan_expired"`），跨操作者返回 `403`；执行失败时返回 `500` 并附带脱敏后的结构化 `result` 与 `manual_actions` |
| `POST /api/tunnel/pending/discard` | 放弃全部（或通过 `?server_id=...` 查询参数 / 请求体 `{"server_id": "..."}` 指定单台）服务器的待发布手动变更；请求体非法、含未知字段或与查询参数 `server_id` 冲突时返回 `400` |
| `GET /api/tunnel/servers/{id}/snapshots` | 列出指定服务器的配置快照摘要（不含明文凭据；含结构化字段 `action`（`baseline`\|`applied`\|`deleted`）、`actor_kind`（`system`\|`admin`\|`user`\|`deleted_user`\|`unknown`）、`actor_label`、`server_name`、`proxy_count`、`visitor_count`、`deleted`） |
| `POST /api/tunnel/servers/{id}/snapshots/{snapId}/rollback` | 将选中快照载入手动行期望配置；与现有 `owned` 代理冲突时返回 `409`（`reason: "owner_conflict"`，含具体冲突标识 `conflict_name` 与 `conflict_field`） |
