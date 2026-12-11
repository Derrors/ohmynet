# 服务暴露（Exposure）使用与迁移指南

> 本文档示例均使用保留地址（`198.51.100.0/24`、`203.0.113.0/24`、`2001:db8::/32`）与示例域名 `example.com`。

`Service` 与 `Exposure` 是 ohmynet 的高层可达性编排层：你只需登记内网服务（`Service`）并声明期望的对外域名、暴露策略、TLS 模式与访问控制（`Exposure`），ohmynet 会生成一份聚合变更计划（Plan），经你预览确认后，按安全顺序自动联动 **ACME 证书 → 统一入口（ingress）→ frp 代理（tunnel）→ DNS 记录（ddns）→ mihomo 直连分流与流量标注**。

---

## 1. 核心概念与策略选型

### 1.1 Service 与 Exposure 的分工

- **Service（内网服务）**：描述家庭局域网中的一个应用，包括上游协议（`http` / `https`）、内网主机或 IP（如 `192.168.1.50`）、端口（如 `8080`）、是否跳过自签名上游 TLS 校验以及可选关联的设备。修改 `Service` 不会静默改动现网，而是把已生效的 `Exposure` 标为 `pending` 并提示重新预览应用。
- **Exposure（服务暴露）**：将一个 `Service` 暴露到一个精确域名（如 `app.example.com`，不支持通配符），并管理其生命周期（预览 → 异步 Apply → 健康检查 → 禁用/启用 → 删除）。
- **所有者保护（`owned_by`）**：由 Exposure 自动创建的 DNS 记录、独立 IP 来源、ACME 证书、ingress 路由与 frp 代理均带有 `owned_by = exposure:<id>` 标记，在各自子页面以**只读**展示并附带跳转链接，防止手动误改。

### 1.2 四种暴露策略的原理与适用条件

| 策略 | DNS 记录（自动维护） | 数据路径 | 访客 URL | 适用条件与优缺点 |
|---|---|---|---|---|
| `frp` | `A` → VPS 公网 IPv4（如 `198.51.100.10`）；可选同时写 `AAAA` | 访客 → VPS `frps` (`vhostHTTPSPort`) → `frpc` → 本地 `ingress` frp 监听（PROXY protocol v2）→ Service | `https://app.example.com:8443` | **始终可用**，支持纯 IPv4 访客；消耗 VPS 流量带宽。 |
| `ipv6` | `AAAA` → NAS 全局稳定 IPv6（如 `2001:db8:3d::10`，随前缀自动刷新） | 访客 → `[NAS IPv6]:<ipv6_port>` → 本地 `ingress` direct 监听 → Service | `https://app.example.com:8443` | 零中转延迟、不占 VPS 带宽；要求家宽具备公网 IPv6、路由器放行入站端口，且**纯 IPv4 访客不可达**。 |
| `hybrid` | `A` → VPS IPv4，`AAAA` → NAS IPv6 | IPv6 访客直连 NAS，IPv4 访客自动走 `frp` 中转 | `https://app.example.com:8443` | 兼顾双栈可达与省带宽；**强制要求 `frps` 的 `vhostHTTPSPort` 与 `ingress` 可达直连端口一致**（因为浏览器对同一 URL 只连同一端口）。 |
| `auto` | 按 Plan 阶段选定的具体策略写入 | 按选定结果执行 | 按选定结果生成 | **只在生成 Plan 时**依据最新网络诊断画像选定具体策略（`hybrid` / `frp` / `ipv6`）并记录理由，**之后绝不自动切换**。若环境变化，只读健康检查仅给提示，需用户主动重新预览确认。 |

### 1.3 `auto` 策略决策规则

1. **IPv6 可用判定**：最近 24 小时内的网络诊断画像显示 `ipv6_direct` 可用，且 `ingress.direct_listen` 中至少有一个端口在候选端口或入站检查中确认为 `open`。
   - 若多个直连端口均为 `open`，且其中存在与 `frps vhostHTTPSPort` 相等的端口，则**优先选用该端口**作为 `ipv6_port`（从而满足 `hybrid` 端口一致条件）；否则取配置顺序中的第一个 `open` 端口。
2. **frp 可用判定**：配置了 `frp_server` 且满足公网 IP 与 vhost 端口前提（已关联 `ohmynet-agent` 时自动读取，无需手填）。
3. **最终选型**：
   - IPv6 与 frp 均可用且端口一致 → `hybrid`；
   - 两者均可用但端口不一致 → `frp`（并在理由中提示把 `frps vhostHTTPSPort` 改为 `<ipv6_port>` 即可启用 `hybrid`）；
   - 仅 frp 可用 → `frp`；
   - 仅 IPv6 可用 → `ipv6`（并提示纯 IPv4 访客不可达）；
   - 均不可用或画像过期（超过 24 小时）→ 拒绝生成 Plan 并提示先运行网络诊断。

### 1.4 TLS 模式与访问控制组合约束

- **`tls_mode=acme`（推荐）**：流量经由本地统一入口（`ingress`）终止 TLS。优先复用已有覆盖该域名的有效证书（精确匹配优先于单层通配符，且要求已开启 `deploy_ingress=true`），否则自动通过 DNS-01 签发。支持 `public`、`basic_auth` 与 `lan_only`（但 `lan_only` 不可用于 `frp`/`hybrid`，因经 VPS 转发后只适用于纯直连 `ipv6`）。
- **`tls_mode=passthrough` / `none`（简单模式）**：仅支持 `strategy=frp` 且 `access=public`。`frpc` 直接转发到上游服务，不经过本地 `ingress` 也不管理证书（`passthrough` 要求上游 `Service` 为 `https`），适用于已有自有 HTTPS 证书或过渡迁移场景。

---

## 2. 端口规划（家宽封锁 80 / 443 时的做法）

多数家庭宽带运营商会封锁入站 `80` 与 `443` 端口，此时推荐按以下方式统一规划非标端口，使 `frp`、`ipv6` 与 `hybrid` 使用同一访客 URL：

1. **探测可用入站端口**：在 **诊断 → 入站可达性** 中，通过已配对的 VPS `ohmynet-agent` 对候选端口（例如 `8443`、`9443`、`2053`、`2083`）做候选端口检测，选出路由器放行且运营商未封锁的端口（假设测得 `8443` 为 `open`）。
2. **统一 `ingress` 监听**：在 **可达性 → 入口** 设置中：
   - `direct_listen` 配置 `[::]:8443`（对公网 IPv6 提供直连 HTTPS）；
   - `frp_listen` 配置 `127.0.0.1:18443`（仅本机回环监听，供 `frpc` 以 PROXY protocol v2 透传真实客户端 IP）。
3. **对齐 VPS `frps` 端口**：在 **设置 → Agents** 中将该 VPS 的 `vhostHTTPSPort` 同样设为 `8443` 并应用。
4. **开启 `hybrid` 或 `auto`**：此时 `frps vhostHTTPSPort (8443) == ingress ipv6_port (8443)`，无论访客走 IPv4（VPS `198.51.100.10:8443`）还是 IPv6（NAS `[2001:db8:3d::10]:8443`），都访问同一个地址 `https://app.example.com:8443`。

> 若你的 DNS 服务商使用 CDN 代理（如 Cloudflare Proxied），需要注意其仅支持特定回源 HTTPS 端口（如 `8443`、`2053`、`2083`、`2087`、`2096`）。

---

## 3. 从 podux 迁移到 ohmynet Exposure

如果你目前正在使用 `podux` 通过 `frp` 暴露家庭服务，可以按以下零风险步骤平滑迁移（迁移过程中 ohmynet 的冲突预检会保护已有配置，绝不静默覆盖）：

### 步骤 1：导入 podux 配置并核对 frp 服务器

1. 在 **可达性 → frp 穿透** 点击 **导入 podux**，选择已有 `podux` 配置导入 `frp_servers` 与手动 `frp_proxies`（导入默认不会覆盖已有条目，也不会自动启动冲突代理）。
2. 确认目标 VPS 的 `frp_server` 已配置好凭据（存于密钥库 `kind=frp`）；如 VPS 上部署了 `ohmynet-agent`，建议先在 **设置 → Agents** 配对并将该 `frp_server` 关联到 Agent，便于自动读取公网 IP 与 `vhostHTTPSPort`。
3. 确认 DNS 服务商（**可达性 → DDNS → 服务商**，并核对托管域名 `zones`）与 ACME 账户（**设置 → ACME**）已就绪。

### 步骤 2：为每个待迁移的 HTTPS 代理创建 Service + Exposure

1. 在 **可达性 → 服务**（或直接在 Exposure 向导第一步当场新建）登记内网服务，例如：
   - 名称：`nas-web`，地址：`http://192.168.1.50:5000`（若上游自带自签 HTTPS 证书则选 `https` 并视情况开启跳过上游 TLS 校验）。
2. 在 **可达性 → 服务暴露** 点击 **新建暴露**：
   - **第 1 步**：选择 `nas-web`；
   - **第 2 步**：填写原域名（如 `nas.example.com`）与 DNS 服务商；
   - **第 3 步**：选择策略（与原 podux 一致可选 `frp`；想叠加 IPv6 直连可选 `auto` 或 `hybrid`），勾选 **联动 mihomo 分流**；
   - **第 4 步**：推荐选择 `tls_mode=acme`（如需先保持上游自有证书平滑切换，也可先选简单模式 `passthrough`，前提是策略为 `frp` 且上游为 `https`）。

### 步骤 3：预览预检 → 解除手动冲突 → 确认覆盖（如有外部 DNS）→ Apply

1. 在第 5 步点击 **保存并预览计划**。由于你刚才从 `podux` 导入了同域名的手动 `frp` 代理（或曾手动建过同名 `ingress` 路由 / `ddns` 记录），预检会返回 **409 冲突清单**，明确指出冲突的手动对象 ID，**不会写入任何内容**。
2. 前往 **可达性 → frp 穿透** 删除或停用该域名的手动代理（如同时存在手动 ingress 路由或手动 DDNS 记录，同样先移除）。
3. 回到 Exposure 点击 **预览并应用**：
   - 若该域名在 DNS 服务商处已存在一条之前手动维护的同名记录（非 ohmynet 纳管），预览页面会列出原值与新值并提示红色告警；核对无误后勾选 **`confirm_overwrite`** 确认框再点击 **确认并执行 Apply**。
   - Apply 返回异步任务并严格按 **ACME → ingress → frp → DNS** 顺序执行，只有证书、入口和穿透全部就绪后才会切 DNS。
4. Apply 成功后，若托管的 `mihomo` 实例未开启自动应用，前往 **设置 → mihomo** 预览并确认该域名的 `DIRECT` 与 `fake-ip-filter` 变更；在 **流量 → 域名** 即可看到该域名带有 **自有服务** 徽标并可筛选。

---

## 4. 执行顺序、回滚与故障恢复

### 4.1 自动回滚机制

- **创建 / 更新顺序**：`ACME（签发或复用）→ ingress → frp → DNS`。任何一步失败，Reconciler 会按**逆序**自动回滚之前已成功的步骤，确保不会出现「DNS 已经指向但入口或证书未就绪」的半成品状态。
  - 若某步在写入远端前即失败（例如 DNS 漂移校验失败或上游报错），回滚不会删除任何外部未纳管记录。
  - 若本步覆盖了用户勾选 `confirm_overwrite` 的既有外部 DNS 记录，而后续步骤失败触发回滚，ohmynet 会把该远端记录**恢复为覆盖前的原值**（而非删除）。
  - 若本步复用了既有证书（未新建），回滚时保留原证书，不删除。
- **改域名零中断切换（两阶段）**：修改 `hostname` 后，Plan 会先完成新域名的 `ACME → ingress → frp → DNS`，全部成功后再逆序拆除旧域名的 `DNS → frp → ingress → ACME`。
- **删除 / 禁用顺序**：逆序执行 `DNS → frp → ingress → (仅删除时) ACME`。**禁用**会保留证书，重新启用时可直接复用、不触发重复签发；**删除**最后一步移除托管证书（不可逆），复用外部证书不会被删除。

### 4.2 手动回滚与恢复方法

- **单条暴露快速下线**：进入暴露详情页点击 **禁用**（预览确认后执行），立即摘除 DNS、frp 代理与 ingress 路由，同时保留证书便于随时恢复。
- **回退域名或策略**：编辑该暴露改回旧 `hostname` 或旧 `strategy`（例如从 `hybrid` 切回 `frp`），重新预览并 Apply 即可。
- **mihomo 同步失败恢复**：mihomo 联动在 Exposure Apply 成功后执行，不进入 Exposure 回滚链。若当时 mihomo 不可达导致同步失败，暴露状态会显示为 **`degraded`** 并在详情页给出错误详情；待 mihomo 恢复后，直接点击暴露详情页的 **重新同步 mihomo**（无需重建 Exposure 聚合 Plan）即可恢复正常。
- **孤儿对象清理**：若因极端异常或强制中止留下失去归属 Exposure 的托管对象，服务暴露页顶部会出现 **孤儿对象告警横幅**；点击 **一键生成清理 Plan** 预览确认后清理（孤儿清理默认**绝不自动删除远端 DNS 记录**）。

---

## 5. 常见问题（FAQ）

1. **为什么 `auto` 没有选 `hybrid`，而是选了 `frp`？**
   - 检查详情页或预览里的「策略选择理由」：常见原因包括（a）最近 24 小时未运行网络诊断或未测入站候选端口；（b）IPv6 直连已通，但所有 `open` 的直连端口均与 `frps vhostHTTPSPort` 不一致。将两者端口调整一致后重新预览即可选出 `hybrid`。
2. **IPv6 公网前缀变化后需要手动重新 Apply Exposure 吗？**
   - 不需要。`ipv6` / `hybrid` 策略创建的托管 `AAAA` 记录绑定本机网卡 IPv6 来源，由 DDNS 调度器自动跟踪前缀变化并刷新（即使该记录是只读 `owned` 对象，调度器仍正常刷新）。如果手动指定了静态 `ipv6_ip_source`，则不会自动跟踪前缀变化。
3. **为什么某条 DNS / 证书 / 路由 / frp 代理在对应页面里无法编辑或删除？**
   - 该对象带有「由暴露 X 管理」只读徽标，表示其生命周期由对应的服务暴露统一编排。点击徽标上的链接即可直达该 Exposure 详情页进行修改、禁用或删除。
4. **Apply 时报 `409` 提示「Plan 指纹失配」或「远端 DNS 状态已漂移」怎么办？**
   - 说明在预览与点击 Apply 之间，关联的 Service、Exposure、Agent 派生配置、被复用证书或远端 DNS 记录发生了变化。直接点击 **预览并应用** 重新生成最新 Plan，核对无误后再确认执行即可。
5. **Apply 过程中 ohmynet 进程意外重启了怎么办？**
   - 进程重新启动后会自动将中断遗留的 `running` 任务标为 `failed`，并将卡在 `applying` 的暴露置为 `error` 并写入提示信息；重新预览一次 Plan 即可基于当前真实状态幂等收敛。
6. **在什么情况下可以删除 `Service`？**
   - 仅当没有任何 `Exposure` 引用该 `Service` 时允许删除；否则返回 `409 Conflict` 并列出仍在引用它的暴露列表。
