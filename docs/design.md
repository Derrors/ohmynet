# ohmynet 设计文档

> 文档基线：2026-12-23。本文描述主分支的设计；最近发布版是 v0.1.10，包含 M10 控制面与工程整改；前端视觉体系经 M-UI 系列改版（见 §6）。各版本的交付范围见[更新日志](../CHANGELOG.zh-CN.md)。

## 1. 定位

ohmynet 是一个面向**「运营商光猫 + 家用路由器 + NAS」家庭网络**的统一控制面，自托管在 NAS 上，把分散在光猫后台、路由器后台、代理客户端、frp、DDNS、证书工具里的配置和状态收拢到一处，并让它们**互相联动**。

三根支柱：

| 支柱 | 解决的问题 |
|---|---|
| **可达性** | 把家里的服务暴露出去：DDNS、证书、frp 穿透、IPv6 直连、统一入口 |
| **代理** | 订阅、节点、分组、规则、按设备分发，发布到 mihomo |
| **观测** | 网络环境诊断、流量分析、设备清单、拓扑 |

### 核心差异化

不是把几个工具的界面拼到一起，而是**用一个声明联动多个系统**。典型例子：

> 「把 `nas:5000` 暴露为 `nas.example.com`」
> → 选择路径（IPv6 直连 / frp / 端口转发）→ 更新 DNS 记录 → 签发证书 → 配置 frp → 在 mihomo 里加直连规则与 fake-ip 过滤 → 把 frps 地址排除出 TUN

这些步骤今天都要在 4~5 个地方手工完成，并且彼此之间的依赖关系（例如「加了 frps 就要改 mihomo 的 TUN 排除」）只存在于使用者脑子里。

### 非目标

- 不提供任何代理节点、订阅或机场服务；代理模块只做**配置管理**。
- 不重写数据面引擎：mihomo、frp、ACME 客户端都复用现成实现。
- 不追求覆盖所有路由器型号：优先标准协议，厂商适配以插件形式由社区贡献。
- 不在开源仓库中提供光猫/路由器的破解、解锁、开 telnet 等手段。

## 2. 参考环境

首个开发与验证环境（也是国内最常见的家庭网络形态）：

```
       Internet
          │
   ┌──────┴──────┐
   │ 运营商光猫    │  路由模式，拨号在光猫上
   └──────┬──────┘
          │  私网地址 → 路由器 WAN（双重 NAT，无公网 IPv4）
   ┌──────┴──────┐
   │ 家用 Wi-Fi 7  │  支持 UPnP IGD，无 OpenWrt
   │   路由器      │  下发公网 IPv6（PD）
   └──────┬──────┘
          │
   ┌──────┴──────┐
   │ 轻管理交换机  │
   └──┬───────┬──┘
      │       │
   ┌──┴──┐  其他设备（走 NAS 上 mihomo 的 mixed-port）
   │ NAS │  Docker：mihomo(TUN, host 网络)、neko-master、podux、其他服务
   └─────┘
   + 1~N 台公网 VPS（运行 frps）
```

由此得出的约束：

1. **无公网 IPv4 且双重 NAT** → IPv4 入站只能靠 frp；端口转发路径对该环境不可用，但对开源用户仍需保留。
2. **有公网 IPv6** → 存在免费的 IPv6 直连路径，但运营商常封锁家宽入站 80/443，需使用非标端口。
3. **NAS 上 mihomo 开启 TUN + auto-route** → ohmynet 自身的网络探测（公网 IP 回显、SSDP/mDNS 组播）会被 TUN 劫持，必须**显式绑定物理网卡/源地址**。
4. 家用路由器与光猫没有官方 API → 先走标准协议（UPnP IGD、ARP/NDP、mDNS、SSDP），厂商接口只做可选插件。

## 3. 总体架构

```
              浏览器（ohmynet Web UI，neko-master 设计语言）
                              │ HTTPS / WS
┌─────────────────────────────▼───────────────────────────────────────┐
│ ohmynet（Go 单二进制，PocketBase，Docker host 网络，运行在 NAS）       │
│                                                                      │
│  core      鉴权 · 密钥库 · 审计 · 快照/回滚 · Reconciler · 调度 · 通知  │
│  ───────────────────────────────────────────────────────────────────  │
│  netdiag   ddns   acme   ingress   tunnel   exposure                 │
│  mihomo    proxy  traffic  geoip   device   agent-client             │
└──┬──────────────────────┬────────────┬───────────┬──────────────┬────┘
   │                      │            │           │              │
   │ 配置文件 + controller │ DNS API    │ UPnP/ARP  │ 内嵌 frpc     │ HTTPS（SPKI 固定）
   │ API + /connections WS │            │  /Web     │              │
   ▼                      ▼            ▼           ▼              ▼
 mihomo              Cloudflare/    路由器/光猫   frps ◄──────── ohmynet-agent
 (容器)               阿里云 DNS                  (VPS 上，agent 内嵌 frps)
```

### 设计原则

1. **只编排，不重写引擎。** frpc/frps 以 Go 库内嵌；mihomo 作为外部进程通过配置文件 + controller API 管理；ACME 用 lego。
2. **声明式 + 先预览后应用。** 用户修改的是期望状态；Reconciler 生成 Plan（逐项 diff），确认后 Apply；每次 Apply 生成快照，可回滚。
3. **控制面故障不影响数据面。** ohmynet 停机时，mihomo、frps 以及已下发的 DNS 记录、证书继续工作。唯一例外是内嵌的 frpc 和 ingress，它们与 ohmynet 同进程（与 podux 现状一致），需要可靠的重启策略。
4. **能力驱动的适配器。** 每个设备/服务商适配器声明自己支持的能力，UI 和 Planner 按能力决定可用操作。
5. **出站连接方向跟着公网走。** NAS 在双重 NAT 后，因此 **由 ohmynet 主动连接 VPS 上的 agent**（agent 有公网地址），而不是 agent 回连。
6. **默认安全。** 管理监听默认绑定回环地址 `127.0.0.1:8787`；局域网访问需要显式配置。外部服务凭据存入密钥库，配置写入按模块审计；不要将管理界面公开到互联网。

## 4. 领域模型

存储在 PocketBase（SQLite）中。首版只支持单站点，表结构预留 `site` 字段以便将来扩展多站点。

```
Secret ─────────────┐ 被以下对象引用（API 永不返回明文）
                    │
DNSProvider ──< DNSRecord >── IPSource
    │                 ▲
    └──< Certificate  │ owned_by
                ▲     │
Device ──< Service ──< Exposure >── FrpServer ──< FrpProxy
  │                       │
  │                       └──> MihomoInstance（联动规则）
  └── adapter / capabilities

MihomoInstance ──< ProxyProfile（订阅、节点、分组、规则、设备输出）
MihomoInstance ──< 流量数据（traffic.db，按 instance 分区）

Snapshot · AuditLog · Job · Notification
```

| 实体 | 关键字段 | 说明 |
|---|---|---|
| `Secret` | name, kind, ciphertext, nonce | AES-256-GCM 加密，主密钥来自环境变量或 0600 文件 |
| `DNSProvider` | type(`cloudflare`/`aliyun`), credential→Secret, zones | DDNS 与 ACME DNS-01 共用；另有显式启用的内存模拟服务商 `fake`，不操作真实 DNS |
| `IPSource` | kind(`interface`/`upnp_wan`/`http_echo`/`neighbor`/`static`), params | 获取 IP 的方式；`neighbor` 用于按 MAC 取其他设备的 IPv6 |
| `DNSRecord` | provider, zone, name, type(A/AAAA), source, ttl, owned_by | `owned_by` 指向 Exposure 或为空（手动 DDNS），避免两处互相覆盖 |
| `Certificate` | domains, provider, not_after, storage, deploy_targets | 到期前 30 天自动续签 |
| `Device` | name, kind(`ont`/`router`/`switch`/`host`/`client`), mac, alias_macs, ips, discovered_ips, hostname, vendor, model, model_source, kind_source, source(`manual`/`discovered`), confirmed, adapter, capabilities, last_seen | 设备清单，也为流量分析提供「IP→设备名」。发现流程只写发现字段，不改写用户维护的名称、类型、备注和手动 IP。 |
| `Service` | device, name, scheme, host, port | 内网中的一个服务 |
| `Exposure` | service, hostname, strategy, tls_mode, access, status | **核心实体**，见 §5.6 |
| `FrpServer` / `FrpProxy` | 与 podux 一致 | 由共享的 frp 引擎包管理 |
| `MihomoInstance` | config_path, controller_url, secret→Secret, managed_blocks | 被 proxy、exposure、traffic 三个模块共同引用；其他模块只经 mihomo 模块的接口读取 |
| `ProxyInstanceSettings` | instance→MihomoInstance（一对一）, proxy_mode, auto_apply_subscriptions, speedtest_url, import_layout, last_apply_state, last_apply_sha256 | proxy 模块自有的实例级接管设置与已部署状态，见 §5.9 |
| `Snapshot` | module, target, content, parent, applied_at | 配置版本，支持 diff 与回滚 |

### Reconciler 接口

```go
type Change struct {
    Module     string         // 负责执行该步骤的模块名，Executor 据此路由（不解析 Target 字符串）
    Target     string         // 例如 "dns:cloudflare:nas.example.com/AAAA"，用于展示与审计
    Op         string         // create | update | delete | noop
    Before     any            // 回滚所需的原状态
    After      any
    Reversible bool
    Payload    map[string]any `json:"-"` // 仅内存传递的运行时载荷，绝不序列化进 API 或审计日志
}

type Plan struct {
    ID      string
    Source  string // 触发来源：exposure:<id> / ddns:<id> / proxy:<id>
    Changes []Change
    Warns   []string
}

// StepApplier 为接入 Executor 的最小契约（仅作为聚合 Plan 执行步骤的模块直接实现即可）
type StepApplier interface {
    Name() string
    ApplyChange(ctx context.Context, c Change) error  // 必须幂等
    RevertChange(ctx context.Context, c Change) error // 依据 c.Before 恢复；必须幂等
}

// Module 为同时提供独立声明式 Plan 生成与步骤执行的完整业务模块接口
type Module interface {
    StepApplier
    Plan(ctx context.Context, desired any) (*Plan, error)
}

// Executor 持有按 Name() 注册的 StepApplier，逐条执行 Plan.Changes；
// 失败或 ctx 取消时，按逆序对已成功且 Reversible 的步骤调用 RevertChange。
```

模块不提供整份 Plan 的 Apply：执行、回滚、审计统一由 Executor 负责，这样 Exposure 聚合多个模块的 Change 后，可以统一预览、按依赖顺序应用，任一步失败时按逆序回滚可回滚的步骤。

## 5. 模块设计

### 5.1 core

- **鉴权**：产品用户用邮箱和密码登录，有 `admin`、`viewer` 两种角色；首次创建管理员须提供一次性初始化令牌，登录与初始化均有限流。产品登录流程目前不提供 OTP/MFA。
- **密钥库**：见 `Secret`；导出备份时密钥保持加密。
- **审计**：所有 Apply、登录、密钥读取都会记录。
- **通知**：`internal/core/notify` 定义统一 `Notifier` 接口与事件模型（`info` / `warn` / `critical`），当前内置默认实现 `AuditLogNotifier`（同时输出结构化日志并写入不可变审计表），预留接口供后续按需扩展 Webhook / IM 等外部通知渠道。
- **调度与共享基础包**：`internal/core/schedule`、`internal/core/planstore`、`internal/core/tlsutil` 与 `internal/core/redact` 提供可复用的定时调度、计划持久化、TLS 证书辅助与统一脱敏能力，支撑 DDNS 轮询、证书续签、订阅刷新与诊断巡检。
- **MCP（M6c / M7）**：`ohmynet mcp` 是基于官方 Go SDK 的无状态 stdio 薄桥，供本地 AI 客户端查询诊断、链路、出站与入站流量、设备、暴露与审计（共 15 个只读工具，覆盖 6 个类别）。工具清单与实现全部位于服务端 `/api/mcp/v1/*`，只读已存储状态、调用期间零外网请求、无任何写工具；使用管理员在 `/settings/mcp` 创建的专用 `omn_mcp_*` 只读 token（可按类别授权、设过期时间、随时撤销），每次调用均经脱敏、256 KiB 裁剪与限流并写入审计，详见 [docs/mcp.md](mcp.md)。限流在类别授权检查之前执行，工具清单接口同样受限；被拒绝的调用（限流、越权）按 token 与来源去重后写审计，避免审计写放大。脱敏和裁剪先把工具结果归一为 JSON 结构，再统一处理，任何类型的结构化结果都不会绕过；字符串按字符截断，不破坏 UTF-8。

### 5.2 netdiag：网络环境诊断（第一个功能）

| 检查项 | 方法 |
|---|---|
| 默认网关、路由器 | 路由表 + SSDP 发现 UPnP IGD（**绑定物理网卡源地址**，避开 TUN） |
| 路由器 WAN 地址 | UPnP `GetExternalIPAddress` |
| 公网出口 IPv4 | 多个 HTTP 回显源取多数，**绑定源地址直连**，避免拿到代理节点的 IP |
| NAT 类型判定 | WAN 为私网 → 双重 NAT；为 `100.64.0.0/10` → CGNAT；与公网出口一致 → 有公网 IPv4 |
| IPv6 | 全局地址、前缀长度、区分稳定地址与临时地址、前缀变化历史 |
| 入站可达性 | 请 VPS agent 从外网反向探测 IPv6:端口 和 frps 代理端口；识别运营商封锁的端口 |
| TUN 干扰 | 检测 mihomo TUN 是否劫持组播/局域网网段，给出 `route-exclude-address` 建议 |

**链路诊断（M6a）**：对少量用户指定的公网目标（公共 DNS、知名站点、自有 VPS）周期执行 DNS、TCP、HTTPS 探测（ICMP 仅在内核允许非特权 ping 时可用），分「直连（绑定物理网卡）」和「经本机代理」两条路径记录分段耗时，按时间窗计算丢失率与延迟分位数，并用固定规则给出可解释的故障定位（本机出口、DNS、代理、到 VPS 的链路），与 frpc 连接状态关联展示。只探测公网地址，不探测局域网设备，不做扫描；每个目标每分钟最多一轮。

输出：一份环境画像 + 可用的暴露路径 + 改进建议（例如「光猫改桥接，由路由器拨号」「向运营商申请公网 IPv4」）。Exposure 的 `auto` 策略依赖这份画像。

### 5.3 ddns

- 服务商：支持 **Cloudflare、阿里云 DNS**。`dnspod` 是密钥种类，不代表已实现 DNSPod 服务商。DDNS 的 `Provider` 接口提供 `List`、`Upsert`、`Delete` 等操作；ACME DNS-01 使用单独的 TXT 挑战接口，不是可手动创建的 DDNS 记录类型。
- IP 来源：网卡地址（IPv6 只取非临时的全局地址）、UPnP WAN、HTTP 回显、邻居表（按 MAC 取其他设备的 IPv6）、静态值。
- 只在 IP 变化时更新；更新后查询权威 DNS 校验；失败指数退避并发送通知。
- 记录所有权：Exposure 生成的记录带 `owned_by`，手动 DDNS 不能覆盖这些记录，反之亦然。

### 5.4 acme

- 基于 lego，复用 `DNSProvider` 凭据走 DNS-01（家宽 80/443 不可达，因此不使用 HTTP-01）。
- 证书存储在 ohmynet 数据目录；部署目标包括 ingress（进程内热加载）和文件导出（给其他服务使用）。未设置 `OHMYNET_CERT_EXPORT_ROOT` 时不允许文件导出，不影响内置 ingress；导出目录的授权与服务写权限见[部署指南](deploy.md)。
- 文件导出的目录里固定为 `fullchain.pem` 和 `privkey.pem` 两个文件。证书链和私钥必须成对更新：两个新文件都先写入同目录的临时文件并落盘，再依次替换；任一步失败时恢复原来的一对，不得留下不匹配的证书和私钥；替换完成后对目录执行 fsync。

### 5.5 ingress：统一入口

一个内置的 Go 反向代理（`httputil.ReverseProxy` + 基于 SNI 的 `GetCertificate`），是**唯一的 TLS 终止点**：

```
IPv6 访客 ──► NAS [::]:<非标端口> ─┐
                                   ├─► ingress（TLS 终止，按 Host 路由）──► 内网服务
IPv4 访客 ──► VPS frps:443 ──frp──┘     （frp 使用 https 类型透传 TLS，VPS 看不到明文）
```

- 两条路径共用同一张证书和同一套路由；以后的访问控制（Basic Auth、IP 白名单、ForwardAuth）也只需在这一处实现。
- 也支持「frpc 直连后端、不经过 ingress」的简单模式，兼容 podux 用户的习惯。
- 监听器要有资源上限：每个监听器限制并发连接总数，并限制每个来源的并发连接数（direct 监听按 TCP 对端计，IPv6 按 /64 聚合，并另按 /56 聚合限制为单来源上限的 2 倍，因为家庭宽带通常分到 /56 或 /60，单个用户就拥有多个 /64；frp 监听按 PROXY 协议头中的源地址计，规则相同）；名额用满时，优先关闭最早进入空闲的保持连接来腾出名额。direct 监听在 Accept 前等待名额，多出的连接留在内核队列中；frp 监听必须先读 PROXY 协议头才能知道来源，因此在 Accept 后等待，「读头中」与「等名额中」的连接合计不超过总上限的 4 倍，超出的直接关闭，等待受请求头读取超时约束，到期即关闭。设置请求头读取超时和空闲超时，HTTP/2 限制单连接的并发流数。不设整体读写超时，以免切断 WebSocket 和大文件传输。
- 修改监听设置时，只停止被移除的地址、启动新增的地址，未变化的监听器保持运行，不得断开其上的连接。
- Basic Auth：所有请求先过失败限流，再校验凭据；不得因为提交的凭据命中验证缓存就跳过限流，否则被限流的来源仍能无限次猜测。为避免与攻击者共用出口地址的合法用户被拒，凭据校验成功后下发签名 Cookie（`HttpOnly`、`Secure`、`SameSite=Lax`，有效期 12 小时，签名绑定路由、凭据摘要和过期时间，签名密钥为进程内随机值）。只有同时带有效 Cookie 且 `Authorization` 与 Cookie 绑定的凭据一致的请求，才跳过失败限流。该 Cookie 不得转发给后端。不保存 Cookie 的客户端在受攻击期间仍会被限流。
- 手动路由和监听设置的修改在进程内立即生效，不经过 Plan 预览，但写审计。原因是 ingress 与 ohmynet 同进程，修改不触及任何外部系统。Exposure 拥有的路由只能经 Exposure 的 Plan 修改。
- `lan_only` 与 `/sub` 使用同一套局域网对端判定（见 §7），包括虚拟网卡前缀、容器上联口的默认网关、本机地址、拓扑不可读时整体拒绝；frp 监听上的请求一律不算局域网。ohmynet 运行在容器或 LXC 自己的网络命名空间里时（即出口选择走了上联口回退），ingress 状态接口和界面要给出告警：同一桥接网络中的其他容器会被当作局域网对端。

### 5.6 exposure（核心）

```yaml
service: nas-web            # 示例服务引用，上游为 192.168.1.50:5000
hostname: nas.example.com
strategy: auto              # auto | ipv6 | frp | hybrid | port_forward
frp_server: vps-1
tls_mode: acme              # acme | passthrough | none
access: public              # public | basic_auth | lan_only
```

| 策略 | DNS | 数据路径 | 适用条件 |
|---|---|---|---|
| `ipv6` | AAAA → NAS 的 IPv6（跟随前缀变化） | 直连 ingress 的非标端口 | 有公网 IPv6，且路由器放行 IPv6 入站 |
| `frp` | A（以及 VPS 支持时的 AAAA）→ VPS | frps → frpc → ingress | 总是可用 |
| `hybrid` | A → VPS，AAAA → NAS | IPv6 访客直连，IPv4 访客走 frp | 端口必须一致；适合省 VPS 带宽 |
| `port_forward` | A → 公网 IPv4 | 通过 UPnP 把 WAN 端口映射到 NAS 上 ingress 的 direct 端口（只 TCP，有限租期自动续租） | 诊断结果为有公网 IPv4 且无双重 NAT（参考环境不可用，UI 会显示原因） |

每个策略都会附带的**联动**：

1. **ACME**：为 hostname 签发证书并部署到 ingress。
2. **mihomo**：添加 `DOMAIN,<hostname>,DIRECT` 规则，并把 hostname 写入 `dns.fake-ip-filter`，避免局域网访问自家域名时绕到代理节点。
3. **mihomo TUN**：frps 的 IP 写入 `tun.route-exclude-address`。
4. **流量分析**：这个域名在流量页面上标注为「自有服务」。

**组合约束**：`passthrough`/`none` 只用于 `frp` 策略，此时 frpc 直连后端、不经过 ingress，只能 `public`；`lan_only` 不允许 `frp`、`hybrid` 或 `port_forward`，`auto` 也不能为它选择 frp 路径。**执行顺序**：创建时 ACME → ingress → frp → DNS，删除时反向；任一步失败按逆序回滚。mihomo 联动在 Apply 成功后通过托管块的所有者同步生成待确认的变更，不进入 Exposure 的回滚链。**`auto`** 在生成 Plan 时根据环境画像选定具体策略并记录理由，之后不自动切换：IPv6 直连可用、且确认可达的直连端口中有一个与 frps vhost 端口一致时选 `hybrid`；端口不一致时选 `frp`；只有一条路径可用时选那一条。已有覆盖该域名的有效证书时直接复用。port_forward 只用 acme，access 只能是 public 或 basic_auth；创建时 ACME → ingress → 端口映射 → DNS。auto 不会选择 port_forward，必须显式指定。端口映射写入路由器前，实时确认路由器 WAN 为公网 IPv4 且与公网出口一致，否则拒绝；ohmynet 只删除描述为自己的映射。

**中断的任务**（进程停止或崩溃时 Apply 尚未完成）按方向处理，正常停止与崩溃后重启的结果一致：
- **收缩方向**（`delete`、`disable`）：用户已确认要撤下暴露，中断后不回滚。正常停止时直接中止，保留任务为「已中断」；下次启动时按模块当前记录重新生成拆除步骤并执行完。这些步骤只删除归该 Exposure 所有的资源，执行写审计。失败或超时时不得反向重建已删除的资源，保持「已中断」状态，下次启动再试，界面给出提示。
- **扩张方向**（`apply`）：正常停止时由 Executor 逆序回滚。崩溃后重启时：
  - 如果该 Exposure 从未生效过，按同样的拆除规则撤掉本次已创建的资源，避免半成品端口映射或 DNS 记录留在外部；
  - 如果已经生效过，保持现网状态不动，标记「需要重新预览应用」，由用户通过 Preview & Apply 处理。
- 启动时的恢复不得阻塞管理监听启动，每个 Exposure 单独限时。恢复与用户发起的 Apply 由同一把 Exposure 锁互斥。

### 5.7 tunnel：frp

- frp 引擎先在 ohmynet 内实现：把 podux 的 frpc 引擎移植到 `internal/tunnel/frpengine`（同一作者，Apache-2.0），去掉对 PocketBase 的依赖，以接口对外。接口稳定后再抽成 podux 与 ohmynet 共用的公开包；在此之前两边各自维护，podux 的修复需要手动同步。
- podux 继续作为「只管 frp」的轻量版独立发布；ohmynet 提供从 podux 导入配置的功能。
- frpc 到 frps 的连接由 ohmynet 用绑定物理网卡的解析器解析成 IP，并设置 `connectServerLocalIP` 绑定源地址；不支持 `proxyURL`。
- 手动维护的 frp 配置走 Reconciler，范围包括服务器、代理、访问者的增删改与启停，以及批量启停和从 podux 导入。frpc 虽与 ohmynet 同进程，修改会在远端 frps 上注册代理、开放端口，属于外部系统。
  - 修改先写入期望状态，成为「待发布变更」，正在运行的 frpc 不受影响，frpc 只按已发布状态运行。
  - 用户在 frp 页面一次「预览并应用」：tunnel 按服务器逐项比较期望状态与已发布状态，生成 Plan；确认后经 Executor 执行，写入已发布状态、热加载 frpc、生成快照并写审计，失败时按逆序恢复。
  - 待发布变更可以整体放弃，即期望状态恢复为已发布状态。
  - 回滚：把某个快照载入期望状态，再走同样的预览与应用。
  - Exposure 和 agent 经各自 Plan 修改 frp 对象时，在执行步骤中同时写入期望状态与已发布状态，不得顺带发布无关的待发布变更。
- **ohmynet-agent**（VPS 端）：单二进制，内嵌 frps，提供：frps 的配置与重启、frps 的统计数据、入站可达性探测。ohmynet 通过 HTTPS 主动连接 agent：agent 使用自签证书，ohmynet 固定其公钥（SPKI SHA-256）；首次配对用 agent 打印的一次性配对码换取长期 token，token 存入密钥库。配对码为 160 位随机数，15 分钟内有效，成功一次即作废；错误尝试按来源地址限流，限流检查先于配对码校验，配对码不因错误次数而作废（否则任何人都能打断配对）。修改 frps 配置走 Reconciler。系统在回滚 frps 配置时自动生成的 frp 密钥带有所有者标记（指向对应的 agent）；删除 agent 时，清理该 agent 名下、且没有其他引用的系统生成密钥。用户自建的 frp 密钥永不自动删除。

### 5.8 mihomo：配置托管

分两个阶段：

- **阶段一（托管块）**：ohmynet 不接管整份配置，只基于 YAML AST（`yaml.v3` Node，保留注释）维护少量**带标记的托管条目**，包括 `route-exclude-address`、`fake-ip-filter` 和直连规则。每次修改都先 diff 预览、自动备份，再通过 controller `PUT /configs` 重载。写 mihomo 需要实例显式开启 `manage_config`；只改带 `# ohmynet:managed` 标记的条目，其余字节原样保留；配置全文快照加密存储。
- **阶段二（proxy 模块完整接管）**：见 §5.9，托管块升级为编译流水线中的一等输入。

运行要求：ohmynet 容器挂载 mihomo 的配置目录；controller secret 存在密钥库里。

### 5.9 proxy：代理配置

流程参考 neko-cube（MIT）：

```
订阅源 → 抓取快照 → 解析/过滤/去重 → 地域分组 → 策略组/规则/Rule Provider/YAML 片段
      → 编译 → 预览（diff + 告警）→ 写入 → 重载 → 恢复 Selector 选择
                                    └→ 按设备生成订阅（可轮换 token）
```

- 首次启用时**导入现有 `config.yaml` 和节点文件作为基线**，让迁移无感。
- 实时控制台（切换节点、测速、刷新 provider、查看和关闭连接、日志）由 ohmynet 后端调用 controller API，浏览器不直接访问 mihomo。控制台只使用允许的 controller 接口，不改写配置文件。查看连接、策略组、provider 与实时日志需要登录；切换节点、刷新 provider 和关闭连接需要管理员权限，操作写审计。单节点或整组测速也需要管理员权限，受并发和频率限制，只记调试日志，不生成审计事件。按设备订阅只下发客户端侧的模板、编译出的代理配置和自有服务直连规则，不下发 NAS 本机的设置；ohmynet 持有的节点内联下发，上游订阅链接默认不离开 ohmynet。
- 首版只支持 mihomo；保留编译中间表示，便于以后支持 sing-box。
- 实例级的代理设置和已部署状态存放在 proxy 自有的 `proxy_instance_settings` 中，与 mihomo 实例一对一。
  - 代理设置包括：接管模式、订阅自动应用、测速地址、导入布局。
  - 已部署状态包括：最近一次写入的配置哈希、托管文件清单。
  - mihomo 模块不读写这些字段。托管写入流水线需要接管模式或已部署状态时，经 proxy 实现的接口读取和推进。
  - 关闭 `manage_config` 时，接管模式和订阅自动应用复位为关闭；修改 `config_path` 或 `reload_path` 时，还要清空已部署状态、导入布局，并使导入记录失效。这些复位与实例更新在同一个数据库事务中完成，任一步失败，整个更新失败。

**M4a 的边界**：proxy 模块接管 `proxies`、`proxy-providers`、`proxy-groups`、`rules`、`rule-providers` 五个顶层键，其余顶层键的字节原样保留，由用户维护；托管块中的 `rule_direct` 作为编译输入排在规则最前。节点来源分两类：ohmynet 抓取的订阅（绑定物理网卡抓取，编译为 `ohmynet-providers/` 下的 `file` provider），以及由 mihomo 自己抓取的透传 `http` provider（导入现有配置时默认如此，保证迁移前后行为不变）。导入现有配置后必须通过往返等价比较，才能开启接管。写入仍然只经由 mihomo_config 模块：先写 provider 文件，再写 config.yaml，重载后校验节点数和规则数，失败时只恢复本次写过的文件。

### 5.10 traffic：流量分析（首版必备，从 neko-master 移植）

**策略：把 neko-master（MIT）的采集、聚合、查询和页面整体移植进 ohmynet，用 Go 重写后端，不再依赖外部 neko-master 服务。** 移植以 neko-master 的行为为准（数据模型、算法、测试用例），而不是逐行翻译。

```
mihomo /connections (WS) ──► collector ──► delta/baseline ──► aggregator ──► batch writer ──► traffic.db
        （每个 MihomoInstance 一条订阅，与代理控制台共用）          │
                                                                  └──► realtime hub ──► 浏览器 WS
浏览器 ──► /api/traffic/*（查询，接口形状兼容 neko-master /api/stats/*）
ingress / frpc（进程内）──► 入站流量原子计数 ──► 每 30 秒刷盘 ──► traffic.db 入站表（ohmynet 独有维度，M7，见下文「入站流量」）
```

> M3d 只做「自有服务」域名标注。

**保留并移植的部分**

| 子模块 | 内容 |
|---|---|
| collector | 订阅 mihomo `/connections`；心跳看门狗；断线重连；WS 不可用时回退 HTTP 轮询。采样间隔按 `MihomoInstance` 配置，只允许 `1000`（默认，与 neko-master 一致）和 `500` 毫秒两档（M7；依据见 [M6d 评估](evaluations/m6d-traffic-collection.md) §1） |
| delta / baseline | 累计计数转增量；采集器启动前已存在的连接只建立基线（避免重启尖峰）；计数器回退按上行、下行分别处理：某一方向回退时，该方向按新的累计值计入，另一方向照常按差值计入；只有两个方向同时回退时，才按新连接重新计数；连接关闭前最后一次采样之后的增量无法获得（`/connections` 不提供已关闭连接的最终计数），与 neko-master 相同；实测两边约捕获 mihomo 下载总量的 93–95%、上传总量的 99.5% 以上，差额主要来自两次采样之间就已开始并结束的短连接；网关断线期间保留活动连接基线，恢复后按新快照同步移除已关闭连接 |
| normalize | 规则名清洗、代理链、域名（host / sniffHost）与目标 IP、来源 IP |
| aggregator | 维度：域名、IP、代理、规则、设备（来源 IP）、国家、ASN；交叉维度：设备×域名、设备×IP、域名×代理、IP×代理、规则→代理映射、规则链流向；时间粒度：分钟、小时 |
| writer | 单写协程，按时间间隔批量 upsert；退出时刷盘 |
| geoip | **本地 MMDB**（City / ASN / Country，自动下载与定时更新）**和在线查询**（移植 neko-master 的在线查询实现：请求队列、限速、失败冷却、内存缓存与数据库缓存）。模式可选：`local` / `online` / `local_first`（本地查不到再在线），默认 `local_first`。**私有和保留地址永不发往在线服务**；设置页需提示「在线查询会把访问过的公网 IP 发给第三方」 |
| query API | `/api/traffic/*`，覆盖 neko-master `/api/stats/*` 的全部查询（约 30 个），参数与返回结构尽量兼容，便于前端组件直接移植 |
| realtime | WebSocket 推送实时速率、活动连接与增量统计 |
| retention | 分钟级、小时级时序数据按各自的期限清理。累计统计另设活跃保留期：按每行最后活动时间（`last_seen`）清理，默认 90 天，可在流量设置页调整；`0` 表示永久保留累计行，不改变时序数据的期限。无时间范围的查询返回保留行的累计值，并非最近 N 天的流量；仍活跃的行不会扣减早期累计量 |

**不移植的部分**：ClickHouse（家庭场景 SQLite 足够）、Surge 采集、neko-master 自带的鉴权与后端管理（由 ohmynet 的 core 与 `MihomoInstance` 取代）、agent 模式（以后并入 ohmynet-agent）、showcase 模式。

**存储**：流量数据使用**独立的 SQLite 文件 `traffic.db`**（WAL 模式，纯 Go 驱动以保持 `CGO_ENABLED=0`），不放进 PocketBase 主库，避免高频写入与业务数据争用锁，备份和保留策略也可分开。表结构以 neko-master 的 schema 为基础，去掉上述不移植部分对应的表。

规则与出口的映射按 `(instance_id, rule, proxy)` 分别记录最后活动时间，沿用累计行的保留期；同一规则可以保留多个近期出口。旧库和导入源中没有可信活动时间的记录，以升级或导入时刻为保留起点，不在升级时猜测其年龄并删除。

GeoIP 的持久化缓存与累计统计分开管理。本地和在线查询得到的展示字段（包括 ASN）共用按 IP 查询的缓存；缓存写入合批或去重，并按写入时间及条目数清理。缓存缺失只表示暂时没有归属信息，不应导致流量统计行消失，也不触发未经选择的在线查询。

**ohmynet 独有的增强**

- 来源 IP 通过 `Device` 清单显示为设备名；
- `Exposure` 的域名标注为「自有服务」；
- **入站流量**（M7）：ingress 和内嵌 frpc 在进程内统计入站流量，按 Exposure / frp 隧道新增维度（neko-master 只能看到经过 mihomo 的出站流量）。见下文。

**入站流量（M7）**

依据见 [M6d 评估](evaluations/m6d-traffic-collection.md) §4。

- **采集点**：
  - ingress 按路由统计（路由属于某个 Exposure 时记 `exposure_id`），并按监听类型（`direct` / `frp`）拆分；统计请求数、请求与响应字节、状态码分类；WebSocket 升级后的双向字节也要计入。
  - 内嵌 frpc 通过 `client/proxy.RegisterProxyFactory` 包装 `workConn`，按 `frp_server` × 代理名统计连接数和线缆字节。`XTCP` 的 P2P 数据面不经过 `workConn`，统计不到，UI 必须标注。
  - 热路径只做原子计数，不加锁、不做 I/O。
- **存储**：`traffic.db` 新增独立的入站表（分钟级和小时级，exposure 与 tunnel 各一组），**不混入**出站的 `minute_stats` / `hourly_stats`。`strategy=frp` 的 Exposure 会同时经过 frpc 和 ingress（`listener=frp`）：两组表分开展示，不相加。保留期沿用流量设置里的分钟级 / 小时级保留天数。
- **隐私**：只存聚合量，**不持久化访客 IP**。访客来源地区统计不在 M7 范围内。
- **展示**：服务暴露页、frp 隧道页各自显示近期入站量；流量分析页新增独立的「入站」视图，不与出站字节相加。MCP 新增只读工具 `get_inbound_traffic`。
- **不采用的采集方式**（M6d 已评估）：conntrack、eBPF、pcap / TUN 镜像都需要高权限或 host 网络，不采用。不 fork mihomo；短连接漏计等待上游 PR #3127，未归属差额是否单列（M6d E2）推迟决定。

**迁移与验证**

- 导入时先停止目标 ohmynet 服务，准备一致的 neko-master 数据库静态副本；不要指向活库。例：`ohmynet traffic import-neko --from ./snapshot/stats.db --backend-id 1 --instance "$INSTANCE_ID" --dir ./data`。`--backend-id` 是源库中的正整数，`INSTANCE_ID` 为目标 mihomo 实例 ID；两者不能互换。
- **历史并行对照**：两者曾同时订阅同一 mihomo，按有效日窗口比较总量（目标偏差 ≤1%）。原计划 7 个日窗口，实际按约 52 小时的已完成观察结项；这不是完整 7 天的实测，也不意味着已停用用户环境中的 neko-master。
- neko-master 的 29 个测试文件作为行为样例移植成 Go 测试。

**署名**：在 `NOTICE` 和 README 中注明采集逻辑与界面移植自 neko-master（MIT），保留其版权声明；建议公开发布前告知原作者。

### 5.11 device：设备管理

`devices` 集合支持手动维护与自动发现融合，供流量页面按规范化 IPv4/IPv6 合并展示设备名，并通过 ARP/NDP 邻居表按 MAC 自动关联含 IPv6 隐私地址在内的多 IP 设备。

| 适配器 | 能力 | 说明 |
|---|---|---|
| `upnp-igd`（通用） | `wan_status`、`port_mapping` | 底层协议层独立于 `internal/upnp`；支持 `netdiag` 只读 WAN 检查与 `port_forward` 策略端口映射（仅限 `internal/device/adapter/upnpigd` 发起写动作） |
| `discovery`（通用） | ARP/NDP 邻居表（netlink）、mDNS、SSDP、可选 PTR、OUI 厂商识别；结合 mihomo 连接来源 IP | 已在 M5 实现，支持按 MAC 归并 IPv6 隐私地址与待确认列表 |
| `zte-ont-web`（插件） | 光猫只读：PON 状态、光功率、WAN 地址、在线时长 | 已在 M5 实现，只读状态页并受 AST 边界守卫保护 |
| `zte-router-web`（插件） | 客户端列表、DHCP 静态分配 | 预留扩展（可选） |

设备发现默认只做被动和低频查询：读取内核 ARP/NDP 邻居表并补充本机物理网卡自身观测（识别为 `host`）；mDNS 使用一次性查询（不占用 5353 端口）；SSDP 只读取响应方自身地址上的设备描述。不做端口扫描。PTR 反查（向默认网关的 DNS 查询局域网设备的反向解析）与低频主动子网发现（`subnet_scan_enabled`）均有独立开关且默认关闭：PTR 开启后只对还没有更高优先级主机名（mDNS、SSDP 或用户手动维护）的设备查询；主动子网发现开启后，仅对当前物理网卡所在私网 IPv4 在链网段（掩码上限钳制到 `/24`、最多 254 个主机，拒绝公网/CGNAT/fake-ip）以非特权 UDP/9 探测分批限速触发内核 ARP 解析（无需 `CAP_NET_RAW`，后台硬下限 10 分钟、手动触发冷却 5 分钟），用于补全不主动发包的局域网设备与网管交换机。跨网段光猫与无 IP 的非网管二层交换机无法经局域网广播发现，仍需手动添加。所有查询绑定物理网卡。自动发现的设备进入「待确认」列表，由用户确认、合并或忽略。光猫等设备的网页适配器只读状态页，每次读取后登出，登录失败即停止轮询。

型号与主机名分开归并，且分别维护 `model_source` 与 `hostname_source`。`model_source` 由服务端记录为 `manual`、`mdns` 或 `ssdp`；`hostname_source` 由服务端记录为 `manual`、`mdns`、`ssdp` 或 `ptr`；手动修改或手动清空均优先并阻止自动发现回填。重置到自动时仅从已有观测中按优先级回填（型号：`mDNS → SSDP`；主机名：`mDNS → SSDP → PTR`），不触发即时探测。mDNS 查询包括 `_device-info._tcp.local.` 等 DNS-SD 服务；型号取自 TXT 属性，SSDP 则取设备描述（SSDP `friendlyName` 缺失或泛化时不把硬件型号写入主机名）。PTR 提供的是主机名，不是型号。设备 API 与字段见[流量与设备接口说明](traffic-api.md)。

适配器接口：

```go
type Adapter interface {
    Capabilities() []Capability
    Probe(ctx context.Context) (*DeviceInfo, error)
}
// 按能力实现可选接口：WANStatusReader、PortMapper、ClientLister、LeaseManager ...
```

## 6. 前端

**演进说明：** 首版前端从 neko-master（MIT）移植，UI 沿用其设计变量与 `components/ui`。2026-12 的 M-UI 系列改版（PR #39–#44）确立了 ohmynet 自有视觉体系——方向为「精密仪器 / NOC 控制台」，品牌色取自信鸽 N 标识的暖橙，目标是让长时间盯数据的自托管用户获得高密度、克制、可信的界面，而非营销型 SaaS 模板。下文 §6.1–§6.9 是当前权威规范。

| 选择 | 方案 | 理由 |
|---|---|---|
| 构建 | **Vite + React 19 + TypeScript** | 产物为静态文件，通过 `embed.FS` 打进 Go 二进制（与 podux 一致）；全路由及重型图表、`AppShell`、中文语言包按需懒加载，配合 `check-bundle-size.mjs` 体积预算守卫 |
| 设计系统 | Tailwind 4 + shadcn/ui（Radix）+ lucide + CSS 过渡动效 | 设计变量集中在 `web/src/index.css`，基础组件在 `components/ui`，版式/业务组件在 `components/layout`、`components/common`、`components/features`；M9 移除 `framer-motion` |
| 数据与容错 | TanStack Query + 统一 `http-client.ts` + 原生 WebSocket hook + `ErrorBoundary` | 统一会话鉴权、错误处理与页面级故障隔离 |
| 图表/可视化 | Recharts、@xyflow/react（拓扑与规则流向图）、react-simple-maps（世界地图） | 均按子页独立拆包懒加载；Recharts 颜色走 `lib/chart-palette.ts` 主题调色板（见 §6.4） |
| 路由 | React Router 7 | 与 podux 相同 |
| 国际化 | i18next（中文 / 英文，键集合与插值占位符由 `check-i18n.mjs` 强校验） | 英文基础包内置、中文语言包按需懒加载 |
| 主题 | 浅色 / 深色 / 跟随系统（`ThemeProvider` + `theme-init.js` 首屏防闪烁） | 亮暗双套 token，图表颜色随 `resolvedTheme` 切换 |

移植时替换的 Next.js 依赖：`next/link`、`next/image`、`next-intl`、`next-themes`、`[locale]` 路由以及 PWA 插件。

### 6.1 设计原则

1. **一处标题、一处主导航**：每个页面只有一个 `<h1>`（统一用 `PageHeader`）；桌面端二级导航由全局侧栏承担，页内不再放与侧栏同构的 pill 导航。
2. **颜色即语义**：中性灰承担约 95% 界面；品牌橙只用于当前位置、唯一主操作与关键品牌时刻；绿/黄/红/蓝只表达状态（成功/警告/危险/信息），不用于装饰或给模块随意配色。
3. **密度服务任务**：默认紧凑（控件高 34px、表格单元格 `p-2`、卡片内边距 16px），用发丝分隔线与排版分层，而不是卡片套卡片、大阴影或悬浮上浮。

明确禁止的模板化手法：蓝紫辉光背景、玻璃拟态、彩色图标底块 KPI、中文 `uppercase + tracking-widest` 微标签、不可点卡片的 `hover-lift`、与导航重复的营销瓷砖。

### 6.2 设计令牌（`web/src/index.css`）

圆角基准 `--radius: 8px`，Tailwind 阶梯：`rounded-sm=4 / rounded-md=6（控件）/ rounded-lg=8（卡片）/ rounded-xl=12`。

| 令牌 | 浅色 | 深色 | 用途 |
|---|---|---|---|
| `--background` | `#F4F6F8` | `#0C0F15` | 应用底色 |
| `--card` / `--popover` | `#FFFFFF` | `#141924`（实色） | 卡片/弹层 |
| `--foreground` | `#141821` | `#F3F6FB` | 主文字 |
| `--muted` | `#EEF1F5` | `#1A2030` | 弱填充/图标底 |
| `--muted-foreground` | `#667085` | `#98A2B8` | 辅助文字（均 ≥4.5:1） |
| `--faint` | `#98A2B3` | `#6B7589` | 占位/极弱图标 |
| `--border` | `#E4E7EC` | `rgba(255,255,255,.10)` | 发丝边框 |
| `--input` | `#D0D5DD` | `rgba(255,255,255,.16)` | 输入边框 |
| `--primary` | `#D93A12` + 白字 | `#FF5A33` + `#1C1009` 墨字 | 默认主按钮（AA） |
| `--brand-500` | `#FF4B1F` | `#FF5A33` | 品牌核心（logo/指示条/强调） |
| `--brand-soft` | `rgba(255,75,31,.09)` | `rgba(255,106,69,.14)` | 选中浅底 |
| `--success` / `-strong` | `#12B76A` / `#067647` | `#31D08A` / `#6CE9B0` | 在线/正常 |
| `--warning` | `#B54708` | `#F79009` | 待确认/临期/异常 |
| `--destructive` | `#D92D20` | `#F97066` | 故障/删除 |
| `--info` | `#175CD3` | `#5B93FF` | 中性提示 |

品牌橙来自信鸽 N 标识（`#FF4B1F` + 墨黑 `#181720` + 米白 `#FFF8E9`）。`#FF4B1F` 配白字仅 3.3:1，因此白字主按钮使用加深档 `#D93A12`；鲜亮橙配墨字（5.3:1）用于 `brand` 变体与品牌时刻。

字体：界面中文走系统栈（`-apple-system, "Segoe UI", "PingFang SC", "Microsoft YaHei", "Noto Sans CJK SC", sans-serif`，不把 Geist 作为中文展示字体）；数字/IP/MAC/版本用 `Geist Mono Variable, ui-monospace, ...` 并加 `tabular-nums`。字阶：PageHeader H1 `20/28·700`、面板标题 `15/22·700`、正文 `13/20`、标签 `12/16·600`、微信息 `11/15`、指标值 `22/28·700`。

密度尺寸：顶栏高 52px；全局侧栏宽 256px（`w-64`）；控件高 `sm=28 / 默认=34 / lg=40`；表格单元格 `p-2`；卡片内边距 16px。阴影只用于浮层（下拉/弹窗），卡片靠 1px 边框分层。

### 6.3 基础组件与版式

- **Button**：`default`（primary 橙，hover `--primary-hover`）、`brand`（鲜亮橙+墨字，品牌时刻）、`outline/secondary/ghost/link/destructive`；尺寸 `h-[34px]/h-7/h-10`、图标钮 `size-[34px]`。`destructive` 用 `text-destructive-foreground` 跟随主题。
- **Card**：`rounded-lg border bg-card py-4 shadow-xs`，Header/Content/Footer `px-4`；页面可用 tailwind-merge 覆盖。
- **Badge**：`rounded-[5px] text-[11px] font-semibold`，变体 `default/secondary/outline/destructive/success/warning/info`（软底 + 强色文字）。计数 pill 可用 `rounded-full`。
- **Input**：`h-[34px] text-[13px] rounded-md`，focus 为品牌 ring。
- **PageHeader**（`components/layout/page-header.tsx`）：统一页头，props `title/description/icon/badge/actions`，渲染唯一 `<h1>`（20px）。所有页面禁止再手写 `text-2xl` h1。
- **MetricStrip**（`components/common/metric-strip.tsx`）：总览头条指标，hairline 网格（`gap-px bg-border` + `bg-card` 单元格），5 格 `2/3/5` 响应式，tone 语义色，可整格 Link。
- **EmptyState**（`components/common/empty-state.tsx`）：紧凑空态（`py-10`、36px faint 图标、标题+描述+可选 action），不要在空态重复页头已有的主 CTA。
- 行操作模式：高频列表「详情」常驻 + 行尾 `⋯` DropdownMenu 收纳次要/危险动作；删除必须走既有确认对话框，不新增删除逻辑。

### 6.4 数据可视化色板

`lib/chart-palette.ts` 导出亮/暗 `CHART_PALETTES` 与 `resolveChartPalette(resolvedTheme)`，其 `chart1..5` 与 `index.css` 的 `--chart-1..5` 同源，并有契约测试解析 CSS 锁死一致：

| 序列 | 浅色 | 深色 | 统一语义 |
|---|---|---|---|
| chart1 | `#D93A12` | `#FF6A45` | 品牌橙：下载 / 入站 / 主序列 |
| chart2 | `#344054` | `#C6CEDD` | 墨灰：次序列 / 分类 |
| chart3 | `#0E9384` | `#2DD4BF` | 青：上传 / 出站 |
| chart4 | `#7A5AF8` | `#9B8AFB` | 紫：分类 4 |
| chart5 | `#EAAA08` | `#FDB022` | 黄：分类 5 |

Recharts 的 `stroke/fill/stopColor` 作为 SVG presentation attribute 对 CSS `var()` 支持不可靠，因此图表组件通过 `useTheme()`/`useOptionalResolvedTheme()` 取 `resolvedTheme` 后传入具体 hex。语义状态点（成功/警告/危险）使用 `success/warning/danger`，分类柱使用 `series`。`world-traffic-map` 的热力色阶与 `device-topology` 的节点状态色属于数据/状态编码，豁免于分类色统一。

### 6.5 导航与信息架构

- 全局侧栏（`components/layout/navigation.tsx`）是桌面端唯一二级导航。父级激活为 `bg-brand-soft text-brand-700 dark:text-brand-400` + 左侧 3px 橙指示条（非实心药丸）；子级激活为中性 `bg-secondary text-foreground`。
- 顶栏左侧为面包屑（`buildBreadcrumb`，`components/layout/breadcrumb.ts`），不再渲染与页面重复的模块标题或常驻版本号 pill（版本号只在概览与「设置 → 关于与更新」展示）；移动端保留品牌块。
- 模块布局里与侧栏同构的 pill 子导航在桌面隐藏（`lg:hidden`，Traffic 范式），仅作移动端子导航；Settings 的分组纵导航在 `xl`(1280) 以上显示，以下回退横滑 pills，避免 1024 双左栏拥挤。
- 设置（`pages/settings/settings-nav.ts`）分四组：连接与代理（mihomo、VPS Agent）、安全与证书（密钥库、ACME）、观测与自动化（流量与 GeoIP、设备发现、MCP、审计日志）、系统（外观、关于与更新）。

信息架构（路由不变）：

```text
概览（/）             MetricStrip + 可达性/设备/流量状态面板 + 网络画像 + 系统版本
流量（/traffic/*）    概览 / 域名（含 IP 视图）/ 地区 / 代理 / 规则 / 设备 / 入站
可达性（/reachability/*） 服务暴露 / 服务 / DDNS / 证书 / 入口 / frp 穿透
代理（/proxy/*）      实例接管 / 控制台 / 设备订阅（管理员）/ 订阅来源 / 节点 / 分组 / 规则
设备（/devices/*）    设备清单 / 逻辑拓扑（含光猫只读状态）
诊断（/diagnostics/*） 网络环境 / 连通性测试
设置（/settings/*）   连接与代理 · 安全与证书 · 观测与自动化 · 系统（10 项，按角色过滤）
```

### 6.6 品牌

品牌标识为「双向信使」信鸽 N（橙红 + 墨黑 + 米白）。`web/public/favicon.svg` 与 `apple-touch-icon.png` 已采用新标；登录页与侧栏使用该标识 + `ohmynet` 字标。品牌源文件（含 wordmark/lockup）保存在仓库外的 `icon/ohmynet-N.zip`（本地，不入库）。登录页允许使用单团极克制的品牌橙径向光晕作为品牌时刻；内页不使用辉光。

### 6.7 响应式与移动端

- 断点沿用 Tailwind（`sm 640 / md 768 / lg 1024 / xl 1280`）。全局侧栏 `lg` 起显示；移动端为固定底部横滑导航。
- 移动底栏必须含 `padding-bottom: env(safe-area-inset-bottom)`，内容容器底部留白 `pb-[calc(5.25rem+env(safe-area-inset-bottom))] lg:pb-6`；路由切换时激活项 `scrollIntoView({ inline:'center' })`，并在 `prefers-reduced-motion: reduce` 时用 `behavior:'auto'`。
- 窄屏（<lg）设备页渲染卡片列表（M-UI-7 已实现，`pages/devices/device-card-list.tsx`，与桌面表格共用数据与动作）；≥lg 使用桌面表格。其它宽表在窄屏允许容器内横滚，但页面本身不得横向溢出。移动底栏滚动在 `prefers-reduced-motion: reduce` 时使用 `behavior: auto`。
- 所有交互目标在触屏上 ≥36–40px。

### 6.8 动效与可访问性

- 动效时长 120–180ms，缓动 `cubic-bezier(.22,1,.36,1)`；保留数字 rAF 缓动（450ms）。页面级入场动画与装饰性无限脉冲不使用（实时 Live 指示除外）。
- 遵循 `prefers-reduced-motion`；关键文字对比度 ≥4.5:1，UI 边界 ≥3:1；所有交互有可见 focus ring 与 `aria-label`，状态不只靠颜色（配文字/图标）。

### 6.9 测试与视觉验收

- 门禁：`pnpm test`（Vitest + jsdom + testing-library）、`pnpm typecheck`、`pnpm lint`（ESLint + `check-i18n` + `check-unused`）、`pnpm build`（含 bundle 预算）。
- 设计 token 与 chart 调色板有源码契约测试（解析 `index.css` 比对）；新基础组件必须带单测；交互改动配「先红后绿」回归测试。
- 视觉验收使用隔离静态服务 + 保留地址模拟数据，覆盖亮/暗、空态、390px 移动与关键断点；不得访问本机正式 8787 实例或真实环境数据。

## 7. 安全

- 主密钥：`OHMYNET_MASTER_KEY` 环境变量或 0600 权限的文件；丢失则无法解密密钥库（文档中明确说明）。
- 管理界面默认只监听 `127.0.0.1:8787`，不是默认向局域网开放。需要设备直连时，由管理员显式选择局域网监听地址。ingress 使用独立端口，默认禁止转发到管理端口；见[部署指南](deploy.md)。
- 外部系统（mihomo、DNS 服务商、agent、在线 GeoIP）的凭据只在后端使用，不下发给浏览器。
- 所有写操作需要预览确认，并写入审计日志。例外是按实例显式开启的两类自动应用：托管块的所有者变更（`auto_apply_owned`），以及订阅节点更新（`auto_apply_subscriptions`，只在变更仅涉及订阅 provider 文件、配置文件未被外部修改、节点数变化在限度内时生效）。自动应用同样写审计和快照。以下两类修改也不经过预览，但同样写审计：ingress 的手动路由与监听设置（见 §5.5）；更新被引用密钥的值，即凭据轮换，对引用方立即生效。
- mihomo 控制台的运行时操作不改写配置文件，也不经过 Plan 预览。切换节点、刷新 provider 和关闭连接写审计；测速只记调试日志。权限边界见 §5.9。
- 设备订阅 token 只保存哈希，明文只在创建或轮换时显示一次；可轮换，停用后立即失效；token 不进入任何日志。订阅接口只在管理监听上提供，且只接受局域网设备直连：对端地址是本机地址（回环地址或本机任一网卡地址）的请求，视为经本机转发进入（ingress、内嵌 frpc、本机反代等），一律拒绝，不解析 token、不计入失败限速，并记录去重告警。此外，对端必须是局域网地址，否则同样拒绝，判定分两步：
  1. 对端落在任何虚拟网卡的在链前缀内时拒绝。这类对端是本机上的容器、隧道或代理，从它们进入的请求视同经本机转发。虚拟网卡包括：TUN/TAP、WireGuard 等隧道网卡，veth，以及没有挂接物理网卡的网桥（如 docker0、`br-*`、`cni*`、`podman*`、`virbr*`）。挂接了物理网卡的网桥（例如 NAS 常用的 `br0` 内含 `eth0`）视为物理网卡。ohmynet 运行在容器或 LXC 自己的网络命名空间里时，命名空间内没有任何非虚拟网卡；只有在这种情况下（判定不看网卡是否 UP），netx 的物理出口选择才回退到持有默认路由的 veth、macvlan 或 ipvlan 上联网卡（docker0、`br-*` 等网桥名称除外，TUN、WireGuard 等隧道网卡在任何情况下都不选）。命名空间内只要存在非虚拟网卡（例如宿主机物理网卡断线），就不回退，按「没有物理出口」处理。经回退选出的上联网卡在本判定中视为物理网卡，但它的默认网关地址（IPv4 与 IPv6 网关）一律拒绝：在 Docker 桥接网络里，网关就是宿主机，经宿主机转发进入的请求（docker-proxy、hairpin、宿主机上的反向代理）都以网关地址出现；在 LXC 或 macvlan 里，网关是家用路由器，本来就不会拉取订阅。
  2. 否则，满足以下任一条才接受：
     - 私网 IPv4（RFC 1918）或 ULA；
     - 链路本地地址，且其 zone 是物理网卡；
     - IPv6 全局地址，且落在某个物理网卡的在链前缀内（覆盖使用公网 IPv6 的局域网设备）。
  
  公网 IPv4 一律拒绝，CGNAT 等非私网 IPv4 也一律拒绝，即使与本机物理网卡同网段。mihomo 的 fake-ip 网段（IPv4 与 IPv6）一律拒绝。网卡拓扑无法可靠读取时（例如 sysfs 不可读，或一块物理网卡都识别不到），整体拒绝并记录告警，不得退化成部分放行。网卡拓扑不可读只影响本判定，不得让出口选择、设备发现、链路诊断等其他网络探测一起失败。在 Docker 桥接网络中，同一桥接网络里的其他容器与局域网设备在拓扑上无法区分，会被当作局域网对端放行；如果其中有转发公网流量的反向代理，直连限制随之失效。因此需要 `/sub` 时应使用 host 网络或原生安装，文档中要如实写明这一限制。判据只看 TCP 对端地址，不信任 `X-Forwarded-*` 等客户端可控请求头。网卡信息读取失败时拒绝。失败限速按直连对端地址计。因此，要让设备使用 `/sub`，管理监听必须绑定在局域网地址上（默认的 `127.0.0.1` 不行）；界面在当前访问方式下生成的订阅链接无法被设备使用时，应给出提示。外网设备如何拉取订阅见 §11 第 6 条。
- 实时流（流量 WebSocket、控制台日志 WebSocket、隧道日志 SSE）统一规则：
  - 用一次性短时票据鉴权，票据绑定签发时的登录会话；
  - WebSocket 票据经 `Sec-WebSocket-Protocol` 子协议传递，不放进 URL；SSE 无法设置请求头，票据放在查询参数中时，服务端必须在请求被任何日志记录之前把它擦除；
  - 用户登出、改密、被删除或会话吊销时，作废其未使用的票据并断开已建立的流；
  - 同源校验以服务端实际协议为准（连接本身是否为 TLS；经本机 ingress 转发的请求，以 ingress 覆写的协议为准，客户端自带的同名请求头一律丢弃；若管理员显式配置 `--trusted-proxies` / `OHMYNET_TRUSTED_PROXIES`，仅当直接 TCP 对端命中该精确 IP/CIDR 白名单时采信其 `X-Forwarded-Proto`，且不影响 `/sub` 直连边界），不以 `Origin` 自身的协议为准；
  - 以上规则由 `internal/core/streamguard` 统一实现，各模块不各自实现票据、同源、吊销与连接槽；
  - 每个用户的并发流数量有上限；
  - 服务端定期发送 Ping（WebSocket）或注释心跳（SSE），超时未响应即断开，不让半开连接占住连接槽和上游连接。
- 审计兜底脱敏：审计 `detail` 写库前统一递归脱敏（URL 凭据与查询参数、PEM、token），调用方遗漏脱敏时也不会落库明文。
- 服务端内部错误（5xx）只向客户端返回通用文案和错误码，对任何角色都一样；原始错误脱敏后只写入服务端日志（包括 PocketBase 的请求日志）。例外是 Reconciler 计划与执行结果中的步骤错误、回滚错误和人工处理原因：它们是操作诊断，界面需要展示，作为结构化结果字段返回，但写入结果前必须先做凭据脱敏。
- 后端主动外发的 HTTP 请求（GeoIP 库下载与在线查询、公网 IP 回显）只允许访问公网地址（全仓使用同一个地址分类实现，位于无外部依赖的 `internal/netx/ipclass`，控制面与 agent 共用），重定向的每一跳都重新校验目标地址，禁止从 HTTPS 降级到 HTTP；必须有整体截止时间。
- 开源分发：README 中加入免责声明，代理模块只做配置管理。

## 8. 部署

两种部署方式，功能相同（M8）。

### 8.1 install.sh（原生二进制 + systemd 系统服务）

- **发布物**：每个版本的 GitHub Release（由 `tools/release` 构建，默认开启 `--with-agent=true`）包含以下文件：
  - `ohmynet_<version>_linux_{amd64,arm64}.tar.gz`：控制面二进制，以及 `LICENSE`、`NOTICE`、`THIRD_PARTY_LICENSES`；
  - 控制面每个目标平台一份签名清单 `manifest-<target>.json` 和对应的 `.sig`（Ed25519）；
  - `ohmynet-agent_<version>_linux_{amd64,arm64}.tar.gz`：VPS Agent 二进制，以及 `LICENSE`、`NOTICE`；
  - VPS Agent 每个目标平台一份签名清单 `manifest-agent-<target>.json` 和对应的 `.sig`（Ed25519）；
  - 独立的 `install.sh`：发版时写入发布者标识与 Ed25519 公钥；
  - `SHA256SUMS`（汇总全部控制面与 Agent 归档、清单、签名文件及 `install.sh`）。

  源码树里的 `install.sh` 只输出提示，不能直接用来安装。
- **安装**：使用 Release 中的 `install.sh`，常用选项为 `--version`、`--listen` 与 `--from-dir`。已有可执行文件的版本无法识别时，只有显式指定 `--force-reinstall` 才允许覆盖，此时不会建立旧版本快照；它不是跳过签名验证或降级检查的开关。
  - 需要受支持架构的 Linux、root、POSIX sh、OpenSSL 3 或更新版本、tar、gzip 和 sha256sum；在线下载另需 curl 或 wget。没有运行中的 systemd 时仍可安装文件，但不会启动服务或定时器。
  - 先校验清单签名和归档的 sha256，校验通过后才安装。
  - `--from-dir` 用于离线安装：从本地目录读取发布物，签名照样要校验。
- **布局**：
  - 二进制：`/usr/local/bin/ohmynet`；
  - 数据目录：`/var/lib/ohmynet`，权限 0700，`master.key` 也放在这里；
  - 配置：`/etc/ohmynet/ohmynet.env`；
  - 运行用户：系统用户 `ohmynet`；
  - 安装回执：记录安装了哪些文件，卸载时据此删除。
- **服务** `ohmynet.service`：
  - 以 `User=ohmynet` 运行，只授予 `CAP_NET_BIND_SERVICE`。如果实测发现绑定物理网卡需要额外能力，在实施时提出，经审阅方确认后再加。
  - 启用 `NoNewPrivileges`、`ProtectSystem=strict`、`PrivateTmp`。
  - 服务默认只为数据目录放开写权限；托管外部 mihomo 配置目录或导出证书时，需按实际路径设置 drop-in 和运行用户写权限，不要放宽整个文件系统。
- **卸载**：`sudo sh install.sh --uninstall` 保留数据；加 `--purge` 才删除数据和配置。
- **默认监听**仍是 `127.0.0.1:8787`。用 `--listen` 改为局域网地址时，必须满足下面的「首次设置保护」。

### 8.2 Docker Compose（host 网络）

```yaml
services:
  ohmynet:
    image: ghcr.io/derrors/ohmynet:<version>
    network_mode: host          # ingress 监听、组播发现、读取邻居表都需要
    restart: unless-stopped
    read_only: true
    cap_drop: [ALL]
    cap_add: [NET_BIND_SERVICE]
    security_opt: [no-new-privileges:true]
    volumes:
      - ./data:/app/data
      # - /path/to/mihomo/config:/mihomo  # 仅托管 mihomo 时替换为实际目录后启用
    environment:
      - OHMYNET_MASTER_KEY_FILE=/app/data/master.key
    command: ["serve", "--http", "127.0.0.1:8787", "--dir", "/app/data"]
```

升级方式是更换镜像 tag。在容器内运行 `ohmynet update` 会拒绝执行，并提示改用新镜像。

**VPS Agent 容器加固（`Dockerfile.agent`）**：运行时基于 `alpine:3.24`，以固定非 root 用户 `65532:65532`（`ohmynet-agent`）运行；对 `/usr/local/bin/ohmynet-agent` 授予最小文件能力 `setcap cap_net_bind_service=+ep` 后卸载临时工具 `libcap-setcap`，并在构建期强制校验镜像内零 setuid/setgid 文件；采用 exec 形式 `ENTRYPOINT ["/usr/local/bin/ohmynet-agent"]`（配合 `no-new-privileges:true` 与 `cap_add: [NET_BIND_SERVICE]` 可直接绑定 `80/443`），内附 `LICENSE`、`NOTICE` 与标准 OCI 标签。详见 [docs/agent.md](agent.md)。

### 8.3 升级：签名自更新

- **命令**：`ohmynet update check|apply|status|run`。
  - 必须以 root 身份运行，可以手动 sudo，也可以由 `ohmynet-update.timer` 定时执行。
  - Web 服务本身不联网检查更新，也不提权，只展示 timer 写下的状态。
  - 环境文件 `/etc/ohmynet/ohmynet.env` 解析兼容标准 systemd `EnvironmentFile` 语法（`#`/`;` 注释、行尾 `\` 续行、单/双引号及转义）。
- **策略**：`off` / `check` / `auto`，默认 `check`，即每天检查一次，只提示，不安装。
- **校验**：
  - 清单的 Ed25519 签名：公钥在构建时内置，可以有多把，便于轮换；
  - 发布者、版本、目标平台、大小、sha256 必须全部匹配；
  - 只允许从 GitHub 的发布域名下载；
  - 自更新下载走系统路由与系统 DNS，遵循环境中的 HTTP(S) 代理设置；内容经过签名与 sha256 校验。它不同于显式绑定物理出口的直连探测；链路诊断的代理对照路径则由本地代理转发（§5.2）。升级后的本机健康检查不使用代理；
  - 只升级不降级，降级必须显式指定参数。
- **应用步骤**：
  1. 停止服务，并获取数据目录独占锁（与 `serve`、`import-neko` 共用同一把锁），一直持有到第 4 步启动服务之前；获取失败说明仍有进程在使用数据目录，中止升级；
  2. 快照数据（`pb_data` 和 `traffic.db`，先执行 WAL checkpoint，最多保留 2 份；跨 schema 降级时显式保护 `--restore-snapshot` 指定的快照不被裁剪）；
  3. 原子替换二进制，并保留上一版；
  4. 启动服务；
  5. 健康检查：`/api/health` 返回的版本必须等于目标版本；
  6. 健康检查失败时，自动回滚二进制并采用**两阶段原子切换（`RestoreSnapshot`）**恢复数据快照（任一环节失败时回滚已切换部分，且二进制或快照恢复失败时拒绝盲目拉起服务）。只有数据确实被改动过（已启动过新版本，或已按 `--restore-snapshot` 恢复过）才恢复数据；在此之前失败的，只回滚二进制。恢复数据时同样持有数据目录独占锁；
     - 崩溃原子性：`RestoreSnapshot` 先写入并 fsync 恢复意图日志（journal），每次 rename 之后都 fsync 数据目录。`serve` 与 `update` 启动时如发现残留的 journal，先把 `pb_data` 与 `traffic.db` 一致地前滚到快照，或回滚到恢复前的状态，再删除 journal；无法判定时拒绝启动，绝不以空库启动。没有 journal、但存在非空的恢复备份目录（例如旧版本在恢复中途崩溃留下的）时，同样拒绝启动，也拒绝执行新的恢复，并提示手工处理；不得自动删除这些备份目录；
  7. 服务启动时自动恢复因崩溃残留的 `.draining-*` 更新审计文件，并将 `update-audit-pending.json` 补写入不可变审计表。
- **跨数据结构版本降级**：必须同时恢复对应的数据快照（`--allow-downgrade --restore-snapshot <id>`）。

### 8.4 首次设置保护

系统里还没有管理员时，`POST /api/auth/setup` **一律**要求一次性初始化令牌，来自回环地址的请求也不例外。原因：经 ingress 或内嵌 frpc 转发到本机的请求，来源地址都是回环地址。

- 令牌在启动时生成，存放在数据目录下的 `setup.token` 文件中，权限 0600。
- 日志只输出令牌文件的路径，**不输出令牌明文**。
- setup 成功后删除令牌文件。
- install.sh 安装完成后，提示用户用 `sudo cat` 读取令牌。

### 8.5 运行时能力

运行时需要的能力：读取 netlink 邻居表；绑定源地址发送组播。不需要 `NET_ADMIN`，TUN 仍由 mihomo 容器负责。

## 9. 仓库结构

```text
ohmynet/
├── cmd/
│   ├── ohmynet/            # 控制面主程序入口（serve / traffic / mcp / update / superuser）
│   └── ohmynet-agent/      # VPS agent 独立守护进程（内嵌 frps，无 PocketBase 依赖）
├── internal/
│   ├── core/               # audit, auth, collections（集合名常量，无依赖）, datalock（数据目录独占锁）, notify, planstore, reconcile, redact, schedule,
│   │                       # secret, server (server/wiring/hooks/routes/lifecycle),
│   │                       # settings, snapshot (线性空间 Myers diff), streamguard（实时流票据/同源/吊销/连接槽/保活）,
│   │                       # tlsutil, update, version
│   ├── netx/               # 物理出口绑定、池化 HTTP Transport、并行 DNS 解析与出网 AST 守卫；ipclass/（无依赖的地址分类）
│   ├── netdiag/            # 网络环境诊断与链路探测（linkprobe）
│   ├── ddns/               # provider/（Cloudflare、阿里云、模拟服务商），ipsource/
│   ├── acme/               # lego DNS-01 证书签发、续签与导出
│   ├── ingress/            # 统一 TLS 终止与反向代理（direct / frp 监听 + 入站原子计数）
│   ├── tunnel/             # frpengine（移植自 podux）+ frpc 编排与隧道入站计数
│   ├── exposure/           # Service 与 Exposure（auto/frp/ipv6/hybrid/port_forward）编排层
│   ├── mihomo/             # managedspec（中性规格包）、managed（YAML AST 索引）、runtime、controller Hub
│   ├── proxy/              # 订阅抓取与解析（参考 neko-cube）、编译、发布与按设备订阅 /sub/{token}
│   ├── traffic/            # collector, buffer, writer, query, realtime, retention, storage, importer, inbound
│   ├── geoip/              # 本地 MMDB + 在线查询（有界工作池）+ 持久化缓存
│   ├── upnp/               # 中性 UPnP IGD 协议层（SSDP + SOAP）
│   ├── device/             # adapter/{upnpigd,zteont}, discovery/, oui/, port_mapping, topology
│   ├── mcp/                # 只读 MCP 服务端（15 工具、Token、限流、脱敏）与 stdio/ 薄桥子包
│   ├── agent/              # ohmynet 控制面侧 VPS Agent 客户端与 Reconciler
│   ├── agentd/             # VPS 端 ohmynet-agent 服务与内嵌 frps 管理
│   ├── agentproto/         # ohmynet ↔ agent 通信协议与 SPKI 指纹校验
│   ├── testutil/           # 跨包测试辅助（pbtest、igdmock；禁止非测试代码导入）
│   └── webui/              # embed.FS 嵌入的前端静态构建产物
├── migrations/             # PocketBase 集合迁移（表结构唯一来源）
├── tools/
│   ├── release/            # 可复现双平台签名发布构建（ohmynet + ohmynet-agent + install.sh + SHA256SUMS）
│   ├── check-fixtures/     # 全仓隐私 IP/MAC 与私钥头扫描工具
│   ├── lint/               # Go 静态检查工具锁定（staticcheck、deadcode）
│   ├── mock-mihomo/        # 合成流量模拟 mihomo 压测服务
│   ├── gen-oui/            # IEEE OUI 厂商数据表生成工具
│   └── ns-run.sh           # 隔离网络命名空间零外发测试运行器
├── deploy/                 # docker-compose.yml、systemd 单元模板与 arm-test 隔离验证脚本
├── web/                    # Vite + React 19 + TypeScript + Tailwind 4 前端
├── docs/                   # 设计、部署、开发、暴露、Agent、流量 API、MCP 与评估文档
├── Dockerfile              # 控制面镜像
├── Dockerfile.agent        # VPS Agent 加固镜像（alpine:3.24 + setcap + 零 setuid/setgid）
├── NOTICE                  # 第三方署名（neko-master、neko-cube、podux、world-atlas、go-sdk 等）
└── LICENSE                 # MIT
```

模块边界：

- 每个 PocketBase 集合只属于一个模块，只有该模块能读写它。其他模块经属主模块提供的接口访问；组合根（`core/server`）也一样，只做装配，不查询业务集合。
- 集合名常量放在无依赖的 `internal/core/collections` 中。业务包不导入 `migrations`；迁移只由主程序和测试引导执行。
- 集合与属主模块的对应关系，以及上述规则，由 AST 守卫测试强制执行。

## 10. 路线图

| 里程碑 | 内容 | 验收（在参考环境上） |
|---|---|---|
| **M0 骨架** | 仓库、PocketBase、鉴权、密钥库、审计、快照框架；前端外壳（neko-master 设计系统、布局、主题、国际化） | 能登录，界面风格与 neko-master 一致 |
| **M1 诊断 + DDNS** | netdiag；Cloudflare + 阿里云 DDNS（IPv4/IPv6、IP 来源） | 正确识别双重 NAT、无公网 IPv4、有公网 IPv6；AAAA 记录跟随前缀变化 |
| **M2a 流量后端** | collector、delta/baseline、aggregator、writer、geoip（本地 + 在线）、query API、realtime、retention、neko-master 数据导入；移植 neko-master 测试 | M2a-1：移植的测试全部通过，与 neko-master 并行对照至少 24 小时达标，arm 压测达标 → 合并，开始 M2b。M2a-2：并行对照的有效日窗口按日总量偏差 ≤1%，这是停用 neko-master 的前提（原定 7 个日窗口；用户决定（2026-12-13）按当时约 52 小时的已完成观察结项）。 |
| **M2b 流量页面** | 移植 neko-master 全部流量页面（概览、域名、IP、代理、规则、设备、地区地图、实时）；设备名增强；mihomo/流量/GeoIP/Favicon 设置页；前端拆包（S4） | 日常看流量不再需要打开 neko-master，可以停用其容器 |
| **M3a 积木** | mihomo 托管块、ACME、ingress | 三者在隔离环境中端到端跑通；不写本机 mihomo，不使用真实 CA 或真实域名 |
| **M3b frp** | frp 引擎（移植自 podux）、tunnel 模块、podux 导入、frps 地址自动写入 TUN 排除 | 在隔离环境中用 ohmynet 完成 podux 的日常功能；新增 frps 时 TUN 排除自动更新 |
| **M3c agent** | ohmynet-agent（内嵌 frps）、配对与认证、frps 配置管理（经 Reconciler）、入站可达性探测 | 在隔离环境中，配对 agent 并推送 frps 配置后，frpc 自动连通；netdiag 能报告指定端口从公网是否可达 |
| **M3d 可达性** | Service、Exposure（`frp`/`ipv6`/`hybrid`/`auto`）及联动 | 在隔离环境中用 ohmynet 完成 podux 暴露服务的全部操作，`frp`/`ipv6`/`hybrid`/`auto` 均端到端跑通。在参考环境上实测（M3d-R：替换 podux、使用真实域名和 DNS、修改本机 mihomo）需要用户另行批准。 |
| **M4a 代理配置接管** | 订阅、节点处理、策略组与规则、编译、预览、写入与回滚、导入现有配置 | 在隔离环境中导入与参考环境结构相同的配置，往返等价，修改后预览、Apply、回滚跑通。在参考环境上接管真实 mihomo 需要用户另行批准。 |
| **M4b 控制台与设备订阅** | 切换节点、测速、provider 刷新、连接与日志，按设备订阅（可轮换 token） | 在隔离环境中跑通控制台和按设备订阅，真实 mihomo 客户端能加载下发的配置。在参考环境上使用（M4-R）需要用户另行批准。 |
| **M5 设备** | 设备发现、光猫只读适配、拓扑 | 本机只读实测中，邻居表、mDNS、SSDP 发现的设备能按 MAC 归并（含 IPv6 隐私地址）；光猫 PON 状态、光功率、WAN 地址可见；逻辑拓扑可见 |
| **M6a 链路诊断** | 周期探测、直连与经代理对比、故障定位、frp 关联、通知 | 本机实测至少 1 小时，各目标指标可见，定位结论可解释；直连探测均绑定物理网卡 |
| **M6b `port_forward`** | 基于 UPnP IGD 的端口映射策略及联动 | 用模拟 IGD 端到端跑通；参考环境（双重 NAT）在 UI 中正确显示不可用原因 |
| **M6c MCP server** | `ohmynet mcp` 子命令（stdio），只读工具：诊断、链路、流量、设备、暴露、审计 | 本地 AI 客户端能通过专用只读 token 查询；无任何写工具 |
| **M6d 流量采集评估** | 评估自研采集与入站流量维度（ingress / frpc） | 输出评估报告与决定；如决定实施，另立阶段。结果：[评估报告](evaluations/m6d-traffic-collection.md)；用户决定（2026-12-13）入站维度与 500 ms 采样选项并入 M7，其余方式不采用 |
| **M7 入站流量与采样间隔** | ingress / frpc 入站流量统计、存储、页面与 MCP 工具；mihomo 采样间隔可选 500 ms | 在隔离环境中用真实内嵌 frps + frpc 和 ingress 端到端跑通，统计字节与实际传输一致；不持久化访客 IP；本机白天只读复测 500 ms，下行捕获率相对同期 1 秒对照不低于 1 秒档 |
| **M8 打包与部署** | install.sh（systemd 系统服务）、Docker Compose（host 网络）、签名发布物、`ohmynet update` 签名自更新、首次设置保护 | 在隔离环境（arm 上的普通容器）中，用测试密钥签名的本地发布物完成安装、升级、失败自动回滚、卸载；清单或二进制被篡改时拒绝安装；compose 配置校验通过。不对外发布。真实发布和在本机正式部署（M8-R）需要用户另行批准 |
| **M9 架构治理与工程深化** | 抽取中性核心包（`planstore`/`schedule`/`tlsutil`/`managedspec`/`upnp`）与 `server/` 职责拆分、Reconciler 拆出 `StepApplier`、线性空间 Myers diff；`netx` 出口缓存与池化 Transport、`mihomo/managed` O(N log N) AST 索引、`proxy` `/sub/{token}` 缓存、`traffic` 有界 GeoIP 工作池与 `PRAGMA auto_vacuum = INCREMENTAL` / 保留索引 / WS 广播去重；`RestoreSnapshot` 两阶段原子化、`--restore-snapshot` 防裁剪、孤儿 `.draining-*` 审计恢复、`Dockerfile.agent` 与签名 Agent 发布加固；前端移除 `framer-motion`、懒加载 `zh.json`/`AppShell`/链路图表、统一 `http-client.ts` 与 `ErrorBoundary`、运维概览仪表盘及全套文档更新（含 `docs/mcp.md`） | 全部 Go / 前端测试、AST 边界守卫、bundle 体积预算、i18n 键对齐与 `tools/check-fixtures` 隐私扫描全部通过 |
| **M10 控制面与工程整改** | 可靠性与权限边界；模块与持久化职责；采集、缓存及保留期；后端结构拆分；前端共享实时连接、交互、依赖与文档对齐 | 以隔离环境下的行为回归、全仓 Go 测试与 race、静态检查、前端及隐私门禁核验。分支合入不等于发布版本或完成生产部署。 |

发布与里程碑是两套编号。v0.1.1 更新了依赖与兼容性，v0.1.2 改进了设备识别与前端交互，v0.1.3 交付了 M10 控制面与工程整改以及依赖升级，v0.1.4 修复了 `ohmynet-agent` 容器镜像构建并补充离线构建上下文守卫。

## 11. 待定问题

1. ~~frp 引擎的共享方式~~：已决定（2026-12-10）先放在 ohmynet 内，见 §5.7。
2. ~~ingress 的 IPv6 对外端口~~：没有统一适用的端口；由管理员根据本部署的候选端口探测结果选择可达端口。`hybrid` 须与 frps 的 HTTPS vhost 端口一致，见 §5.6。
3. ~~VPS agent 与 ohmynet 之间的认证~~：已决定（2026-12-11）采用 TLS + SPKI 公钥固定 + 一次性配对码换 token，见 §5.7。
4. ~~如何跟进上游 neko-master~~：以 `NOTICE` 记录的 `foru17/neko-master@a45e01de4f78` 为基准，人工比对并择需移植、保留来源并运行行为测试；不自动同步上游。
5. ~~项目名称与 Docker 镜像名称~~：已决定（2026-12-13）项目名为 `ohmynet`，镜像为 `ghcr.io/derrors/ohmynet`，部署方式见 §8。
6. 设备在外网时如何拉取订阅：需要独立的监听、限流与访问控制设计，不能直接通过 Exposure 暴露管理监听。
7. 外部通知渠道扩展：当前 `internal/core/notify` 已通过 `AuditLogNotifier` 记录日志与不可变审计，后续可按需在 `Notifier` 接口上实现 Webhook / IM 等外部推送适配器。
