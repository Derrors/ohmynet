# 更新日志

[English](CHANGELOG.md) | **简体中文**

本文件记录 `ohmynet` 的主要变更，版本号遵循[语义化版本（SemVer）](https://semver.org/lang/zh-CN/)。

## [Unreleased]

## [0.1.10] - 2026-12-23

恢复总览工作台完整信息密度，同时保留移除全局顶栏常驻版本号胶囊的精简调整。

### 界面与交互
- **恢复总览与子页面原版布局：** 回滚 PR #55 对总览页、各业务子页及文案的改动，恢复「可达性」「局域网设备」「流量与代理」「系统健康与版本」运营状态面板与顶部 5 格 `MetricStrip`、网络环境画像的完整布局。
- **保持顶栏精简：** 保留移除全局顶栏右上角常驻版本号胶囊（`Header` / `AppShell`），避免在每个页面顶部重复展示版本号。

## [0.1.9] - 2026-12-23

线上运行时安全加固、SQLite 写放大优化、内置容器健康检查、概览与业务页面 UI 去重，以及核心依赖升级（PocketBase 0.43.3 与 Vite 8.4.4）。

### 运行时加固与运维
- **默认关闭 PocketBase `/_/` 管理后台：** 默认禁用 PocketBase 内置 `/_/` 管理界面与首次超管安装链接（`/_/#/pbinstall/...`），对 `/_` 与 `/_/*` 统一返回 `404`；仅在显式配置 `--enable-pb-admin` 或 `OHMYNET_ENABLE_PB_ADMIN=1` 时放行。
- **内置 `healthcheck` 子命令与容器 `HEALTHCHECK`：** 新增跳过 PocketBase bootstrap 的轻量 `ohmynet healthcheck` 子命令（经 `netx` 探测 `/api/health`、禁止重定向、支持 `--url` 与 `OHMYNET_HEALTHCHECK_URL`），并在 `Dockerfile` 与 `deploy/docker-compose.yml` 中启用 Docker `HEALTHCHECK`。
- **审计去噪与 90 天留存清理：** 定时 `netdiag.run` 仅在首次巡检、报错或关键网络画像发生状态变更时写入审计（手动触发仍每次必记）；新增每日 90 天过期审计日志自动清理（HTTP API 仍严格禁止修改与删除）。
- **GeoIP 超时与失败可观测性：** 将流量采集器 `defaultGeoTimeout` 从 `5s` 提升至 `15s`（高于 `8s` 在线查询 HTTP 超时），新增 `online_lookup_failures` / 采集器 `geo_failed` 计数与 5 分钟限频脱敏告警（不记录原始 IP）。
- **Agent 客户端空响应校验：** `Client.doJSON` 在传入非空 `respDst` 时拒绝空/纯空白的 HTTP `200` 响应体并禁止复用异常连接，避免静默返回零值结构体。

### 存储与性能
- **`traffic.db` schema v4 索引瘦身：** 移除 `minute_dim_stats` 与 `hourly_dim_stats` 上 8 个被联合主键 `(instance_id, minute/hour, ...)` 前缀覆盖的冗余二级索引，旧库迁移完成后自动执行 `PRAGMA incremental_vacuum` 回收空页（实测缩减约 45% 体积并显著降低写放大）。
- **设备发现 `last_seen` 落盘节流：** 仅 `last_seen` 推进且无实质属性或 IP 变更时，将 `devices` 与 `device_observations` 的落盘节流至最多每 5 分钟一次（自动受最短 IPv4/IPv6 TTL 的 1/4 约束），降低每分钟轮询的 SQLite WAL 写入量。

### 界面与交互
- **总览与各页面 UI 去重精简：** 移除全局顶栏常驻版本胶囊；将总览页精简为顶部 5 格 `MetricStrip` 加 2:1「网络环境画像 + 待处理事项」布局；统一清理流量、可达性、代理、设备、诊断与设置页中的重复图表、标题、徽章与空态按钮，并移除 18 个冗余 i18n 键。

### 依赖与工程
- 升级 Go 依赖：`ganigeorgiev.com/pocketbase/pocketbase` `0.43.1 → 0.43.3`（含 v0.43.2 文件处理安全修复）、`github.com/coder/websocket` `1.8.16 → 1.8.17`、`golang.org/x/crypto` `0.61.0 → 0.62.0`。
- 升级前端工具链与依赖：`vite` `7.3.8 → 8.4.4`（Rolldown，同步将 `web/vite.config.ts` 中的 `__dirname` 迁移至 `import.meta.dirname` 消除原生配置加载告警）、`react-i18next` `18.0.4`、`@types/node` `26.6.12`、`globals` `17.15.0`、前端小版本依赖及 GitHub Actions 工作流。
- 加固 `TestAgentTransportPoolPreservesPerOperationDeadlines`：请求取消时使用 `http.ErrAbortHandler` 中止响应，消除 `-race` 下的偶发竞态。

## [0.1.8] - 2026-12-20

全新「精密仪器 / NOC」视觉体系与总览工作台（M-UI 系列改版），系统性去除模板化 AI 后台观感。

### 界面与交互
- **设计体系重建：** 确立 ohmynet 自有视觉语言——信鸽橙主色（浅色 `#D93A12`/深色 `#FF5A33`）+ 冷灰中性色 + 语义状态色，8px 圆角阶梯、统一字阶与密度；移除蓝紫辉光背景、玻璃拟态、彩色图标底块 KPI、中文大写加宽微标签与不可点卡片上浮。
- **基础组件：** Button/Card/Badge/Input 统一 token 与 34px 控件高度；新增 `PageHeader`（每页唯一 H1）、`MetricStrip`、`EmptyState`；Badge 新增 success/warning/info 软底变体；destructive 按钮深色前景对齐语义 token。
- **导航与信息架构：** 侧栏选中改为软橙底 + 左侧指示条；顶栏改为面包屑；13 个页面统一 PageHeader；桌面端移除与侧栏重复的模块 pill 导航（移动端保留）；Settings 重构为四组分组导航，≥1280px 左侧纵栏、窄屏横滑，修复 1024px 双左栏拥挤与末项裁切。
- **总览工作台：** 顶部 5 格 MetricStrip 头条指标（控制面/设备/可达性/24h 流量/连接数），原 4 张高卡明细迁入紧凑状态面板；网络画像去卡中卡改扁平定义列表；删除与侧栏重复的「核心功能入口」瓷砖；空态统一为紧凑 EmptyState。
- **设备页：** 新增在线状态列（状态点 + 最近活动）；行操作收敛为「详情 + `⋯` 菜单」（查看流量/编辑/删除仍走原确认流），待确认队列的确认/合并/忽略保持显式；随机 MAC 改为中性标记（不再误报警告）；备注列全空自动隐藏；<1024px 改为设备卡片列表。
- **数据可视化：** 新增与 CSS token 同源、主题感知的 `chart-palette`（契约测试锁死一致性），全应用统一「下载/入=橙、上传/出=青」，流量 KPI 去彩虹图标，暗色图表实时跟随主题；地图热力色阶与拓扑状态色作为数据/语义色保留。
- **品牌与移动端：** 登录页品牌化（信鸽标 + ohmynet 字标、极克制品牌光晕、移除冗余锁图标）；移动底栏适配 `env(safe-area-inset-bottom)`、激活项自动居中并尊重 `prefers-reduced-motion`；`theme-color` 对齐新底色。

### 工程与文档
- 前端测试由 284 增至 327，新增 token/调色板同源契约、组件与交互回归；每个阶段独立门禁与亮/暗/移动视觉验收。
- `docs/design.md` §6 重写为权威前端设计规范（令牌/组件/图表/IA/品牌/响应式/a11y）。

## [0.1.7] - 2026-12-20

精简逻辑拓扑页设备卡片为「设备名称 + IP」展示，并新增纯 SVG + CSS 动效与链路高亮交互。

### 界面与交互
- **逻辑拓扑设备卡片精简：** `/devices/topology` 中所有设备节点（`ont` / `router` / `nas` / `device`）仅展示状态圆点、设备名称与等宽主 IP（优先 IPv4，其次非链路本地 IPv6，再回退 `meta` 字段），不再在卡片上堆叠厂商、型号、接口前缀或角标文字；点击节点后底部详情卡片仍完整保留双栈 IP、MAC、副标题及元数据。
- **总线布线与轻量 SVG 动效：** 单网段视图采用沿中线通道下行的圆角总线路由，避免连线与脉冲穿过中间行卡片；新增活跃链路流动光束与 `<animateMotion>` 数据脉冲点、在线状态同心波纹、按层级错峰入场、悬停/选中上下游全链路溯源高亮，以及默认遵循系统 `prefers-reduced-motion: reduce` 的「动效已开 / 动效已关」切换开关。

## [0.1.6] - 2026-12-20

新增外部 HTTPS 反向代理实时流显式信任支持、补全设备编辑字段并引入可选的低频主动局域网子网发现。

### 实时流与反向代理
- **显式受信任反代白名单（`--trusted-proxies` / `OHMYNET_TRUSTED_PROXIES`）：** 默认不信任任何外部代理；配置精确 IP/CIDR（拒绝 `0.0.0.0/0` 与 `::/0`）后，仅对命中白名单的直连反代采信 `X-Forwarded-Proto` 用于流量 WebSocket、控制台实时日志 WebSocket、隧道日志 SSE 同源校验与前端 CSP，**不影响 `/sub/{token}` 的局域网直连边界**。
- **WebSocket 同源与排障体验：** 在 `streamguard.VerifySameOrigin` 通过后跳过 `coder/websocket` 的二次字符串比对（消除默认端口 `:80`/`:443` 误拒），补充脱敏服务端拒绝告警日志，并在控制台实时日志面板增加 HTTPS 反代排障提示。

### 设备清单与自动发现
- **主机名手动维护与 SSDP 修正：** 支持手动编辑/清空主机名（`hostname_source = "manual"` 阻止发现、PTR 与合并覆写）及按历史观测 `mDNS → SSDP → PTR` 恢复自动识别（`reset_hostname_auto`）；修正 SSDP 在 `<friendlyName>` 缺失或泛化时不再把硬件型号回填到 `hostname`；设备完整编辑弹窗、行内快速编辑与详情弹窗补全 `hostname`、`alias_macs`、`discovered_ips` 一键固定及来源徽章/恢复自动操作。
- **受控低频主动子网发现（默认关闭）：** 新增 `subnet_scan_enabled` 与 `subnet_scan_interval_sec`（≥ 600 秒，手动触发冷却 5 分钟），绑定物理出口 IPv4 以非特权 UDP/9 分批限速探测当前私网 IPv4 在链网段（上限 `/24`、最多 254 主机）触发内核 ARP 解析，补全静默局域网设备与网管交换机。
- **本机网卡自发现与光猫/交换机引导：** 自动采集本机物理网卡观测（识别为 `host`），新增高置信网管交换机类型推断（排除 Nintendo Switch），并在设备清单页提供跨网段光猫/非网管交换机说明与双重 NAT 自动预填 IP 的「快速添加光猫」入口。

## [0.1.5] - 2026-12-20

修复超长弹窗不可达并更新品牌形象的补丁版本。

### 界面与交互
- **超长弹窗可完整访问：** 共享 `DialogContent` 与 `AlertDialogContent` 统一限制为 `90vh` 并内部滚动，高表单不再在矮屏/手机上裁掉顶部或底部字段与操作按钮；修复 mihomo 实例编辑弹窗，并覆盖此前缺少高度保护的其它弹窗。
- **mihomo 实例弹窗重构：** 高度限制为 `100dvh-2rem`，标题固定、正文独立滚动、底部「取消/保存」常驻；加宽并按 连接 / 配置文件 / 托管写入 / 运行与采集 分组，宽屏双列、手机单列。
- **新品牌形象：** Web 界面、登录页与侧栏启用全新双鸽 `ohmynet` 标识与 favicon。

### 文档
- 新增中英双语新粗野主义产品介绍页（`site/`），经 GitHub Pages 自动发布于 `https://derrors.github.io/ohmynet/`。

### CI / 打包
- CI 任务并行化，优化 Dockerfile 分层缓存与 BuildKit 缓存挂载。

## [0.1.4] - 2026-12-20

修复 `ohmynet-agent` Docker 镜像构建遗漏，使多架构容器镜像与签名二进制发布完全一致：

### 打包与 CI
- **VPS Agent 容器镜像（`Dockerfile.agent`）**：补充 `internal/agentd` 所依赖的 `COPY internal/netx/ipclass ./internal/netx/ipclass` 构建步骤，修复 `ghcr.io/derrors/ohmynet-agent`（`linux/amd64`、`linux/arm64`）多架构镜像构建。
- **离线 Dockerfile 构建上下文守卫（`internal/testutil`）**：新增离线 Go AST 守卫测试，校验 `Dockerfile` 与 `Dockerfile.agent` 完整拷贝 `go.mod`、`go.sum` 以及 `./cmd/ohmynet` 与 `./cmd/ohmynet-agent` 的全部传递内部依赖包，且未被 `.dockerignore` 误排除。

## [0.1.3] - 2026-12-20

控制面安全与可靠性加固、模块边界治理、流量与前端性能优化、依赖升级及全套文档对齐：

### 安全、权限与可靠性
- **设备发现与光猫适配加固**：为反向 DNS（PTR）反查新增默认关闭的独立开关（`ptr_enabled`）与排除规则，修正设备类型推断并收紧 SSDP `serviceType` 校验；加固光猫会话失效确认、限频暂停与配置/轮询并发串行化。
- **实时流鉴权与脱敏加固**：流量与控制台日志 WebSocket 严格仅接受 `Sec-WebSocket-Protocol: ohmynet-ticket.<ticket>`（禁用的 URL `?ticket=` / `?token=` 会先从请求 URI 擦除防落日志并拒绝，且因跨源或 URL 传票拒绝时均不消费票据），隧道日志 SSE 继续保留先行擦除的一次性票据；加固日志与审计脱敏对异常 Unicode 控制字符与自定义序列化器的处理。
- **ACME、局域网直连、`frp` 与自更新加固**：完善 ACME 文件导出的符号链接唯一性复核与中断残留恢复；收紧 `/sub` 与 ingress `lan_only` 局域网直连判定（拦截容器回退上联口默认网关并展示状态提示）；加固 `frpc` 故障转移与 systemd 自更新回滚及信号处理。

### 可达性、代理与模块边界
- **手动 `frp` 声明式发布**：将手动维护的 `frp` 服务器、代理与访问者纳入声明式 `Reconciler` 流程（支持预览确认、放弃草稿、应用与加密快照回滚），与 Exposure 受管代理及 VPS Agent 同步路径隔离，并保护已发布配置引用的密钥。
- **托管 `mihomo` 与边界守卫**：强化配置重载错误隔离、无变更应用磁盘复核，以及集合归属、`_params` 访问与出网隔离的 Go AST 静态守卫测试。

### 存储、流量与性能
- **流量保留清理与采集精度**：为流量累计统计表增加可配置保留期清理，并为磁盘 `geoip_cache` 增加内置时长与容量上限（30 天 / 10 万条）；完善活动连接表驱逐与超限降级口径，并统一 `Start` 时间戳解析。
- **Favicon 缓存与入口限流**：按服务商边界隔离服务端与浏览器 Favicon 缓存并支持 `409` 失配重校验；优化 `ingress` 连接限流器的普通释放与单驱逐等待者唤醒路径，直接 O(1) 按 FIFO 唤醒，避免每次连接关闭都遍历等待队列。

### 前端界面与工程质量
- **流量单连接 WS 与缓存一致性**：统一流量工作区共享 WebSocket 推送，结合服务端回显的订阅归属元数据、匹配新 WS 推送优先于在途旧 HTTP 响应的缓存守卫与按标识保留占位数据，消除切换实例、时间窗或筛选条件时的旧数据闪回。
- **控制台、弹窗与格式化体验**：同实例切换代理控制台标签时保留筛选/分页/刷新选项与暂停前日志快照，后台刷新时保留弹窗草稿与设备合并目标，恢复亚 KB 速率小数精度，统一登录/初始化与隧道错误映射，并修复 UTC 时区偏移边界问题。
- **模块化与质量守卫**：拆分大型前端 API 客户端与业务页面，将共享 D3 工具与 Recharts 解耦并加入静态依赖图守卫，清理死代码与孤立语言键，新增离线 TypeScript 可达性守卫。

### 依赖更新
- **Go 依赖升级**：升级 `github.com/fatedier/frp`（`0.72.0 → 0.72.1`，完成内嵌 `frps` 指标与代理钩子契约复核）、`golang.org/x/crypto`（`0.60.0 → 0.61.0`）、`golang.org/x/mod`（`0.43.0 → 0.44.0`），以及关联传递依赖（`go-jose/v4` `4.1.6 → 4.1.9`、`go-oidc/v3` `3.21.0 → 3.22.0`、`yamux` `0.3.0 → 0.3.1`、`golang.org/x/net` `0.63.0 → 0.65.0`）。

### 工程工具与文档
- **离线测试与检查工具**：从主干退役一次性评估工具（保留只读历史复现入口），加固 Linux 网络命名空间离线测试运行器（`tools/ns-run.sh`），为 `tools/check-fixtures` 加入有界流式扫描与上限护栏，并将 Go 静态检查工具隔离至 `tools/lint/go.mod`。
- **文档与第三方署名对齐**：对齐系统设计、部署、VPS Agent、服务暴露、API、开发指南、中英文 README、安全政策及 `NOTICE` 许可署名，并引入离线文档一致性测试守卫。

## [0.1.2] - 2026-12-13

局域网设备名称与型号识别增强，以及设备清单点击快速编辑体验优化：

### 设备识别与自动发现
- **待确认设备智能命名与类型推断（`internal/device`）**：收到 mDNS / SSDP / PTR 主机名或型号时，自动将待确认设备的 `Device-XXXXXX` 占位名升级为可读名称（已有待确认设备也会在下一轮发现自动修正）；结合默认网关 IP、SSDP `InternetGatewayDevice`/`WANDevice` 自动推断 `router`，结合 NAS/服务器主机名关键词或 `_smb._tcp` 等服务（排除 MacBook / iPhone / iPad 等个人终端）自动推断 `host`。严格遵守 D1 约束，已确认、手动维护或用户修改过的名称、类型、厂商与型号绝不被发现流程覆盖。
- **设备型号与厂商提取（`internal/device/discovery`）**：新增 `_device-info._tcp.local.` 与 `_apple-mobdev2._tcp.local.` 查询并按严格白名单解析 mDNS TXT 键（`model` / `rpmd` / `am` / `md` / `fn` / `ty` / `product` / `manufacturer` / `mfg`），解析期即丢弃一切非白名单键与凭据字段；内置常见 Apple 硬件型号映射并可在跳过 OUI 的随机 MAC 上补充 `Apple` 厂商。SSDP 补充解析 `<modelNumber>`，自动过滤 `UPNP IGD` 等通用占位名并回退为具体设备型号。
- **本地网关反向 DNS（PTR）反查（`internal/device/discovery/ptr.go`）**：通过 `netx.Resolver.QueryUDPOnly` 仅向物理出口默认网关 `:53` 反查尚无主机名的私网 LAN IP（单轮上限 64 IP、并发 4、单次 400 ms、总预算 2 s，共享每分钟 1 次主动查询限频），主机名优先级为 `mDNS > SSDP > PTR`。
- **数据迁移与型号接口（`migrations/1700000017`、`internal/device`）**：新增 `devices.model` / `model_source` 字段与 `device_observations.source=ptr` 枚举，REST API 与只读 MCP 设备视图同步返回型号信息，并支持 `reset_model_auto` 恢复自动识别。

### 前端界面与交互
- **点击快速编辑名称与型号（`web/src/pages/devices`）**：管理员在「已确认」与「待确认」列表直接点击设备名称，即可在内联弹层中快速修改设备名称和设备型号（回车保存、Esc 取消，仅提交变更字段以免误锁自动识别型号，并支持一键跳转完整编辑）。
- **设备副标题与详情优化**：副标题自动去重展示 `厂商 · 型号 · 主机名`；搜索、新建/编辑弹窗与详情弹窗全面支持设备型号（手动型号支持「恢复自动识别型号」）；待确认列表新增编辑按钮并保留一键确认体验。

## [0.1.1] - 2026-12-13

依赖安全修复、兼容性适配与 CI 维护版本：

### 安全与依赖升级
- **Go 依赖升级**：升级 `github.com/go-jose/go-jose/v4`（`4.1.4 → 4.1.6`，修复 3 项安全漏洞）、`pocketbase`（`0.41.1 → 0.43.1`）、`dbx`（`1.13.0 → 1.14.0`）、`frp`（`0.71.1 → 0.72.0`，完成 `aggregate.EnableMem` 与 `proxy.RegisterProxyFactory` 契约复核）、`go-toml/v2`（`2.2.0 → 2.4.3`）、`golang.org/x/{crypto,mod,sys,text}` 与 `modernc.org/sqlite`（`1.60.1 → 1.64.0`）。
- **前端依赖升级**：升级 `vitest`（`3.2.7 → 4.1.12`，修复 `tinypool` / `vitest` / `@vitest/mocker` 共 6 项安全漏洞）、`i18next`（`25.10.10 → 27.2.12`，修复 2 项安全漏洞）、`react-i18next`（`15.7.4 → 17.1.13`）、`lucide-react`（`0.562.0 → 1.91.0`）、`jsdom`（`27.4.0 → 31.3.0`）、`@testing-library/user-event`（`14.6.14 → 14.6.15`）与 `eslint-plugin-react-refresh`（`0.4.26 → 0.5.8`）。

### 修复与兼容适配
- **PocketBase v0.43+ MCP 鉴权兼容（`internal/mcp`）**：在 `/api/mcp/v1/*` 路由显式解绑 PocketBase 新增的全局 `pbRejectUnknownToken` 中间件，确保自定义 `omn_mcp_*` Bearer Token 继续由 `requireMCPToken` 独立校验且不混用会话态。
- **前端 `i18next v27` 类型适配（`web/src`）**：将共享翻译辅助函数的签名统一对齐 `i18next` 的 `TFunction`。
- **测试确定性加固（`internal/device`、`internal/core/server`）**：为设备发现合并测试注入可控测试时钟以消除 24 小时 TTL 墙钟漂移，并在 MCP SDK 端到端测试中确保 `stdio.Bridge.Run` 退出时及时关闭管道。

### CI 与仓库工程
- 将 `ci.yml` 与 `release.yml` 的全部 GitHub Actions 升级至最新主版本（消除 Node.js 20 弃用警告），并将 `actions/setup-go` 切换为 `go-version-file: go.mod`。
- 新增 `.github/PULL_REQUEST_TEMPLATE.md`、按生态分组的 `.github/dependabot.yml`，并在 `.github/ISSUE_TEMPLATE/config.yml` 中补充 Discussions 提问入口。

## [0.1.0] - 2026-12-13

`ohmynet`（控制面）与 `ohmynet-agent`（可选 VPS 伴生节点）首个公开发布版本：

### 可达性编排
- **统一 Exposure 编排（`internal/exposure`）**：支持 `frp`、`ipv6`、`hybrid`、UPnP `port_forward` 与 `auto` 五种策略，一键联动 DDNS、ACME 证书、内嵌 `frpc`、`ingress` 反代与 `mihomo` 直连旁路规则。
- **DDNS（`internal/ddns`）**：支持 Cloudflare 与阿里云 DNS，覆盖 IPv4/IPv6 记录与多种 IP 来源（`interface`、`upnp_wan`、`http_echo`、`neighbor`、`static`）。
- **ACME 证书（`internal/acme`）**：基于 `lego` 经由 `netx` 物理直连完成 DNS-01 签发、自动续签与残留 TXT 清理。
- **统一入口反代（`internal/ingress`）**：严格 SNI 匹配的 HTTPS 反向代理，支持精确与通配符域名、`public` / `lan_only` / `basic_auth` 访问控制、有界限流、管理面拨号防误暴露及证书热重载。
- **内嵌 `frp` 与 VPS 伴生节点（`internal/tunnel`、`internal/agent`、`cmd/ohmynet-agent`）**：内嵌 `frpc` 引擎、支持 `podux` 导入；可选 VPS 端 `ohmynet-agent` 内嵌 `frps`，提供 TLS 1.3 + SPKI 指纹固定、一次性配对、远程下发 `frps` 配置与公网入站探测。

### 代理托管与 mihomo
- **完整 `mihomo` 配置接管（`internal/proxy`、`internal/mihomo/managed`）**：支持订阅管理、节点去重、策略组与规则编译、O(N log N) YAML AST 编辑、线性空间 Myers 差异预览、原子写入重载与加密快照回滚。
- **实时控制台与按设备订阅**：支持节点切换、测速、Provider 刷新、活跃连接管理与实时日志流，以及带可轮换 Token、有界 LRU 缓存与日志脱敏的 `/sub/{token}` 按设备订阅。

### 网络观测与 AI 集成
- **网络环境与多链路诊断（`internal/netdiag`）**：物理网卡出口画像（NAT 类型、IPv6、路由器/IGD 发现、入站端口探测）、直连与代理周期对比探测、规则化故障定位与小时级聚合。
- **出站与入站流量分析（`internal/traffic`、`internal/geoip`）**：独立 `traffic.db`（开启 `PRAGMA auto_vacuum = INCREMENTAL`）、支持 500 ms / 1 s 采样间隔、三模式隐私优先 GeoIP（`local_first` / `online` / `local`）、入站路由/暴露/隧道聚合统计（绝不持久化访客 IP）、`neko-master` 历史导入与去重 WebSocket 推送。
- **局域网设备与逻辑拓扑（`internal/device`）**：融合邻居表（ARP/NDP）、mDNS、SSDP 与流量发现，按 MAC 归并设备，提供只读光猫状态适配与交互式逻辑拓扑图。
- **只读 MCP Server（`internal/mcp`、`ohmynet mcp`）**：无状态 stdio 薄桥，提供 6 大授权类别共 15 个严格只读工具（`diagnostics`、`link`、`traffic`、`devices`、`exposure`、`audit`），开箱接入 Claude Code 与 Claude Desktop。

### 安全、打包与交付
- **核心安全地基**：AES-256-GCM 加密密钥库（含主密钥指纹保护与跨模块删除引用检查）、声明式 `Reconciler`（预览 → 应用 → 逆序回滚）、不可变审计日志、默认仅回环监听、`setup.token` 首次初始化保护及由 `go test` / CI 执行的 Go AST 静态架构边界守卫测试（普通 `go build` 不运行测试守卫）。
- **加固打包与签名自更新（`internal/core/update`、`tools/release`）**：内嵌 React 19 前端（首屏 Entry 仅 149.5 KB gzip）的单静态 `CGO_ENABLED=0` 二进制；可复现双架构（`linux_amd64`、`linux_arm64`）Ed25519 签名发布物（`ohmynet` + `ohmynet-agent` + 独立 `install.sh`）；非 root systemd 单元与 Alpine 3.24 加固镜像（仅保留 `CAP_NET_BIND_SERVICE`、零 setuid/setgid）；失败自动执行二进制与 WAL 数据快照两阶段原子回滚。
