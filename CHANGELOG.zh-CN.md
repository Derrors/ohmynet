# 更新日志

[English](CHANGELOG.md) | **简体中文**

本文件记录 `ohmynet` 的主要变更，版本号遵循[语义化版本（SemVer）](https://semver.org/lang/zh-CN/)。

## [Unreleased]

## [0.1.0] - 2026-12-13

`ohmynet`（控制面）与 `ohmynet-agent`（可选 VPS 伴生节点）首个公开发布版本：

### 可达性编排
- **统一 Exposure 编排（`internal/exposure`）**：支持 `frp`、`ipv6`、`hybrid`、UPnP `port_forward` 与 `auto` 五种策略，一键联动 DDNS、ACME 证书、内嵌 `frpc`、`ingress` 反代与 `mihomo` 直连旁路规则。
- **DDNS（`internal/ddns`）**：支持 Cloudflare 与阿里云 DNS，覆盖 IPv4/IPv6 记录与多种 IP 来源（`netif`、`http_echo`、`upnp_wan`、`manual`）。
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
- **核心安全地基**：AES-256-GCM 加密密钥库（含主密钥指纹保护与跨模块删除引用检查）、声明式 `Reconciler`（预览 → 应用 → 逆序回滚）、不可变审计日志、默认仅回环监听、`setup.token` 首次初始化保护及编译期 Go AST 架构边界守卫。
- **加固打包与签名自更新（`internal/core/update`、`tools/release`）**：内嵌 React 19 前端（首屏 Entry 仅 149.5 KB gzip）的单静态 `CGO_ENABLED=0` 二进制；可复现双架构（`linux_amd64`、`linux_arm64`）Ed25519 签名发布物（`ohmynet` + `ohmynet-agent` + 独立 `install.sh`）；非 root systemd 单元与 Alpine 3.24 加固镜像（仅保留 `CAP_NET_BIND_SERVICE`、零 setuid/setgid）；失败自动执行二进制与 WAL 数据快照两阶段原子回滚。
