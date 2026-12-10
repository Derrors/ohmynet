# ohmynet

面向「运营商光猫 + 家用路由器 + NAS」家庭网络的统一控制面。

> **当前状态：开发中（M2a 流量分析后端阶段）**。目前已完成核心框架（PocketBase 后端、鉴权、密钥库、审计、快照、Reconciler、前端外壳）、网络环境诊断（`netdiag`）、DDNS（Cloudflare / 阿里云 DNS）以及流量分析后端（mihomo 只读采集、独立 `traffic.db` 聚合存储、三模式 GeoIP、`/api/traffic/*` 与 WebSocket 实时推送、neko-master 历史导入）；流量前端、服务暴露、代理配置与设备发现将按路线图继续实现。完整架构与路线图见 [docs/design.md](docs/design.md)，流量接口契约见 [docs/traffic-api.md](docs/traffic-api.md)。

## 核心定位

- **可达性**：DDNS、ACME 证书、frp 穿透、IPv6 直连与统一入口的联动编排。
- **代理**：订阅管理、规则编排与 mihomo 配置发布。
- **观测**：家庭网络诊断、流量分析、设备清单与拓扑视图。

## 快速开始（占位）

开发与本地运行方式请先参见 [docs/development.md](docs/development.md)。正式发布镜像与一键部署指南将在核心业务模块就绪后补充。

```bash
# 构建前后端单二进制并启动（默认监听 127.0.0.1:8787）
make build
./bin/ohmynet serve --dir ./data
```

> 首次启动时会在日志中打印一次性初始化令牌并写入 `<dir>/setup.token`（权限 `0600`），用于 `/setup` 创建首个管理员。Docker 镜像默认监听 `127.0.0.1:8787`（适用于 `network_mode: host`）；使用桥接网络 `-p` 映射端口时请显式传入 `serve --http 0.0.0.0:8787 --dir /app/data`，详见 [docs/development.md](docs/development.md)。

## 免责声明与隐私说明

- **第三方公网 IP 回显说明**：网络诊断（`netdiag`）与 `http_echo` IP 来源默认使用第三方公网 IP 回显服务，探测期间这些回显服务会看到你的公网 IP。你可以在「诊断 → 网络环境 → 设置」中随时修改回显源列表或替换为自建回显服务。
- **GeoIP 查询隐私说明**：流量分析模块支持三种 GeoIP 查询模式，可在 `/api/traffic/settings` 中随时切换：
  - `local_first`（默认）：优先查本地 MaxMind MMDB，仅当本地库未就绪或未命中时，才会将**公网目标 IP**发往配置的第三方在线 GeoIP API（默认 `https://api.ipinfo.es/ipinfo`）；
  - `online`：仅使用配置的在线 GeoIP API 查询公网目标 IP；
  - `local`：严格仅查本地 MMDB，**未命中时绝不回退到在线服务**（此为与 `neko-master` 唯一有意保持差异的隐私保护设计，详见 [docs/traffic-api.md](docs/traffic-api.md)）。
  - 所有私有地址、回环、链路本地、CGNAT（`100.64.0.0/10`）、fake-ip（`198.18.0.0/15`）、文档保留段（RFC 5737 / RFC 3849）与组播地址均在本地直接归类为 `LOCAL` 或 `RESERVED`，**绝不会发往任何外部在线 GeoIP 服务**；MMDB 自动下载默认关闭（`geoip_auto_download: false`）。
- 本项目仅面向家庭自托管网络运维与学习研究。
- **代理模块仅提供配置文件与规则管理能力，不提供、不内置、不推荐任何代理节点、订阅链接或代理服务。**
- 本项目不提供任何光猫或路由器的破解、提权、解锁或绕过限制手段。
- 使用者需自行遵守所在国家与地区的法律法规以及运营商服务协议。

## 开源许可与致谢

- 本项目采用 [Apache-2.0](LICENSE) 许可证开源。
- 前端设计语言、基础 UI 组件与后续流量分析逻辑移植自 [neko-master](https://github.com/foru17/neko-master)（MIT 许可证），详见 [NOTICE](NOTICE)。
