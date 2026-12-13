# ohmynet

面向「运营商光猫 + 家用路由器 + NAS」家庭网络的统一控制面。

> **当前状态（v1.0）**：已完成全部功能里程碑（M0–M8）与架构治理优化（M9），涵盖核心安全框架、网络环境与多链路诊断（`netdiag`）、DDNS、ACME 证书、内嵌 frpc 隧道与 VPS Agent 联动、统一入口反代（`ingress`）、五种策略服务暴露编排（`exposure`，含 UPnP `port_forward`）、代理订阅/规则与 mihomo 托管发布、出站与入站流量分析、设备清单与逻辑拓扑、只读 MCP Server（`ohmynet mcp`），以及原生 systemd / Docker 打包部署与 Ed25519 签名自更新。

## 核心定位

- **可达性**：DDNS、ACME 证书、frp 穿透、IPv6 直连、UPnP 端口映射与统一入口的联动编排。
- **代理**：订阅管理、节点处理、策略组与规则编排、mihomo 配置托管发布、实时控制台与按设备订阅。
- **观测**：家庭网络诊断、多链路探测定位、出站/入站流量分析、设备发现与逻辑拓扑，以及只读 MCP 集成。

## 文档索引

| 文档 | 内容说明 |
|---|---|
| [docs/design.md](docs/design.md) | 系统架构、领域模型、模块设计、部署规范与 M0–M9 里程碑 |
| [docs/deploy.md](docs/deploy.md) | 原生 `install.sh`（systemd）与 Docker Compose 部署、签名自更新、回滚与卸载 |
| [docs/development.md](docs/development.md) | 本地开发、Makefile 目标、密钥库约定、AST 静态守卫与签名发版构建 |
| [docs/exposure.md](docs/exposure.md) | Service / Exposure 策略选型（含 `port_forward`）、端口规划与 podux 迁移 |
| [docs/agent.md](docs/agent.md) | VPS 端 `ohmynet-agent`（内嵌 `frps`）加固容器/systemd 部署与签名发布物 |
| [docs/traffic-api.md](docs/traffic-api.md) | 出站/入站流量查询 API、WebSocket 实时协议与上游 `neko-master` 差异参考 |
| [docs/mcp.md](docs/mcp.md) | 只读 MCP Server、`ohmynet mcp` stdio 薄桥与 Claude Desktop / Claude Code 接入 |
| [docs/evaluations/m6d-traffic-collection.md](docs/evaluations/m6d-traffic-collection.md) | 流量采集方案与入站维度技术评估报告 |

## 安装与部署

完整安装、托管 mihomo 权限配置、首次初始化令牌读取、签名自更新、回滚与卸载说明请见 **[docs/deploy.md](docs/deploy.md)**。

### 方式一：原生二进制 + systemd（推荐用于常规 Linux / NAS）

```bash
# 从 GitHub Release 下载带签名信任根的独立 install.sh（不要直接运行仓库根目录占位脚本）
curl -fsSLO https://github.com/Derrors/ohmynet/releases/latest/download/install.sh
sudo sh install.sh

# 首次启动后读取一次性初始化令牌（绝不打印到日志）
sudo cat /var/lib/ohmynet/setup.token
```

### 方式二：Docker Compose（`network_mode: host`）

使用仓库提供的加固模板 [deploy/docker-compose.yml](deploy/docker-compose.yml)（非 root `1000:1000`、只读根文件系统、`cap_drop: [ALL]`、`cap_add: [NET_BIND_SERVICE]`）：

```bash
mkdir -p data && sudo chown 1000:1000 data
docker compose -f deploy/docker-compose.yml up -d
cat ./data/setup.token
```

### 从源码本地构建运行

本地开发与调试请参见 [docs/development.md](docs/development.md)：

```bash
# 构建前后端单二进制并启动（默认监听 127.0.0.1:8787）
make build
./bin/ohmynet serve --dir ./data
cat ./data/setup.token
```

> 首次启动时仅在 `<dir>/setup.token`（权限 `0600`）生成一次性初始化令牌，**不会打印到日志中**；所有请求（含回环地址）在创建首个管理员时均须提供该令牌。使用容器桥接网络 `-p` 映射端口时请显式传入 `serve --http 0.0.0.0:8787 --dir /app/data`。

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
- 前端设计变量、基础 UI 组件、布局结构与流量分析实现移植自 [neko-master](https://github.com/foru17/neko-master)（MIT 许可证，基准 commit `a45e01de4f78`）。
- 代理订阅解析、节点去重流程与编译测试用例参考自 [neko-cube](https://github.com/serenader2014/neko-cube)（MIT 许可证，基准 commit `1f1b2ba73446`）。
- 其他第三方组件与数据声明（`world-atlas` / Natural Earth、`dlclark/regexp2`、`uqr`、`modelcontextprotocol/go-sdk` 等）详见 [NOTICE](NOTICE)。
