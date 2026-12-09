# ohmynet

面向「运营商光猫 + 家用路由器 + NAS」家庭网络的统一控制面。

> **当前状态：开发中（M0 骨架阶段）**。目前仅包含基础框架（PocketBase 后端、鉴权、密钥库、审计、快照、Reconciler 框架与前端外壳），各业务模块（网络诊断、DDNS、流量分析、服务暴露、代理配置、设备发现）将按路线图逐步实现。完整架构与路线图见 [docs/design.md](docs/design.md)。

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

## 免责声明

- 本项目仅面向家庭自托管网络运维与学习研究。
- **代理模块仅提供配置文件与规则管理能力，不提供、不内置、不推荐任何代理节点、订阅链接或代理服务。**
- 本项目不提供任何光猫或路由器的破解、提权、解锁或绕过限制手段。
- 使用者需自行遵守所在国家与地区的法律法规以及运营商服务协议。

## 开源许可与致谢

- 本项目采用 [Apache-2.0](LICENSE) 许可证开源。
- 前端设计语言、基础 UI 组件与后续流量分析逻辑移植自 [neko-master](https://github.com/foru17/neko-master)（MIT 许可证），详见 [NOTICE](NOTICE)。
