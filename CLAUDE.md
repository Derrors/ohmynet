# ohmynet

面向「光猫 + 家用路由器 + NAS」家庭网络的统一控制面。完整设计见 [docs/design.md](docs/design.md)，任何实现都以它为准；需要偏离设计时先提出，不要擅自修改。

@.local/WORKFLOW.md
> 注：`.local/WORKFLOW.md` 为维护者本地可选协作资料，不随公开仓库分发；外部贡献者请参照 [CONTRIBUTING.md](CONTRIBUTING.md)。

## 技术栈

- 后端：Go 1.27，PocketBase 0.43.x（模块路径 `ganigeorgiev.com/pocketbase/*`，不要使用已归档的 `github.com/pocketbase/*`），`CGO_ENABLED=0`。
- 前端：`web/` 下的 Vite + React 19 + TypeScript + Tailwind 4 + shadcn/ui（Radix），TanStack Query，React Router 7，i18next；pnpm 10。
- 版本以 `go.mod` 和 `web/package.json` 为准。
- Go 模块路径：`github.com/Derrors/ohmynet`。

## 工程约定

- `migrations/` 是 PocketBase 集合结构的唯一来源；不要在管理后台手动改表结构。
- 模块边界见设计文档 §9；模块之间通过接口依赖，不直接读写其他模块的表。
- 所有写外部系统的操作（DNS、mihomo、frp、路由器）都走 Reconciler：先生成 Plan、可预览，再 Apply，并写入审计与快照。
- 凭据只存在于密钥库，API 响应、日志、错误信息中都不得出现明文。
- 网络探测（公网 IP 回显、SSDP、mDNS 等）必须显式绑定物理网卡或源地址：宿主机上的 mihomo TUN 会劫持未绑定的流量。
- 测试：Go 用 `go test ./...`；前端用 `vitest` 加类型检查和 lint。新功能必须带测试；与外部系统交互的代码用接口隔离，测试中替换为假实现。
- 提交：Conventional Commits（`feat:` `fix:` `refactor:` `test:` `docs:` `chore:`），英文；小步提交，每个提交都能通过编译和测试。
- 文档和代码注释使用中文；标识符使用英文。

## 隐私（本仓库将公开）

- 不得提交任何真实环境信息：内网与公网 IP、域名、主机名、MAC、token、订阅链接。
- 示例和测试数据只用保留地址：`192.0.2.0/24`、`198.51.100.0/24`、`203.0.113.0/24`、`2001:db8::/32`、`example.com`；内网示例用 `192.168.1.0/24`。
- 例外：仅在测试公网 IP 分类时，可使用知名公共 DNS 地址 `8.8.8.8`、`8.8.4.4`、`1.1.1.1`、`9.9.9.9`、`223.5.5.5`、`119.29.29.29`。
- 提交前检查 `git diff --cached`，确认没有上述内容。

## 第三方代码

- 移植自 neko-master（MIT）的代码，基准提交为 `foru17/neko-master@a45e01de4f78`。在文件头注明来源，并在 `NOTICE` 中保留其版权声明。
- 参考 neko-cube（MIT）时同样处理。NetFluss（GPL-3.0）和 bowel（未声明许可证）只能借鉴思路，不得复制代码。
