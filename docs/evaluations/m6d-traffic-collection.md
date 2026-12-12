# M6d 流量采集评估报告

> **阶段**：M6d（评估阶段，不修改生产代码）  
> **日期**：2026-12-13  
> **依据**：`docs/design.md` §5.10（ohmynet 独有的增强）、§10 M6d 行

---

## 0. 背景与评估目标

ohmynet 的出站流量统计（M2a）与 neko-master 相同，通过订阅 mihomo controller 的 `/connections` WebSocket 快照（默认每秒 1 帧）对每条活动连接做差分累加。由于 mihomo 仅在快照中返回**当前仍存活的连接**，在两次采样间隔之间启动并关闭的短连接以及长连接关闭前最后不足一个采样周期的尾段字节无法被捕获。

在 M2a-2 持续运行中的 7 天并行对照里（截至提交时已稳定运行 **44.17 小时**，2,650 个完整分钟，0 次计数器回退），1 秒采样对 mihomo 全局真实增量的整体捕获率为：上行 **99.01%**、下行 **92.11%**、总计 **95.86%**（下行总漏计约 **7.89%**，个别短连接密集的 10 分钟窗口可低至 55–65%）。

本次评估回答两个核心架构问题，并给出「实施 / 不实施 / 推迟」建议：

1. **出站采集精度（E1–E3）**：缩短 `/connections` 采样间隔（E1）、将差额记为「未归属」（E2），或改用 conntrack / eBPF / pcap / 修改 mihomo（E3），是否能以可接受的代价提升精度？
2. **入站维度（E4）**：ohmynet 自有的 `ingress` 反代和内嵌 `frpc`（及 `ohmynet-agent` 内嵌 `frps`）能否在进程内低成本统计入站流量，按 Exposure 与 frp 隧道补齐出站维度无法覆盖的观测能力？

---

## 1. E1：采样间隔实测（1000 / 500 / 250 ms）

### 1.1 方法与前置核验

- **受测 mihomo 版本**：通过只读 `GET /version` 确认为 **`v1.19.34`**（`meta: true`）。核查上游源码 `hub/route/connections.go` 确认该版本原生支持 `/connections?interval=<ms>`（默认 `1000`，无下限拦截，按指定毫秒周期推送快照）。
- **实验工具**：独立只读工具 `tools/collect-bench/`（入库，不打入镜像），不监听端口；通过方法白名单（仅 `GET`）与路径白名单（仅 `/version`、`/connections`、`/traffic`）硬性禁止任何写操作；凭据仅经环境变量 `MIHOMO_SECRET` 传入，不落盘、不写日志。
- **采集口径与匿名化**：直接复用生产 `internal/traffic/collector.Collector` 的增量、启动前旧连接基线、计数器回退和驱逐语义，但在进入 collector 前剥离所有域名、IP、进程名和设备字段，原始数据（仅存 `.local/stages/M6d/data/`，不入库）只记录分钟级数值计数和连接寿命分组。
- **真值与对照归一**：
  - **真值**：`/connections` 快照中的全局 `uploadTotal` / `downloadTotal` 分钟差值，并以 `/traffic` WebSocket 每秒速率积分做交叉核对（三档总差值偏差均 `< 0.01%`）。
  - **对照组**：同时段连续运行的本地 1 秒采样对照实例（`18790`），按完全相同的完整分钟集合计算「本档捕获率 / 同期 1 秒对照捕获率」，消除不同时间段流量结构变化带来的偏差。
- **停止条件与监控**：实验前先采集 10 分钟 mihomo 单核 CPU 基线（只读 `/proc/<pid>/stat`，不执行任何容器命令）。每档连续运行 2 小时；若 mihomo 5 分钟滑动平均 CPU 高于基线 **+20 个百分点**，或 `/connections` 出现连续 3 次错误/断线，立即中止且不再尝试更短间隔。

### 1.2 实测结果

三档实测于 2026-12-12 21:55 至 2026-12-13 04:05（UTC+8）依次连续完成（10 分钟基线 + 3 × 2 小时），**全程未触发任何停止条件、0 次 WS 断线、0 次计数器回退**。每档剔除首尾不完整边界分钟后各保留 **119 个完整稳定分钟**，均与同期 1 秒对照精确匹配 119/119 分钟。

#### 表 1-1：捕获率与同期 1 秒对照归一结果

| 指标 | `1000 ms`（第 1 档） | `500 ms`（第 2 档） | `250 ms`（第 3 档） |
|---|---:|---:|---:|
| 完整稳定分钟数（匹配对照） | 119（119） | 119（119） | 119（119） |
| 窗口真值总量（上行 / 下行） | 99.5 MiB / 1056.6 MiB | 26.2 MiB / 159.3 MiB | 24.3 MiB / 345.3 MiB |
| 本档捕获率：下行 | **97.08%** | **94.52%** | **98.45%** |
| 同期 1s 对照捕获率：下行 | 97.07% | 92.56% | 96.94% |
| **归一比值（下行）** | **1.000×** | **1.021×** | **1.016×** |
| **相对同期 1s 对照下行漏计降幅** | **~0%** | **-26.4%**（7.44%→5.48%） | **-49.3%**（3.06%→1.55%） |
| 本档捕获率：上行 | 93.00% | 99.71% | **100.92%*** |
| 同期 1s 对照捕获率：上行 | 93.82% | 85.62% | 82.95% |
| **归一比值（上行）** | **0.991×** | **1.165×** | **1.217×*** |
| 本档捕获率：总计（归一比值） | 96.73%（0.999×） | 95.26%（1.040×） | 98.61%（1.027×） |
| 每分钟下行捕获率 P10 / P25 / P50 / P95 | 57.6% / 83.4% / 96.9% / 100.9% | 68.2% / 90.1% / 98.7% / 101.7% | 83.1% / 93.9% / 99.5% / 102.7% |
| 每分钟上行捕获率 P10 / P50 / P95 | 85.4% / 99.1% / 108.2% | 96.6% / 101.4% / 113.3% | 99.9% / 102.8% / 124.4% |

> `*` 关于 `250 ms` 上行表观捕获率达到 `100.92%` 的根因见 §1.3 关键发现。

#### 表 1-2：按连接寿命分组的下行漏计归因估计

| 指标 | `1000 ms` | `500 ms` | `250 ms` |
|---|---:|---:|---:|
| 已观测关闭连接数（`<1s` / `1–10s` / `>10s`） | 1,527 / 664 / 1,101 | 417 / 111 / 1,098 | 663 / 83 / 869 |
| 估计 `<1s` 连接占总下行漏计比例（含未见超短连接） | **91.4%** | **77.5%** | **65.9%** |
| — 其中两次采样间未见超短连接（`<interval`）占比 | **83.3%** | **67.2%** | **53.2%** |
| 估计 `1–10s` 连接末间隔尾部漏计占比 | 8.5% | 22.3% | 34.0% |
| 估计 `>10s` 长连接末间隔尾部漏计占比 | 0.09% | 0.14% | 0.01% |

#### 表 1-3：WS 负载与进程资源消耗

| 指标 | 基线（10 min） | `1000 ms` | `500 ms` | `250 ms` |
|---|---:|---:|---:|---:|
| 平均 / 最大活动连接数 | — | 39.0 / 60 | 36.8 / 74 | 32.5 / 47 |
| WS 单帧均值 / 峰值大小 | — | 28.7 KiB / 45.0 KiB | 27.2 KiB / 55.6 KiB | 23.9 KiB / 34.6 KiB |
| WS 字节速率均值 / P95 | — | 29.2 / 37.6 KiB/s | 54.8 / 92.0 KiB/s | 96.2 / 115.6 KiB/s |
| **mihomo 单核 CPU 均值**（较基线差值） | **1.39%**（基准） | **2.06%**（+0.67pp） | **1.79%**（+0.40pp） | **1.91%**（+0.52pp） |
| mihomo 单核 CPU P95 / 瞬时峰值 | 3.80% / 4.80% | 3.80% / 24.00% | 2.09% / 6.40% | 2.10% / 18.80% |
| 实验进程 CPU 均值 / 峰值 RSS | — | 0.16% / 24.1 MiB | 0.27% / 23.5 MiB | 0.51% / 24.7 MiB |

### 1.3 关键发现与结论

1. **漏计几乎全部来自 `< 1 秒` 短连接**：在 1 秒间隔下，`<1s` 连接贡献了约 **91.4%** 的下行漏计（其中 **83.3%** 完全消失在两次快照之间），`>10s` 长连接末段损失不足 `0.1%`。这证实提高采样频率对短连接密集窗口（每分钟下行捕获率 P10）改善最明显：P10 从 **57.6% → 68.2% → 83.1%**，P50 从 **96.9% → 98.7% → 99.5%**。
2. **`500 ms` 性价比最优，但应保持 `1000 ms` 为默认**：`500 ms` 可相对同期 1 秒对照减少约 **26.4%** 的下行漏计（总漏计减少 43.7%），而资源代价极低（mihomo CPU 增量 `< 0.5 pp`，远低于 +20pp 停止线；采集端 CPU 仅 0.27%，WS 吞吐约 55 KiB/s）。继续缩到 `250 ms` 虽将下行漏计再减半，但 WS 与 JSON 解析速率升至约 3.3×（高连接数下近 4×），边际收益递减，且放大了下述内部连接统计溢出。
3. **源码实证发现：`pushToManager=false` 内部连接导致高频采样下上行表观 >100%**：
   - 查核 `MetaCubeX/mihomo@v1.19.34` `tunnel/statistic/tracker.go`（上游 commit `bad7340` `"chore: proxyDialer don't push flow to manager in statistic"`）：mihomo 内部 `proxyDialer`（代理链拨号、经代理的 DoH/DoT、测速等内部短连接）以 `pushToManager=false` 创建 Tracker，**仍会 `Join` 进 `/connections` 快照并累加单连接 `upload`/`download`，但不会调用 `manager.PushUploaded/PushDownloaded` 计入全局 `uploadTotal`/`downloadTotal`**。
   - 1 秒间隔下大部分内部短连接未被截获，被普通短连接漏计掩盖；缩短至 `500 ms` / `250 ms` 后，捕获到的此类连接增多（2 小时内上行正超额分钟数从 `43 → 76 → 105`，累计正超额 `+114 KiB → +207 KiB → +265 KiB`），在夜间低流量窗口（总上行仅 ~24 MiB）使上行表观捕获率达到 **100.92%**。
4. **E1 结论**：**推迟至 M2a-2（12 月 18 日）结项后作为可选配置项实施**——默认保持 `1000 ms`（与 neko-master 口径一致），在 mihomo 实例设置中允许按需选择 `500 ms`（不推荐默认启用 `250 ms`）。

---

## 2. E2：未归属差额离线回放评估

### 2.1 方法

在 E1 收集的 3 档共 357 个完整稳定分钟数据上离线回放方案：每分钟计算 `unattributed = max(0, truth_delta - captured_delta)` 记入总量汇总，各明细维度（域名 / IP / 设备 / 代理 / 规则）仍仅保留可归属流量。

### 2.2 离线回放结果

| 指标 | `1000 ms` | `500 ms` | `250 ms` |
|---|---:|---:|---:|
| 下行总量偏差（回放前 → 回放后） | **2.92% → 0.004%** | **5.48% → 0.048%** | **1.55% → 0.029%** |
| 上行总量偏差（回放前 → 回放后） | **7.00% → 0.110%** | 0.29% → **0.752%** | 0.92% → **1.039%** |
| 总流量偏差（回放前 → 回放后） | **3.27% → 0.013%** | **4.74% → 0.147%** | **1.39% → 0.095%** |
| 存在 `captured > truth` 的分钟数 | 43 / 119 | 76 / 119 | 105 / 119 |
| 整体未归属占比（下行 / 上行 / 总计） | 2.92% / 7.11% / **3.28%** | 5.52% / 1.03% / **4.88%** | 1.58% / 0.12% / **1.48%** |
| 分钟级未归属占比（下行）：P50 / P75 / P90 / P95 / Max | 3.1% / 16.6% / 42.4% / 54.6% / 79.5% | 1.3% / 9.9% / 31.8% / 47.9% / 73.3% | 0.5% / 6.1% / 16.9% / 38.6% / 65.9% |
| 分钟级未归属占比（总计）：P50 / P75 / P90 / P95 / Max | 2.2% / 10.9% / 28.8% / 42.6% / 73.8% | 1.0% / 7.0% / 21.7% / 42.5% / 68.1% | 0.4% / 2.2% / 15.0% / 37.1% / 63.6% |

### 2.3 对 UI 与 M2a 对照口径的影响

1. **总量精度收益**：在 1 秒间隔下，E2 可将总流量偏差从 **3.27%** 压低至 **0.013%**（下载从 2.92% 降至 0.004%）。但在 `500 ms` / `250 ms` 且低流量窗口下，由于 §1.3 发现的 `pushToManager=false` 内部连接导致多数分钟出现微小上行正超额，简单的 `max(0, truth - captured)` 截断会把单向正偏累加，反而使上行总量偏差略微升高（`0.29% → 0.75%`、`0.92% → 1.04%`）。
2. **UI 体验权衡**：
   - 总量卡片与趋势图将与 mihomo 全局计数器一致，但域名/设备/代理/规则维度列表之和不再等于总览总量，饼图和趋势图必须新增「未归属（短连接）」项并给出解释；
   - 在整体窗口中未归属仅占 `1.5%–4.9%`，但短时间视图（如 30 分钟/1 小时）下分钟级 P95 可达 `37%–43%`（峰值 `63%–74%`），容易引起「为什么一半流量未知」的困惑。
3. **M2a 对照口径冲突**：neko-master 不计未归属差额。若直接把未归属字节写入 `minute_stats.upload`/`download`，ohmynet 日下载总量会比 neko-master 偏高 **3%–8%**，直接违反 M2a `≤ 1%` 日总量验收阈值。若未来实施，**必须使用独立字段**（如 `unattributed_upload` / `unattributed_download`），默认与归属流量分列存储。
4. **E2 结论**：**推迟（低优先级）**。在 M2a-2 结项前不可改动现有统计列；结项后优先观察 mihomo 上游 PR #3127 进展，仅当用户明确要求总览卡片与 mihomo 计数器精确对齐时，再以独立列与可选展示口径低侵入补齐。

---

## 3. E3：其他采集方式纸面评估

只读核查宿主机环境事实：`Linux 6.18` 内核，`nf_conntrack_acct` 默认值为 `0`（关闭），内核存在 BTF（`/sys/kernel/btf/vmlinux`）。

| 维度 | (a) conntrack 计数 | (b) eBPF | (c) pcap / TUN 镜像 | (d) 修改/扩展 mihomo |
|---|---|---|---|---|
| **所需权限与容器能力** | 宿主机 `sysctl -w net.netfilter.nf_conntrack_acct=1` + `CAP_NET_ADMIN` + `network_mode: host` | `CAP_BPF` + `CAP_PERFMON`（及 `CAP_NET_ADMIN` / cgroup 或宿主机网络命名空间） | `CAP_NET_RAW` + `CAP_NET_ADMIN` + `network_mode: host`（混杂/镜像抓包） | 需替换宿主机 mihomo 容器镜像或等上游发版；ohmynet 侧零特权 |
| **能否看到「局域网设备 → 代理节点」映射（TUN 模式）** | **不能**。宿主机 conntrack 只能看到「LAN → TUN」与「mihomo → 上游代理」两段独立流，无法获知 mihomo 内部规则、策略组与落地节点 | **不能**。内核态无法获知 mihomo 用户态路由决策、策略组链、Fake-IP 到域名映射以及 TLS 隧道内目标 | **不能**。只能看到原始密文包，无法获知代理链与规则匹配；Fake-IP/TLS/加密协议下域名与真实目标不可见 | **能（唯一完整保留全部维度的方式）**，可直接在 mihomo `statistic.Manager.Leave()` 时捕获已关闭短连接的完整 `TrackerInfo` |
| **与 `CGO_ENABLED=0` / 默认安全 / 环境规则冲突** | **严重冲突**：改 `sysctl` + `host` 网络 + `CAP_NET_ADMIN` 违反环境规则与「默认安全」 | **严重冲突**：需高危内核权限与宿主机命名空间；虽可用纯 Go `cilium/ebpf` 保持 `CGO_ENABLED=0`，但构建链需 Clang/LLVM 生成 eBPF 字节码 | **严重冲突**：`CAP_NET_RAW` + `host` 网络；若用 `libpcap` 破坏 `CGO_ENABLED=0`；接触原始流量包带来隐私与高 CPU 风险 | **自维护 fork 冲突**：违背不修改宿主机 mihomo 容器的原则；**上游原生支持无冲突** |
| **预计工作量** | 5–8 人日（netlink 监听 + 归并，且仍缺核心维度） | 15–25 人日（eBPF 程序 + 跨内核适配 + 仍缺代理维度） | 8–12 人日（抓包解析 + 仍缺代理维度，高吞吐下 CPU 开销大） | 自维护 fork：3–5 人日开发 + 长期跟踪合入；上游合入后 ohmynet 适配：≤ 1 人日 |
| **维护风险** | 高（不同 NAS/路由器内核与发行版 netfilter 行为差异大，且无法满足核心业务维度） | 极高（内核版本、BTF 裁剪、容器安全策略兼容性负担重） | 高（高带宽下丢包与高 CPU，加密流量不可解析） | 自建 fork 维护成本高且用户需放弃官方镜像/watchtower；等上游风险最低 |
| **结论** | **不实施** | **不实施** | **不实施** | **不自建 fork（不实施）；持续跟踪上游（推迟等待）** |

### E3(d) mihomo 上游进展核实（仅只读查阅，未发任何 issue 或 PR）

- **现状（`v1.19.34`）**：`tunnel/statistic/manager.go` 的 `Leave(c Tracker)` 仅执行 `m.connections.Delete(c.ID())`，无已关闭连接事件队列或历史缓存。
- **已有社区 PR**：[MetaCubeX/mihomo#3127](https://github.com/MetaCubeX/mihomo/pull/3127)（*`chore: report short-lived connections in snapshots`*，2026-08-20 创建，2026-09-30 最近更新，目前仍为 open 未合入），其设计正是暂存两次 WebSocket 快照之间打开并关闭的短连接，在下一次 `/connections` 快照中携带其最终字节计数一次性上报。另有 [#2048](https://github.com/MetaCubeX/mihomo/issues/2048)（请求流量统计接口，已关闭）和 [#3429](https://github.com/MetaCubeX/mihomo/pull/3429)（加固 `/connections` WS `interval` 参数校验，open）。
- **策略**：不向第三方仓库发起或维护 fork，持续观察 PR #3127 合入情况；一旦上游合入，ohmynet 现有 `collector.Collector` 对首次出现的连接即计入初始 `Upload`/`Download`（仅需确认其 `Start` 位于进程启动之后），天然享受短连接完整捕获。

---

## 4. E4：入站维度评估（ingress + frpc / frps 原型与基准测试）

### 4.1 可行性与原型验证

原型与基准测试代码位于 `tools/inbound-bench/`（纯工具包，零生产代码改动），验证了两个入站采集点：

#### (1) `ingress` 反向代理层（按 Exposure × 监听类型统计）

- **实现路径**：`internal/ingress/proxy.go` 已在每条请求上用 `accessLogResponseWriter` 包装 `http.ResponseWriter`（记录状态码和响应体字节）。在 `compiledRoute` 上直接挂载无锁原子计数结构 `*RouteStats`（`Requests`、`BytesIn`、`BytesOut`、`Status2xx/3xx/4xx/5xx`、`WSBytesIn`、`WSBytesOut`、`ActiveWSConns`）：
  - 响应体复用现有 `ResponseWriter` 包装，请求体在 `r.Body != http.NoBody` 时套入 `countingReadCloser`；
  - `Hijack()` 返回的 `net.Conn` 套入 `countingConn`，使长连接 WebSocket 升级后的双向流量同样 100% 精确计量（避免只记 HTTP 101 握手而漏掉全部 WS 载荷）；
  - 热路径零锁、零 map 查找、零磁盘 I/O，后台定时（如每 30 秒）将原子增量刷入 `traffic.db`。
- **原型测试**：`TestIngressCounterHTTPAndWebSocketAccuracy` 验证 HTTP POST 回显（4,096 B 双向）、`2xx`/`4xx`/`5xx` 状态码分类与 WebSocket Hijack（2,048 B 双向）全部精确计数。

#### (2) `frpc`（NAS 侧，主源）与 `frps`（`ohmynet-agent` 侧，辅源）

- **`frpc` 侧（强烈推荐为主源）**：
  - 核查 `github.com/fatedier/frp@v0.71.1` 源码，`client/proxy` 导出了 `RegisterProxyFactory` 与 `ProxyBaseConfig.Annotations`（与 `internal/agentd/frps.go` 现用的服务端工厂包装模式完全一致）。
  - 在进程初始化阶段通过 `sync.Once` 包装 7 种经 `frps` 中继的代理类型（`TCP`、`HTTP`、`HTTPS`、`STCP`、`TCPMux`、`UDP`、`SUDP`），在 `Proxy.InWorkConn(workConn, m)` 入口将 `workConn` 包装为 `countingConn`，以 `Annotations["ohmynet.server_id"] + "/" + proxyName` 区分多 `frp_server` 下的同名代理。
  - **优势**：覆盖**全部** frp 服务器（包括未部署 `ohmynet-agent` 的第三方 frps）；零轮询、零网络 RPC、连接关闭即精确入账（1ms 短连接同样 100% 捕获）；若代理启用了 `useEncryption`/`useCompression`，计量的是隧道线缆真实字节（与 VPS 计费流量对齐）。
  - **已知边界**：经核查 `frp@v0.71.1/client/proxy/xtcp.go`，`XTCP` P2P 模式建立 NAT 打洞连接后数据面直接走 KCP/QUIC `listenConn`，不经 `workConn`，因此本钩子不覆盖 `XTCP` 数据面（需在 UI 明确标注）。
- **`frps` 侧（`ohmynet-agent` 已有，推荐作辅助校对）**：
  - `internal/agentd/frps.go` 已开启 `pkg/metrics/mem` 并在 `FRPSStatusResponse.Proxies` 中返回每个代理的 `TodayTrafficIn`、`TodayTrafficOut`、`CurConns`。
  - **局限**：仅适用于受管 `ohmynet-agent` VPS；`mem.StatsCollector` 按本地午夜清零且 agent 重启即归零；需周期性经公网 RPC 轮询拉取，存在轮询延迟与重启差分复杂度。因此适合做服务端状态展示与抽样核对，不宜作为主时序数据源。
- **原型测试**：`TestFRPCAndFRPSInboundAccountingPrototype` 在进程内启动真实内嵌 `frps` + 内嵌 `frpc`，连续发起 5 条短 TCP 连接（入站 40,960 B、出站 122,880 B），实测 **`frpc` `countingConn`（`40,960 B / 122,880 B`，5 连接）与 `frps` `mem.StatsCollector`（`40,960 B / 122,880 B`）双侧均达到 100.00% 字节精确一致**。

### 4.2 基准测试结果（可复现）

复现命令（Linux amd64，Go `CGO_ENABLED=0`，5 轮取中位数）：

```bash
CGO_ENABLED=0 go test -run='^$' -bench=. -benchmem -count=5 ./tools/inbound-bench/...
```

| 基准项 | 基准中位数耗时 | 计数包装中位数耗时 | 相对延迟变化 | 吞吐变化（中位数） | 分配开销变化 |
|---|---:|---:|---:|---:|---|
| `IngressReverseProxy` 1 KiB（串行） | 101.70 µs/op | 104.64 µs/op | **+2.9 µs（+2.9%）** | 12.59 → 12.23 MB/s | +2 allocs（~230 B/op）；生产复用现有 `accessLogResponseWriter` 净增仅 +1 alloc |
| `IngressReverseProxy` 1 KiB（16 并发） | 38.54 µs/op | 37.76 µs/op | **-2.0%（噪声内，零争用）** | 33.22 → 33.90 MB/s | +2 allocs（无锁原子计数线性扩展） |
| `IngressReverseProxy` 1 MiB（串行） | 1032.89 µs/op | 1022.68 µs/op | **-1.0%（噪声内）** | 1015.4 → 1025.6 MB/s | +2 allocs（零数据拷贝，~1 GB/s 无损耗） |
| `FRPCWorkConn` 32 KiB 写入 | 8.40 µs/op | 8.16 µs/op | **< 1%（噪声内）** | 3901.5 → 4014.3 MB/s | **`0 B/op, 0 allocs/op`** |

> 结论：无论在高频小请求、多核并发还是 1 GB/s 级大文件流下，进程内原子计数包装的开销均在 **< 3% 或噪声范围内**，对家庭 NAS/VPS 实际带宽（百 Mbps – 2.5 Gbps）完全可忽略。

### 4.3 存储、展示与 MCP 方案

1. **存储设计（`traffic.db` schema v2，独立建表不混入出站表）**：
   - **绝不复用或混入**现有的 `minute_stats`/`hourly_stats`：原因有二——(a) 现有表按 mihomo `instance_id` 键控，保持与 neko-master 语义隔离；(b) `strategy=frp` 的 Exposure 流量会先后经过 `frpc` 和 `ingress(listener=frp)`，独立建表可在结构上彻底避免双重计数。
   - 新增 4 张轻量表（由现有 `internal/traffic/retention` 统一清理）：
     - `inbound_exposure_minute_stats(exposure_id, listener_type, minute, requests, bytes_in, bytes_out, status_2xx, status_3xx, status_4xx, status_5xx, ws_bytes_in, ws_bytes_out)` — 保留 **7 天**；
     - `inbound_exposure_hourly_stats(exposure_id, listener_type, hour, ...)` — 保留 **90 天**；
     - `inbound_tunnel_minute_stats(server_id, proxy_name, proxy_type, minute, conns, bytes_in, bytes_out)` — 保留 **7 天**；
     - `inbound_tunnel_hourly_stats(server_id, proxy_name, proxy_type, hour, conns, bytes_in, bytes_out)` — 保留 **90 天**。
   - 写入节奏：内存原子计数器每 **30 秒**批量刷盘一次，单次事务仅数行到数十行，WAL 增长可忽略。
2. **UI 展示位置**：
   - **服务暴露页（Exposures）**：列表与详情抽屉内嵌近 24h / 7d 入站请求数、上下行字节、状态码分布（`2xx/4xx/5xx`）以及 `direct`（IPv6 / `port_forward`）vs `frp` 路径拆分；
   - **frp 隧道页**：每条代理行直接展示近 24h/7d 隧道线缆字节与连接数（标注 `XTCP` 不含 P2P 直连流量）；
   - **流量分析页**：新增独立「入站流量」子页签（按 Exposure 与 frp 隧道双视图），与 mihomo 出站流量明确区分，不在总览上把入站与出站字节简单相加。
3. **MCP（M6c）适配**：
   - 可在现有只读 `traffic`（或 `exposure`）类别下新增 1 个纯存储只读工具 `get_inbound_traffic`（参数：`scope`=`exposure|tunnel`、`id`、`from`/`to`（≤ 31 天）、`limit` ≤ 500），完全复用 M6c D3/D4/D7/D9 边界，零对外请求。

### 4.4 隐私方案（公网访客 IP）

入站访客多为公网 IP（包含大量自动化互联网扫描器）：

1. **默认策略（强烈推荐）：仅存储聚合量，不持久化任何访客公网 IP**。
   - 既彻底消除公网访客访问轨迹的隐私风险，也避免互联网扫描导致 SQLite 行数无界膨胀或写入放大；
   - 现有 `ingress` 滚动访问日志仍负责短期排错，不进入 `traffic.db` 统计库。
2. **可选扩展（如未来需「访客来源地区分布」，默认关闭）**：
   - 仅支持管理员显式开启，且强制前缀匿名化（IPv4 截断至 `/24`、IPv6 截断至 `/56`）或只落盘 GeoIP 国家/地区码而非完整 IP；
   - 设置硬容量上限（每小时 Top-K 或最多 1,000 桶，超出归入 `other`）与短保留期（**≤ 7 天**）；
   - **GeoIP 在线模式联动提示**：若用户开启了访客来源统计且 GeoIP 处于在线查询模式，必须在设置页和开启确认弹窗中把现有的 GeoIP 隐私外发警告扩展覆盖到「入站访客 IP / 网段」，并在本地 MMDB 可用时优先使用本地查询。

---

## 5. 总体建议表

| 评估项 | 建议 | 核心理由 | 预计工作量 | 涉及模块 | 主要风险与缓解 |
|---|---|---|---|---|---|
| **E1 采样间隔可配（`500 ms` 选项，默认保持 `1000 ms`）** | **推迟**（待 M2a-2 结项后实施） | `500 ms` 可将下行漏计降低约 26%（分钟级 P10 提升 +10.6pp），mihomo CPU 增量 <0.5pp、采集端 CPU 仅 0.27%，性价比远高于 `250 ms`；但须等 12 月 18 日 M2a-2 7 天 1s 对照结项后再提供，默认仍保持 `1000 ms` | **0.5–1 人日** | `internal/mihomo`（WS URL `interval` 参数白名单扩展）、`web`（实例设置项） | `pushToManager=false` 内部连接在高频采样下会使低流量窗口上行略高于全局 `uploadTotal`；在设置说明中明确告知，并限制最小间隔 `≥ 500 ms` |
| **E2 未归属差额写入总量** | **推迟**（低优先级，观望上游 PR #3127） | 可将 1s 总量偏差从 3.3% 压至 0.01%，但不能写入现有归属列（否则击穿 M2a `≤1%` 对照阈值），短窗口下未归属峰值达 40–74% 易引发 UI 困惑，且 `500/250 ms` 下会因 `pushToManager=false` 引入小幅正偏 | **2–3 人日** | `internal/traffic/{collector,storage,writer,query}`、`web`（总览与趋势图） | 必须用独立列存储；待 M2a-2 结项后视用户诉求及上游 PR #3127 进度决定 |
| **E3(a) conntrack 计数** | **不实施** | 需改宿主机 `sysctl`、`CAP_NET_ADMIN`、`host` 网络，违反环境规则；TUN 模式下无法获取代理节点/规则/域名维度 | — | — | 违背安全边界且无法解决核心业务映射 |
| **E3(b) eBPF** | **不实施** | 需 `CAP_BPF`/`CAP_PERFMON` 高危权限，维护复杂；TUN 模式下同样无法获取 mihomo 用户态路由/代理节点维度 | — | — | 权限过高、跨内核维护重、维度缺失 |
| **E3(c) pcap / TUN 镜像** | **不实施** | 需 `CAP_NET_RAW` + `host` 网络，高带宽 CPU 开销大，无法解析加密流量与代理链，且引入载荷隐私风险 | — | — | 权限、性能与隐私全面劣于现有方案 |
| **E3(d) 修改/扩展 mihomo** | **不实施自建 fork；推迟等待上游 PR #3127** | 上游已存在 PR #3127（短连接快照一次性补报），但尚未合入；自建 fork 会破坏用户使用官方镜像的体验与维护可持续性 | 上游合入后 **≤ 1 人日** 核验适配 | `internal/traffic/collector`（验证兼容） | 上游合入时间不确定；先以 E1 `500 ms` 选项兜底 |
| **E4 入站维度（`ingress` + 内嵌 `frpc`）** | **实施**（建议 M7 立项） | 补齐 ohmynet 独有的入站观测能力（Exposure 与 frp 隧道）；原型实测 100% 字节精确，零特权、零外网依赖，性能开销在噪声内（`<3%` / `0 allocs`）；默认不存公网访客 IP 兼顾隐私与存储安全 | **4–6 人日** | `internal/ingress`、`internal/tunnel/frpengine`、`internal/traffic/{storage,query,retention}`、`internal/mcp`（可选新增只读工具）、`web` | `XTCP` P2P 数据面不经 `workConn` 需明确标注；独立建表避免与出站表混淆或 `frp` Exposure 双重计数 |
