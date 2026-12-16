// Package collections 集中定义 PocketBase 集合名常量（零依赖、无 init 副作用），
// 供迁移脚本与各业务模块共享，确保业务包无需导入 migrations 包。
package collections

const (
	// CollectionUsers 是 PocketBase 内置用户认证集合名。
	CollectionUsers = "users"
	// CollectionSecrets 存储加密后的外部系统凭据。
	CollectionSecrets = "secrets"
	// CollectionAuditLogs 存储不可变审计日志。
	CollectionAuditLogs = "audit_logs"
	// CollectionSnapshots 存储模块配置快照。
	CollectionSnapshots = "snapshots"

	// CollectionNetdiagReports 存储网络诊断环境画像历史报告。
	CollectionNetdiagReports = "netdiag_reports"
	// CollectionLinkProbeTargets 存储链路诊断探测目标。
	CollectionLinkProbeTargets = "link_probe_targets"
	// CollectionLinkProbeSamples 存储链路诊断原始探测样本。
	CollectionLinkProbeSamples = "link_probe_samples"
	// CollectionLinkProbeHourly 存储链路诊断小时级聚合指标。
	CollectionLinkProbeHourly = "link_probe_hourly"

	// CollectionDNSProviders 存储 DDNS 服务商配置（仅引用 secrets ID，不存明文凭据）。
	CollectionDNSProviders = "dns_providers"
	// CollectionIPSources 存储 DDNS IP 来源配置。
	CollectionIPSources = "ip_sources"
	// CollectionDNSRecords 存储 DDNS 解析记录配置与同步状态。
	CollectionDNSRecords = "dns_records"

	// CollectionMihomoInstances 存储受管的 mihomo controller 实例元数据（secret 仅存 secrets 记录 ID）。
	CollectionMihomoInstances = "mihomo_instances"
	// CollectionMihomoManagedEntries 存储受管 mihomo 配置文件中的声明式托管条目。
	CollectionMihomoManagedEntries = "mihomo_managed_entries"

	// CollectionACMEAccounts 存储 ACME 账户元数据（私钥仅存 secrets 引用）。
	CollectionACMEAccounts = "acme_accounts"
	// CollectionCertificates 存储 ACME 证书记录与续签状态（私钥仅存 secrets 引用）。
	CollectionCertificates = "certificates"
	// CollectionACMEPendingTXT 持久化待清理的 DNS-01 挑战 TXT 记录，供失败路径与重启补清使用。
	CollectionACMEPendingTXT = "acme_pending_txt"

	// CollectionIngressRoutes 存储统一 HTTPS 入口路由与访问控制规则。
	CollectionIngressRoutes = "ingress_routes"

	// CollectionFRPServers 存储受管 frps 服务器连接配置与运行状态（凭据仅存 secrets 引用）。
	CollectionFRPServers = "frp_servers"
	// CollectionFRPProxies 存储受管 frpc 代理配置（敏感凭据均存 secrets 引用）。
	CollectionFRPProxies = "frp_proxies"
	// CollectionFRPVisitors 存储受管 frpc 访问端配置（secret_key 仅存 secrets 引用）。
	CollectionFRPVisitors = "frp_visitors"

	// CollectionAgents 存储已配对 VPS ohmynet-agent 的连接信息、SPKI 指纹、密钥引用与运行状态。
	CollectionAgents = "agents"
	// CollectionAgentFRPSConfigs 存储每个 agent 期望的 frps 白名单配置与版本信息。
	CollectionAgentFRPSConfigs = "agent_frps_configs"

	// CollectionServices 存储内网服务清单。
	CollectionServices = "services"
	// CollectionExposures 存储服务暴露编排配置与运行时状态。
	CollectionExposures = "exposures"
	// CollectionExposureJobs 存储 Exposure 异步 Apply 任务记录。
	CollectionExposureJobs = "exposure_jobs"

	// CollectionProxySources 存储代理节点来源（ohmynet 订阅 / 透传 http provider / 本地文件）。
	CollectionProxySources = "proxy_sources"
	// CollectionProxySnapshots 存储订阅抓取加密快照与解析元数据。
	CollectionProxySnapshots = "proxy_snapshots"
	// CollectionProxyNodesManual 存储用户手动维护的顶层 proxies 加密定义。
	CollectionProxyNodesManual = "proxy_nodes_manual"
	// CollectionProxyGroups 存储策略组配置。
	CollectionProxyGroups = "proxy_groups"
	// CollectionProxyRuleProviders 存储透传的 rule-providers 配置。
	CollectionProxyRuleProviders = "proxy_rule_providers"
	// CollectionProxyRules 存储有序规则文本（不含托管块 rule_direct）。
	CollectionProxyRules = "proxy_rules"
	// CollectionProxyImports 存储导入现有配置的基线记录与往返比较报告。
	CollectionProxyImports = "proxy_imports"
	// CollectionProxyDeviceSubscriptions 存储按设备生成的 mihomo 订阅配置与令牌哈希。
	CollectionProxyDeviceSubscriptions = "proxy_device_subscriptions"
	// CollectionProxyInstanceSettings 存储与 mihomo 实例一对一的代理接管设置与已部署状态。
	CollectionProxyInstanceSettings = "proxy_instance_settings"

	// CollectionDevices 存储家庭网络设备清单。
	CollectionDevices = "devices"
	// CollectionDeviceObservations 存储各发现来源（neighbor/mdns/ssdp/traffic）的原始设备观测记录。
	CollectionDeviceObservations = "device_observations"
	// CollectionDeviceIgnoredMACs 存储用户已忽略的 MAC 列表，后续发现不再自动创建待确认设备。
	CollectionDeviceIgnoredMACs = "device_ignored_macs"
	// CollectionPortMappings 存储由 device 模块独占读写的受管 UPnP IGD 端口映射。
	CollectionPortMappings = "port_mappings"

	// CollectionMCPTokens 存储由 internal/mcp 独占读写的只读 MCP 访问令牌。
	CollectionMCPTokens = "mcp_tokens"
)
