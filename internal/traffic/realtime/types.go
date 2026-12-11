// Package realtime 维护尚未刷盘的实时流量内存视图，并将其与 SQLite 持久化查询结果合并。
//
// Ported from foru17/neko-master@a45e01de4f78 (MIT License):
//   - packages/shared/src/index.ts
//   - apps/collector/src/modules/realtime/realtime.store.ts
//   - apps/collector/src/modules/realtime/realtime.merger.ts
package realtime

import "github.com/Derrors/ohmynet/internal/geoip"

// DomainStats 对应 neko-master DomainStats DTO（M3d 新增 own_service 字段，兼容既有全部字段）。
type DomainStats struct {
	Domain           string   `json:"domain"`
	IPs              []string `json:"ips"`
	TotalUpload      int64    `json:"totalUpload"`
	TotalDownload    int64    `json:"totalDownload"`
	TotalConnections int64    `json:"totalConnections"`
	LastSeen         string   `json:"lastSeen"`
	Rules            []string `json:"rules"`
	Chains           []string `json:"chains"`
	OwnService       bool     `json:"own_service"`
}

// IPStats 对应 neko-master IPStats DTO。
type IPStats struct {
	IP               string           `json:"ip"`
	Domains          []string         `json:"domains"`
	TotalUpload      int64            `json:"totalUpload"`
	TotalDownload    int64            `json:"totalDownload"`
	TotalConnections int64            `json:"totalConnections"`
	LastSeen         string           `json:"lastSeen"`
	ASN              string           `json:"asn,omitempty"`
	GeoIP            *geoip.GeoIPInfo `json:"geoIP,omitempty"`
	Chains           []string         `json:"chains,omitempty"`
	Rules            []string         `json:"rules,omitempty"`
}

// ProxyStats 对应 neko-master ProxyStats DTO。
type ProxyStats struct {
	Chain            string `json:"chain"`
	TotalUpload      int64  `json:"totalUpload"`
	TotalDownload    int64  `json:"totalDownload"`
	TotalConnections int64  `json:"totalConnections"`
	LastSeen         string `json:"lastSeen"`
}

// RuleStats 对应 neko-master RuleStats DTO。
type RuleStats struct {
	Rule             string `json:"rule"`
	FinalProxy       string `json:"finalProxy"`
	TotalUpload      int64  `json:"totalUpload"`
	TotalDownload    int64  `json:"totalDownload"`
	TotalConnections int64  `json:"totalConnections"`
	LastSeen         string `json:"lastSeen"`
}

// RuleProxyMapping 对应 neko-master getRuleProxyMap 项。
type RuleProxyMapping struct {
	Rule    string   `json:"rule"`
	Proxies []string `json:"proxies"`
}

// CountryStats 对应 neko-master CountryStats DTO。
type CountryStats struct {
	Country          string `json:"country"`
	CountryName      string `json:"countryName"`
	Continent        string `json:"continent"`
	TotalUpload      int64  `json:"totalUpload"`
	TotalDownload    int64  `json:"totalDownload"`
	TotalConnections int64  `json:"totalConnections"`
	LastSeen         string `json:"lastSeen,omitempty"`
}

// DeviceStats 对应 neko-master DeviceStats DTO。
type DeviceStats struct {
	SourceIP         string `json:"sourceIP"`
	TotalUpload      int64  `json:"totalUpload"`
	TotalDownload    int64  `json:"totalDownload"`
	TotalConnections int64  `json:"totalConnections"`
	LastSeen         string `json:"lastSeen"`
}

// HourlyStats 对应 neko-master HourlyStats DTO。
type HourlyStats struct {
	Hour        string `json:"hour"`
	Upload      int64  `json:"upload"`
	Download    int64  `json:"download"`
	Connections int64  `json:"connections"`
}

// TrafficTrendPoint 对应 neko-master TrafficTrendPoint DTO。
type TrafficTrendPoint struct {
	Time          string `json:"time"`
	Upload        int64  `json:"upload"`
	Download      int64  `json:"download"`
	BucketMinutes int    `json:"bucketMinutes,omitzero"`
}

// ProxyTrafficStats 对应某域名或 IP 在各代理链上的流量拆解。
type ProxyTrafficStats struct {
	Chain            string `json:"chain"`
	TotalUpload      int64  `json:"totalUpload"`
	TotalDownload    int64  `json:"totalDownload"`
	TotalConnections int64  `json:"totalConnections"`
}

// DomainIPDetail 对应某域名访问各目标 IP 的明细。
type DomainIPDetail struct {
	IP               string           `json:"ip"`
	TotalUpload      int64            `json:"totalUpload"`
	TotalDownload    int64            `json:"totalDownload"`
	TotalConnections int64            `json:"totalConnections"`
	LastSeen         string           `json:"lastSeen"`
	ASN              string           `json:"asn,omitempty"`
	GeoIP            *geoip.GeoIPInfo `json:"geoIP,omitempty"`
	Chains           []string         `json:"chains,omitempty"`
}

// IPDomainDetail 对应某目标 IP 关联各域名的明细。
type IPDomainDetail struct {
	Domain           string   `json:"domain"`
	TotalUpload      int64    `json:"totalUpload"`
	TotalDownload    int64    `json:"totalDownload"`
	TotalConnections int64    `json:"totalConnections"`
	LastSeen         string   `json:"lastSeen"`
	Chains           []string `json:"chains,omitempty"`
	Rules            []string `json:"rules,omitempty"`
}

// RuleChainFlowNode 描述规则链流向图的单个节点。
type RuleChainFlowNode struct {
	Name             string   `json:"name"`
	Layer            int      `json:"layer"`
	NodeType         string   `json:"nodeType"` // rule | group | proxy
	TotalUpload      int64    `json:"totalUpload"`
	TotalDownload    int64    `json:"totalDownload"`
	TotalConnections int64    `json:"totalConnections"`
	Rules            []string `json:"rules,omitempty"`
}

// RuleChainFlowLink 描述规则链流向图的边。
type RuleChainFlowLink struct {
	Source int      `json:"source"`
	Target int      `json:"target"`
	Value  int64    `json:"value,omitempty"`
	Rules  []string `json:"rules,omitempty"`
}

// RuleChainFlow 对应单规则链流向图响应。
type RuleChainFlow struct {
	Nodes    []RuleChainFlowNode `json:"nodes"`
	Links    []RuleChainFlowLink `json:"links"`
	MaxLayer int                 `json:"maxLayer"`
}

// RulePathIndices 描述全量流向图中某规则经过的节点与边索引。
type RulePathIndices struct {
	NodeIndices []int `json:"nodeIndices"`
	LinkIndices []int `json:"linkIndices"`
}

// RuleChainFlowAll 对应全量规则链流向图响应。
type RuleChainFlowAll struct {
	Nodes     []RuleChainFlowNode        `json:"nodes"`
	Links     []RuleChainFlowLink        `json:"links"`
	RulePaths map[string]RulePathIndices `json:"rulePaths"`
	MaxLayer  int                        `json:"maxLayer"`
}

// PaginatedDomainStats 对应分页域名统计响应。
type PaginatedDomainStats struct {
	Data  []DomainStats `json:"data"`
	Total int           `json:"total"`
}

// PaginatedIPStats 对应分页 IP 统计响应。
type PaginatedIPStats struct {
	Data  []IPStats `json:"data"`
	Total int       `json:"total"`
}

// PageOptions 封装分页、排序、搜索与自有服务过滤选项。
type PageOptions struct {
	Offset         int                 `json:"offset"`
	Limit          int                 `json:"limit"`
	SortBy         string              `json:"sortBy,omitempty"`
	SortOrder      string              `json:"sortOrder,omitempty"`
	Search         string              `json:"search,omitempty"`
	OwnServiceOnly bool                `json:"own_service,omitempty"`
	OwnDomains     map[string]struct{} `json:"-"`
}

// InstanceSummaryInfo 描述 /api/traffic/summary 中返回的实例基本信息（对应 neko-master 的 backend 字段）。
type InstanceSummaryInfo struct {
	ID             string `json:"id"`
	Name           string `json:"name"`
	Enabled        bool   `json:"enabled"`
	CollectTraffic bool   `json:"collect_traffic"`
}

// GlobalSummary 对应 /api/traffic/global 跨实例全局汇总响应。
type GlobalSummary struct {
	TotalUpload      int64 `json:"totalUpload"`
	TotalDownload    int64 `json:"totalDownload"`
	TotalConnections int64 `json:"totalConnections"`
	UniqueDomains    int   `json:"uniqueDomains"`
	UniqueIPs        int   `json:"uniqueIPs"`
	InstanceCount    int   `json:"instanceCount"`
}

// StatsSummary 对应 /api/traffic/summary 及 WebSocket stats 推送负载。
type StatsSummary struct {
	Instance             *InstanceSummaryInfo  `json:"instance,omitempty"`
	TotalUpload          int64                 `json:"totalUpload"`
	TotalDownload        int64                 `json:"totalDownload"`
	TotalConnections     int64                 `json:"totalConnections"`
	TotalDomains         int                   `json:"totalDomains"`
	TotalIPs             int                   `json:"totalIPs"`
	TotalProxies         int                   `json:"totalProxies"`
	TotalRules           int                   `json:"totalRules"`
	TodayUpload          int64                 `json:"todayUpload"`
	TodayDownload        int64                 `json:"todayDownload"`
	ActiveConnections    int                   `json:"activeConnections,omitempty"`
	TopDomains           []DomainStats         `json:"topDomains"`
	TopIPs               []IPStats             `json:"topIPs"`
	ProxyStats           []ProxyStats          `json:"proxyStats"`
	CountryStats         []CountryStats        `json:"countryStats,omitempty"`
	DeviceStats          []DeviceStats         `json:"deviceStats,omitempty"`
	DeviceDetailSourceIP string                `json:"deviceDetailSourceIP,omitempty"`
	DeviceDomains        []DomainStats         `json:"deviceDomains,omitempty"`
	DeviceIPs            []IPStats             `json:"deviceIPs,omitempty"`
	ProxyDetailChain     string                `json:"proxyDetailChain,omitempty"`
	ProxyDomains         []DomainStats         `json:"proxyDomains,omitempty"`
	ProxyIPs             []IPStats             `json:"proxyIPs,omitempty"`
	RuleDetailName       string                `json:"ruleDetailName,omitempty"`
	RuleDomains          []DomainStats         `json:"ruleDomains,omitempty"`
	RuleIPs              []IPStats             `json:"ruleIPs,omitempty"`
	RuleChainFlowAll     *RuleChainFlowAll     `json:"ruleChainFlowAll,omitempty"`
	DomainsPage          *PaginatedDomainStats `json:"domainsPage,omitempty"`
	DomainsPageQuery     *PageOptions          `json:"domainsPageQuery,omitempty"`
	IPsPage              *PaginatedIPStats     `json:"ipsPage,omitempty"`
	IPsPageQuery         *PageOptions          `json:"ipsPageQuery,omitempty"`
	TrendStats           []TrafficTrendPoint   `json:"trendStats,omitempty"`
	RuleStats            []RuleStats           `json:"ruleStats,omitempty"`
	HourlyStats          []HourlyStats         `json:"hourlyStats"`
}

// RuleChainRow 描述单条 rule × fullChain 的流量聚合（用于规则流向图实时增量合并）。
type RuleChainRow struct {
	Rule             string
	Chain            string
	TotalUpload      int64
	TotalDownload    int64
	TotalConnections int64
}

// TrafficMeta 为向 RealtimeStore 记录未刷盘流量增量的输入结构。
type TrafficMeta struct {
	Domain      string
	IP          string
	SourceIP    string
	Chains      []string
	Rule        string
	RulePayload string
	Upload      int64
	Download    int64
}
