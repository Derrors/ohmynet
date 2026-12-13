// Package mcp 实现 M6c 只读 MCP 服务端能力：专用只读 token 管理、14 个只读工具注册表、
// /api/mcp/v1/* 独立鉴权路由、限流、256 KiB 响应裁剪、脱敏与审计。
//
// 安全边界（D3）：本包绝不导入任何业务模块写路径，仅依赖本文件定义的窄只读 Reader 接口。
package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"time"
)

const (
	// CategoryDiagnostics 网络环境画像与诊断历史工具类别。
	CategoryDiagnostics = "diagnostics"
	// CategoryLink M6a 链路探测状态与样本工具类别。
	CategoryLink = "link"
	// CategoryTraffic 流量统计与趋势工具类别。
	CategoryTraffic = "traffic"
	// CategoryDevices 设备清单、观测与逻辑拓扑工具类别。
	CategoryDevices = "devices"
	// CategoryExposure 暴露配置与 frp 隧道状态工具类别。
	CategoryExposure = "exposure"
	// CategoryAudit 审计日志查询工具类别。
	CategoryAudit = "audit"

	// TokenPrefixLiteral 为 MCP 专用只读 token 的固定明文前缀（D6）。
	TokenPrefixLiteral = "omn_mcp_"
	// TokenPrefixDisplayLen 为入库与日志展示的 token 前缀长度（D6：前 12 个字符）。
	TokenPrefixDisplayLen = 12
	// TokenEntropyBytes 为 MCP token 的随机字节数（D6：至少 32 字节熵）。
	TokenEntropyBytes = 32

	// DefaultListLimit 为列表型参数的默认条数（D7）。
	DefaultListLimit = 50
	// MaxListLimit 为列表型参数的最大条数上限（D7）。
	MaxListLimit = 500
	// MaxTimeRangeDuration 为查询时间范围的最大跨度上限（D7：31 天）。
	MaxTimeRangeDuration = 31 * 24 * time.Hour
	// MaxResultBytes 为单次工具返回 JSON 的最大字节数（D7：256 KiB）。
	MaxResultBytes = 256 * 1024
	// DefaultRateLimitPerMinute 为每个 token 每分钟最多允许的工具调用次数（D7）。
	DefaultRateLimitPerMinute = 60

	// AuditActionToolCall 为 MCP 工具调用审计动作（D8）。
	AuditActionToolCall = "mcp.tool_call"
	// AuditActionAuthFailure 为 MCP 鉴权失败审计动作（D8）。
	AuditActionAuthFailure = "mcp.auth.failure"
	// AuditActionTokenCreate 为管理员创建 MCP token 审计动作（D6）。
	AuditActionTokenCreate = "mcp.token.create"
	// AuditActionTokenUpdate 为管理员更新 MCP token 审计动作（D6）。
	AuditActionTokenUpdate = "mcp.token.update"
	// AuditActionTokenDelete 为管理员撤销/删除 MCP token 审计动作（D6）。
	AuditActionTokenDelete = "mcp.token.delete"
)

// AllCategories 返回 M6c 支持的全部 6 个 MCP 工具类别（固定顺序）。
var AllCategories = []string{
	CategoryDiagnostics,
	CategoryLink,
	CategoryTraffic,
	CategoryDevices,
	CategoryExposure,
	CategoryAudit,
}

var (
	// ErrInvalidInput 表示请求参数不合法或超出 D7 上限。
	ErrInvalidInput = errors.New("invalid mcp input")
	// ErrNotFound 表示目标 token 或工具或业务对象不存在。
	ErrNotFound = errors.New("mcp resource not found")
	// ErrConflict 表示 token 名称重复等冲突。
	ErrConflict = errors.New("mcp resource conflict")
	// ErrUnauthorized 表示 MCP token 缺失、格式错误、不存在、已停用、已撤销或已过期。
	ErrUnauthorized = errors.New("invalid or unauthorized mcp token")
	// ErrForbidden 表示当前 MCP token 未被授权访问目标工具类别。
	ErrForbidden = errors.New("mcp tool category not allowed for token")
	// ErrRateLimited 表示当前 MCP token 超出每分钟 60 次调用限流。
	ErrRateLimited = errors.New("mcp rate limit exceeded")
	// ErrReaderUnavailable 表示对应模块的只读数据适配器未注入。
	ErrReaderUnavailable = errors.New("mcp module reader unavailable")
)

// TokenDTO 为 mcp_tokens 对外返回的只读视图（永不含 token_hash 与明文 token）。
type TokenDTO struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	TokenPrefix string   `json:"token_prefix"`
	Categories  []string `json:"categories"`
	Enabled     bool     `json:"enabled"`
	ExpiresAt   string   `json:"expires_at,omitempty"`
	LastUsedAt  string   `json:"last_used_at,omitempty"`
	CreatedBy   string   `json:"created_by,omitempty"`
	Created     string   `json:"created"`
	Updated     string   `json:"updated"`
}

// CreateTokenInput 为 POST /api/mcp/tokens 的请求体（D6/D10）。
type CreateTokenInput struct {
	Name                   string   `json:"name"`
	Categories             []string `json:"categories"`
	ExpiresAt              string   `json:"expires_at,omitempty"`
	AcknowledgeDataSharing bool     `json:"acknowledge_data_sharing"`
}

// CreateTokenResult 为创建 token 成功时的一次性响应，仅此次返回明文 token（D6）。
type CreateTokenResult struct {
	Token          TokenDTO `json:"token"`
	PlaintextToken string   `json:"plaintext_token"`
}

// UpdateTokenInput 为 PATCH /api/mcp/tokens/{id} 的部分更新请求体。
type UpdateTokenInput struct {
	Name           *string   `json:"name,omitempty"`
	Categories     *[]string `json:"categories,omitempty"`
	Enabled        *bool     `json:"enabled,omitempty"`
	ExpiresAt      *string   `json:"expires_at,omitempty"`
	ClearExpiresAt bool      `json:"clear_expires_at,omitempty"`
}

// ToolAnnotations 对应 MCP 协议 ToolAnnotations（D3(a) 全部只读）。
type ToolAnnotations struct {
	ReadOnlyHint    bool  `json:"readOnlyHint"`
	DestructiveHint *bool `json:"destructiveHint"`
	IdempotentHint  bool  `json:"idempotentHint"`
	OpenWorldHint   *bool `json:"openWorldHint"`
}

// ToolDescriptor 描述服务端暴露给客户端的单个只读 MCP 工具元数据。
type ToolDescriptor struct {
	Name        string          `json:"name"`
	Category    string          `json:"category"`
	Description string          `json:"description"`
	InputSchema json.RawMessage `json:"input_schema"`
	Annotations ToolAnnotations `json:"annotations"`
}

// ToolsListResponse 为 GET /api/mcp/v1/tools 的返回体。
type ToolsListResponse struct {
	Tools []ToolDescriptor `json:"tools"`
}

// CallOutcome 描述单次工具执行的序列化输出及审计统计。
type CallOutcome struct {
	Payload   json.RawMessage
	ItemCount int
	Truncated bool
}

// -----------------------------------------------------------------------------
// D3(b) 窄只读 Reader 接口（仅包含 Get/List/Query 只读查询方法，禁止任何写方法）
// -----------------------------------------------------------------------------

// DiagnosticsReader 只读访问 netdiag 已存储报告与环境画像（不触发诊断）。
type DiagnosticsReader interface {
	GetLatestNetworkProfile(ctx context.Context) (map[string]any, error)
	ListNetworkReports(ctx context.Context, limit int) ([]map[string]any, int, error)
}

// LinkReader 只读访问 M6a 链路诊断已存储状态与样本（不触发探测）。
type LinkReader interface {
	GetLinkStatus(ctx context.Context) (map[string]any, error)
	QueryLinkSamples(ctx context.Context, targetID, path string, from, to time.Time) (map[string]any, error)
}

// TrafficReader 只读访问流量统计汇总、排行、趋势与 M7 入站流量（不触发 favicon/GeoIP 外网请求）。
type TrafficReader interface {
	GetTrafficSummary(ctx context.Context, instance string, from, to *time.Time) (map[string]any, error)
	GetTrafficTop(ctx context.Context, instance, dimension string, from, to *time.Time, limit int) (map[string]any, error)
	GetTrafficTrend(ctx context.Context, instance string, from, to *time.Time) (map[string]any, error)
	GetInboundTraffic(ctx context.Context, scope, id string, from, to *time.Time, limit int) (map[string]any, error)
}

// DevicesReader 只读访问已存储的设备清单、单设备观测记录与逻辑拓扑（不登录光猫或扫描局域网）。
type DevicesReader interface {
	ListDevices(ctx context.Context) ([]map[string]any, error)
	GetDevice(ctx context.Context, id string, obsLimit int) (map[string]any, error)
	GetTopology(ctx context.Context) (map[string]any, error)
}

// ExposureReader 只读访问已存储的 Exposure 列表/详情与 frp 隧道连接状态（不刷新健康状态、不发 SOAP、不导出配置）。
type ExposureReader interface {
	ListExposures(ctx context.Context) ([]map[string]any, error)
	GetExposure(ctx context.Context, id string) (map[string]any, error)
	GetTunnelStatus(ctx context.Context) (map[string]any, error)
}

// AuditReader 只读访问已存储的审计日志。
type AuditReader interface {
	ListAuditLogs(ctx context.Context, module, actionPrefix string, from, to *time.Time, limit int) ([]map[string]any, int, error)
}

// Readers 汇总全部 6 类只读数据接口。
type Readers struct {
	Diagnostics DiagnosticsReader
	Link        LinkReader
	Traffic     TrafficReader
	Devices     DevicesReader
	Exposure    ExposureReader
	Audit       AuditReader
}

func boolPtr(v bool) *bool { return &v }

// IsValidCategory 检查类别是否属于 M6c 合法的 6 个工具类别之一。
func IsValidCategory(c string) bool {
	switch c {
	case CategoryDiagnostics, CategoryLink, CategoryTraffic, CategoryDevices, CategoryExposure, CategoryAudit:
		return true
	default:
		return false
	}
}
