// Package mihomo 提供受管 mihomo 实例元数据管理、只读 controller HTTP/WebSocket 客户端
// 以及按实例复用的 /connections 快照订阅 Hub（供流量采集和后续代理控制台共享）。
//
// Connection snapshot data structures and counter normalization are ported from
// foru17/neko-master@a45e01de4f78 (MIT License).
package mihomo

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strings"
	"sync/atomic"
	"time"
)

var instanceMutationSeqCounter atomic.Uint64

// NextInstanceMutationSeq 返回进程内单调递增的实例写事务逻辑序号，
// 供实例更新事务与下游内存告警回退在事务边界严格偏序对齐（事务内仅原子递增，不修改任何内存映射）。
func NextInstanceMutationSeq() uint64 {
	return instanceMutationSeqCounter.Add(1)
}

const (
	// ModuleName 为 mihomo 模块名称（用于审计与密钥库调用方标记）。
	ModuleName = "mihomo"
	// DefaultSampleIntervalMS 为默认 /connections WebSocket 采样间隔（1000ms，与 neko-master 逐字节一致）。
	DefaultSampleIntervalMS = 1000
	// FastSampleIntervalMS 为可选高频 /connections WebSocket 采样间隔（500ms）。
	FastSampleIntervalMS = 500
)

// NormalizeSampleIntervalMS 将数据库中的采样间隔归一化（空值或 0 按默认 1000ms 处理）。
func NormalizeSampleIntervalMS(v int) int {
	if v == FastSampleIntervalMS {
		return FastSampleIntervalMS
	}
	return DefaultSampleIntervalMS
}

// ValidateSampleIntervalMS 严格校验用户传入的采样间隔：仅允许 1000 或 500，其余一律拒绝。
func ValidateSampleIntervalMS(v int) (int, error) {
	if v == DefaultSampleIntervalMS || v == FastSampleIntervalMS {
		return v, nil
	}
	return 0, fmt.Errorf("%w: sample_interval_ms must be 1000 or 500", ErrInvalidInput)
}

var (
	// ErrNotFound 表示目标 mihomo 实例不存在。
	ErrNotFound = errors.New("mihomo instance not found")
	// ErrInvalidInput 表示请求参数不合法。
	ErrInvalidInput = errors.New("invalid mihomo instance input")
	// ErrConflict 表示实例名称冲突。
	ErrConflict = errors.New("mihomo instance conflict")
	// ErrWriteMethodForbidden 表示尝试通过只读客户端向 mihomo controller 发送非 GET 方法。
	ErrWriteMethodForbidden = errors.New("mihomo controller write operations are forbidden (only GET is allowed)")
)

// InstanceDTO 表示对外返回的 mihomo 实例元数据（绝不含凭据明文）。
type InstanceDTO struct {
	ID                       string `json:"id"`
	Name                     string `json:"name"`
	ControllerURL            string `json:"controller_url"`
	ControllerURLNeedsResave bool   `json:"controller_url_needs_resave,omitempty"`
	Secret                   string `json:"secret"`
	SecretName               string `json:"secret_name,omitempty"`
	ConfigPath               string `json:"config_path"`
	ReloadPath               string `json:"reload_path"`
	ManageConfig             bool   `json:"manage_config"`
	AutoApplyOwned           bool   `json:"auto_apply_owned"`
	Enabled                  bool   `json:"enabled"`
	CollectTraffic           bool   `json:"collect_traffic"`
	SampleIntervalMS         int    `json:"sample_interval_ms"`
	Created                  string `json:"created"`
	Updated                  string `json:"updated"`
	// MutationSeq 记录产生本快照的 SQLite 写事务单调序号（仅内部后置钩子使用，不序列化到 API JSON）。
	MutationSeq uint64 `json:"-"`
}

// OptionalString 区分 JSON 字段「未传（保留原值）」「显式传 null 或空串（清空）」与「显式传非空串（更新）」。
type OptionalString struct {
	Set   bool
	Value string
}

// UnmarshalJSON 在字段出现在 JSON 对象中时将 Set 置为 true；null 与 "" 均解码为空字符串。
func (o *OptionalString) UnmarshalJSON(data []byte) error {
	o.Set = true
	trimmed := strings.TrimSpace(string(data))
	if trimmed == "" || trimmed == "null" {
		o.Value = ""
		return nil
	}
	var s string
	if err := json.Unmarshal(data, &s); err != nil {
		return err
	}
	o.Value = s
	return nil
}

// MarshalJSON 序列化为 JSON 字符串。
func (o OptionalString) MarshalJSON() ([]byte, error) {
	return json.Marshal(o.Value)
}

// InstanceInput 定义创建或更新 mihomo 实例的请求体。
// 更新时，未传入 secret、config_path 或 reload_path 将保留原值；显式传入 "" 或 null 才会清空。
type InstanceInput struct {
	Name             string         `json:"name"`
	ControllerURL    string         `json:"controller_url"`
	Secret           OptionalString `json:"secret"`
	ConfigPath       OptionalString `json:"config_path"`
	ReloadPath       OptionalString `json:"reload_path"`
	ManageConfig     *bool          `json:"manage_config,omitempty"`
	AutoApplyOwned   *bool          `json:"auto_apply_owned,omitempty"`
	Enabled          *bool          `json:"enabled,omitempty"`
	CollectTraffic   *bool          `json:"collect_traffic,omitempty"`
	SampleIntervalMS *int           `json:"sample_interval_ms,omitempty"`
}

// VersionInfo 表示 mihomo controller GET /version 返回信息。
type VersionInfo struct {
	Version string `json:"version"`
	Meta    bool   `json:"meta,omitempty"`
	Premium bool   `json:"premium,omitempty"`
}

// TestResult 表示实例连通性测试结果。
type TestResult struct {
	OK        bool         `json:"ok"`
	LatencyMS int64        `json:"latency_ms"`
	Version   *VersionInfo `json:"version,omitempty"`
	Error     string       `json:"error,omitempty"`
}

// ConnectionMetadata 描述 mihomo /connections 推送的单条连接元数据。
type ConnectionMetadata struct {
	Network           string `json:"network"`
	Type              string `json:"type"`
	SourceIP          string `json:"sourceIP"`
	DestinationIP     string `json:"destinationIP"`
	SourcePort        string `json:"sourcePort"`
	DestinationPort   string `json:"destinationPort"`
	InboundIP         string `json:"inboundIP"`
	InboundPort       string `json:"inboundPort"`
	InboundName       string `json:"inboundName"`
	InboundUser       string `json:"inboundUser"`
	Host              string `json:"host"`
	DNSMode           string `json:"dnsMode"`
	UID               int    `json:"uid"`
	Process           string `json:"process"`
	ProcessPath       string `json:"processPath"`
	SpecialProxy      string `json:"specialProxy"`
	SpecialRules      string `json:"specialRules"`
	RemoteDestination string `json:"remoteDestination"`
	DSCP              int    `json:"dscp"`
	SniffHost         string `json:"sniffHost"`
}

// Connection 表示归一化后的单条活动连接快照。
type Connection struct {
	ID          string             `json:"id"`
	Metadata    ConnectionMetadata `json:"metadata"`
	Upload      int64              `json:"upload"`
	Download    int64              `json:"download"`
	Start       string             `json:"start"`
	Chains      []string           `json:"chains"`
	Rule        string             `json:"rule"`
	RulePayload string             `json:"rulePayload"`
}

// ConnectionsData 表示一次 mihomo /connections WebSocket 帧的完整内容。
type ConnectionsData struct {
	DownloadTotal int64        `json:"downloadTotal"`
	UploadTotal   int64        `json:"uploadTotal"`
	Connections   []Connection `json:"connections"`
	Memory        int64        `json:"memory,omitempty"`
}

// UnmarshalJSON 兼容 Clash/mihomo 数值计数器与 Stash 风格 {current, max, total, last} 对象计数器，
// 同时兼容数字型与字符串型 connection id（行为与 neko-master normalizeConnections 保持一致）。
func (c *Connection) UnmarshalJSON(data []byte) error {
	var raw struct {
		ID          json.RawMessage    `json:"id"`
		Metadata    ConnectionMetadata `json:"metadata"`
		Upload      json.RawMessage    `json:"upload"`
		Download    json.RawMessage    `json:"download"`
		Start       json.RawMessage    `json:"start"`
		Chains      []string           `json:"chains"`
		Rule        string             `json:"rule"`
		RulePayload string             `json:"rulePayload"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}

	c.ID = parseFlexibleID(raw.ID)
	c.Metadata = raw.Metadata
	c.Upload = parseFlexibleCounter(raw.Upload)
	c.Download = parseFlexibleCounter(raw.Download)
	c.Start = parseFlexibleStart(raw.Start)
	c.Chains = raw.Chains
	c.Rule = raw.Rule
	c.RulePayload = raw.RulePayload
	return nil
}

func parseFlexibleID(raw json.RawMessage) string {
	s := strings.TrimSpace(string(raw))
	if s == "" || s == "null" {
		return ""
	}
	var str string
	if err := json.Unmarshal(raw, &str); err == nil {
		return str
	}
	var num json.Number
	dec := json.NewDecoder(strings.NewReader(s))
	dec.UseNumber()
	if err := dec.Decode(&num); err == nil {
		return num.String()
	}
	return ""
}

const maxFlexibleStartNumberLen = 128

func parseFlexibleStart(raw json.RawMessage) string {
	b := trimJSONSpace(raw)
	if len(b) == 0 || (len(b) == 4 && string(b) == "null") {
		return ""
	}
	if b[0] == '"' {
		var str string
		if err := json.Unmarshal(b, &str); err == nil {
			return str
		}
		return ""
	}
	// 外层 json.Unmarshal 已校验 RawMessage 边界；直接按 RFC 8259 数字语法做零额外分配扫描，
	// 保留正 JSON 裸数字的原始十进制文本（含小数秒与超过 2^53 的大整数），
	// 与字符串表示统一交由下游 ParseConnectionStartMS 执行同口径有界归一化。
	if isPositiveJSONNumberBytes(b) {
		return string(b)
	}
	return ""
}

func trimJSONSpace(b []byte) []byte {
	start := 0
	for start < len(b) && isJSONSpace(b[start]) {
		start++
	}
	end := len(b)
	for end > start && isJSONSpace(b[end-1]) {
		end--
	}
	return b[start:end]
}

func isJSONSpace(c byte) bool {
	return c == ' ' || c == '\t' || c == '\n' || c == '\r'
}

// isPositiveJSONNumberBytes 按 RFC 8259 严格校验字节切片是否为单个正有限语法的 JSON 数字（零分配、长度有界）。
func isPositiveJSONNumberBytes(b []byte) bool {
	n := len(b)
	if n == 0 || n > maxFlexibleStartNumberLen {
		return false
	}
	i := 0
	hasNonZero := false

	switch {
	case b[i] == '0':
		i++
	case b[i] >= '1' && b[i] <= '9':
		hasNonZero = true
		i++
		for i < n && b[i] >= '0' && b[i] <= '9' {
			i++
		}
	default:
		return false
	}

	if i < n && b[i] == '.' {
		i++
		fracStart := i
		for i < n && b[i] >= '0' && b[i] <= '9' {
			if b[i] != '0' {
				hasNonZero = true
			}
			i++
		}
		if i == fracStart {
			return false
		}
	}

	if i < n && (b[i] == 'e' || b[i] == 'E') {
		i++
		if i < n && (b[i] == '+' || b[i] == '-') {
			i++
		}
		expStart := i
		for i < n && b[i] >= '0' && b[i] <= '9' {
			i++
		}
		if i == expStart {
			return false
		}
	}

	return i == n && hasNonZero
}

func parseFlexibleCounter(raw json.RawMessage) int64 {
	s := strings.TrimSpace(string(raw))
	if s == "" || s == "null" {
		return 0
	}
	var num float64
	if err := json.Unmarshal(raw, &num); err == nil {
		if math.IsNaN(num) || math.IsInf(num, 0) || num < 0 {
			return 0
		}
		return int64(num)
	}
	var obj struct {
		Total float64 `json:"total"`
	}
	if err := json.Unmarshal(raw, &obj); err == nil {
		if math.IsNaN(obj.Total) || math.IsInf(obj.Total, 0) || obj.Total < 0 {
			return 0
		}
		return int64(obj.Total)
	}
	return 0
}

// Snapshot 封装从 mihomo /connections 收到的一次归一化连接快照及其接收时间。
// SessionID 与 CompleteSeq 由 Hub 在生产端按 WS 会话与完整快照帧（Data.Connections != nil）单调递增，
// 仅含 memory 的心跳帧不递增 CompleteSeq（保持为 0），供慢消费者准确区分连续观测、完整帧遗漏与重连断档。
type Snapshot struct {
	InstanceID  string
	ReceivedAt  time.Time
	Data        *ConnectionsData
	SessionID   uint64
	CompleteSeq uint64
}

// HubInstanceStatus 描述 Hub 中某个 mihomo 实例的实时连接与订阅指标。
type HubInstanceStatus struct {
	InstanceID       string    `json:"instance_id"`
	Connected        bool      `json:"connected"`
	SubscriberCount  int       `json:"subscriber_count"`
	ReconnectCount   int64     `json:"reconnect_count"`
	DroppedSnapshots int64     `json:"dropped_snapshots"`
	LastMessageAt    time.Time `json:"last_message_at,omitempty"`
	LastError        string    `json:"last_error,omitempty"`
	LastErrorCode    string    `json:"last_error_code,omitempty"`
}
