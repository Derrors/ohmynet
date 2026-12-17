// Package managed 实现 mihomo 配置文件的声明式托管块管理（M3a §2）：
// 基于 yaml.v3 Node 定位并在原始字节上仅增删带 # ohmynet:managed 标记的行，
// 配合 Reconciler、加密快照、受限写客户端与写后校验完成安全重载与回滚。
package managed

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"

	"github.com/Derrors/ohmynet/internal/mihomo/managedspec"
)

const (
	// ModuleName 为 Reconciler 路由、密钥库作用域与快照归属使用的模块标识。
	ModuleName = "mihomo_config"

	// 托管条目类型枚举（复用 managedspec 唯一来源）。
	KindRuleDirect   = managedspec.KindRuleDirect
	KindFakeIPFilter = managedspec.KindFakeIPFilter
	KindRouteExclude = managedspec.KindRouteExclude

	// 托管行尾标记前缀。
	ManagedMarkerPrefix = "# ohmynet:managed"
	// 自动新建托管段落键的行尾标记（在全部托管条目移除后一并清理以实现逐字节恢复）。
	ManagedSectionMarker = "# ohmynet:managed-section"
)

var (
	// ErrNotFound 表示目标实例、托管条目、Plan 或快照不存在。
	ErrNotFound = errors.New("mihomo managed resource not found")
	// ErrInvalidInput 表示请求参数、托管值或配置文件前置条件不合法。
	ErrInvalidInput = errors.New("invalid mihomo managed input")
	// ErrConflict 表示唯一约束冲突或只读外部托管对象不允许修改。
	ErrConflict = errors.New("mihomo managed conflict")
	// ErrManageConfigDisabled 表示实例未开启 manage_config，拒绝 Plan/Apply。
	ErrManageConfigDisabled = errors.New("mihomo instance has manage_config disabled")
	// ErrConfigModifiedExternally 表示执行 Apply 前配置文件哈希已变化。
	ErrConfigModifiedExternally = errors.New("config file was modified externally since plan generation")
	// ErrUnsupportedYAML 表示目标 YAML 结构不受支持（多文档、流式目标列表、带锚点/别名的目标列表等）。
	ErrUnsupportedYAML = errors.New("unsupported mihomo yaml structure")
	// ErrWriteMethodForbidden 表示尝试通过写客户端调用白名单之外的 HTTP 方法或路径。
	ErrWriteMethodForbidden = errors.New("mihomo config client method or path is forbidden")
	// ErrPlanExpired 表示待执行的 Plan 不存在或已过期。
	ErrPlanExpired = errors.New("plan not found or expired")
	// ErrVerifyFailed 表示重载后写后校验（GET /rules）未通过。
	ErrVerifyFailed = errors.New("post-reload verification failed")
	// ErrManualRollbackRequired 表示回滚时发现文件在写入后又被外部修改，需要人工使用加密快照恢复。
	ErrManualRollbackRequired = errors.New("manual rollback required")
	// ErrEditInvariantViolation 表示写回前不变量校验未通过（非托管字节或非托管列表顺序发生变化），已中止写入（B1）。
	ErrEditInvariantViolation = errors.New("managed config edit invariant check failed")
	// ErrDependencyMissing 表示必需的跨模块依赖尚未通过装配注入。
	ErrDependencyMissing = errors.New("mihomo managed required dependency not configured")
)

// 结构化告警码与漂移码（M13：由前端按当前语言环境翻译，后端不再输出写死中文）。
const (
	WarnReloadTunInterrupt       = "mihomo.reload_tun_interrupt"
	WarnStoreSelectedDisabled    = "mihomo.store_selected_disabled"
	WarnUnmanagedDuplicateSkip   = "mihomo.unmanaged_duplicate_skipped"
	WarnFakeIPWhitelistSkipped   = "mihomo.fake_ip_whitelist_skipped"
	WarnEnhancedModeNotFakeIP    = "mihomo.enhanced_mode_not_fake_ip"
	WarnTunDisabledSkipped       = "mihomo.tun_disabled_skipped"
	WarnRollbackRevertsUnmanaged = "mihomo.rollback_reverts_unmanaged"
	WarnRollbackDBOutOfSync      = "mihomo.rollback_db_out_of_sync"
	WarnRollbackStoreSelectedOff = "mihomo.rollback_store_selected_disabled"

	DriftCodeMissingInFile      = "mihomo.drift.missing_in_file"
	DriftCodeModifiedExternally = "mihomo.drift.modified_externally"
	DriftCodeOrphanInFile       = "mihomo.drift.orphan_in_file"

	// Apply 步骤告警码与失败/人工介入错误码（前端统一经 m3aWarnings.* 翻译）
	WarnSelectorQueryFailed       = "mihomo.selector_query_failed"
	WarnSelectorOptionMissing     = "mihomo.selector_option_missing"
	WarnSelectorRestoreFailed     = "mihomo.selector_restore_failed"
	WarnProxyApplyStateReadFailed = "mihomo.proxy_apply_state_read_failed"
	WarnProxyApplyStateSaveFailed = "mihomo.proxy_apply_state_save_failed"

	ErrCodeVerifyMissingDirectRules   = "mihomo.verify_missing_direct_rules"
	ErrCodeManualRollbackReadFailed   = "mihomo.manual_rollback_read_failed"
	ErrCodeManualRollbackExternalEdit = "mihomo.manual_rollback_external_edit"
)

// WarningItem 表示带告警码与参数的结构化告警（复用 managedspec 唯一定义）。
type WarningItem = managedspec.WarningItem

// FormatPlanWarns 将结构化告警转成仅含告警码与参数的纯文本列表（用于 reconciler.Plan.Warns）。
func FormatPlanWarns(items []WarningItem) []string {
	if len(items) == 0 {
		return nil
	}
	out := make([]string, 0, len(items))
	for _, w := range items {
		out = append(out, w.Code)
	}
	return out
}

// Entry 表示持久化的一条声明式托管条目。
type Entry struct {
	ID       string `json:"id"`
	Instance string `json:"instance"`
	Kind     string `json:"kind"`
	Value    string `json:"value"`
	OwnedBy  string `json:"owned_by"`
	Note     string `json:"note"`
	Enabled  bool   `json:"enabled"`
	Created  string `json:"created"`
	Updated  string `json:"updated"`
}

// EntryInput 表示新建或更新托管条目的输入。
type EntryInput struct {
	Kind    string `json:"kind"`
	Value   string `json:"value"`
	Note    string `json:"note"`
	Enabled *bool  `json:"enabled,omitempty"`
}

// EntryChange 表示按条目展示的变更预览项（绝不包含文件正文或 diff 上下文行）。
type EntryChange struct {
	Section  string `json:"section"`
	Kind     string `json:"kind"`
	Action   string `json:"action"` // add | remove
	Value    string `json:"value"`
	Rendered string `json:"rendered"`
	OwnedBy  string `json:"owned_by,omitempty"`
}

// ManagedItem 表示从配置文件中解析出的一条带 # ohmynet:managed 标记的条目。
type ManagedItem struct {
	Section  string `json:"section"`
	Kind     string `json:"kind"`
	Value    string `json:"value"`
	Rendered string `json:"rendered"`
	OwnedBy  string `json:"owned_by,omitempty"`
	Line     int    `json:"line"`
}

// DriftItem 表示配置文件与数据库对比发现的单条漂移项（使用结构化 code + params 由前端翻译，M13）。
type DriftItem struct {
	Type     string         `json:"type"` // missing_in_file | modified_externally | orphan_in_file
	Section  string         `json:"section"`
	Kind     string         `json:"kind"`
	Value    string         `json:"value"`
	Rendered string         `json:"rendered"`
	OwnedBy  string         `json:"owned_by,omitempty"`
	Code     string         `json:"code"`
	Params   map[string]any `json:"params,omitempty"`
}

// ObserveReport 表示对单个 mihomo 实例配置文件的观测与漂移对比结果（不含文件正文）。
type ObserveReport struct {
	InstanceID   string        `json:"instance_id"`
	InstanceName string        `json:"instance_name"`
	ConfigPath   string        `json:"config_path"`
	ManageConfig bool          `json:"manage_config"`
	FileSHA256   string        `json:"file_sha256,omitempty"`
	FileEntries  []ManagedItem `json:"file_entries"`
	Drifts       []DriftItem   `json:"drifts"`
	InSync       bool          `json:"in_sync"`
	Warnings     []WarningItem `json:"warnings,omitempty"`
	Error        string        `json:"error,omitempty"`
}

// SnapshotSummary 表示对外返回的加密快照元数据（永不返回 content）。
type SnapshotSummary struct {
	ID          string `json:"id"`
	Target      string `json:"target"`
	ContentHash string `json:"content_hash"`
	Encrypted   bool   `json:"encrypted"`
	Parent      string `json:"parent"`
	CreatedBy   string `json:"created_by"`
	AppliedAt   string `json:"applied_at,omitempty"`
	Note        string `json:"note"`
	Created     string `json:"created"`
}

// PlanPreviewResponse 表示预览（应用或回滚）接口的返回体，严禁包含任何文件正文或 diff 上下文。
type PlanPreviewResponse struct {
	PlanID                string        `json:"plan_id"`
	InstanceID            string        `json:"instance_id"`
	InstanceName          string        `json:"instance_name"`
	Target                string        `json:"target"`
	Mode                  string        `json:"mode"` // apply | rollback
	RollbackSnapshotID    string        `json:"rollback_snapshot_id,omitempty"`
	BeforeSHA256          string        `json:"before_sha256"`
	AfterSHA256           string        `json:"after_sha256"`
	Noop                  bool          `json:"noop"`
	UnmanagedChangedLines int           `json:"unmanaged_changed_lines,omitempty"`
	Changes               []EntryChange `json:"changes"`
	Warnings              []WarningItem `json:"warnings"`
}

// ApplyRequest 表示执行已预览 Plan 的请求体。
type ApplyRequest struct {
	PlanID string `json:"plan_id"`
}

// ValidateAndNormalizeEntry 校验并规范化托管条目的 kind 和 value（M3a §2.1）。
func ValidateAndNormalizeEntry(kind, rawValue string) (string, string, error) {
	k := strings.ToLower(strings.TrimSpace(kind))
	v := strings.TrimSpace(rawValue)
	if v == "" {
		return "", "", fmt.Errorf("%w: value is required", ErrInvalidInput)
	}
	if hasForbiddenControlOrComment(v) {
		return "", "", fmt.Errorf("%w: value contains forbidden whitespace, control, quote, or comment characters", ErrInvalidInput)
	}

	switch k {
	case KindRuleDirect:
		if strings.Contains(v, ",") {
			return "", "", fmt.Errorf("%w: rule_direct value must not contain commas", ErrInvalidInput)
		}
		dom := strings.ToLower(strings.TrimSuffix(v, "."))
		if !isValidDomainName(dom) {
			return "", "", fmt.Errorf("%w: rule_direct value %q is not a valid domain", ErrInvalidInput, rawValue)
		}
		return k, dom, nil

	case KindFakeIPFilter:
		if strings.Contains(v, ",") {
			return "", "", fmt.Errorf("%w: fake_ip_filter value must not contain commas", ErrInvalidInput)
		}
		norm := strings.ToLower(strings.TrimSuffix(v, "."))
		checkDom := norm
		if strings.HasPrefix(norm, "+.") {
			checkDom = strings.TrimPrefix(norm, "+.")
		} else if strings.HasPrefix(norm, "*.") {
			checkDom = strings.TrimPrefix(norm, "*.")
		}
		if !isValidFakeIPDomain(checkDom) {
			return "", "", fmt.Errorf("%w: fake_ip_filter value %q is not a valid domain or wildcard (+.example.com / *.example.com)", ErrInvalidInput, rawValue)
		}
		return k, norm, nil

	case KindRouteExclude:
		if ip, err := netip.ParseAddr(v); err == nil {
			ip = ip.Unmap()
			bits := 32
			if ip.Is6() {
				bits = 128
			}
			return k, netip.PrefixFrom(ip, bits).String(), nil
		}
		pfx, err := netip.ParsePrefix(v)
		if err != nil {
			return "", "", fmt.Errorf("%w: route_exclude value %q must be a valid IP or CIDR", ErrInvalidInput, rawValue)
		}
		if pfx.Addr().Is4In6() {
			return "", "", fmt.Errorf("%w: IPv4-mapped IPv6 prefix %q is not allowed", ErrInvalidInput, rawValue)
		}
		return k, pfx.Masked().String(), nil

	default:
		return "", "", fmt.Errorf("%w: unsupported kind %q (allowed: %s, %s, %s)", ErrInvalidInput, kind, KindRuleDirect, KindFakeIPFilter, KindRouteExclude)
	}
}

// RenderEntryValue 返回托管条目在 YAML 列表中的标准标量值文本（不含前导 "- " 与行尾注释）。
func RenderEntryValue(kind, normValue string) string {
	switch kind {
	case KindRuleDirect:
		return fmt.Sprintf("DOMAIN,%s,DIRECT", normValue)
	default:
		return normValue
	}
}

// SectionForKind 返回托管条目对应的 YAML 配置路径。
func SectionForKind(kind string) string {
	switch kind {
	case KindRuleDirect:
		return "rules"
	case KindFakeIPFilter:
		return "dns.fake-ip-filter"
	case KindRouteExclude:
		return "tun.route-exclude-address"
	default:
		return ""
	}
}

func hasForbiddenControlOrComment(s string) bool {
	for _, r := range s {
		if r <= 0x20 || r == 0x7f || r == '#' || r == '\'' || r == '"' || r == '\\' {
			return true
		}
	}
	return false
}

func isValidDomainName(dom string) bool {
	if dom == "" || len(dom) > 253 || !strings.Contains(dom, ".") {
		return false
	}
	return validateDomainLabels(dom)
}

func isValidFakeIPDomain(dom string) bool {
	if dom == "" || len(dom) > 253 {
		return false
	}
	// 允许如 *.lan（剥离 *. 后为单标签 lan）以及普通多标签域名
	return validateDomainLabels(dom)
}

func validateDomainLabels(dom string) bool {
	if strings.HasPrefix(dom, ".") || strings.HasSuffix(dom, ".") {
		return false
	}
	labels := strings.Split(dom, ".")
	for _, lbl := range labels {
		if len(lbl) == 0 || len(lbl) > 63 {
			return false
		}
		if lbl[0] == '-' || lbl[len(lbl)-1] == '-' {
			return false
		}
		for i := 0; i < len(lbl); i++ {
			c := lbl[i]
			ok := (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_'
			if !ok {
				return false
			}
		}
	}
	return true
}
