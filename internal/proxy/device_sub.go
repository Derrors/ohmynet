package proxy

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Derrors/ohmynet/internal/core/audit"
	"github.com/Derrors/ohmynet/migrations"

	"ganigeorgiev.com/pocketbase/dbx"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

const (
	subTokenRawBytes       = 32
	subTokenPrefixLen      = 6
	subFailWindow          = 1 * time.Minute
	subMaxFailsPerIPPerMin = 10
	subBanDuration         = 10 * time.Minute
	subRateLimiterMaxKeys  = 4096
	subAuditMaxUARunes     = 64

	// nasConfigDriftWarningMessage 为 A3 指定的外部漂移预览告警文案。
	nasConfigDriftWarningMessage = "NAS 当前配置与已部署记录不一致"
)

var (
	subNotFoundBody    = []byte("not found\n")
	subRateLimitedBody = []byte("too many requests\n")
)

// DeviceSubscriptionDTO 为管理端返回的设备订阅视图（绝不含 token_hash 或明文 token，D7）。
type DeviceSubscriptionDTO struct {
	ID                       string   `json:"id"`
	Instance                 string   `json:"instance"`
	InstanceName             string   `json:"instance_name,omitempty"`
	Name                     string   `json:"name"`
	Device                   string   `json:"device,omitempty"`
	DeviceName               string   `json:"device_name,omitempty"`
	TokenPrefix              string   `json:"token_prefix"`
	Enabled                  bool     `json:"enabled"`
	Format                   string   `json:"format"`
	Template                 string   `json:"template,omitempty"`
	IncludeUpstreamURLs      bool     `json:"include_upstream_urls"`
	IncludeGroups            []string `json:"include_groups"`
	ExcludeRulesWithPolicies []string `json:"exclude_rules_with_policies"`
	UpdateIntervalHours      int      `json:"update_interval_hours"`
	LastFetchedAt            string   `json:"last_fetched_at,omitempty"`
	LastFetchedIP            string   `json:"last_fetched_ip,omitempty"`
	FetchCount               int      `json:"fetch_count"`
	RotatedAt                string   `json:"rotated_at,omitempty"`
	Created                  string   `json:"created,omitempty"`
	Updated                  string   `json:"updated,omitempty"`
}

// DeviceSubscriptionWithTokenDTO 仅在创建与轮换时返回一次明文 token（D7）。
type DeviceSubscriptionWithTokenDTO struct {
	DeviceSubscriptionDTO
	Token string `json:"token"`
}

// DeviceSubscriptionInput 为创建与更新按设备订阅的请求体。
type DeviceSubscriptionInput struct {
	Name                     string   `json:"name"`
	Device                   string   `json:"device,omitempty"`
	Enabled                  *bool    `json:"enabled,omitempty"`
	Format                   string   `json:"format"`
	Template                 string   `json:"template,omitempty"`
	IncludeUpstreamURLs      bool     `json:"include_upstream_urls"`
	IncludeGroups            []string `json:"include_groups,omitempty"`
	ExcludeRulesWithPolicies []string `json:"exclude_rules_with_policies,omitempty"`
	UpdateIntervalHours      *int     `json:"update_interval_hours,omitempty"`
}

// DeviceSubscriptionPreviewInput 允许在生成预览时临时覆盖未保存的表单字段。
type DeviceSubscriptionPreviewInput struct {
	Format                   *string   `json:"format,omitempty"`
	Template                 *string   `json:"template,omitempty"`
	IncludeUpstreamURLs      *bool     `json:"include_upstream_urls,omitempty"`
	IncludeGroups            *[]string `json:"include_groups,omitempty"`
	ExcludeRulesWithPolicies *[]string `json:"exclude_rules_with_policies,omitempty"`
}

// DeviceSubscriptionPreviewResponse 为按设备订阅「生成预览」的脱敏响应体（§5 / D5 / §3.3 / A3）。
type DeviceSubscriptionPreviewResponse struct {
	SubscriptionID    string           `json:"subscription_id"`
	Format            string           `json:"format"`
	RedactedYAML      string           `json:"redacted_yaml"`
	Warnings          []CompileWarning `json:"warnings"`
	DriftWarning      string           `json:"drift_warning,omitempty"`
	DeployedAt        string           `json:"deployed_at,omitempty"`
	UserInfoHeader    string           `json:"subscription_userinfo,omitempty"`
	InlineProxyCount  int              `json:"inline_proxy_count"`
	KeptProviderCount int              `json:"kept_provider_count"`
	GroupCount        int              `json:"group_count"`
	RuleCount         int              `json:"rule_count"`
	NeedsApply        bool             `json:"needs_apply,omitempty"`
}

// DeviceSubscriptionListResponse 汇总实例下全部设备订阅及已部署上下文（供 UI 展示与编辑）。
type DeviceSubscriptionListResponse struct {
	Items                 []DeviceSubscriptionDTO `json:"items"`
	ProxyMode             string                  `json:"proxy_mode"`
	HasDeployedArtifact   bool                    `json:"has_deployed_artifact"`
	DeployedAt            string                  `json:"deployed_at,omitempty"`
	DriftWarning          string                  `json:"drift_warning,omitempty"`
	DeployedGroups        []string                `json:"deployed_groups"`
	DefaultTemplate       string                  `json:"default_template"`
	ForbiddenTemplateKeys []string                `json:"forbidden_template_keys"`
}

// DeviceLinkedSubscriptionDTO 为设备页展示的最小非敏感订阅摘要（§5）。
type DeviceLinkedSubscriptionDTO struct {
	ID            string `json:"id"`
	Instance      string `json:"instance"`
	InstanceName  string `json:"instance_name,omitempty"`
	Name          string `json:"name"`
	TokenPrefix   string `json:"token_prefix"`
	Enabled       bool   `json:"enabled"`
	Format        string `json:"format"`
	LastFetchedAt string `json:"last_fetched_at,omitempty"`
	FetchCount    int    `json:"fetch_count"`
}

// -----------------------------------------------------------------------------
// /sub/ 有界每 IP 失败限速器（§3.4：每 IP 每分钟最多 10 次失败，超出后返回 429 持续 10 分钟，键数上限 4096）
// -----------------------------------------------------------------------------

type subFailEntry struct {
	fails       []time.Time
	bannedUntil time.Time
	lastSeen    time.Time
}

type subFailRateLimiter struct {
	mu      sync.Mutex
	maxKeys int
	entries map[string]*subFailEntry
}

func newSubFailRateLimiter(maxKeys int) *subFailRateLimiter {
	if maxKeys <= 0 {
		maxKeys = subRateLimiterMaxKeys
	}
	return &subFailRateLimiter{
		maxKeys: maxKeys,
		entries: make(map[string]*subFailEntry),
	}
}

func (l *subFailRateLimiter) keyCount() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.entries)
}

func (l *subFailRateLimiter) isBanned(ip string, now time.Time) (bool, int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	ent, ok := l.entries[ip]
	if !ok {
		return false, 0
	}
	if now.Before(ent.bannedUntil) {
		ent.lastSeen = now
		rem := int(math.Ceil(ent.bannedUntil.Sub(now).Seconds()))
		if rem < 1 {
			rem = 1
		}
		return true, rem
	}
	return false, 0
}

func (l *subFailRateLimiter) recordFailure(ip string, now time.Time) (bool, int) {
	l.mu.Lock()
	defer l.mu.Unlock()

	ent, exists := l.entries[ip]
	if !exists {
		if len(l.entries) >= l.maxKeys {
			l.evictLocked(now)
		}
		ent = &subFailEntry{}
		l.entries[ip] = ent
	}

	ent.lastSeen = now
	if now.Before(ent.bannedUntil) {
		rem := int(math.Ceil(ent.bannedUntil.Sub(now).Seconds()))
		if rem < 1 {
			rem = 1
		}
		return true, rem
	}

	cutoff := now.Add(-subFailWindow)
	keepFrom := 0
	for keepFrom < len(ent.fails) && !ent.fails[keepFrom].After(cutoff) {
		keepFrom++
	}
	ent.fails = append(ent.fails[keepFrom:], now)

	if len(ent.fails) > subMaxFailsPerIPPerMin {
		ent.bannedUntil = now.Add(subBanDuration)
		ent.fails = nil
		return true, int(subBanDuration.Seconds())
	}
	return false, 0
}

func (l *subFailRateLimiter) evictLocked(now time.Time) {
	cutoff := now.Add(-subFailWindow)
	for k, ent := range l.entries {
		if !now.Before(ent.bannedUntil) && ent.lastSeen.Before(cutoff) {
			delete(l.entries, k)
		}
	}
	for len(l.entries) >= l.maxKeys {
		var oldestKey string
		var oldestSeen time.Time
		first := true
		for k, ent := range l.entries {
			if first || ent.lastSeen.Before(oldestSeen) {
				oldestKey = k
				oldestSeen = ent.lastSeen
				first = false
			}
		}
		if first {
			break
		}
		delete(l.entries, oldestKey)
	}
}

// SubRateLimiterKeyCount 返回当前 /sub/ 失败限速器的键数（供测试验证键数上限，§6 #9）。
func (s *Service) SubRateLimiterKeyCount() int {
	if s.subLimit == nil {
		return 0
	}
	return s.subLimit.keyCount()
}

// SetSubPanicHookForTest 仅供 A4 内部单测注入 /sub/ handler panic 验证脱敏恢复。
func (s *Service) SetSubPanicHookForTest(fn func()) {
	s.subPanic = fn
}

// -----------------------------------------------------------------------------
// Token 生成与哈希（D7）
// -----------------------------------------------------------------------------

func generateDeviceSubToken() (plain, hashHex, prefix string, err error) {
	var raw [subTokenRawBytes]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", "", "", fmt.Errorf("generate device subscription token: %w", err)
	}
	plain = base64.RawURLEncoding.EncodeToString(raw[:])
	hashHex = hashDeviceSubToken(plain)
	prefix = plain[:subTokenPrefixLen]
	return plain, hashHex, prefix, nil
}

func hashDeviceSubToken(plain string) string {
	sum := sha256.Sum256([]byte(plain))
	return hex.EncodeToString(sum[:])
}

// -----------------------------------------------------------------------------
// 管理端 CRUD / 轮换 / 预览（§3.1 / §3.5 / A3）
// -----------------------------------------------------------------------------

func (s *Service) deviceSubRecordToDTO(ctx context.Context, r *core.Record, instName string) DeviceSubscriptionDTO {
	includeGroups := decodeJSONField[[]string](r, "include_groups")
	if includeGroups == nil {
		includeGroups = []string{}
	}
	excludePolicies := decodeJSONField[[]string](r, "exclude_rules_with_policies")
	if excludePolicies == nil {
		excludePolicies = []string{}
	}
	interval := r.GetInt("update_interval_hours")
	if interval <= 0 {
		interval = DefaultDeviceSubUpdateIntervalHours
	}
	devID := strings.TrimSpace(r.GetString("device"))
	devName := ""
	if devID != "" && s.deviceLookup != nil {
		if name, ok, err := s.deviceLookup(ctx, devID); err == nil && ok {
			devName = name
		}
	}
	return DeviceSubscriptionDTO{
		ID:                       r.Id,
		Instance:                 r.GetString("instance"),
		InstanceName:             instName,
		Name:                     r.GetString("name"),
		Device:                   devID,
		DeviceName:               devName,
		TokenPrefix:              r.GetString("token_prefix"),
		Enabled:                  r.GetBool("enabled"),
		Format:                   r.GetString("format"),
		Template:                 r.GetString("template"),
		IncludeUpstreamURLs:      r.GetBool("include_upstream_urls"),
		IncludeGroups:            includeGroups,
		ExcludeRulesWithPolicies: excludePolicies,
		UpdateIntervalHours:      interval,
		LastFetchedAt:            r.GetString("last_fetched_at"),
		LastFetchedIP:            r.GetString("last_fetched_ip"),
		FetchCount:               r.GetInt("fetch_count"),
		RotatedAt:                r.GetString("rotated_at"),
		Created:                  r.GetString("created"),
		Updated:                  r.GetString("updated"),
	}
}

func normalizeStringSliceTrim(in []string) []string {
	out := make([]string, 0, len(in))
	seen := make(map[string]bool, len(in))
	for _, s := range in {
		trimmed := strings.TrimSpace(s)
		if trimmed == "" || seen[trimmed] {
			continue
		}
		seen[trimmed] = true
		out = append(out, trimmed)
	}
	return out
}

func validateDeviceSubInput(in DeviceSubscriptionInput) (name, format string, interval int, err error) {
	name = strings.TrimSpace(in.Name)
	if name == "" || len(name) > 128 {
		return "", "", 0, fmt.Errorf("%w: subscription name is required (max 128 chars)", ErrInvalidInput)
	}
	format = strings.ToLower(strings.TrimSpace(in.Format))
	if format == "" {
		format = DeviceSubFormatProfile
	}
	if format != DeviceSubFormatProfile && format != DeviceSubFormatProvider {
		return "", "", 0, fmt.Errorf("%w: format must be %q or %q", ErrInvalidInput, DeviceSubFormatProfile, DeviceSubFormatProvider)
	}
	if strings.TrimSpace(in.Template) != "" {
		if _, vErr := ValidateDeviceSubTemplate(in.Template); vErr != nil {
			return "", "", 0, vErr
		}
	}
	interval = DefaultDeviceSubUpdateIntervalHours
	if in.UpdateIntervalHours != nil {
		interval = *in.UpdateIntervalHours
		if interval < MinDeviceSubUpdateIntervalHours || interval > MaxDeviceSubUpdateIntervalHours {
			return "", "", 0, fmt.Errorf("%w: update_interval_hours must be between %d and %d", ErrInvalidInput, MinDeviceSubUpdateIntervalHours, MaxDeviceSubUpdateIntervalHours)
		}
	}
	return name, format, interval, nil
}

// ListDeviceSubscriptions 列出指定 mihomo 实例下的全部按设备订阅及已部署上下文。
func (s *Service) ListDeviceSubscriptions(ctx context.Context, instanceID string) (*DeviceSubscriptionListResponse, error) {
	inst, err := s.findInstance(instanceID)
	if err != nil {
		return nil, err
	}
	col, err := s.app.FindCollectionByNameOrId(migrations.CollectionProxyDeviceSubscriptions)
	if err != nil {
		return nil, err
	}
	var recs []*core.Record
	if err := s.app.RecordQuery(col).
		Where(dbx.HashExp{"instance": inst.Id}).
		OrderBy("created ASC").
		All(&recs); err != nil {
		return nil, err
	}
	instName := inst.GetString("name")
	items := make([]DeviceSubscriptionDTO, 0, len(recs))
	for _, r := range recs {
		items = append(items, s.deviceSubRecordToDTO(ctx, r, instName))
	}

	resp := &DeviceSubscriptionListResponse{
		Items:                 items,
		ProxyMode:             normalizeProxyMode(inst.GetString("proxy_mode")),
		DeployedGroups:        []string{},
		DefaultTemplate:       DefaultDeviceSubTemplate,
		ForbiddenTemplateKeys: append([]string(nil), ForbiddenDeviceTemplateKeys...),
	}
	if art, drifted, lErr := s.LoadOrBackfillDeployedArtifact(ctx, inst.Id); lErr == nil && art != nil {
		resp.HasDeployedArtifact = true
		resp.DeployedAt = art.DeployedAt
		if drifted {
			resp.DriftWarning = nasConfigDriftWarningMessage
		}
		if groups := ExtractDeployedGroupNames(art); len(groups) > 0 {
			resp.DeployedGroups = groups
		}
	}
	return resp, nil
}

// ListDeviceSubscriptionsByDevice 返回关联到某台设备的最小非敏感订阅列表（供设备页展示，§5）。
func (s *Service) ListDeviceSubscriptionsByDevice(_ context.Context, deviceID string) ([]DeviceLinkedSubscriptionDTO, error) {
	devID := strings.TrimSpace(deviceID)
	if devID == "" {
		return nil, fmt.Errorf("%w: device id is required", ErrInvalidInput)
	}
	col, err := s.app.FindCollectionByNameOrId(migrations.CollectionProxyDeviceSubscriptions)
	if err != nil {
		return nil, err
	}
	var recs []*core.Record
	if err := s.app.RecordQuery(col).
		Where(dbx.HashExp{"device": devID}).
		OrderBy("created ASC").
		All(&recs); err != nil {
		return nil, err
	}
	instNames := make(map[string]string)
	out := make([]DeviceLinkedSubscriptionDTO, 0, len(recs))
	for _, r := range recs {
		instID := r.GetString("instance")
		instName, ok := instNames[instID]
		if !ok {
			if inst, err := s.findInstance(instID); err == nil {
				instName = inst.GetString("name")
			}
			instNames[instID] = instName
		}
		out = append(out, DeviceLinkedSubscriptionDTO{
			ID:            r.Id,
			Instance:      instID,
			InstanceName:  instName,
			Name:          r.GetString("name"),
			TokenPrefix:   r.GetString("token_prefix"),
			Enabled:       r.GetBool("enabled"),
			Format:        r.GetString("format"),
			LastFetchedAt: r.GetString("last_fetched_at"),
			FetchCount:    r.GetInt("fetch_count"),
		})
	}
	return out, nil
}

// CreateDeviceSubscription 创建按设备订阅，仅本次返回明文 token（D7）。
func (s *Service) CreateDeviceSubscription(ctx context.Context, actor, ip, instanceID string, in DeviceSubscriptionInput) (*DeviceSubscriptionWithTokenDTO, error) {
	inst, err := s.findInstance(instanceID)
	if err != nil {
		return nil, err
	}
	name, format, interval, err := validateDeviceSubInput(in)
	if err != nil {
		return nil, err
	}
	devID := strings.TrimSpace(in.Device)
	if devID != "" && s.deviceLookup != nil {
		if _, exists, lErr := s.deviceLookup(ctx, devID); lErr != nil || !exists {
			return nil, fmt.Errorf("%w: device %q not found", ErrInvalidInput, devID)
		}
	}

	col, err := s.app.FindCollectionByNameOrId(migrations.CollectionProxyDeviceSubscriptions)
	if err != nil {
		return nil, err
	}
	// 同实例名称唯一性校验
	var dup []*core.Record
	if err := s.app.RecordQuery(col).
		Where(dbx.HashExp{"instance": inst.Id, "name": name}).
		Limit(1).
		All(&dup); err == nil && len(dup) > 0 {
		return nil, fmt.Errorf("%w: device subscription %q already exists on this instance", ErrConflict, name)
	}

	plainTok, tokHash, tokPrefix, err := generateDeviceSubToken()
	if err != nil {
		return nil, err
	}
	enabled := true
	if in.Enabled != nil {
		enabled = *in.Enabled
	}

	rec := core.NewRecord(col)
	rec.Set("instance", inst.Id)
	rec.Set("name", name)
	rec.Set("device", devID)
	rec.Set("token_hash", tokHash)
	rec.Set("token_prefix", tokPrefix)
	rec.Set("enabled", enabled)
	rec.Set("format", format)
	rec.Set("template", in.Template)
	rec.Set("include_upstream_urls", in.IncludeUpstreamURLs)
	rec.Set("include_groups", normalizeStringSliceTrim(in.IncludeGroups))
	rec.Set("exclude_rules_with_policies", normalizeStringSliceTrim(in.ExcludeRulesWithPolicies))
	rec.Set("update_interval_hours", interval)
	rec.Set("fetch_count", 0)
	if err := s.app.Save(rec); err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "unique") {
			return nil, fmt.Errorf("%w: device subscription %q already exists", ErrConflict, name)
		}
		return nil, fmt.Errorf("create device subscription: %w", err)
	}

	s.recordAudit(ctx, audit.Event{
		Actor:  actor,
		Action: "proxy.device_sub.create",
		Target: rec.Id,
		Result: audit.ResultOK,
		Detail: map[string]any{
			"instance_id":           inst.Id,
			"instance_name":         inst.GetString("name"),
			"sub_name":              name,
			"device_id":             devID,
			"token_prefix":          tokPrefix,
			"format":                format,
			"include_upstream_urls": in.IncludeUpstreamURLs,
			"enabled":               enabled,
		},
		IP: ip,
	})

	return &DeviceSubscriptionWithTokenDTO{
		DeviceSubscriptionDTO: s.deviceSubRecordToDTO(ctx, rec, inst.GetString("name")),
		Token:                 plainTok,
	}, nil
}

// UpdateDeviceSubscription 更新按设备订阅配置（不改变 token）。
func (s *Service) UpdateDeviceSubscription(ctx context.Context, actor, ip, subID string, in DeviceSubscriptionInput) (*DeviceSubscriptionDTO, error) {
	rec, err := s.app.FindRecordById(migrations.CollectionProxyDeviceSubscriptions, strings.TrimSpace(subID))
	if err != nil {
		return nil, ErrNotFound
	}
	inst, err := s.findInstance(rec.GetString("instance"))
	if err != nil {
		return nil, err
	}
	name, format, interval, err := validateDeviceSubInput(in)
	if err != nil {
		return nil, err
	}
	devID := strings.TrimSpace(in.Device)
	if devID != "" && s.deviceLookup != nil {
		if _, exists, lErr := s.deviceLookup(ctx, devID); lErr != nil || !exists {
			return nil, fmt.Errorf("%w: device %q not found", ErrInvalidInput, devID)
		}
	}

	col, err := s.app.FindCollectionByNameOrId(migrations.CollectionProxyDeviceSubscriptions)
	if err != nil {
		return nil, err
	}
	var dup []*core.Record
	if err := s.app.RecordQuery(col).
		Where(dbx.HashExp{"instance": inst.Id, "name": name}).
		Limit(2).
		All(&dup); err == nil {
		for _, d := range dup {
			if d.Id != rec.Id {
				return nil, fmt.Errorf("%w: device subscription %q already exists on this instance", ErrConflict, name)
			}
		}
	}

	enabled := rec.GetBool("enabled")
	if in.Enabled != nil {
		enabled = *in.Enabled
	}
	if in.UpdateIntervalHours == nil {
		if existing := rec.GetInt("update_interval_hours"); existing > 0 {
			interval = existing
		}
	}

	rec.Set("name", name)
	rec.Set("device", devID)
	rec.Set("enabled", enabled)
	rec.Set("format", format)
	rec.Set("template", in.Template)
	rec.Set("include_upstream_urls", in.IncludeUpstreamURLs)
	rec.Set("include_groups", normalizeStringSliceTrim(in.IncludeGroups))
	rec.Set("exclude_rules_with_policies", normalizeStringSliceTrim(in.ExcludeRulesWithPolicies))
	rec.Set("update_interval_hours", interval)
	if err := s.app.Save(rec); err != nil {
		return nil, fmt.Errorf("update device subscription: %w", err)
	}

	s.recordAudit(ctx, audit.Event{
		Actor:  actor,
		Action: "proxy.device_sub.update",
		Target: rec.Id,
		Result: audit.ResultOK,
		Detail: map[string]any{
			"instance_id":           inst.Id,
			"sub_name":              name,
			"device_id":             devID,
			"token_prefix":          rec.GetString("token_prefix"),
			"format":                format,
			"include_upstream_urls": in.IncludeUpstreamURLs,
			"enabled":               enabled,
		},
		IP: ip,
	})

	dto := s.deviceSubRecordToDTO(ctx, rec, inst.GetString("name"))
	return &dto, nil
}

// DeleteDeviceSubscription 删除按设备订阅（立即失效，旧 token 返回 404，§3.5）。
func (s *Service) DeleteDeviceSubscription(ctx context.Context, actor, ip, subID string) error {
	rec, err := s.app.FindRecordById(migrations.CollectionProxyDeviceSubscriptions, strings.TrimSpace(subID))
	if err != nil {
		return ErrNotFound
	}
	instID := rec.GetString("instance")
	subName := rec.GetString("name")
	prefix := rec.GetString("token_prefix")
	if err := s.app.Delete(rec); err != nil {
		return fmt.Errorf("delete device subscription: %w", err)
	}
	s.recordAudit(ctx, audit.Event{
		Actor:  actor,
		Action: "proxy.device_sub.delete",
		Target: rec.Id,
		Result: audit.ResultOK,
		Detail: map[string]any{
			"instance_id":  instID,
			"sub_name":     subName,
			"token_prefix": prefix,
		},
		IP: ip,
	})
	return nil
}

// RotateDeviceSubscription 轮换设备订阅 token：替换哈希，旧 token 立即失效，本次返回一次新明文（§3.5 / D7）。
func (s *Service) RotateDeviceSubscription(ctx context.Context, actor, ip, subID string) (*DeviceSubscriptionWithTokenDTO, error) {
	rec, err := s.app.FindRecordById(migrations.CollectionProxyDeviceSubscriptions, strings.TrimSpace(subID))
	if err != nil {
		return nil, ErrNotFound
	}
	inst, err := s.findInstance(rec.GetString("instance"))
	if err != nil {
		return nil, err
	}
	oldPrefix := rec.GetString("token_prefix")
	plainTok, tokHash, newPrefix, err := generateDeviceSubToken()
	if err != nil {
		return nil, err
	}
	nowStr := s.now().UTC().Format(time.RFC3339)
	rec.Set("token_hash", tokHash)
	rec.Set("token_prefix", newPrefix)
	rec.Set("rotated_at", nowStr)
	if err := s.app.Save(rec); err != nil {
		return nil, fmt.Errorf("rotate device subscription token: %w", err)
	}
	s.recordAudit(ctx, audit.Event{
		Actor:  actor,
		Action: "proxy.device_sub.rotate",
		Target: rec.Id,
		Result: audit.ResultOK,
		Detail: map[string]any{
			"instance_id": inst.Id,
			"sub_name":    rec.GetString("name"),
			"old_prefix":  oldPrefix,
			"new_prefix":  newPrefix,
		},
		IP: ip,
	})
	return &DeviceSubscriptionWithTokenDTO{
		DeviceSubscriptionDTO: s.deviceSubRecordToDTO(ctx, rec, inst.GetString("name")),
		Token:                 plainTok,
	}, nil
}

// PreviewDeviceSubscription 生成按设备订阅的脱敏预览与全部 D5/§3.3/A3 告警（§5 / A3）。
func (s *Service) PreviewDeviceSubscription(ctx context.Context, subID string, override *DeviceSubscriptionPreviewInput) (*DeviceSubscriptionPreviewResponse, error) {
	rec, err := s.app.FindRecordById(migrations.CollectionProxyDeviceSubscriptions, strings.TrimSpace(subID))
	if err != nil {
		return nil, ErrNotFound
	}
	inst, err := s.findInstance(rec.GetString("instance"))
	if err != nil {
		return nil, err
	}
	if normalizeProxyMode(inst.GetString("proxy_mode")) != ProxyModeFull {
		return nil, fmt.Errorf("%w: 实例当前未处于代理全量接管模式（proxy_mode=full），无法下发设备订阅", ErrReadOnlyMode)
	}

	art, drifted, err := s.LoadOrBackfillDeployedArtifact(ctx, inst.Id)
	if err != nil {
		if errors.Is(err, ErrDeployedArtifactMissing) {
			return nil, fmt.Errorf("%w: 实例尚未生成已部署记录，需要先 Apply 一次", ErrDeployedArtifactMissing)
		}
		return nil, err
	}

	format := rec.GetString("format")
	template := rec.GetString("template")
	includeUpstream := rec.GetBool("include_upstream_urls")
	includeGroups := decodeJSONField[[]string](rec, "include_groups")
	excludePolicies := decodeJSONField[[]string](rec, "exclude_rules_with_policies")

	if override != nil {
		if override.Format != nil {
			format = *override.Format
		}
		if override.Template != nil {
			template = *override.Template
		}
		if override.IncludeUpstreamURLs != nil {
			includeUpstream = *override.IncludeUpstreamURLs
		}
		if override.IncludeGroups != nil {
			includeGroups = *override.IncludeGroups
		}
		if override.ExcludeRulesWithPolicies != nil {
			excludePolicies = *override.ExcludeRulesWithPolicies
		}
	}

	compiled, err := CompileDeviceSubscription(DeviceSubCompileInput{
		Artifact:                 art,
		Format:                   format,
		Template:                 template,
		IncludeUpstreamURLs:      includeUpstream,
		IncludeGroups:            includeGroups,
		ExcludeRulesWithPolicies: excludePolicies,
	})
	if err != nil {
		return nil, err
	}

	warnings := compiled.Warnings
	driftWarning := ""
	if drifted {
		driftWarning = nasConfigDriftWarningMessage
		warnings = append([]CompileWarning{{
			Code:    "nas_config_drift",
			Message: nasConfigDriftWarningMessage,
		}}, warnings...)
	}
	if warnings == nil {
		warnings = []CompileWarning{}
	}

	redactedYAML, rErr := RedactYAMLForPreviewWithKey(s.redactKey, compiled.YAML)
	if rErr != nil {
		return nil, fmt.Errorf("redact device subscription preview: %w", rErr)
	}
	return &DeviceSubscriptionPreviewResponse{
		SubscriptionID:    rec.Id,
		Format:            format,
		RedactedYAML:      redactedYAML,
		Warnings:          warnings,
		DriftWarning:      driftWarning,
		DeployedAt:        art.DeployedAt,
		UserInfoHeader:    compiled.UserInfoHeader,
		InlineProxyCount:  compiled.InlineProxyCount,
		KeptProviderCount: compiled.KeptProviderCount,
		GroupCount:        compiled.GroupCount,
		RuleCount:         compiled.RuleCount,
	}, nil
}

// -----------------------------------------------------------------------------
// 公开订阅下发 GET /sub/{token}（§3.4 / D6 / D7 / A3 / A4）
// -----------------------------------------------------------------------------

// ServeSubInvalidPath 处理发往 /sub/* 的非规范路径（如 /sub/<t>/extra、/SUB/<t>、/%73ub/<t>、/sub%2F<t>），
// 计入来源 IP 失败限速并返回与未知 token 完全相同的 404 响应（A4）。
func (s *Service) ServeSubInvalidPath(w http.ResponseWriter, r *http.Request) {
	now := s.now().UTC()
	clientIP := extractDirectRemoteIP(r)
	if banned, retryAfter := s.subLimit.isBanned(clientIP, now); banned {
		writeSubRateLimited(w, retryAfter)
		return
	}
	if newlyBanned, retryAfter := s.subLimit.recordFailure(clientIP, now); newlyBanned {
		writeSubRateLimited(w, retryAfter)
		return
	}
	writeSubNotFound(w)
}

// ServeDeviceSubscription 处理 GET /sub/{token}：
//   - 无需会话认证，忽略 Host 与 X-Forwarded-*（D6 / §3.4）；
//   - 未知、禁用、非 full 模式或无已部署记录一律返回逐字节相同的 404，并计入每 IP 10次/分 -> 429 持续 10 分钟的限速；
//   - 绝不在任何日志、审计或错误中记录 token 明文（D7 / A4）。
func (s *Service) ServeDeviceSubscription(w http.ResponseWriter, r *http.Request, rawToken string) {
	now := s.now().UTC()
	clientIP := extractDirectRemoteIP(r)

	if banned, retryAfter := s.subLimit.isBanned(clientIP, now); banned {
		writeSubRateLimited(w, retryAfter)
		return
	}

	// 仅供 A4 内部单测注入 panic 验证恢复路径不泄露 token。
	if s.subPanic != nil {
		s.subPanic()
	}

	fail := func() {
		if newlyBanned, retryAfter := s.subLimit.recordFailure(clientIP, now); newlyBanned {
			writeSubRateLimited(w, retryAfter)
			return
		}
		writeSubNotFound(w)
	}

	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		fail()
		return
	}

	token := strings.TrimSpace(rawToken)
	if token == "" || len(token) > 128 || strings.ContainsAny(token, "/\\ \t\r\n") {
		fail()
		return
	}

	col, err := s.app.FindCollectionByNameOrId(migrations.CollectionProxyDeviceSubscriptions)
	if err != nil {
		fail()
		return
	}
	tokHash := hashDeviceSubToken(token)
	var recs []*core.Record
	if err := s.app.RecordQuery(col).
		Where(dbx.HashExp{"token_hash": tokHash}).
		Limit(1).
		All(&recs); err != nil || len(recs) == 0 {
		fail()
		return
	}
	subRec := recs[0]
	if !subRec.GetBool("enabled") {
		fail()
		return
	}

	inst, err := s.findInstance(subRec.GetString("instance"))
	if err != nil || !inst.GetBool("enabled") || normalizeProxyMode(inst.GetString("proxy_mode")) != ProxyModeFull {
		fail()
		return
	}

	ctx := r.Context()
	art, _, err := s.LoadOrBackfillDeployedArtifact(ctx, inst.Id)
	if err != nil || art == nil {
		fail()
		return
	}

	compiled, err := CompileDeviceSubscription(DeviceSubCompileInput{
		Artifact:                 art,
		Format:                   subRec.GetString("format"),
		Template:                 subRec.GetString("template"),
		IncludeUpstreamURLs:      subRec.GetBool("include_upstream_urls"),
		IncludeGroups:            decodeJSONField[[]string](subRec, "include_groups"),
		ExcludeRulesWithPolicies: decodeJSONField[[]string](subRec, "exclude_rules_with_policies"),
	})
	if err != nil {
		if s.logger != nil {
			s.logger.Warn("device subscription compile failed", "sub_id", subRec.Id, "token_prefix", subRec.GetString("token_prefix"), "error", err)
		}
		fail()
		return
	}

	// 更新拉取统计（仅记 ID 与前缀，绝不记 token 明文）
	subRec.Set("last_fetched_at", now.Format(time.RFC3339))
	subRec.Set("last_fetched_ip", clientIP)
	subRec.Set("fetch_count", subRec.GetInt("fetch_count")+1)
	if saveErr := s.app.Save(subRec); saveErr != nil && s.logger != nil {
		s.logger.Warn("failed to update device subscription fetch stats", "sub_id", subRec.Id, "error", saveErr)
	}

	// §3.4：每次成功拉取写审计（订阅 ID、token_prefix、来源 IP、User-Agent 前 64 字符）
	ua := truncateRunes(strings.TrimSpace(r.UserAgent()), subAuditMaxUARunes)
	s.recordAudit(ctx, audit.Event{
		Actor:  audit.SystemActor(ModuleName),
		Action: "proxy.device_sub.fetch",
		Target: subRec.Id,
		Result: audit.ResultOK,
		Detail: map[string]any{
			"sub_id":       subRec.Id,
			"sub_name":     subRec.GetString("name"),
			"instance_id":  inst.Id,
			"token_prefix": subRec.GetString("token_prefix"),
			"format":       subRec.GetString("format"),
			"user_agent":   ua,
		},
		IP: clientIP,
	})

	interval := subRec.GetInt("update_interval_hours")
	if interval <= 0 {
		interval = DefaultDeviceSubUpdateIntervalHours
	}

	w.Header().Set("Content-Type", "text/yaml; charset=utf-8")
	w.Header().Set("Content-Disposition", formatSubContentDisposition(subRec.GetString("name")))
	w.Header().Set("profile-update-interval", strconv.Itoa(interval))
	if compiled.HasUserInfoHeader && compiled.UserInfoHeader != "" {
		w.Header().Set("subscription-userinfo", compiled.UserInfoHeader)
	}
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write(compiled.YAML)
	}
}

func writeSubNotFound(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusNotFound)
	_, _ = w.Write(subNotFoundBody)
}

func writeSubRateLimited(w http.ResponseWriter, retryAfterSec int) {
	if retryAfterSec <= 0 {
		retryAfterSec = 60
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Retry-After", strconv.Itoa(retryAfterSec))
	w.WriteHeader(http.StatusTooManyRequests)
	_, _ = w.Write(subRateLimitedBody)
}

func extractDirectRemoteIP(r *http.Request) string {
	// D6 / §3.4：绝不信任 Host、X-Forwarded-For 或 X-Forwarded-Host，直接从 TCP RemoteAddr 提取来源 IP。
	if r == nil {
		return "unknown"
	}
	raw := strings.TrimSpace(r.RemoteAddr)
	if raw == "" {
		return "unknown"
	}
	if host, _, err := net.SplitHostPort(raw); err == nil && host != "" {
		return host
	}
	return raw
}

func formatSubContentDisposition(name string) string {
	clean := strings.TrimSpace(name)
	clean = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || r == '"' || r == '\\' || r == '/' || r == ';' {
			return '_'
		}
		return r
	}, clean)
	clean = strings.ReplaceAll(clean, "..", "_")
	if clean == "" {
		clean = "subscription"
	}
	if !strings.HasSuffix(strings.ToLower(clean), ".yaml") {
		clean += ".yaml"
	}
	// ASCII 安全文件名（兼容不支持 RFC 5987 的客户端）
	asciiOnly := true
	var asciiBuf strings.Builder
	for _, r := range clean {
		if r >= 0x20 && r <= 0x7e {
			asciiBuf.WriteRune(r)
		} else {
			asciiOnly = false
			asciiBuf.WriteByte('_')
		}
	}
	asciiName := strings.Trim(asciiBuf.String(), "_")
	if asciiName == "" || asciiName == ".yaml" {
		asciiName = "subscription.yaml"
	}
	if asciiOnly {
		return fmt.Sprintf(`attachment; filename="%s"`, asciiName)
	}
	return fmt.Sprintf(`attachment; filename="%s"; filename*=UTF-8''%s`, asciiName, url.PathEscape(clean))
}
