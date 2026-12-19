package proxy

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/Derrors/ohmynet/internal/core/audit"
	"github.com/Derrors/ohmynet/internal/core/collections"

	"ganigeorgiev.com/pocketbase/dbx"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
	"ganigeorgiev.com/pocketbase/pocketbase/tools/types"
)

const (
	subTokenRawBytes       = 32
	subTokenPrefixLen      = 6
	subFailWindow          = 1 * time.Minute
	subMaxFailsPerIPPerMin = 10
	subBanDuration         = 10 * time.Minute
	subRateLimiterMaxKeys  = 4096
	subLocalWarnWindow     = 1 * time.Minute
	subLocalWarnMaxKeys    = 256
	subAuditMaxUARunes     = 64

	// nasConfigDriftWarningMessage 为外部配置漂移的预览告警文案。
	nasConfigDriftWarningMessage = "NAS 当前配置与已部署记录不一致"
)

var (
	subNotFoundBody            = []byte("not found\n")
	subRateLimitedBody         = []byte("too many requests\n")
	subForbiddenDirectOnlyBody = []byte("forbidden: device subscription only accepts direct LAN connections\n")
)

// DeviceSubscriptionDTO 为管理端返回的设备订阅视图（绝不含 token_hash 或明文 token）。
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

// DeviceSubscriptionWithTokenDTO 仅在创建与轮换时返回一次明文 token。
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

// DeviceSubscriptionPreviewResponse 为按设备订阅「生成预览」的脱敏响应体。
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
	ViaIngress            bool                    `json:"via_ingress,omitempty"`
}

// DeviceLinkedSubscriptionDTO 为设备页展示的最小非敏感订阅摘要。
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
// Token 生成与哈希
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
// 管理端 CRUD / 轮换 / 预览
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

// validateDeviceSubInput 校验设备订阅的业务字段。
// 注意：UpdateDeviceSubscription / RotateDeviceSubscription / ServeDeviceSubscription 均通过定向 SQL UPDATE
// 绕过 PocketBase app.Save 校验与记录钩子；后续若为 proxy_device_subscriptions 新增字段，必须同步在此补充长度/范围校验。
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
	inst, err := s.getInstance(ctx, instanceID)
	if err != nil {
		return nil, err
	}
	instSettings, err := s.getInstanceSettings(s.app, inst.ID)
	if err != nil {
		return nil, fmt.Errorf("read proxy instance settings: %w", err)
	}
	col, err := s.app.FindCollectionByNameOrId(collections.CollectionProxyDeviceSubscriptions)
	if err != nil {
		return nil, err
	}
	var recs []*core.Record
	if err := s.app.RecordQuery(col).
		Where(dbx.HashExp{"instance": inst.ID}).
		OrderBy("created ASC").
		All(&recs); err != nil {
		return nil, err
	}
	instName := inst.Name
	items := make([]DeviceSubscriptionDTO, 0, len(recs))
	for _, r := range recs {
		items = append(items, s.deviceSubRecordToDTO(ctx, r, instName))
	}

	resp := &DeviceSubscriptionListResponse{
		Items:                 items,
		ProxyMode:             instSettings.ProxyMode,
		DeployedGroups:        []string{},
		DefaultTemplate:       DefaultDeviceSubTemplate,
		ForbiddenTemplateKeys: append([]string(nil), ForbiddenDeviceTemplateKeys...),
	}
	if art, drifted, lErr := s.LoadOrBackfillDeployedArtifact(ctx, inst.ID); lErr == nil && art != nil {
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

// ListDeviceSubscriptionsByDevice 返回关联到某台设备的最小非敏感订阅列表（供设备页展示）。
func (s *Service) ListDeviceSubscriptionsByDevice(ctx context.Context, deviceID string) ([]DeviceLinkedSubscriptionDTO, error) {
	devID := strings.TrimSpace(deviceID)
	if devID == "" {
		return nil, fmt.Errorf("%w: device id is required", ErrInvalidInput)
	}
	col, err := s.app.FindCollectionByNameOrId(collections.CollectionProxyDeviceSubscriptions)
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
			if inst, err := s.getInstance(ctx, instID); err == nil {
				instName = inst.Name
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

// CreateDeviceSubscription 创建按设备订阅，仅本次返回明文 token。
func (s *Service) CreateDeviceSubscription(ctx context.Context, actor, ip, instanceID string, in DeviceSubscriptionInput) (*DeviceSubscriptionWithTokenDTO, error) {
	inst, err := s.getInstance(ctx, instanceID)
	if err != nil {
		return nil, err
	}
	name, format, interval, err := validateDeviceSubInput(in)
	if err != nil {
		return nil, err
	}
	devID := strings.TrimSpace(in.Device)
	if devID != "" {
		if s.deviceLookup == nil {
			return nil, fmt.Errorf("%w: DeviceLookup", ErrDependencyMissing)
		}
		_, exists, lErr := s.deviceLookup(ctx, devID)
		if lErr != nil {
			return nil, fmt.Errorf("lookup device %q: %w", devID, lErr)
		}
		if !exists {
			return nil, fmt.Errorf("%w: device %q not found", ErrInvalidInput, devID)
		}
	}

	col, err := s.app.FindCollectionByNameOrId(collections.CollectionProxyDeviceSubscriptions)
	if err != nil {
		return nil, err
	}
	// 同实例名称唯一性校验
	var dup []*core.Record
	if err := s.app.RecordQuery(col).
		Where(dbx.HashExp{"instance": inst.ID, "name": name}).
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
	rec.Set("instance", inst.ID)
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

	audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
		Actor:  actor,
		Action: "proxy.device_sub.create",
		Target: rec.Id,
		Result: audit.ResultOK,
		Detail: map[string]any{
			"instance_id":           inst.ID,
			"instance_name":         inst.Name,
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
		DeviceSubscriptionDTO: s.deviceSubRecordToDTO(ctx, rec, inst.Name),
		Token:                 plainTok,
	}, nil
}

// UpdateDeviceSubscription 更新按设备订阅配置（事务内重读并定向只更新配置列，绝不覆盖 token_hash/token_prefix/rotated_at 或拉取统计）。
// 注意：本集合的更新通过定向 SQL UPDATE 执行，不走 app.Save，不会触发 PocketBase OnRecordUpdate 钩子或 realtime 广播；
// 调用方与前端请使用查询刷新/失效机制，不要依赖记录钩子或 PocketBase realtime。
func (s *Service) UpdateDeviceSubscription(ctx context.Context, actor, ip, subID string, in DeviceSubscriptionInput) (*DeviceSubscriptionDTO, error) {
	cleanID := strings.TrimSpace(subID)
	name, format, interval, err := validateDeviceSubInput(in)
	if err != nil {
		return nil, err
	}
	devID := strings.TrimSpace(in.Device)
	if devID != "" {
		if s.deviceLookup == nil {
			return nil, fmt.Errorf("%w: DeviceLookup", ErrDependencyMissing)
		}
		_, exists, lErr := s.deviceLookup(ctx, devID)
		if lErr != nil {
			return nil, fmt.Errorf("lookup device %q: %w", devID, lErr)
		}
		if !exists {
			return nil, fmt.Errorf("%w: device %q not found", ErrInvalidInput, devID)
		}
	}

	incGroupsJSON, err := json.Marshal(normalizeStringSliceTrim(in.IncludeGroups))
	if err != nil {
		return nil, fmt.Errorf("marshal include_groups: %w", err)
	}
	excPoliciesJSON, err := json.Marshal(normalizeStringSliceTrim(in.ExcludeRulesWithPolicies))
	if err != nil {
		return nil, fmt.Errorf("marshal exclude_rules_with_policies: %w", err)
	}

	var (
		updatedRec *core.Record
		instID     string
		instName   string
		finalEn    bool
	)
	if err := s.app.RunInTransaction(func(txApp core.App) error {
		rec, fErr := txApp.FindRecordById(collections.CollectionProxyDeviceSubscriptions, cleanID)
		if fErr != nil {
			return ErrNotFound
		}
		instDTO, iErr := s.getInstanceInTx(ctx, txApp, rec.GetString("instance"))
		if iErr != nil {
			return iErr
		}
		instID = instDTO.ID
		instName = instDTO.Name

		col, cErr := txApp.FindCollectionByNameOrId(collections.CollectionProxyDeviceSubscriptions)
		if cErr != nil {
			return cErr
		}
		var dup []*core.Record
		if qErr := txApp.RecordQuery(col).
			Where(dbx.HashExp{"instance": instID, "name": name}).
			Limit(2).
			All(&dup); qErr == nil {
			for _, d := range dup {
				if d.Id != rec.Id {
					return fmt.Errorf("%w: device subscription %q already exists on this instance", ErrConflict, name)
				}
			}
		}

		enabled := rec.GetBool("enabled")
		if in.Enabled != nil {
			enabled = *in.Enabled
		}
		finalEn = enabled
		finalInterval := interval
		if in.UpdateIntervalHours == nil {
			if existing := rec.GetInt("update_interval_hours"); existing > 0 {
				finalInterval = existing
			}
		}

		res, uErr := txApp.DB().NewQuery(
			"UPDATE " + collections.CollectionProxyDeviceSubscriptions + `
			SET name = {:name},
				device = {:device},
				enabled = {:enabled},
				format = {:format},
				template = {:template},
				include_upstream_urls = {:inc_up},
				include_groups = {:inc_groups},
				exclude_rules_with_policies = {:exc_pol},
				update_interval_hours = {:interval},
				updated = {:updated}
			WHERE id = {:id}
		`).Bind(dbx.Params{
			"name":       name,
			"device":     devID,
			"enabled":    enabled,
			"format":     format,
			"template":   in.Template,
			"inc_up":     in.IncludeUpstreamURLs,
			"inc_groups": string(incGroupsJSON),
			"exc_pol":    string(excPoliciesJSON),
			"interval":   finalInterval,
			"updated":    types.NowDateTime().String(),
			"id":         rec.Id,
		}).Execute()
		if uErr != nil {
			if strings.Contains(strings.ToLower(uErr.Error()), "unique") {
				return fmt.Errorf("%w: device subscription %q already exists on this instance", ErrConflict, name)
			}
			return fmt.Errorf("update device subscription: %w", uErr)
		}
		if affected, rErr := res.RowsAffected(); rErr != nil || affected == 0 {
			return ErrNotFound
		}
		fresh, rErr := txApp.FindRecordById(collections.CollectionProxyDeviceSubscriptions, rec.Id)
		if rErr != nil {
			return rErr
		}
		updatedRec = fresh
		return nil
	}); err != nil {
		return nil, err
	}

	s.invalidateDeviceSubCacheForSub(updatedRec.Id)
	audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
		Actor:  actor,
		Action: "proxy.device_sub.update",
		Target: updatedRec.Id,
		Result: audit.ResultOK,
		Detail: map[string]any{
			"instance_id":           instID,
			"sub_name":              name,
			"device_id":             devID,
			"token_prefix":          updatedRec.GetString("token_prefix"),
			"format":                format,
			"include_upstream_urls": in.IncludeUpstreamURLs,
			"enabled":               finalEn,
		},
		IP: ip,
	})

	dto := s.deviceSubRecordToDTO(ctx, updatedRec, instName)
	return &dto, nil
}

// DeleteDeviceSubscription 删除按设备订阅（立即失效，旧 token 返回 404）。
func (s *Service) DeleteDeviceSubscription(ctx context.Context, actor, ip, subID string) error {
	rec, err := s.app.FindRecordById(collections.CollectionProxyDeviceSubscriptions, strings.TrimSpace(subID))
	if err != nil {
		return ErrNotFound
	}
	instID := rec.GetString("instance")
	subName := rec.GetString("name")
	prefix := rec.GetString("token_prefix")
	if err := s.app.Delete(rec); err != nil {
		return fmt.Errorf("delete device subscription: %w", err)
	}
	s.invalidateDeviceSubCacheForSub(rec.Id)
	audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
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

// RotateDeviceSubscription 轮换设备订阅 token：定向只更新 token_hash/token_prefix/rotated_at，旧 token 立即失效，
// 绝不覆盖并发修改的 enabled/template/拉取统计。
// 注意：本操作走定向 SQL UPDATE，不触发 PocketBase OnRecordUpdate 钩子与 realtime 事件。
func (s *Service) RotateDeviceSubscription(ctx context.Context, actor, ip, subID string) (*DeviceSubscriptionWithTokenDTO, error) {
	cleanID := strings.TrimSpace(subID)
	rec, err := s.app.FindRecordById(collections.CollectionProxyDeviceSubscriptions, cleanID)
	if err != nil {
		return nil, ErrNotFound
	}
	inst, err := s.getInstance(ctx, rec.GetString("instance"))
	if err != nil {
		return nil, err
	}
	oldPrefix := rec.GetString("token_prefix")
	plainTok, tokHash, newPrefix, err := generateDeviceSubToken()
	if err != nil {
		return nil, err
	}
	nowStr := s.now().UTC().Format(time.RFC3339)
	res, err := s.app.DB().NewQuery(
		"UPDATE " + collections.CollectionProxyDeviceSubscriptions + `
		SET token_hash = {:hash},
			token_prefix = {:prefix},
			rotated_at = {:rotated_at},
			updated = {:updated}
		WHERE id = {:id}
	`).Bind(dbx.Params{
		"hash":       tokHash,
		"prefix":     newPrefix,
		"rotated_at": nowStr,
		"updated":    types.NowDateTime().String(),
		"id":         rec.Id,
	}).Execute()
	if err != nil {
		return nil, fmt.Errorf("rotate device subscription token: %w", err)
	}
	if affected, rErr := res.RowsAffected(); rErr != nil || affected == 0 {
		return nil, ErrNotFound
	}
	fresh, err := s.app.FindRecordById(collections.CollectionProxyDeviceSubscriptions, rec.Id)
	if err != nil {
		return nil, ErrNotFound
	}
	s.invalidateDeviceSubCacheForSub(fresh.Id)
	audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
		Actor:  actor,
		Action: "proxy.device_sub.rotate",
		Target: fresh.Id,
		Result: audit.ResultOK,
		Detail: map[string]any{
			"instance_id": inst.ID,
			"sub_name":    fresh.GetString("name"),
			"old_prefix":  oldPrefix,
			"new_prefix":  newPrefix,
		},
		IP: ip,
	})
	return &DeviceSubscriptionWithTokenDTO{
		DeviceSubscriptionDTO: s.deviceSubRecordToDTO(ctx, fresh, inst.Name),
		Token:                 plainTok,
	}, nil
}

// PreviewDeviceSubscription 生成按设备订阅的脱敏预览与全部告警。
func (s *Service) PreviewDeviceSubscription(ctx context.Context, subID string, override *DeviceSubscriptionPreviewInput) (*DeviceSubscriptionPreviewResponse, error) {
	rec, err := s.app.FindRecordById(collections.CollectionProxyDeviceSubscriptions, strings.TrimSpace(subID))
	if err != nil {
		return nil, ErrNotFound
	}
	inst, err := s.getInstance(ctx, rec.GetString("instance"))
	if err != nil {
		return nil, err
	}
	instSettings, err := s.getInstanceSettings(s.app, inst.ID)
	if err != nil {
		return nil, fmt.Errorf("read proxy instance settings: %w", err)
	}
	if instSettings.ProxyMode != ProxyModeFull {
		return nil, fmt.Errorf("%w: 实例当前未处于代理全量接管模式（proxy_mode=full），无法下发设备订阅", ErrReadOnlyMode)
	}

	art, drifted, err := s.LoadOrBackfillDeployedArtifact(ctx, inst.ID)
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
