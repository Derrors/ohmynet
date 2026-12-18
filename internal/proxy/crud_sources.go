package proxy

import (
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/Derrors/ohmynet/internal/core/audit"
	"github.com/Derrors/ohmynet/internal/core/collections"
	"github.com/Derrors/ohmynet/internal/core/secret"
	"github.com/Derrors/ohmynet/internal/mihomo"

	"ganigeorgiev.com/pocketbase/dbx"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

// -----------------------------------------------------------------------------
// API DTO 定义（所有凭据字段脱敏或仅返回 secret ID，永不输出明文）
// -----------------------------------------------------------------------------

type SourceDTO struct {
	ID                  string         `json:"id"`
	Instance            string         `json:"instance"`
	Name                string         `json:"name"`
	Kind                string         `json:"kind"`
	URLSecret           string         `json:"url_secret,omitempty"`
	HeadersSecret       string         `json:"headers_secret,omitempty"`
	HasURL              bool           `json:"has_url"`
	HasHeaders          bool           `json:"has_headers"`
	UserAgent           string         `json:"user_agent"`
	AllowPrivate        bool           `json:"allow_private"`
	RefreshIntervalSec  int            `json:"refresh_interval_sec"`
	Filter              string         `json:"filter"`
	ExcludeFilter       string         `json:"exclude_filter"`
	RenameRules         []RenameRule   `json:"rename_rules"`
	NamePrefix          string         `json:"name_prefix"`
	HealthCheck         map[string]any `json:"health_check,omitempty"`
	Override            map[string]any `json:"override,omitempty"`
	RawOptions          map[string]any `json:"raw_options,omitempty"`
	LocalPath           string         `json:"local_path,omitempty"`
	Enabled             bool           `json:"enabled"`
	Order               int            `json:"order"`
	LastFetchAt         string         `json:"last_fetch_at,omitempty"`
	LastSuccessSnapshot string         `json:"last_success_snapshot,omitempty"`
	LastError           string         `json:"last_error,omitempty"`
	ConsecutiveFailures int            `json:"consecutive_failures"`
	NodeCount           int            `json:"node_count"`
	UserInfo            *UserInfo      `json:"userinfo,omitempty"`
	Created             string         `json:"created"`
	Updated             string         `json:"updated"`
}

type SourceInput struct {
	Name               string         `json:"name"`
	Kind               string         `json:"kind"`
	URL                *string        `json:"url,omitempty"`            // 明文仅用于写入密钥库，绝不入业务表或日志
	URLSecret          string         `json:"url_secret,omitempty"`     // 或直接引用已有 kind=proxy 密钥
	Headers            map[string]any `json:"headers,omitempty"`        // 明文仅用于写入密钥库
	HeadersSecret      string         `json:"headers_secret,omitempty"` // 或直接引用已有 kind=proxy 密钥
	ClearHeaders       bool           `json:"clear_headers,omitempty"`
	UserAgent          string         `json:"user_agent,omitempty"`
	AllowPrivate       *bool          `json:"allow_private,omitempty"`
	RefreshIntervalSec *int           `json:"refresh_interval_sec,omitempty"`
	Filter             string         `json:"filter,omitempty"`
	ExcludeFilter      string         `json:"exclude_filter,omitempty"`
	RenameRules        []RenameRule   `json:"rename_rules,omitempty"`
	NamePrefix         string         `json:"name_prefix,omitempty"`
	HealthCheck        map[string]any `json:"health_check,omitempty"`
	Override           map[string]any `json:"override,omitempty"`
	RawOptions         map[string]any `json:"raw_options,omitempty"`
	LocalPath          string         `json:"local_path,omitempty"`
	Enabled            *bool          `json:"enabled,omitempty"`
	Order              *int           `json:"order,omitempty"`
}

type SnapshotDTO struct {
	ID            string   `json:"id"`
	Source        string   `json:"source"`
	FetchedAt     string   `json:"fetched_at"`
	Status        string   `json:"status"`
	SHA256        string   `json:"sha256,omitempty"`
	NodeCount     int      `json:"node_count"`
	ParseWarnings []string `json:"parse_warnings,omitempty"`
	Error         string   `json:"error,omitempty"`
	Created       string   `json:"created"`
}

type ManualNodeDTO struct {
	ID         string    `json:"id"`
	Instance   string    `json:"instance"`
	Name       string    `json:"name"`
	Type       string    `json:"type"`
	Server     string    `json:"server"`
	Port       int       `json:"port"`
	Definition ProxyNode `json:"definition"` // 已脱敏，绝不含 password/uuid/private-key 明文
	Order      int       `json:"order"`
	Enabled    bool      `json:"enabled"`
	Created    string    `json:"created"`
	Updated    string    `json:"updated"`
}

type ManualNodeInput struct {
	Name       string    `json:"name"`
	Definition ProxyNode `json:"definition"`
	Order      *int      `json:"order,omitempty"`
	Enabled    *bool     `json:"enabled,omitempty"`
}

// -----------------------------------------------------------------------------
// Sources CRUD
// -----------------------------------------------------------------------------

func (s *Service) ListSources(ctx context.Context, instanceID string) ([]SourceDTO, error) {
	if _, err := s.getInstance(ctx, instanceID); err != nil {
		return nil, err
	}
	recs, err := s.listSourceRecords(instanceID)
	if err != nil {
		return nil, err
	}
	snapIDs := make([]string, 0, len(recs))
	for _, r := range recs {
		if sid := strings.TrimSpace(r.GetString("last_success_snapshot")); sid != "" {
			snapIDs = append(snapIDs, sid)
		}
	}
	nodeCounts := s.loadSnapshotNodeCounts(s.app.DB(), snapIDs)
	out := make([]SourceDTO, 0, len(recs))
	for _, r := range recs {
		out = append(out, s.recordToSourceDTOWithNodeCount(r, nodeCounts[strings.TrimSpace(r.GetString("last_success_snapshot"))]))
	}
	return out, nil
}

func (s *Service) CreateSource(ctx context.Context, actor, ip, instanceID string, in SourceInput) (*SourceDTO, error) {
	inst, err := s.getInstance(ctx, instanceID)
	if err != nil {
		return nil, err
	}
	if err := s.validateSourceInput(ctx, inst, in, true); err != nil {
		return nil, err
	}

	urlSecID := strings.TrimSpace(in.URLSecret)
	if in.URL != nil && strings.TrimSpace(*in.URL) != "" {
		urlSecID, err = s.createOrUpdateManagedSecret(ctx, actor, ip, "", "proxy-src-url-"+strings.TrimSpace(in.Name), strings.TrimSpace(*in.URL))
		if err != nil {
			return nil, fmt.Errorf("store source url secret: %w", err)
		}
	}
	hdrSecID := strings.TrimSpace(in.HeadersSecret)
	if len(in.Headers) > 0 {
		rawHdr, _ := json.Marshal(in.Headers)
		hdrSecID, err = s.createOrUpdateManagedSecret(ctx, actor, ip, "", "proxy-src-hdr-"+strings.TrimSpace(in.Name), string(rawHdr))
		if err != nil {
			return nil, fmt.Errorf("store source headers secret: %w", err)
		}
	}

	col, err := s.app.FindCollectionByNameOrId(collections.CollectionProxySources)
	if err != nil {
		return nil, err
	}
	existing, _ := s.listSourceRecords(inst.ID)
	order := len(existing) + 1
	if in.Order != nil && *in.Order > 0 {
		order = *in.Order
	}
	enabled := true
	if in.Enabled != nil {
		enabled = *in.Enabled
	}
	allowPrivate := false
	if in.AllowPrivate != nil {
		allowPrivate = *in.AllowPrivate
	}
	interval := DefaultRefreshIntervalSec
	if in.RefreshIntervalSec != nil && *in.RefreshIntervalSec > 0 {
		interval = *in.RefreshIntervalSec
	}
	ua := strings.TrimSpace(in.UserAgent)
	if ua == "" {
		ua = DefaultUserAgent
	}

	rec := core.NewRecord(col)
	rec.Set("instance", inst.ID)
	rec.Set("name", strings.TrimSpace(in.Name))
	rec.Set("kind", strings.TrimSpace(in.Kind))
	rec.Set("url_secret", urlSecID)
	rec.Set("headers_secret", hdrSecID)
	rec.Set("user_agent", ua)
	rec.Set("allow_private", allowPrivate)
	rec.Set("refresh_interval_sec", interval)
	rec.Set("filter", in.Filter)
	rec.Set("exclude_filter", in.ExcludeFilter)
	rec.Set("rename_rules", nonNilRenameRules(in.RenameRules))
	rec.Set("name_prefix", in.NamePrefix)
	if in.Kind == SourceKindPassthroughHTTP {
		rec.Set("raw_options", in.RawOptions)
		rec.Set("health_check", nil)
		rec.Set("override", nil)
	} else {
		rec.Set("health_check", in.HealthCheck)
		rec.Set("override", in.Override)
		rec.Set("raw_options", nil)
	}
	rec.Set("local_path", strings.TrimSpace(in.LocalPath))
	rec.Set("enabled", enabled)
	rec.Set("order", order)

	if err := s.app.Save(rec); err != nil {
		return nil, fmt.Errorf("%w: save proxy source: %v", ErrConflict, err)
	}
	dto := s.recordToSourceDTO(rec)
	s.markInstanceModelChanged(inst.ID)
	audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
		Actor:  actor,
		Action: "proxy.source.create",
		Target: rec.Id,
		Result: audit.ResultOK,
		Detail: map[string]any{"instance_id": inst.ID, "name": dto.Name, "kind": dto.Kind},
		IP:     ip,
	})
	return &dto, nil
}

func (s *Service) UpdateSource(ctx context.Context, actor, ip, sourceID string, in SourceInput) (*SourceDTO, error) {
	sourceID = strings.TrimSpace(sourceID)
	rec, err := s.app.FindRecordById(collections.CollectionProxySources, sourceID)
	if err != nil {
		return nil, ErrNotFound
	}
	instID := rec.GetString("instance")
	lock := s.instanceLock(instID)
	lock.Lock()
	defer lock.Unlock()

	rec, err = s.app.FindRecordById(collections.CollectionProxySources, sourceID)
	if err != nil {
		return nil, ErrNotFound
	}
	inst, err := s.getInstance(ctx, rec.GetString("instance"))
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(in.Name) == "" {
		in.Name = rec.GetString("name")
	}
	if strings.TrimSpace(in.Kind) == "" {
		in.Kind = rec.GetString("kind")
	}
	if err := s.validateSourceInput(ctx, inst, in, false); err != nil {
		return nil, err
	}

	urlSecID := rec.GetString("url_secret")
	if strings.TrimSpace(in.URLSecret) != "" {
		urlSecID = strings.TrimSpace(in.URLSecret)
	} else if in.URL != nil && strings.TrimSpace(*in.URL) != "" {
		urlSecID, err = s.createOrUpdateManagedSecret(ctx, actor, ip, urlSecID, "proxy-src-url-"+strings.TrimSpace(in.Name), strings.TrimSpace(*in.URL))
		if err != nil {
			return nil, fmt.Errorf("update source url secret: %w", err)
		}
	}
	hdrSecID := rec.GetString("headers_secret")
	if in.ClearHeaders {
		hdrSecID = ""
	} else if strings.TrimSpace(in.HeadersSecret) != "" {
		hdrSecID = strings.TrimSpace(in.HeadersSecret)
	} else if len(in.Headers) > 0 {
		rawHdr, _ := json.Marshal(in.Headers)
		hdrSecID, err = s.createOrUpdateManagedSecret(ctx, actor, ip, hdrSecID, "proxy-src-hdr-"+strings.TrimSpace(in.Name), string(rawHdr))
		if err != nil {
			return nil, fmt.Errorf("update source headers secret: %w", err)
		}
	}

	rec.Set("name", strings.TrimSpace(in.Name))
	rec.Set("kind", strings.TrimSpace(in.Kind))
	rec.Set("url_secret", urlSecID)
	rec.Set("headers_secret", hdrSecID)
	if strings.TrimSpace(in.UserAgent) != "" {
		rec.Set("user_agent", strings.TrimSpace(in.UserAgent))
	}
	if in.AllowPrivate != nil {
		rec.Set("allow_private", *in.AllowPrivate)
	}
	if in.RefreshIntervalSec != nil {
		rec.Set("refresh_interval_sec", *in.RefreshIntervalSec)
	}
	rec.Set("filter", in.Filter)
	rec.Set("exclude_filter", in.ExcludeFilter)
	if in.RenameRules != nil {
		rec.Set("rename_rules", nonNilRenameRules(in.RenameRules))
	}
	rec.Set("name_prefix", in.NamePrefix)
	if in.Kind == SourceKindPassthroughHTTP {
		if in.RawOptions != nil {
			rec.Set("raw_options", in.RawOptions)
		}
		rec.Set("health_check", nil)
		rec.Set("override", nil)
	} else {
		if in.HealthCheck != nil {
			rec.Set("health_check", in.HealthCheck)
		}
		if in.Override != nil {
			rec.Set("override", in.Override)
		}
		rec.Set("raw_options", nil)
	}
	if in.LocalPath != "" {
		rec.Set("local_path", strings.TrimSpace(in.LocalPath))
	}
	if in.Enabled != nil {
		rec.Set("enabled", *in.Enabled)
	}
	if in.Order != nil && *in.Order > 0 {
		rec.Set("order", *in.Order)
	}

	if err := s.app.Save(rec); err != nil {
		return nil, fmt.Errorf("%w: update proxy source: %v", ErrConflict, err)
	}
	dto := s.recordToSourceDTO(rec)
	s.markInstanceModelChanged(dto.Instance)
	audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
		Actor:  actor,
		Action: "proxy.source.update",
		Target: rec.Id,
		Result: audit.ResultOK,
		Detail: map[string]any{"instance_id": dto.Instance, "name": dto.Name, "kind": dto.Kind},
		IP:     ip,
	})
	return &dto, nil
}

func (s *Service) DeleteSource(ctx context.Context, actor, ip, sourceID string) error {
	sourceID = strings.TrimSpace(sourceID)
	rec, err := s.app.FindRecordById(collections.CollectionProxySources, sourceID)
	if err != nil {
		return ErrNotFound
	}
	instID := rec.GetString("instance")
	lock := s.instanceLock(instID)
	lock.Lock()
	defer lock.Unlock()

	var name string
	if txErr := s.app.RunInTransaction(func(txApp core.App) error {
		txRec, findErr := txApp.FindRecordById(collections.CollectionProxySources, sourceID)
		if findErr != nil {
			return ErrNotFound
		}
		name = txRec.GetString("name")
		if delErr := s.deleteAllSnapshotsForSource(txApp, txRec.Id, true); delErr != nil {
			return fmt.Errorf("delete proxy snapshots: %w", delErr)
		}
		if delErr := txApp.Delete(txRec); delErr != nil {
			return fmt.Errorf("delete proxy source: %w", delErr)
		}
		return nil
	}); txErr != nil {
		return txErr
	}

	s.markInstanceModelChanged(instID)
	audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
		Actor:  actor,
		Action: "proxy.source.delete",
		Target: sourceID,
		Result: audit.ResultOK,
		Detail: map[string]any{"instance_id": instID, "name": name},
		IP:     ip,
	})
	return nil
}

func (s *Service) ListSourceSnapshots(_ context.Context, sourceID string) ([]SnapshotDTO, error) {
	sourceID = strings.TrimSpace(sourceID)
	if _, err := s.app.FindRecordById(collections.CollectionProxySources, sourceID); err != nil {
		return nil, ErrNotFound
	}
	var rows []proxySnapshotListRow
	if err := proxySnapshotListQuery(s.app.DB(), sourceID, proxySnapshotListLimit).All(&rows); err != nil {
		return nil, err
	}
	out := make([]SnapshotDTO, 0, len(rows))
	for _, r := range rows {
		out = append(out, SnapshotDTO{
			ID:            r.ID,
			Source:        r.Source,
			FetchedAt:     r.FetchedAt,
			Status:        r.Status,
			SHA256:        r.SHA256,
			NodeCount:     r.NodeCount,
			ParseWarnings: parseSnapshotWarningsJSON(r.ParseWarnings),
			Error:         r.Error,
			Created:       r.Created,
		})
	}
	return out, nil
}

// ListSourceNodes 返回指定来源最近一次成功快照处理后的脱敏节点列表（绝不含密码/UUID 明文）。
func (s *Service) ListSourceNodes(ctx context.Context, sourceID string) ([]ProxyNode, error) {
	rec, err := s.app.FindRecordById(collections.CollectionProxySources, strings.TrimSpace(sourceID))
	if err != nil {
		return nil, ErrNotFound
	}
	rawNodes, hasSnap, err := s.loadLatestSnapshotNodes(ctx, rec)
	if err != nil {
		return nil, err
	}
	if !hasSnap {
		return []ProxyNode{}, nil
	}
	procRes, err := ProcessNodes(rawNodes, ProcessOptions{
		IsSubscription:      rec.GetString("kind") == SourceKindSubscription,
		PlaceholderKeywords: s.placeholderKeywords,
		Filter:              rec.GetString("filter"),
		ExcludeFilter:       rec.GetString("exclude_filter"),
		RenameRules:         decodeJSONField[[]RenameRule](rec, "rename_rules"),
		NamePrefix:          rec.GetString("name_prefix"),
		Deduplicate:         rec.GetString("kind") == SourceKindSubscription,
	})
	if err != nil {
		return nil, err
	}
	out := make([]ProxyNode, 0, len(procRes.Nodes))
	for _, n := range procRes.Nodes {
		out = append(out, RedactProxyNodeForAPIWithKey(s.redactKey, n))
	}
	return out, nil
}

func (s *Service) validateSourceInput(ctx context.Context, inst *mihomo.InstanceDTO, in SourceInput, isCreate bool) error {
	name := strings.TrimSpace(in.Name)
	if name == "" || len(name) > 128 {
		return fmt.Errorf("%w: source name must be 1..128 characters", ErrInvalidInput)
	}
	switch strings.TrimSpace(in.Kind) {
	case SourceKindSubscription:
		if isCreate && strings.TrimSpace(in.URLSecret) == "" && (in.URL == nil || strings.TrimSpace(*in.URL) == "") {
			return fmt.Errorf("%w: subscription source requires url or url_secret", ErrInvalidInput)
		}
		if len(in.Override) > 0 {
			if err := ValidateProviderOverride(in.Override); err != nil {
				return err
			}
		}
	case SourceKindPassthroughHTTP:
		if len(in.RawOptions) > 0 {
			if err := ValidateRawOptionsNoSecrets(in.RawOptions); err != nil {
				return err
			}
		}
	case SourceKindLocalFile:
		if isCreate && strings.TrimSpace(in.LocalPath) == "" {
			return fmt.Errorf("%w: local_file source requires local_path", ErrInvalidInput)
		}
		if lp := strings.TrimSpace(in.LocalPath); lp != "" {
			// 新建与更新 local_file 来源时立即校验路径，禁止绝对路径、.. 与目录符号链接逃逸出 configDir。
			cfgPath := ""
			if inst != nil {
				cfgPath = strings.TrimSpace(inst.ConfigPath)
			}
			cfgDir := ""
			if cfgPath != "" {
				cfgDir = filepath.Dir(cfgPath)
			}
			if _, _, err := validateLocalProviderPath(cfgDir, lp); err != nil {
				return err
			}
		}
		if len(in.Override) > 0 {
			if err := ValidateProviderOverride(in.Override); err != nil {
				return err
			}
		}
	default:
		return fmt.Errorf("%w: invalid source kind %q", ErrInvalidInput, in.Kind)
	}
	if in.RefreshIntervalSec != nil && *in.RefreshIntervalSec < MinRefreshIntervalSec {
		return fmt.Errorf("%w: refresh_interval_sec minimum is %d", ErrInvalidInput, MinRefreshIntervalSec)
	}
	if strings.TrimSpace(in.Filter) != "" {
		if _, err := regexp.Compile(in.Filter); err != nil {
			return fmt.Errorf("%w: invalid filter regex: %v", ErrInvalidInput, err)
		}
	}
	if strings.TrimSpace(in.ExcludeFilter) != "" {
		if _, err := regexp.Compile(in.ExcludeFilter); err != nil {
			return fmt.Errorf("%w: invalid exclude_filter regex: %v", ErrInvalidInput, err)
		}
	}
	for _, rr := range in.RenameRules {
		if strings.TrimSpace(rr.Pattern) != "" {
			if _, err := regexp.Compile(rr.Pattern); err != nil {
				return fmt.Errorf("%w: invalid rename pattern %q: %v", ErrInvalidInput, rr.Pattern, err)
			}
		}
	}
	if err := s.validateProxySecretRef(ctx, in.URLSecret); err != nil {
		return err
	}
	if err := s.validateProxySecretRef(ctx, in.HeadersSecret); err != nil {
		return err
	}
	return nil
}

// -----------------------------------------------------------------------------
// Manual Nodes CRUD（AES-256-GCM 加密存储，API 返回脱敏副本）
// -----------------------------------------------------------------------------

func (s *Service) ListManualNodes(ctx context.Context, instanceID string) ([]ManualNodeDTO, error) {
	if _, err := s.getInstance(ctx, instanceID); err != nil {
		return nil, err
	}
	recs, err := s.listManualNodeRecords(instanceID)
	if err != nil {
		return nil, err
	}
	out := make([]ManualNodeDTO, 0, len(recs))
	for _, r := range recs {
		dto, err := s.recordToManualNodeDTO(r)
		if err != nil {
			return nil, err
		}
		out = append(out, dto)
	}
	return out, nil
}

func (s *Service) CreateManualNode(ctx context.Context, actor, ip, instanceID string, in ManualNodeInput) (*ManualNodeDTO, error) {
	inst, err := s.getInstance(ctx, instanceID)
	if err != nil {
		return nil, err
	}
	node, name, err := normalizeManualNodeInput(in)
	if err != nil {
		return nil, err
	}
	col, err := s.app.FindCollectionByNameOrId(collections.CollectionProxyNodesManual)
	if err != nil {
		return nil, err
	}
	existing, _ := s.listManualNodeRecords(inst.ID)
	order := len(existing) + 1
	if in.Order != nil && *in.Order > 0 {
		order = *in.Order
	}
	enabled := true
	if in.Enabled != nil {
		enabled = *in.Enabled
	}

	rawJSON, err := json.Marshal(node)
	if err != nil {
		return nil, err
	}
	rec := core.NewRecord(col)
	rec.Id = core.GenerateDefaultRandomId()
	cipher, nonce, keyVer, err := secret.SealRecord(s.masterKey, secret.ProxyManualNodeDomain(), rec.Id, string(rawJSON))
	if err != nil {
		return nil, fmt.Errorf("encrypt manual node definition: %w", err)
	}
	rec.Set("instance", inst.ID)
	rec.Set("name", name)
	rec.Set("definition", cipher)
	rec.Set("nonce", nonce)
	rec.Set("key_version", keyVer)
	rec.Set("order", order)
	rec.Set("enabled", enabled)
	if err := s.app.Save(rec); err != nil {
		return nil, fmt.Errorf("%w: save manual node: %v", ErrConflict, err)
	}
	dto, err := s.recordToManualNodeDTO(rec)
	if err != nil {
		return nil, err
	}
	s.markInstanceModelChanged(inst.ID)
	audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
		Actor:  actor,
		Action: "proxy.manual_node.create",
		Target: rec.Id,
		Result: audit.ResultOK,
		Detail: map[string]any{"instance_id": inst.ID, "name": dto.Name, "type": dto.Type},
		IP:     ip,
	})
	return &dto, nil
}

func (s *Service) UpdateManualNode(ctx context.Context, actor, ip, nodeID string, in ManualNodeInput) (*ManualNodeDTO, error) {
	rec, err := s.app.FindRecordById(collections.CollectionProxyNodesManual, strings.TrimSpace(nodeID))
	if err != nil {
		return nil, ErrNotFound
	}
	existingNode, err := s.decryptManualNode(rec)
	if err != nil {
		return nil, err
	}
	if in.Definition == nil {
		in.Definition = existingNode
	} else {
		// 递归还原顶层与嵌套字段中的 «redacted:...» 占位符，避免编辑非敏感字段时覆盖掉密码或嵌套头。
		in.Definition = mergeRedactedNodeFieldsWithKey(s.redactKey, existingNode, in.Definition)
	}
	if strings.TrimSpace(in.Name) == "" {
		in.Name = rec.GetString("name")
	}
	node, name, err := normalizeManualNodeInput(in)
	if err != nil {
		return nil, err
	}
	rawJSON, err := json.Marshal(node)
	if err != nil {
		return nil, err
	}
	cipher, nonce, keyVer, err := secret.SealRecord(s.masterKey, secret.ProxyManualNodeDomain(), rec.Id, string(rawJSON))
	if err != nil {
		return nil, err
	}
	rec.Set("name", name)
	rec.Set("definition", cipher)
	rec.Set("nonce", nonce)
	rec.Set("key_version", keyVer)
	if in.Order != nil && *in.Order > 0 {
		rec.Set("order", *in.Order)
	}
	if in.Enabled != nil {
		rec.Set("enabled", *in.Enabled)
	}
	if err := s.app.Save(rec); err != nil {
		return nil, fmt.Errorf("%w: update manual node: %v", ErrConflict, err)
	}
	dto, err := s.recordToManualNodeDTO(rec)
	if err != nil {
		return nil, err
	}
	s.markInstanceModelChanged(dto.Instance)
	audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
		Actor:  actor,
		Action: "proxy.manual_node.update",
		Target: rec.Id,
		Result: audit.ResultOK,
		Detail: map[string]any{"instance_id": dto.Instance, "name": dto.Name, "type": dto.Type},
		IP:     ip,
	})
	return &dto, nil
}

func (s *Service) DeleteManualNode(ctx context.Context, actor, ip, nodeID string) error {
	rec, err := s.app.FindRecordById(collections.CollectionProxyNodesManual, strings.TrimSpace(nodeID))
	if err != nil {
		return ErrNotFound
	}
	instID := rec.GetString("instance")
	name := rec.GetString("name")
	if err := s.app.Delete(rec); err != nil {
		return err
	}
	s.markInstanceModelChanged(instID)
	audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
		Actor:  actor,
		Action: "proxy.manual_node.delete",
		Target: rec.Id,
		Result: audit.ResultOK,
		Detail: map[string]any{"instance_id": instID, "name": name},
		IP:     ip,
	})
	return nil
}

// -----------------------------------------------------------------------------
// 数据库查询与转换辅助
// -----------------------------------------------------------------------------

func (s *Service) listSourceRecords(instanceID string) ([]*core.Record, error) {
	col, err := s.app.FindCollectionByNameOrId(collections.CollectionProxySources)
	if err != nil {
		return nil, err
	}
	var recs []*core.Record
	err = s.app.RecordQuery(col).
		Where(dbx.HashExp{"instance": strings.TrimSpace(instanceID)}).
		OrderBy("order ASC", "name ASC", "id ASC").
		All(&recs)
	return recs, err
}

func (s *Service) listManualNodeRecords(instanceID string) ([]*core.Record, error) {
	col, err := s.app.FindCollectionByNameOrId(collections.CollectionProxyNodesManual)
	if err != nil {
		return nil, err
	}
	var recs []*core.Record
	err = s.app.RecordQuery(col).
		Where(dbx.HashExp{"instance": strings.TrimSpace(instanceID)}).
		OrderBy("order ASC", "name ASC", "id ASC").
		All(&recs)
	return recs, err
}

func (s *Service) decryptManualNode(rec *core.Record) (ProxyNode, error) {
	plain, err := secret.OpenRecord(s.masterKey, secret.ProxyManualNodeDomain(), rec.Id, rec.GetString("definition"), rec.GetString("nonce"))
	if err != nil {
		return nil, fmt.Errorf("decrypt manual node %s: %w", rec.Id, err)
	}
	// 使用 UseNumber 精确还原 64 位整数，避免手动节点扩展字段中的大整数经 JSON 失真。
	m, err := decodeJSONMapWithExactNumbers([]byte(plain))
	if err != nil {
		return nil, fmt.Errorf("decode manual node %s JSON: %w", rec.Id, err)
	}
	return normalizeDecodedNode(m), nil
}

func (s *Service) loadLatestSnapshotNodes(ctx context.Context, srcRec *core.Record) ([]ProxyNode, bool, error) {
	if srcRec.GetString("kind") == SourceKindLocalFile {
		// 每次读取 local_file 来源时都重新校验路径未逃逸 configDir 且非符号链接。
		if lp := strings.TrimSpace(srcRec.GetString("local_path")); lp != "" {
			if inst, iErr := s.getInstance(ctx, srcRec.GetString("instance")); iErr == nil {
				if cfgPath := strings.TrimSpace(inst.ConfigPath); cfgPath != "" {
					if _, _, pErr := validateLocalProviderPath(filepath.Dir(cfgPath), lp); pErr != nil {
						return nil, false, pErr
					}
				}
			}
		}
	}
	snapID := strings.TrimSpace(srcRec.GetString("last_success_snapshot"))
	if snapID == "" {
		return nil, false, nil
	}
	snRec, err := s.app.FindRecordById(collections.CollectionProxySnapshots, snapID)
	if err != nil {
		return nil, false, nil
	}
	plain, err := secret.OpenRecord(s.masterKey, secret.ProxySnapshotDomain(), snRec.Id, snRec.GetString("content"), snRec.GetString("nonce"))
	if err != nil {
		return nil, false, fmt.Errorf("decrypt proxy snapshot %s: %w", snRec.Id, err)
	}
	parsed, err := ParseSubscription([]byte(plain))
	if err != nil {
		return nil, false, fmt.Errorf("parse proxy snapshot %s: %w", snRec.Id, err)
	}
	return parsed.Nodes, true, nil
}

func (s *Service) recordToSourceDTO(r *core.Record) SourceDTO {
	nodeCount := s.loadSnapshotNodeCount(s.app.DB(), r.GetString("last_success_snapshot"))
	return s.recordToSourceDTOWithNodeCount(r, nodeCount)
}

func (s *Service) recordToSourceDTOWithNodeCount(r *core.Record, nodeCount int) SourceDTO {
	interval := r.GetInt("refresh_interval_sec")
	if interval <= 0 {
		interval = DefaultRefreshIntervalSec
	}
	ua := strings.TrimSpace(r.GetString("user_agent"))
	if ua == "" {
		ua = DefaultUserAgent
	}
	return SourceDTO{
		ID:                  r.Id,
		Instance:            r.GetString("instance"),
		Name:                r.GetString("name"),
		Kind:                r.GetString("kind"),
		URLSecret:           r.GetString("url_secret"),
		HeadersSecret:       r.GetString("headers_secret"),
		HasURL:              strings.TrimSpace(r.GetString("url_secret")) != "",
		HasHeaders:          strings.TrimSpace(r.GetString("headers_secret")) != "",
		UserAgent:           ua,
		AllowPrivate:        r.GetBool("allow_private"),
		RefreshIntervalSec:  interval,
		Filter:              r.GetString("filter"),
		ExcludeFilter:       r.GetString("exclude_filter"),
		RenameRules:         nonNilRenameRules(decodeJSONField[[]RenameRule](r, "rename_rules")),
		NamePrefix:          r.GetString("name_prefix"),
		HealthCheck:         decodeJSONField[map[string]any](r, "health_check"),
		Override:            decodeJSONField[map[string]any](r, "override"),
		RawOptions:          decodeJSONField[map[string]any](r, "raw_options"),
		LocalPath:           r.GetString("local_path"),
		Enabled:             r.GetBool("enabled"),
		Order:               r.GetInt("order"),
		LastFetchAt:         r.GetString("last_fetch_at"),
		LastSuccessSnapshot: r.GetString("last_success_snapshot"),
		LastError:           r.GetString("last_error"),
		ConsecutiveFailures: r.GetInt("consecutive_failures"),
		NodeCount:           nodeCount,
		UserInfo:            decodeJSONField[*UserInfo](r, "userinfo"),
		Created:             r.GetString("created"),
		Updated:             r.GetString("updated"),
	}
}

func (s *Service) recordToManualNodeDTO(r *core.Record) (ManualNodeDTO, error) {
	node, err := s.decryptManualNode(r)
	if err != nil {
		return ManualNodeDTO{}, err
	}
	redacted := RedactProxyNodeForAPIWithKey(s.redactKey, node)
	return ManualNodeDTO{
		ID:         r.Id,
		Instance:   r.GetString("instance"),
		Name:       r.GetString("name"),
		Type:       node.Type(),
		Server:     node.Server(),
		Port:       node.Port(),
		Definition: redacted,
		Order:      r.GetInt("order"),
		Enabled:    r.GetBool("enabled"),
		Created:    r.GetString("created"),
		Updated:    r.GetString("updated"),
	}, nil
}

func normalizeManualNodeInput(in ManualNodeInput) (ProxyNode, string, error) {
	if in.Definition == nil {
		return nil, "", fmt.Errorf("%w: manual node definition is required", ErrInvalidInput)
	}
	node := normalizeDecodedNode(map[string]any(in.Definition))
	name := strings.TrimSpace(in.Name)
	if name == "" {
		name = node.Name()
	}
	if name == "" || len([]rune(name)) > MaxNodeNameRunes {
		return nil, "", fmt.Errorf("%w: manual node name must be 1..%d chars", ErrInvalidInput, MaxNodeNameRunes)
	}
	typ := node.Type()
	if !AllowedProxyTypes[typ] {
		return nil, "", fmt.Errorf("%w: unsupported proxy type %q", ErrInvalidInput, typ)
	}
	if node.Server() == "" || node.Port() < 1 || node.Port() > 65535 {
		return nil, "", fmt.Errorf("%w: manual node requires valid server and port", ErrInvalidInput)
	}
	node["name"] = name
	node["type"] = typ
	return node, name, nil
}

// mergeRedactedNodeFieldsWithKey 递归比对 incoming 与经同一 HMAC 密钥脱敏后的 orig：
// 只要任意层级（含 plugin-opts.password、ws-opts.headers.Host 等嵌套 map/slice）的值等于对应的脱敏占位符，
// 即还原为 orig 中的原始明文值，确保前端原样回传编辑表单不会把 «redacted:...» 字面量写入密文。
func mergeRedactedNodeFieldsWithKey(key []byte, orig, incoming ProxyNode) ProxyNode {
	if incoming == nil {
		return nil
	}
	if orig == nil {
		return incoming.Clone()
	}
	redactedOrig := RedactProxyNodeForAPIWithKey(key, orig)
	merged, _ := mergeRedactedAny(map[string]any(orig), map[string]any(redactedOrig), map[string]any(incoming.Clone())).(map[string]any)
	return ProxyNode(merged)
}

func isRedactedPlaceholderString(s string) bool {
	return strings.HasPrefix(s, "«redacted:") && strings.HasSuffix(s, "»")
}

func mergeRedactedAny(orig, redactedOrig, incoming any) any {
	if s, ok := incoming.(string); ok {
		if rs, rok := redactedOrig.(string); rok && s == rs && strings.Contains(s, "«redacted:") {
			return deepCopyValue(orig)
		}
		if isRedactedPlaceholderString(s) && orig != nil {
			return deepCopyValue(orig)
		}
		return incoming
	}

	switch inVal := incoming.(type) {
	case map[string]any:
		origMap, _ := orig.(map[string]any)
		redMap, _ := redactedOrig.(map[string]any)
		out := make(map[string]any, len(inVal))
		for k, v := range inVal {
			var ov, rv any
			if origMap != nil {
				ov = origMap[k]
			}
			if redMap != nil {
				rv = redMap[k]
			}
			out[k] = mergeRedactedAny(ov, rv, v)
		}
		return out
	case []any:
		origSlice := toAnySlice(orig)
		redSlice := toAnySlice(redactedOrig)
		out := make([]any, len(inVal))
		for i, item := range inVal {
			var ov, rv any
			if i < len(origSlice) {
				ov = origSlice[i]
			}
			if i < len(redSlice) {
				rv = redSlice[i]
			}
			out[i] = mergeRedactedAny(ov, rv, item)
		}
		return out
	case []string:
		origSlice := toAnySlice(orig)
		redSlice := toAnySlice(redactedOrig)
		out := make([]string, len(inVal))
		for i, item := range inVal {
			var ov, rv any
			if i < len(origSlice) {
				ov = origSlice[i]
			}
			if i < len(redSlice) {
				rv = redSlice[i]
			}
			merged := mergeRedactedAny(ov, rv, item)
			if ms, ok := merged.(string); ok {
				out[i] = ms
			} else {
				out[i] = item
			}
		}
		return out
	default:
		return incoming
	}
}

func toAnySlice(v any) []any {
	switch x := v.(type) {
	case []any:
		return x
	case []string:
		out := make([]any, len(x))
		for i, s := range x {
			out[i] = s
		}
		return out
	default:
		return nil
	}
}

func nonNilRenameRules(in []RenameRule) []RenameRule {
	if in == nil {
		return []RenameRule{}
	}
	return in
}

func nonNilStrings(in []string) []string {
	if in == nil {
		return []string{}
	}
	out := make([]string, 0, len(in))
	for _, s := range in {
		if t := strings.TrimSpace(s); t != "" {
			out = append(out, t)
		}
	}
	return out
}

func sha256HexBytes(b []byte) string {
	return fmt.Sprintf("%x", sha256Sum(b))
}
