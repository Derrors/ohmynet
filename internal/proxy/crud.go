package proxy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/Derrors/ohmynet/internal/core/audit"
	"github.com/Derrors/ohmynet/internal/core/secret"
	"github.com/Derrors/ohmynet/migrations"

	"ganigeorgiev.com/pocketbase/dbx"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

// -----------------------------------------------------------------------------
// API DTO 定义（所有凭据字段脱敏或仅返回 secret ID，永不输出明文，§7 / C5）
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

type GroupDTO struct {
	ID            string         `json:"id"`
	Instance      string         `json:"instance"`
	Name          string         `json:"name"`
	Type          string         `json:"type"`
	Members       []string       `json:"members"`
	Use           []string       `json:"use"`
	Filter        string         `json:"filter"`
	ExcludeFilter string         `json:"exclude_filter"`
	Options       map[string]any `json:"options,omitempty"`
	Order         int            `json:"order"`
	Created       string         `json:"created"`
	Updated       string         `json:"updated"`
}

type GroupInput struct {
	Name          string         `json:"name"`
	Type          string         `json:"type"`
	Members       []string       `json:"members"`
	Use           []string       `json:"use"`
	Filter        string         `json:"filter"`
	ExcludeFilter string         `json:"exclude_filter"`
	Options       map[string]any `json:"options,omitempty"`
	Order         *int           `json:"order,omitempty"`
}

type RuleProviderDTO struct {
	ID            string         `json:"id"`
	Instance      string         `json:"instance"`
	Name          string         `json:"name"`
	URLSecret     string         `json:"url_secret,omitempty"`
	HeadersSecret string         `json:"headers_secret,omitempty"`
	HasURL        bool           `json:"has_url"`
	HasHeaders    bool           `json:"has_headers"`
	Definition    map[string]any `json:"definition"`
	Order         int            `json:"order"`
	Created       string         `json:"created"`
	Updated       string         `json:"updated"`
}

type RuleProviderInput struct {
	Name          string         `json:"name"`
	URL           *string        `json:"url,omitempty"`
	URLSecret     string         `json:"url_secret,omitempty"`
	Headers       map[string]any `json:"headers,omitempty"`
	HeadersSecret string         `json:"headers_secret,omitempty"`
	Definition    map[string]any `json:"definition"`
	Order         *int           `json:"order,omitempty"`
}

type RuleDTO struct {
	ID       string `json:"id"`
	Instance string `json:"instance"`
	Order    int    `json:"order"`
	Raw      string `json:"raw"`
	Enabled  bool   `json:"enabled"`
	Note     string `json:"note"`
	Created  string `json:"created"`
	Updated  string `json:"updated"`
}

type RuleInput struct {
	Raw     string `json:"raw"`
	Enabled *bool  `json:"enabled,omitempty"`
	Note    string `json:"note,omitempty"`
	Order   *int   `json:"order,omitempty"`
}

type ImportRecordDTO struct {
	ID           string        `json:"id"`
	Instance     string        `json:"instance"`
	ImportedAt   string        `json:"imported_at"`
	SourceSHA256 string        `json:"source_sha256"`
	RoundTripOK  bool          `json:"round_trip_ok"`
	Report       *ImportReport `json:"report"`
	Created      string        `json:"created"`
}

// -----------------------------------------------------------------------------
// Sources CRUD
// -----------------------------------------------------------------------------

func (s *Service) ListSources(_ context.Context, instanceID string) ([]SourceDTO, error) {
	if _, err := s.findInstance(instanceID); err != nil {
		return nil, err
	}
	recs, err := s.listSourceRecords(instanceID)
	if err != nil {
		return nil, err
	}
	out := make([]SourceDTO, 0, len(recs))
	for _, r := range recs {
		out = append(out, s.recordToSourceDTO(r))
	}
	return out, nil
}

func (s *Service) CreateSource(ctx context.Context, actor, ip, instanceID string, in SourceInput) (*SourceDTO, error) {
	inst, err := s.findInstance(instanceID)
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

	col, err := s.app.FindCollectionByNameOrId(migrations.CollectionProxySources)
	if err != nil {
		return nil, err
	}
	existing, _ := s.listSourceRecords(inst.Id)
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
	rec.Set("instance", inst.Id)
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
		// A4 #1：passthrough_http 仅使用 raw_options，health_check/override 两列留空。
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
	s.recordAudit(ctx, audit.Event{
		Actor:  actor,
		Action: "proxy.source.create",
		Target: rec.Id,
		Result: audit.ResultOK,
		Detail: map[string]any{"instance_id": inst.Id, "name": dto.Name, "kind": dto.Kind},
		IP:     ip,
	})
	return &dto, nil
}

func (s *Service) UpdateSource(ctx context.Context, actor, ip, sourceID string, in SourceInput) (*SourceDTO, error) {
	rec, err := s.app.FindRecordById(migrations.CollectionProxySources, strings.TrimSpace(sourceID))
	if err != nil {
		return nil, ErrNotFound
	}
	inst, err := s.findInstance(rec.GetString("instance"))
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
	s.recordAudit(ctx, audit.Event{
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
	rec, err := s.app.FindRecordById(migrations.CollectionProxySources, strings.TrimSpace(sourceID))
	if err != nil {
		return ErrNotFound
	}
	instID := rec.GetString("instance")
	name := rec.GetString("name")
	if col, err := s.app.FindCollectionByNameOrId(migrations.CollectionProxySnapshots); err == nil {
		var snaps []*core.Record
		if err := s.app.RecordQuery(col).Where(dbx.HashExp{"source": rec.Id}).All(&snaps); err == nil {
			for _, sn := range snaps {
				_ = s.app.Delete(sn)
			}
		}
	}
	if err := s.app.Delete(rec); err != nil {
		return fmt.Errorf("delete proxy source: %w", err)
	}
	s.recordAudit(ctx, audit.Event{
		Actor:  actor,
		Action: "proxy.source.delete",
		Target: rec.Id,
		Result: audit.ResultOK,
		Detail: map[string]any{"instance_id": instID, "name": name},
		IP:     ip,
	})
	return nil
}

func (s *Service) ListSourceSnapshots(_ context.Context, sourceID string) ([]SnapshotDTO, error) {
	if _, err := s.app.FindRecordById(migrations.CollectionProxySources, strings.TrimSpace(sourceID)); err != nil {
		return nil, ErrNotFound
	}
	col, err := s.app.FindCollectionByNameOrId(migrations.CollectionProxySnapshots)
	if err != nil {
		return nil, err
	}
	var recs []*core.Record
	if err := s.app.RecordQuery(col).
		Where(dbx.HashExp{"source": strings.TrimSpace(sourceID)}).
		OrderBy("fetched_at DESC", "created DESC").
		Limit(50).
		All(&recs); err != nil {
		return nil, err
	}
	out := make([]SnapshotDTO, 0, len(recs))
	for _, r := range recs {
		out = append(out, SnapshotDTO{
			ID:            r.Id,
			Source:        r.GetString("source"),
			FetchedAt:     r.GetString("fetched_at"),
			Status:        r.GetString("status"),
			SHA256:        r.GetString("sha256"),
			NodeCount:     r.GetInt("node_count"),
			ParseWarnings: decodeJSONField[[]string](r, "parse_warnings"),
			Error:         r.GetString("error"),
			Created:       r.GetString("created"),
		})
	}
	return out, nil
}

// ListSourceNodes 返回指定来源最近一次成功快照处理后的脱敏节点列表（绝不含密码/UUID 明文，§7 / §8）。
func (s *Service) ListSourceNodes(_ context.Context, sourceID string) ([]ProxyNode, error) {
	rec, err := s.app.FindRecordById(migrations.CollectionProxySources, strings.TrimSpace(sourceID))
	if err != nil {
		return nil, ErrNotFound
	}
	rawNodes, hasSnap, err := s.loadLatestSnapshotNodes(rec)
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

func (s *Service) validateSourceInput(ctx context.Context, inst *core.Record, in SourceInput, isCreate bool) error {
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
			// M5：新建与更新 local_file 来源时立即校验路径，禁止绝对路径、.. 与目录符号链接逃逸出 configDir。
			cfgPath := ""
			if inst != nil {
				cfgPath = strings.TrimSpace(inst.GetString("config_path"))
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

func (s *Service) ListManualNodes(_ context.Context, instanceID string) ([]ManualNodeDTO, error) {
	if _, err := s.findInstance(instanceID); err != nil {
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
	inst, err := s.findInstance(instanceID)
	if err != nil {
		return nil, err
	}
	node, name, err := normalizeManualNodeInput(in)
	if err != nil {
		return nil, err
	}
	col, err := s.app.FindCollectionByNameOrId(migrations.CollectionProxyNodesManual)
	if err != nil {
		return nil, err
	}
	existing, _ := s.listManualNodeRecords(inst.Id)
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
	cipher, nonce, keyVer, err := secret.SealRecord(s.masterKey, manualNodeAAD(rec.Id), string(rawJSON))
	if err != nil {
		return nil, fmt.Errorf("encrypt manual node definition: %w", err)
	}
	rec.Set("instance", inst.Id)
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
	s.recordAudit(ctx, audit.Event{
		Actor:  actor,
		Action: "proxy.manual_node.create",
		Target: rec.Id,
		Result: audit.ResultOK,
		Detail: map[string]any{"instance_id": inst.Id, "name": dto.Name, "type": dto.Type},
		IP:     ip,
	})
	return &dto, nil
}

func (s *Service) UpdateManualNode(ctx context.Context, actor, ip, nodeID string, in ManualNodeInput) (*ManualNodeDTO, error) {
	rec, err := s.app.FindRecordById(migrations.CollectionProxyNodesManual, strings.TrimSpace(nodeID))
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
		// M8：递归还原顶层与嵌套字段中的 «redacted:...» 占位符，避免编辑非敏感字段时覆盖掉密码或嵌套头。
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
	cipher, nonce, keyVer, err := secret.SealRecord(s.masterKey, manualNodeAAD(rec.Id), string(rawJSON))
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
	s.recordAudit(ctx, audit.Event{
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
	rec, err := s.app.FindRecordById(migrations.CollectionProxyNodesManual, strings.TrimSpace(nodeID))
	if err != nil {
		return ErrNotFound
	}
	instID := rec.GetString("instance")
	name := rec.GetString("name")
	if err := s.app.Delete(rec); err != nil {
		return err
	}
	s.recordAudit(ctx, audit.Event{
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
// Groups CRUD & Member Preview
// -----------------------------------------------------------------------------

func (s *Service) ListGroups(_ context.Context, instanceID string) ([]GroupDTO, error) {
	if _, err := s.findInstance(instanceID); err != nil {
		return nil, err
	}
	recs, err := s.listGroupRecords(instanceID)
	if err != nil {
		return nil, err
	}
	out := make([]GroupDTO, 0, len(recs))
	for _, r := range recs {
		out = append(out, recordToGroupDTO(r))
	}
	return out, nil
}

func (s *Service) CreateGroup(ctx context.Context, actor, ip, instanceID string, in GroupInput) (*GroupDTO, error) {
	inst, err := s.findInstance(instanceID)
	if err != nil {
		return nil, err
	}
	if err := validateGroupInput(in); err != nil {
		return nil, err
	}
	col, err := s.app.FindCollectionByNameOrId(migrations.CollectionProxyGroups)
	if err != nil {
		return nil, err
	}
	existing, _ := s.listGroupRecords(inst.Id)
	order := len(existing) + 1
	if in.Order != nil && *in.Order > 0 {
		order = *in.Order
	}
	rec := core.NewRecord(col)
	rec.Set("instance", inst.Id)
	rec.Set("name", strings.TrimSpace(in.Name))
	rec.Set("type", strings.ToLower(strings.TrimSpace(in.Type)))
	rec.Set("members", nonNilStrings(in.Members))
	rec.Set("use", nonNilStrings(in.Use))
	rec.Set("filter", in.Filter)
	rec.Set("exclude_filter", in.ExcludeFilter)
	rec.Set("options", in.Options)
	rec.Set("order", order)
	if err := s.app.Save(rec); err != nil {
		return nil, fmt.Errorf("%w: save proxy group: %v", ErrConflict, err)
	}
	dto := recordToGroupDTO(rec)
	s.recordAudit(ctx, audit.Event{
		Actor:  actor,
		Action: "proxy.group.create",
		Target: rec.Id,
		Result: audit.ResultOK,
		Detail: map[string]any{"instance_id": inst.Id, "name": dto.Name, "type": dto.Type},
		IP:     ip,
	})
	return &dto, nil
}

func (s *Service) UpdateGroup(ctx context.Context, actor, ip, groupID string, in GroupInput) (*GroupDTO, error) {
	rec, err := s.app.FindRecordById(migrations.CollectionProxyGroups, strings.TrimSpace(groupID))
	if err != nil {
		return nil, ErrNotFound
	}
	if strings.TrimSpace(in.Name) == "" {
		in.Name = rec.GetString("name")
	}
	if strings.TrimSpace(in.Type) == "" {
		in.Type = rec.GetString("type")
	}
	if err := validateGroupInput(in); err != nil {
		return nil, err
	}
	rec.Set("name", strings.TrimSpace(in.Name))
	rec.Set("type", strings.ToLower(strings.TrimSpace(in.Type)))
	rec.Set("members", nonNilStrings(in.Members))
	rec.Set("use", nonNilStrings(in.Use))
	rec.Set("filter", in.Filter)
	rec.Set("exclude_filter", in.ExcludeFilter)
	rec.Set("options", in.Options)
	if in.Order != nil && *in.Order > 0 {
		rec.Set("order", *in.Order)
	}
	if err := s.app.Save(rec); err != nil {
		return nil, fmt.Errorf("%w: update proxy group: %v", ErrConflict, err)
	}
	dto := recordToGroupDTO(rec)
	s.recordAudit(ctx, audit.Event{
		Actor:  actor,
		Action: "proxy.group.update",
		Target: rec.Id,
		Result: audit.ResultOK,
		Detail: map[string]any{"instance_id": dto.Instance, "name": dto.Name, "type": dto.Type},
		IP:     ip,
	})
	return &dto, nil
}

func (s *Service) DeleteGroup(ctx context.Context, actor, ip, groupID string) error {
	rec, err := s.app.FindRecordById(migrations.CollectionProxyGroups, strings.TrimSpace(groupID))
	if err != nil {
		return ErrNotFound
	}
	instID := rec.GetString("instance")
	name := rec.GetString("name")
	if err := s.app.Delete(rec); err != nil {
		return err
	}
	s.recordAudit(ctx, audit.Event{
		Actor:  actor,
		Action: "proxy.group.delete",
		Target: rec.Id,
		Result: audit.ResultOK,
		Detail: map[string]any{"instance_id": instID, "name": name},
		IP:     ip,
	})
	return nil
}

func (s *Service) ReorderGroups(ctx context.Context, actor, ip, instanceID string, orderedIDs []string) error {
	return s.reorderRecords(ctx, actor, ip, instanceID, migrations.CollectionProxyGroups, "proxy.group.reorder", orderedIDs)
}

// PreviewGroupMembers 按 use + filter + exclude_filter 计算策略组实际会匹配到的节点名列表（供 UI 组预览，§8）。
func (s *Service) PreviewGroupMembers(_ context.Context, instanceID string, useSources []string, filter, excludeFilter string) ([]string, error) {
	if _, err := s.findInstance(instanceID); err != nil {
		return nil, err
	}
	var filterRe, excludeRe *regexp.Regexp
	var err error
	if strings.TrimSpace(filter) != "" {
		filterRe, err = regexp.Compile(filter)
		if err != nil {
			return nil, fmt.Errorf("%w: invalid filter regex: %v", ErrInvalidInput, err)
		}
	}
	if strings.TrimSpace(excludeFilter) != "" {
		excludeRe, err = regexp.Compile(excludeFilter)
		if err != nil {
			return nil, fmt.Errorf("%w: invalid exclude_filter regex: %v", ErrInvalidInput, err)
		}
	}

	wantUse := make(map[string]bool, len(useSources))
	for _, u := range useSources {
		if t := strings.TrimSpace(u); t != "" {
			wantUse[t] = true
		}
	}
	srcRecs, err := s.listSourceRecords(instanceID)
	if err != nil {
		return nil, err
	}
	matched := make([]string, 0)
	for _, sr := range srcRecs {
		if !sr.GetBool("enabled") || !wantUse[sr.GetString("name")] {
			continue
		}
		rawNodes, hasSnap, err := s.loadLatestSnapshotNodes(sr)
		if err != nil || !hasSnap {
			continue
		}
		procRes, err := ProcessNodes(rawNodes, ProcessOptions{
			IsSubscription:      sr.GetString("kind") == SourceKindSubscription,
			PlaceholderKeywords: s.placeholderKeywords,
			Filter:              sr.GetString("filter"),
			ExcludeFilter:       sr.GetString("exclude_filter"),
			RenameRules:         decodeJSONField[[]RenameRule](sr, "rename_rules"),
			NamePrefix:          sr.GetString("name_prefix"),
			Deduplicate:         sr.GetString("kind") == SourceKindSubscription,
		})
		if err != nil {
			continue
		}
		for _, n := range procRes.Nodes {
			name := n.Name()
			if filterRe != nil && !filterRe.MatchString(name) {
				continue
			}
			if excludeRe != nil && excludeRe.MatchString(name) {
				continue
			}
			matched = append(matched, name)
		}
	}
	return matched, nil
}

// -----------------------------------------------------------------------------
// Rule Providers & Rules CRUD
// -----------------------------------------------------------------------------

func (s *Service) ListRuleProviders(_ context.Context, instanceID string) ([]RuleProviderDTO, error) {
	if _, err := s.findInstance(instanceID); err != nil {
		return nil, err
	}
	recs, err := s.listRuleProviderRecords(instanceID)
	if err != nil {
		return nil, err
	}
	out := make([]RuleProviderDTO, 0, len(recs))
	for _, r := range recs {
		out = append(out, recordToRuleProviderDTO(r))
	}
	return out, nil
}

func (s *Service) CreateRuleProvider(ctx context.Context, actor, ip, instanceID string, in RuleProviderInput) (*RuleProviderDTO, error) {
	inst, err := s.findInstance(instanceID)
	if err != nil {
		return nil, err
	}
	name := strings.TrimSpace(in.Name)
	if name == "" {
		return nil, fmt.Errorf("%w: rule provider name is required", ErrInvalidInput)
	}
	if err := ValidateRawOptionsNoSecrets(in.Definition); err != nil {
		return nil, err
	}
	if err := s.validateProxySecretRef(ctx, in.URLSecret); err != nil {
		return nil, err
	}
	if err := s.validateProxySecretRef(ctx, in.HeadersSecret); err != nil {
		return nil, err
	}
	urlSecID := strings.TrimSpace(in.URLSecret)
	if in.URL != nil && strings.TrimSpace(*in.URL) != "" {
		urlSecID, err = s.createOrUpdateManagedSecret(ctx, actor, ip, "", "proxy-rp-url-"+name, strings.TrimSpace(*in.URL))
		if err != nil {
			return nil, err
		}
	}
	hdrSecID := strings.TrimSpace(in.HeadersSecret)
	if len(in.Headers) > 0 {
		b, _ := json.Marshal(in.Headers)
		hdrSecID, err = s.createOrUpdateManagedSecret(ctx, actor, ip, "", "proxy-rp-hdr-"+name, string(b))
		if err != nil {
			return nil, err
		}
	}

	col, err := s.app.FindCollectionByNameOrId(migrations.CollectionProxyRuleProviders)
	if err != nil {
		return nil, err
	}
	existing, _ := s.listRuleProviderRecords(inst.Id)
	order := len(existing) + 1
	if in.Order != nil && *in.Order > 0 {
		order = *in.Order
	}
	rec := core.NewRecord(col)
	rec.Set("instance", inst.Id)
	rec.Set("name", name)
	rec.Set("url_secret", urlSecID)
	rec.Set("headers_secret", hdrSecID)
	rec.Set("definition", in.Definition)
	rec.Set("order", order)
	if err := s.app.Save(rec); err != nil {
		return nil, fmt.Errorf("%w: save rule provider: %v", ErrConflict, err)
	}
	dto := recordToRuleProviderDTO(rec)
	s.recordAudit(ctx, audit.Event{
		Actor:  actor,
		Action: "proxy.rule_provider.create",
		Target: rec.Id,
		Result: audit.ResultOK,
		Detail: map[string]any{"instance_id": inst.Id, "name": dto.Name},
		IP:     ip,
	})
	return &dto, nil
}

func (s *Service) UpdateRuleProvider(ctx context.Context, actor, ip, id string, in RuleProviderInput) (*RuleProviderDTO, error) {
	rec, err := s.app.FindRecordById(migrations.CollectionProxyRuleProviders, strings.TrimSpace(id))
	if err != nil {
		return nil, ErrNotFound
	}
	instID := rec.GetString("instance")
	if _, err := s.findInstance(instID); err != nil {
		return nil, err
	}
	name := strings.TrimSpace(in.Name)
	if name == "" {
		name = rec.GetString("name")
	}
	if err := ValidateRawOptionsNoSecrets(in.Definition); err != nil {
		return nil, err
	}
	urlSecID := rec.GetString("url_secret")
	if in.URL != nil {
		if strings.TrimSpace(*in.URL) == "" {
			urlSecID = ""
		} else {
			urlSecID, err = s.createOrUpdateManagedSecret(ctx, actor, ip, urlSecID, "proxy-rp-url-"+name, strings.TrimSpace(*in.URL))
			if err != nil {
				return nil, err
			}
		}
	} else if strings.TrimSpace(in.URLSecret) != "" {
		if err := s.validateProxySecretRef(ctx, in.URLSecret); err != nil {
			return nil, err
		}
		urlSecID = strings.TrimSpace(in.URLSecret)
	}

	hdrSecID := rec.GetString("headers_secret")
	if in.Headers != nil {
		if len(in.Headers) == 0 {
			hdrSecID = ""
		} else {
			raw, _ := json.Marshal(in.Headers)
			hdrSecID, err = s.createOrUpdateManagedSecret(ctx, actor, ip, hdrSecID, "proxy-rp-hdr-"+name, string(raw))
			if err != nil {
				return nil, err
			}
		}
	} else if strings.TrimSpace(in.HeadersSecret) != "" {
		if err := s.validateProxySecretRef(ctx, in.HeadersSecret); err != nil {
			return nil, err
		}
		hdrSecID = strings.TrimSpace(in.HeadersSecret)
	}

	rec.Set("name", name)
	rec.Set("url_secret", urlSecID)
	rec.Set("headers_secret", hdrSecID)
	if in.Definition != nil {
		rec.Set("definition", in.Definition)
	}
	if in.Order != nil && *in.Order > 0 {
		rec.Set("order", *in.Order)
	}
	if err := s.app.Save(rec); err != nil {
		return nil, fmt.Errorf("%w: update rule provider: %v", ErrConflict, err)
	}
	dto := recordToRuleProviderDTO(rec)
	s.recordAudit(ctx, audit.Event{
		Actor:  actor,
		Action: "proxy.rule_provider.update",
		Target: rec.Id,
		Result: audit.ResultOK,
		Detail: map[string]any{"instance_id": instID, "name": dto.Name},
		IP:     ip,
	})
	return &dto, nil
}

func (s *Service) DeleteRuleProvider(ctx context.Context, actor, ip, id string) error {
	rec, err := s.app.FindRecordById(migrations.CollectionProxyRuleProviders, strings.TrimSpace(id))
	if err != nil {
		return ErrNotFound
	}
	instID := rec.GetString("instance")
	name := rec.GetString("name")
	if err := s.app.Delete(rec); err != nil {
		return err
	}
	s.recordAudit(ctx, audit.Event{
		Actor:  actor,
		Action: "proxy.rule_provider.delete",
		Target: rec.Id,
		Result: audit.ResultOK,
		Detail: map[string]any{"instance_id": instID, "name": name},
		IP:     ip,
	})
	return nil
}

// ListManagedDirectRules 经由 MihomoConfigBridge 只读返回该实例的托管 rule_direct 列表（供规则页展示“由 X 管理”，不直接查询 mihomo_managed_entries，A4 #3 / §8）。
func (s *Service) ListManagedDirectRules(ctx context.Context, instanceID string) ([]ManagedDirectRule, error) {
	if _, err := s.findInstance(instanceID); err != nil {
		return nil, err
	}
	if s.mihomoConfig == nil {
		return []ManagedDirectRule{}, nil
	}
	items, err := s.mihomoConfig.ListEnabledDirectRules(ctx, instanceID)
	if err != nil {
		return nil, err
	}
	if items == nil {
		return []ManagedDirectRule{}, nil
	}
	return items, nil
}

func (s *Service) ListRules(_ context.Context, instanceID string) ([]RuleDTO, error) {
	if _, err := s.findInstance(instanceID); err != nil {
		return nil, err
	}
	recs, err := s.listRuleRecords(instanceID)
	if err != nil {
		return nil, err
	}
	out := make([]RuleDTO, 0, len(recs))
	for _, r := range recs {
		out = append(out, recordToRuleDTO(r))
	}
	return out, nil
}

func isMatchRuleRaw(raw string) bool {
	parsed, err := ParseAndValidateRule(raw)
	if err != nil {
		return false
	}
	return strings.EqualFold(parsed.Type, "MATCH")
}

func (s *Service) CreateRule(ctx context.Context, actor, ip, instanceID string, in RuleInput) (*RuleDTO, error) {
	inst, err := s.findInstance(instanceID)
	if err != nil {
		return nil, err
	}
	parsed, err := ParseAndValidateRule(in.Raw)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	enabled := true
	if in.Enabled != nil {
		enabled = *in.Enabled
	}

	var createdRec *core.Record
	err = s.app.RunInTransaction(func(txApp core.App) error {
		col, cErr := txApp.FindCollectionByNameOrId(migrations.CollectionProxyRules)
		if cErr != nil {
			return cErr
		}
		var order int
		if in.Order != nil && *in.Order > 0 {
			// M4c R4：用户显式指定 order 时按原值保存，不调整其他规则顺序。
			order = *in.Order
		} else {
			var existing []*core.Record
			if qErr := txApp.RecordQuery(col).
				Where(dbx.HashExp{"instance": inst.Id}).
				OrderBy("order ASC", "id ASC").
				All(&existing); qErr != nil {
				return qErr
			}
			matchIdx := -1
			for i, r := range existing {
				if isMatchRuleRaw(r.GetString("raw")) {
					matchIdx = i
					break
				}
			}
			if matchIdx >= 0 {
				// M4c R4：未指定 order 且存在 MATCH 时，默认插到第一条 MATCH 规则之前，后续规则依次后移。
				insertOrder := existing[matchIdx].GetInt("order")
				if insertOrder <= 0 {
					insertOrder = matchIdx + 1
				}
				if matchIdx > 0 {
					if prevOrder := existing[matchIdx-1].GetInt("order"); prevOrder >= insertOrder {
						insertOrder = prevOrder + 1
					}
				}
				order = insertOrder
				prevShifted := insertOrder
				for _, r := range existing[matchIdx:] {
					nextOrder := r.GetInt("order") + 1
					if nextOrder <= prevShifted {
						nextOrder = prevShifted + 1
					}
					r.Set("order", nextOrder)
					if sErr := txApp.Save(r); sErr != nil {
						return sErr
					}
					prevShifted = nextOrder
				}
			} else {
				maxOrder := 0
				for _, r := range existing {
					if o := r.GetInt("order"); o > maxOrder {
						maxOrder = o
					}
				}
				order = maxOrder + 1
			}
		}

		rec := core.NewRecord(col)
		rec.Set("instance", inst.Id)
		rec.Set("order", order)
		rec.Set("raw", parsed.Raw)
		rec.Set("enabled", enabled)
		rec.Set("note", strings.TrimSpace(in.Note))
		if sErr := txApp.Save(rec); sErr != nil {
			return sErr
		}
		createdRec = rec
		return nil
	})
	if err != nil {
		return nil, err
	}
	dto := recordToRuleDTO(createdRec)
	s.recordAudit(ctx, audit.Event{
		Actor:  actor,
		Action: "proxy.rule.create",
		Target: createdRec.Id,
		Result: audit.ResultOK,
		Detail: map[string]any{"instance_id": inst.Id, "order": dto.Order, "type": parsed.Type},
		IP:     ip,
	})
	return &dto, nil
}

func (s *Service) UpdateRule(ctx context.Context, actor, ip, ruleID string, in RuleInput) (*RuleDTO, error) {
	rec, err := s.app.FindRecordById(migrations.CollectionProxyRules, strings.TrimSpace(ruleID))
	if err != nil {
		return nil, ErrNotFound
	}
	if strings.TrimSpace(in.Raw) != "" {
		parsed, err := ParseAndValidateRule(in.Raw)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrInvalidInput, err)
		}
		rec.Set("raw", parsed.Raw)
	}
	if in.Enabled != nil {
		rec.Set("enabled", *in.Enabled)
	}
	if in.Order != nil && *in.Order > 0 {
		rec.Set("order", *in.Order)
	}
	rec.Set("note", strings.TrimSpace(in.Note))
	if err := s.app.Save(rec); err != nil {
		return nil, err
	}
	dto := recordToRuleDTO(rec)
	s.recordAudit(ctx, audit.Event{
		Actor:  actor,
		Action: "proxy.rule.update",
		Target: rec.Id,
		Result: audit.ResultOK,
		Detail: map[string]any{"instance_id": dto.Instance, "order": dto.Order, "enabled": dto.Enabled},
		IP:     ip,
	})
	return &dto, nil
}

func (s *Service) DeleteRule(ctx context.Context, actor, ip, ruleID string) error {
	rec, err := s.app.FindRecordById(migrations.CollectionProxyRules, strings.TrimSpace(ruleID))
	if err != nil {
		return ErrNotFound
	}
	instID := rec.GetString("instance")
	if err := s.app.Delete(rec); err != nil {
		return err
	}
	s.recordAudit(ctx, audit.Event{
		Actor:  actor,
		Action: "proxy.rule.delete",
		Target: rec.Id,
		Result: audit.ResultOK,
		Detail: map[string]any{"instance_id": instID},
		IP:     ip,
	})
	return nil
}

func (s *Service) ReorderRules(ctx context.Context, actor, ip, instanceID string, orderedIDs []string) error {
	return s.reorderRecords(ctx, actor, ip, instanceID, migrations.CollectionProxyRules, "proxy.rule.reorder", orderedIDs)
}

// -----------------------------------------------------------------------------
// Persistent Import（§6：只读 config.yaml，落库 ohmynet 自有表并生成往返比较报告）
// -----------------------------------------------------------------------------

// ImportInstanceConfig 只读读取目标 mihomo 实例的 config.yaml，将其 5 个接管键拆解存入 ohmynet 表，
// 并立即执行语义往返比较、记录 proxy_imports 报告（绝不修改 config.yaml 或磁盘文件，§6）。
func (s *Service) ImportInstanceConfig(ctx context.Context, actor, ip, instanceID string, opts ImportOptions) (*ImportRecordDTO, error) {
	inst, err := s.findInstance(instanceID)
	if err != nil {
		return nil, err
	}
	if !inst.GetBool("manage_config") {
		return nil, ErrManageConfigRequired
	}
	if s.mihomoConfig == nil {
		return nil, errors.New("mihomo config bridge unavailable")
	}

	lock := s.instanceLock(inst.Id)
	lock.Lock()
	defer lock.Unlock()

	rawCfg, _, _, _, err := s.mihomoConfig.ReadConfigAndProviders(ctx, inst.Id)
	if err != nil {
		return nil, fmt.Errorf("read config.yaml for import: %w", err)
	}
	cfgDir := filepath.Dir(strings.TrimSpace(inst.GetString("config_path")))
	bundle, err := ParseConfigForImport(rawCfg, cfgDir, opts)
	if err != nil {
		return nil, err
	}

	// S4：记录本次重导前被旧来源/旧规则提供者引用的密钥 ID，待事务提交后清理已无任何引用的孤儿密钥。
	var supersededSecretIDs []string
	if oldSrcs, err := s.listSourceRecords(inst.Id); err == nil {
		for _, r := range oldSrcs {
			if sid := strings.TrimSpace(r.GetString("url_secret")); sid != "" {
				supersededSecretIDs = append(supersededSecretIDs, sid)
			}
			if sid := strings.TrimSpace(r.GetString("headers_secret")); sid != "" {
				supersededSecretIDs = append(supersededSecretIDs, sid)
			}
		}
	}
	if oldRPs, err := s.listRuleProviderRecords(inst.Id); err == nil {
		for _, r := range oldRPs {
			if sid := strings.TrimSpace(r.GetString("url_secret")); sid != "" {
				supersededSecretIDs = append(supersededSecretIDs, sid)
			}
			if sid := strings.TrimSpace(r.GetString("headers_secret")); sid != "" {
				supersededSecretIDs = append(supersededSecretIDs, sid)
			}
		}
	}

	// 将导入凭据存入密钥库（kind=proxy），再在单事务内替换该实例在 proxy_* 业务表中的基线数据。
	sourceURLSecrets := make([]string, len(bundle.Sources))
	sourceHdrSecrets := make([]string, len(bundle.Sources))
	for i, src := range bundle.Sources {
		if src.RawURL != "" {
			sid, sErr := s.createOrUpdateManagedSecret(ctx, actor, ip, "", "proxy-imp-url-"+src.Name, src.RawURL)
			if sErr != nil {
				return nil, fmt.Errorf("store imported source %q url secret: %w", src.Name, sErr)
			}
			sourceURLSecrets[i] = sid
		}
		if len(src.RawHeaders) > 0 {
			rawHdr, _ := json.Marshal(src.RawHeaders)
			sid, sErr := s.createOrUpdateManagedSecret(ctx, actor, ip, "", "proxy-imp-hdr-"+src.Name, string(rawHdr))
			if sErr != nil {
				return nil, fmt.Errorf("store imported source %q headers secret: %w", src.Name, sErr)
			}
			sourceHdrSecrets[i] = sid
		}
	}
	rpURLSecrets := make([]string, len(bundle.RuleProviders))
	rpHdrSecrets := make([]string, len(bundle.RuleProviders))
	for i, rp := range bundle.RuleProviders {
		if rp.RawURL != "" {
			sid, sErr := s.createOrUpdateManagedSecret(ctx, actor, ip, "", "proxy-imp-rp-url-"+rp.Name, rp.RawURL)
			if sErr != nil {
				return nil, fmt.Errorf("store imported rule-provider %q url secret: %w", rp.Name, sErr)
			}
			rpURLSecrets[i] = sid
		}
		if len(rp.RawHeaders) > 0 {
			rawHdr, _ := json.Marshal(rp.RawHeaders)
			sid, sErr := s.createOrUpdateManagedSecret(ctx, actor, ip, "", "proxy-imp-rp-hdr-"+rp.Name, string(rawHdr))
			if sErr != nil {
				return nil, fmt.Errorf("store imported rule-provider %q headers secret: %w", rp.Name, sErr)
			}
			rpHdrSecrets[i] = sid
		}
	}

	var impRec *core.Record
	nowStr := s.now().UTC().Format(time.RFC3339)

	if err := s.app.RunInTransaction(func(txApp core.App) error {
		// 清理该实例原有基线配置（保留历史 proxy_imports 记录以供追溯）
		if srcCol, err := txApp.FindCollectionByNameOrId(migrations.CollectionProxySources); err == nil {
			var oldSrcs []*core.Record
			if err := txApp.RecordQuery(srcCol).Where(dbx.HashExp{"instance": inst.Id}).All(&oldSrcs); err == nil {
				if snapCol, sErr := txApp.FindCollectionByNameOrId(migrations.CollectionProxySnapshots); sErr == nil {
					for _, osr := range oldSrcs {
						var oldSnaps []*core.Record
						if err := txApp.RecordQuery(snapCol).Where(dbx.HashExp{"source": osr.Id}).All(&oldSnaps); err == nil {
							for _, sn := range oldSnaps {
								if err := txApp.Delete(sn); err != nil {
									return err
								}
							}
						}
					}
				}
				for _, osr := range oldSrcs {
					if err := txApp.Delete(osr); err != nil {
						return err
					}
				}
			}
		}
		for _, colName := range []string{
			migrations.CollectionProxyRules,
			migrations.CollectionProxyRuleProviders,
			migrations.CollectionProxyGroups,
			migrations.CollectionProxyNodesManual,
		} {
			col, err := txApp.FindCollectionByNameOrId(colName)
			if err != nil {
				return err
			}
			var oldRecs []*core.Record
			if err := txApp.RecordQuery(col).Where(dbx.HashExp{"instance": inst.Id}).All(&oldRecs); err != nil {
				return err
			}
			for _, r := range oldRecs {
				if err := txApp.Delete(r); err != nil {
					return err
				}
			}
		}

		// 写入手动节点（加密）
		mnCol, err := txApp.FindCollectionByNameOrId(migrations.CollectionProxyNodesManual)
		if err != nil {
			return err
		}
		for _, mn := range bundle.ManualNodes {
			rawJSON, err := json.Marshal(mn.Node)
			if err != nil {
				return err
			}
			rec := core.NewRecord(mnCol)
			rec.Id = core.GenerateDefaultRandomId()
			cipher, nonce, keyVer, err := secret.SealRecord(s.masterKey, manualNodeAAD(rec.Id), string(rawJSON))
			if err != nil {
				return err
			}
			rec.Set("instance", inst.Id)
			rec.Set("name", mn.Name)
			rec.Set("definition", cipher)
			rec.Set("nonce", nonce)
			rec.Set("key_version", keyVer)
			rec.Set("order", mn.Order)
			rec.Set("enabled", true)
			if err := txApp.Save(rec); err != nil {
				return err
			}
		}

		// 写入来源与 local_file 初始加密快照
		srcCol, err := txApp.FindCollectionByNameOrId(migrations.CollectionProxySources)
		if err != nil {
			return err
		}
		snapCol, err := txApp.FindCollectionByNameOrId(migrations.CollectionProxySnapshots)
		if err != nil {
			return err
		}
		for i, src := range bundle.Sources {
			rec := core.NewRecord(srcCol)
			rec.Id = core.GenerateDefaultRandomId()
			rec.Set("instance", inst.Id)
			rec.Set("name", src.Name)
			rec.Set("kind", src.Kind)
			rec.Set("url_secret", sourceURLSecrets[i])
			rec.Set("headers_secret", sourceHdrSecrets[i])
			rec.Set("user_agent", DefaultUserAgent)
			rec.Set("allow_private", false)
			rec.Set("refresh_interval_sec", DefaultRefreshIntervalSec)
			rec.Set("rename_rules", []RenameRule{})
			if src.Kind == SourceKindPassthroughHTTP {
				rec.Set("raw_options", src.RawOptions)
			} else {
				rec.Set("health_check", src.HealthCheck)
				rec.Set("override", src.Override)
				rec.Set("local_path", src.LocalPath)
			}
			rec.Set("enabled", true)
			rec.Set("order", src.Order)

			if src.Kind == SourceKindLocalFile && len(src.FileRawBytes) > 0 {
				snRec := core.NewRecord(snapCol)
				snRec.Id = core.GenerateDefaultRandomId()
				cipher, nonce, keyVer, encErr := secret.SealRecord(s.masterKey, proxySnapshotAAD(snRec.Id), string(src.FileRawBytes))
				if encErr != nil {
					return encErr
				}
				snRec.Set("source", rec.Id)
				snRec.Set("fetched_at", nowStr)
				snRec.Set("status", SnapshotStatusOK)
				snRec.Set("content", cipher)
				snRec.Set("nonce", nonce)
				snRec.Set("key_version", keyVer)
				snRec.Set("sha256", sha256HexBytes(src.FileRawBytes))
				snRec.Set("node_count", len(src.FileNodes))
				snRec.Set("parse_warnings", []string{})
				if err := txApp.Save(snRec); err != nil {
					return err
				}
				rec.Set("last_fetch_at", nowStr)
				rec.Set("last_success_snapshot", snRec.Id)
			}
			if err := txApp.Save(rec); err != nil {
				return err
			}
		}

		// 写入策略组
		grpCol, err := txApp.FindCollectionByNameOrId(migrations.CollectionProxyGroups)
		if err != nil {
			return err
		}
		for _, g := range bundle.Groups {
			rec := core.NewRecord(grpCol)
			rec.Set("instance", inst.Id)
			rec.Set("name", g.Name)
			rec.Set("type", g.Type)
			rec.Set("members", nonNilStrings(g.Members))
			rec.Set("use", nonNilStrings(g.Use))
			rec.Set("filter", g.Filter)
			rec.Set("exclude_filter", g.ExcludeFilter)
			rec.Set("options", g.Options)
			rec.Set("order", g.Order)
			if err := txApp.Save(rec); err != nil {
				return err
			}
		}

		// 写入 rule-providers
		rpCol, err := txApp.FindCollectionByNameOrId(migrations.CollectionProxyRuleProviders)
		if err != nil {
			return err
		}
		for i, rp := range bundle.RuleProviders {
			rec := core.NewRecord(rpCol)
			rec.Set("instance", inst.Id)
			rec.Set("name", rp.Name)
			rec.Set("url_secret", rpURLSecrets[i])
			rec.Set("headers_secret", rpHdrSecrets[i])
			rec.Set("definition", rp.Definition)
			rec.Set("order", rp.Order)
			if err := txApp.Save(rec); err != nil {
				return err
			}
		}

		// 写入规则
		ruleCol, err := txApp.FindCollectionByNameOrId(migrations.CollectionProxyRules)
		if err != nil {
			return err
		}
		for _, r := range bundle.Rules {
			rec := core.NewRecord(ruleCol)
			rec.Set("instance", inst.Id)
			rec.Set("order", r.Order)
			rec.Set("raw", r.Raw)
			rec.Set("enabled", true)
			if err := txApp.Save(rec); err != nil {
				return err
			}
		}

		// 保存导入时的键序与空键元数据到 mihomo_instances.proxy_import_layout（M4b §4 #1，纯结构不含凭据）。
		if freshInst, findErr := txApp.FindRecordById(migrations.CollectionMihomoInstances, inst.Id); findErr == nil {
			freshInst.Set("proxy_import_layout", bundle.Layout)
			if saveErr := txApp.Save(freshInst); saveErr != nil {
				return saveErr
			}
		}

		// 保存 proxy_imports 报告
		impCol, err := txApp.FindCollectionByNameOrId(migrations.CollectionProxyImports)
		if err != nil {
			return err
		}
		impRec = core.NewRecord(impCol)
		impRec.Set("instance", inst.Id)
		impRec.Set("imported_at", nowStr)
		impRec.Set("source_sha256", bundle.Report.SourceSHA256)
		impRec.Set("round_trip_ok", bundle.Report.RoundTrip != nil && bundle.Report.RoundTrip.Equivalent)
		impRec.Set("report", bundle.Report)
		return txApp.Save(impRec)
	}); err != nil {
		return nil, fmt.Errorf("persist imported proxy baseline: %w", err)
	}

	// M10：事务提交后，必须从数据库重新装配并编译（真实模拟 Apply 写出内容），再与原 config.yaml 做语义往返比较，
	// 防止 JSON/加密落库过程造成类型或精度失真却误判 round_trip_ok=true（C2）。
	origFileProviders := make(map[string][]byte)
	for _, src := range bundle.Sources {
		if src.Kind == SourceKindLocalFile && len(src.FileRawBytes) > 0 {
			origFileProviders[src.Name] = src.FileRawBytes
		}
	}
	persistedRT := &RoundTripResult{Equivalent: false}
	persistedIn, aErr := s.assembleCompileInput(ctx, inst.Id)
	if aErr != nil {
		persistedRT.DisallowedDiffs = append(persistedRT.DisallowedDiffs, RoundTripDiffItem{
			Kind:    "persist_assemble_error",
			Path:    "$",
			Message: fmt.Sprintf("assemble compile input from persisted DB failed: %v", aErr),
		})
	} else {
		// 往返比较沿用原文件中的托管块 rule_direct 集合（可能尚未写入 mihomo_managed_entries）。
		if len(persistedIn.ManagedDirectRules) == 0 && len(bundle.ManagedDirect) > 0 {
			persistedIn.ManagedDirectRules = bundle.ManagedDirect
		}
		persistedCompiled, cErr := Compile(persistedIn)
		if cErr != nil {
			persistedRT.DisallowedDiffs = append(persistedRT.DisallowedDiffs, RoundTripDiffItem{
				Kind:    "persist_compile_error",
				Path:    "$",
				Message: fmt.Sprintf("compile from persisted DB failed: %v", cErr),
			})
		} else {
			bundle.Report.CompileWarnings = persistedCompiled.Warnings
			rt, rtErr := CompareImportRoundTrip(rawCfg, origFileProviders, persistedCompiled, bundle.Report.LostCommentCount)
			if rtErr != nil {
				persistedRT.DisallowedDiffs = append(persistedRT.DisallowedDiffs, RoundTripDiffItem{
					Kind:    "persist_roundtrip_error",
					Path:    "$",
					Message: fmt.Sprintf("round-trip comparison from persisted DB failed: %v", rtErr),
				})
			} else {
				persistedRT = rt
			}
		}
	}
	bundle.Report.RoundTrip = persistedRT
	impRec.Set("round_trip_ok", persistedRT.Equivalent)
	impRec.Set("report", bundle.Report)
	if saveErr := s.app.Save(impRec); saveErr != nil {
		return nil, fmt.Errorf("update import round-trip result: %w", saveErr)
	}

	// S4：事务成功提交后，尽力清理不再被任何来源/规则提供者引用的旧孤儿密钥（secretSvc.Delete 内置引用检查保证安全）。
	if s.secrets != nil && len(supersededSecretIDs) > 0 {
		seen := make(map[string]bool, len(supersededSecretIDs))
		for _, sid := range supersededSecretIDs {
			if seen[sid] {
				continue
			}
			seen[sid] = true
			_ = s.secrets.Delete(ctx, actor, ip, sid)
		}
	}

	// M10：重新导入成功后清空旧的已部署记录引用并删除对应密钥，避免切回 full 模式后下发导入前的旧记录。
	s.invalidateDeployedArtifactLocked(ctx, actor, ip, inst.Id)

	dto := recordToImportDTO(impRec)
	s.recordAudit(ctx, audit.Event{
		Actor:  actor,
		Action: "proxy.import",
		Target: inst.Id,
		Result: audit.ResultOK,
		Detail: map[string]any{
			"import_id":     dto.ID,
			"source_sha256": dto.SourceSHA256,
			"round_trip_ok": dto.RoundTripOK,
			"counts":        bundle.Report.Counts,
		},
		IP: ip,
	})
	return &dto, nil
}

func (s *Service) ListImports(_ context.Context, instanceID string) ([]ImportRecordDTO, error) {
	if _, err := s.findInstance(instanceID); err != nil {
		return nil, err
	}
	col, err := s.app.FindCollectionByNameOrId(migrations.CollectionProxyImports)
	if err != nil {
		return nil, err
	}
	var recs []*core.Record
	if err := s.app.RecordQuery(col).
		Where(dbx.HashExp{"instance": strings.TrimSpace(instanceID)}).
		OrderBy("imported_at DESC", "created DESC").
		Limit(20).
		All(&recs); err != nil {
		return nil, err
	}
	out := make([]ImportRecordDTO, 0, len(recs))
	for _, r := range recs {
		out = append(out, recordToImportDTO(r))
	}
	return out, nil
}

// -----------------------------------------------------------------------------
// 数据库查询与转换辅助
// -----------------------------------------------------------------------------

func (s *Service) listSourceRecords(instanceID string) ([]*core.Record, error) {
	col, err := s.app.FindCollectionByNameOrId(migrations.CollectionProxySources)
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
	col, err := s.app.FindCollectionByNameOrId(migrations.CollectionProxyNodesManual)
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

func (s *Service) listGroupRecords(instanceID string) ([]*core.Record, error) {
	col, err := s.app.FindCollectionByNameOrId(migrations.CollectionProxyGroups)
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

func (s *Service) listRuleProviderRecords(instanceID string) ([]*core.Record, error) {
	col, err := s.app.FindCollectionByNameOrId(migrations.CollectionProxyRuleProviders)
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

func (s *Service) listRuleRecords(instanceID string) ([]*core.Record, error) {
	col, err := s.app.FindCollectionByNameOrId(migrations.CollectionProxyRules)
	if err != nil {
		return nil, err
	}
	var recs []*core.Record
	err = s.app.RecordQuery(col).
		Where(dbx.HashExp{"instance": strings.TrimSpace(instanceID)}).
		OrderBy("order ASC", "id ASC").
		All(&recs)
	return recs, err
}

func (s *Service) latestImportRecord(instanceID string) (*core.Record, error) {
	col, err := s.app.FindCollectionByNameOrId(migrations.CollectionProxyImports)
	if err != nil {
		return nil, err
	}
	var recs []*core.Record
	if err := s.app.RecordQuery(col).
		Where(dbx.HashExp{"instance": strings.TrimSpace(instanceID)}).
		OrderBy("imported_at DESC", "created DESC").
		Limit(1).
		All(&recs); err != nil {
		return nil, err
	}
	if len(recs) == 0 {
		return nil, nil
	}
	return recs[0], nil
}

func (s *Service) decryptManualNode(rec *core.Record) (ProxyNode, error) {
	plain, err := secret.OpenRecord(s.masterKey, manualNodeAAD(rec.Id), rec.GetString("definition"), rec.GetString("nonce"))
	if err != nil {
		return nil, fmt.Errorf("decrypt manual node %s: %w", rec.Id, err)
	}
	// M10：使用 UseNumber 精确还原 64 位整数，避免手动节点扩展字段中的大整数经 JSON 失真。
	m, err := decodeJSONMapWithExactNumbers([]byte(plain))
	if err != nil {
		return nil, fmt.Errorf("decode manual node %s JSON: %w", rec.Id, err)
	}
	return normalizeDecodedNode(m), nil
}

func (s *Service) loadLatestSnapshotNodes(srcRec *core.Record) ([]ProxyNode, bool, error) {
	if srcRec.GetString("kind") == SourceKindLocalFile {
		// M5：每次读取 local_file 来源时都重新校验路径未逃逸 configDir 且非符号链接。
		if lp := strings.TrimSpace(srcRec.GetString("local_path")); lp != "" {
			if inst, iErr := s.findInstance(srcRec.GetString("instance")); iErr == nil {
				if cfgPath := strings.TrimSpace(inst.GetString("config_path")); cfgPath != "" {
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
	snRec, err := s.app.FindRecordById(migrations.CollectionProxySnapshots, snapID)
	if err != nil {
		return nil, false, nil
	}
	plain, err := secret.OpenRecord(s.masterKey, proxySnapshotAAD(snRec.Id), snRec.GetString("content"), snRec.GetString("nonce"))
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
	nodeCount := 0
	if snapID := strings.TrimSpace(r.GetString("last_success_snapshot")); snapID != "" {
		if snRec, err := s.app.FindRecordById(migrations.CollectionProxySnapshots, snapID); err == nil {
			nodeCount = snRec.GetInt("node_count")
		}
	}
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

func recordToGroupDTO(r *core.Record) GroupDTO {
	return GroupDTO{
		ID:            r.Id,
		Instance:      r.GetString("instance"),
		Name:          r.GetString("name"),
		Type:          r.GetString("type"),
		Members:       nonNilStrings(decodeJSONField[[]string](r, "members")),
		Use:           nonNilStrings(decodeJSONField[[]string](r, "use")),
		Filter:        r.GetString("filter"),
		ExcludeFilter: r.GetString("exclude_filter"),
		Options:       decodeJSONField[map[string]any](r, "options"),
		Order:         r.GetInt("order"),
		Created:       r.GetString("created"),
		Updated:       r.GetString("updated"),
	}
}

func recordToRuleProviderDTO(r *core.Record) RuleProviderDTO {
	def := decodeJSONField[map[string]any](r, "definition")
	if def == nil {
		def = map[string]any{}
	}
	return RuleProviderDTO{
		ID:            r.Id,
		Instance:      r.GetString("instance"),
		Name:          r.GetString("name"),
		URLSecret:     r.GetString("url_secret"),
		HeadersSecret: r.GetString("headers_secret"),
		HasURL:        strings.TrimSpace(r.GetString("url_secret")) != "",
		HasHeaders:    strings.TrimSpace(r.GetString("headers_secret")) != "",
		Definition:    def,
		Order:         r.GetInt("order"),
		Created:       r.GetString("created"),
		Updated:       r.GetString("updated"),
	}
}

func recordToRuleDTO(r *core.Record) RuleDTO {
	return RuleDTO{
		ID:       r.Id,
		Instance: r.GetString("instance"),
		Order:    r.GetInt("order"),
		Raw:      r.GetString("raw"),
		Enabled:  r.GetBool("enabled"),
		Note:     r.GetString("note"),
		Created:  r.GetString("created"),
		Updated:  r.GetString("updated"),
	}
}

func recordToImportDTO(r *core.Record) ImportRecordDTO {
	return ImportRecordDTO{
		ID:           r.Id,
		Instance:     r.GetString("instance"),
		ImportedAt:   r.GetString("imported_at"),
		SourceSHA256: r.GetString("source_sha256"),
		RoundTripOK:  r.GetBool("round_trip_ok"),
		Report:       decodeJSONField[*ImportReport](r, "report"),
		Created:      r.GetString("created"),
	}
}

func (s *Service) reorderRecords(ctx context.Context, actor, ip, instanceID, colName, auditAction string, orderedIDs []string) error {
	inst, err := s.findInstance(instanceID)
	if err != nil {
		return err
	}
	if err := s.app.RunInTransaction(func(txApp core.App) error {
		for idx, id := range orderedIDs {
			rec, err := txApp.FindRecordById(colName, strings.TrimSpace(id))
			if err != nil {
				return fmt.Errorf("%w: record %q not found", ErrNotFound, id)
			}
			if rec.GetString("instance") != inst.Id {
				return fmt.Errorf("%w: record %q does not belong to instance %q", ErrInvalidInput, id, inst.Id)
			}
			rec.Set("order", idx+1)
			if err := txApp.Save(rec); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		return err
	}
	s.recordAudit(ctx, audit.Event{
		Actor:  actor,
		Action: auditAction,
		Target: inst.Id,
		Result: audit.ResultOK,
		Detail: map[string]any{"count": len(orderedIDs)},
		IP:     ip,
	})
	return nil
}

func validateGroupInput(in GroupInput) error {
	if strings.TrimSpace(in.Name) == "" || len(strings.TrimSpace(in.Name)) > 128 {
		return fmt.Errorf("%w: group name must be 1..128 characters", ErrInvalidInput)
	}
	if !AllowedGroupTypes[strings.ToLower(strings.TrimSpace(in.Type))] {
		return fmt.Errorf("%w: unsupported group type %q", ErrInvalidInput, in.Type)
	}
	if strings.TrimSpace(in.Filter) != "" {
		if _, err := compileMihomoGroupFilter(in.Filter, "", ""); err != nil {
			return fmt.Errorf("%w: invalid group filter regex: %v", ErrInvalidInput, err)
		}
	}
	if strings.TrimSpace(in.ExcludeFilter) != "" {
		if _, err := compileMihomoGroupFilter("", in.ExcludeFilter, ""); err != nil {
			return fmt.Errorf("%w: invalid group exclude_filter regex: %v", ErrInvalidInput, err)
		}
	}
	return ValidateGroupOptions(in.Options)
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

func mergeRedactedNodeFields(orig, incoming ProxyNode) ProxyNode {
	return mergeRedactedNodeFieldsWithKey(defaultRedactHMACKey, orig, incoming)
}

// mergeRedactedNodeFieldsWithKey 递归比对 incoming 与经同一 HMAC 密钥脱敏后的 orig（M8）：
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

func sortStringsCopy(in []string) []string {
	out := append([]string(nil), in...)
	sort.Strings(out)
	return out
}
