package mcp

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Derrors/ohmynet/internal/core/audit"
	"github.com/Derrors/ohmynet/internal/core/collections"

	"ganigeorgiev.com/pocketbase/dbx"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

type authenticatedToken struct {
	ID          string
	Name        string
	TokenPrefix string
	Categories  map[string]bool
	CategoryArr []string
}

func (t *authenticatedToken) allowsCategory(cat string) bool {
	if t == nil {
		return false
	}
	return t.Categories[cat]
}

// ListTokens 返回全部 MCP token 的只读元数据列表（永不含 token_hash）。
func (s *Service) ListTokens(_ context.Context) ([]TokenDTO, error) {
	col, err := s.app.FindCollectionByNameOrId(collections.CollectionMCPTokens)
	if err != nil {
		return nil, fmt.Errorf("find %s collection: %w", collections.CollectionMCPTokens, err)
	}
	var recs []*core.Record
	if err := s.app.RecordQuery(col).OrderBy("created DESC", "id DESC").All(&recs); err != nil {
		return nil, fmt.Errorf("list mcp tokens: %w", err)
	}
	items := make([]TokenDTO, 0, len(recs))
	for _, r := range recs {
		items = append(items, recordToTokenDTO(r))
	}
	return items, nil
}

// CreateToken 创建新的只读 MCP token，强制校验 acknowledge_data_sharing（D10），仅此次返回明文（D6）。
func (s *Service) CreateToken(ctx context.Context, actor, sourceIP string, in CreateTokenInput) (*CreateTokenResult, error) {
	if !in.AcknowledgeDataSharing {
		return nil, fmt.Errorf("%w: acknowledge_data_sharing must be true", ErrInvalidInput)
	}
	name, err := validateTokenName(in.Name)
	if err != nil {
		return nil, err
	}
	cats, err := normalizeCategories(in.Categories)
	if err != nil {
		return nil, err
	}
	expiresAt, err := parseOptionalExpiresAt(in.ExpiresAt)
	if err != nil {
		return nil, err
	}

	col, err := s.app.FindCollectionByNameOrId(collections.CollectionMCPTokens)
	if err != nil {
		return nil, fmt.Errorf("find %s collection: %w", collections.CollectionMCPTokens, err)
	}

	if dup, _ := s.app.FindFirstRecordByData(collections.CollectionMCPTokens, "name", name); dup != nil {
		return nil, fmt.Errorf("%w: mcp token name %q already exists", ErrConflict, name)
	}

	plaintext, hashHex, prefix, err := generateMCPToken()
	if err != nil {
		return nil, fmt.Errorf("generate mcp token: %w", err)
	}

	rec := core.NewRecord(col)
	rec.Set("name", name)
	rec.Set("token_hash", hashHex)
	rec.Set("token_prefix", prefix)
	rec.Set("categories", cats)
	rec.Set("enabled", true)
	if expiresAt != nil {
		rec.Set("expires_at", expiresAt.UTC())
	}
	rec.Set("created_by", strings.TrimSpace(actor))

	if err := s.app.Save(rec); err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "unique") {
			return nil, fmt.Errorf("%w: mcp token name %q already exists", ErrConflict, name)
		}
		return nil, fmt.Errorf("save mcp token: %w", err)
	}

	dto := recordToTokenDTO(rec)
	audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
		Time:   s.now().UTC(),
		Actor:  actor,
		Action: AuditActionTokenCreate,
		Target: rec.Id,
		Result: audit.ResultOK,
		IP:     sourceIP,
		Detail: map[string]any{
			"name":         dto.Name,
			"token_prefix": dto.TokenPrefix,
			"categories":   dto.Categories,
			"expires_at":   dto.ExpiresAt,
		},
	})
	return &CreateTokenResult{
		Token:          dto,
		PlaintextToken: plaintext,
	}, nil
}

// UpdateToken 修改 MCP token 的名称、允许类别、启用状态或过期时间，并写入审计日志（D6）。
func (s *Service) UpdateToken(ctx context.Context, actor, sourceIP, id string, in UpdateTokenInput) (*TokenDTO, error) {
	id = strings.TrimSpace(id)
	if id == "" {
		return nil, ErrNotFound
	}
	rec, err := s.app.FindRecordById(collections.CollectionMCPTokens, id)
	if err != nil {
		return nil, ErrNotFound
	}

	changed := map[string]any{}
	if in.Name != nil {
		name, vErr := validateTokenName(*in.Name)
		if vErr != nil {
			return nil, vErr
		}
		if name != rec.GetString("name") {
			if dup, _ := s.app.FindFirstRecordByData(collections.CollectionMCPTokens, "name", name); dup != nil && dup.Id != rec.Id {
				return nil, fmt.Errorf("%w: mcp token name %q already exists", ErrConflict, name)
			}
			rec.Set("name", name)
			changed["name"] = name
		}
	}
	if in.Categories != nil {
		cats, vErr := normalizeCategories(*in.Categories)
		if vErr != nil {
			return nil, vErr
		}
		rec.Set("categories", cats)
		changed["categories"] = cats
	}
	if in.Enabled != nil {
		rec.Set("enabled", *in.Enabled)
		changed["enabled"] = *in.Enabled
	}
	if in.ClearExpiresAt {
		rec.Set("expires_at", "")
		changed["expires_at"] = ""
	} else if in.ExpiresAt != nil {
		raw := strings.TrimSpace(*in.ExpiresAt)
		if raw == "" {
			rec.Set("expires_at", "")
			changed["expires_at"] = ""
		} else {
			ts, pErr := parseOptionalExpiresAt(raw)
			if pErr != nil {
				return nil, pErr
			}
			rec.Set("expires_at", ts.UTC())
			changed["expires_at"] = ts.UTC().Format(time.RFC3339)
		}
	}

	if err := s.app.Save(rec); err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "unique") {
			return nil, fmt.Errorf("%w: mcp token name already exists", ErrConflict)
		}
		return nil, fmt.Errorf("update mcp token: %w", err)
	}

	dto := recordToTokenDTO(rec)
	audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
		Time:   s.now().UTC(),
		Actor:  actor,
		Action: AuditActionTokenUpdate,
		Target: rec.Id,
		Result: audit.ResultOK,
		IP:     sourceIP,
		Detail: map[string]any{
			"name":         dto.Name,
			"token_prefix": dto.TokenPrefix,
			"changes":      changed,
		},
	})
	return &dto, nil
}

// DeleteToken 立即撤销并删除 MCP token，并写入审计日志（D6）。
func (s *Service) DeleteToken(ctx context.Context, actor, sourceIP, id string) error {
	id = strings.TrimSpace(id)
	if id == "" {
		return ErrNotFound
	}
	rec, err := s.app.FindRecordById(collections.CollectionMCPTokens, id)
	if err != nil {
		return ErrNotFound
	}
	name := rec.GetString("name")
	prefix := rec.GetString("token_prefix")

	if err := s.app.Delete(rec); err != nil {
		return fmt.Errorf("delete mcp token: %w", err)
	}
	s.rateLimiter.Forget(id)
	audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
		Time:   s.now().UTC(),
		Actor:  actor,
		Action: AuditActionTokenDelete,
		Target: id,
		Result: audit.ResultOK,
		IP:     sourceIP,
		Detail: map[string]any{
			"name":         name,
			"token_prefix": prefix,
		},
	})
	return nil
}

// authenticateMCPToken 校验传入的 Bearer 明文 token（D6）：
//   - 校验 omn_mcp_ 前缀；
//   - 计算 SHA-256 哈希查询并执行常数时间比对；
//   - 校验启用状态与有效期；
//   - 按分钟精度更新 last_used_at（避免每次调用写库）。
func (s *Service) authenticateMCPToken(rawToken string) (*authenticatedToken, string, error) {
	token := strings.TrimSpace(rawToken)
	if token == "" {
		return nil, "missing_token", ErrUnauthorized
	}
	if !strings.HasPrefix(token, TokenPrefixLiteral) || len(token) < len(TokenPrefixLiteral)+16 {
		return nil, "invalid_format", ErrUnauthorized
	}

	hashHex := hashMCPToken(token)
	col, err := s.app.FindCollectionByNameOrId(collections.CollectionMCPTokens)
	if err != nil {
		return nil, "store_unavailable", ErrUnauthorized
	}
	var recs []*core.Record
	if err := s.app.RecordQuery(col).
		Where(dbx.HashExp{"token_hash": hashHex}).
		Limit(1).
		All(&recs); err != nil || len(recs) == 0 {
		return nil, "not_found", ErrUnauthorized
	}
	rec := recs[0]

	storedHash := rec.GetString("token_hash")
	if len(storedHash) != len(hashHex) || subtle.ConstantTimeCompare([]byte(storedHash), []byte(hashHex)) != 1 {
		return nil, "hash_mismatch", ErrUnauthorized
	}

	if !rec.GetBool("enabled") {
		return nil, "disabled", ErrUnauthorized
	}

	now := s.now().UTC()
	if exp := rec.GetDateTime("expires_at").Time(); !exp.IsZero() && !now.Before(exp.UTC()) {
		return nil, "expired", ErrUnauthorized
	}

	// 按分钟精度节流更新 last_used_at，避免高频调用反复写 SQLite（§2）。
	minuteBucket := now.Truncate(time.Minute)
	lastUsed := rec.GetDateTime("last_used_at").Time().UTC()
	if lastUsed.IsZero() || !lastUsed.Truncate(time.Minute).Equal(minuteBucket) {
		rec.Set("last_used_at", minuteBucket)
		_ = s.app.Save(rec)
	}

	cats := extractStringSliceField(rec, "categories")
	catSet := make(map[string]bool, len(cats))
	for _, c := range cats {
		if IsValidCategory(c) {
			catSet[c] = true
		}
	}
	return &authenticatedToken{
		ID:          rec.Id,
		Name:        rec.GetString("name"),
		TokenPrefix: rec.GetString("token_prefix"),
		Categories:  catSet,
		CategoryArr: cats,
	}, "", nil
}

func generateMCPToken() (plaintext, hashHex, prefix string, err error) {
	buf := make([]byte, TokenEntropyBytes)
	if _, err = rand.Read(buf); err != nil {
		return "", "", "", err
	}
	plaintext = TokenPrefixLiteral + base64.RawURLEncoding.EncodeToString(buf)
	hashHex = hashMCPToken(plaintext)
	if len(plaintext) >= TokenPrefixDisplayLen {
		prefix = plaintext[:TokenPrefixDisplayLen]
	} else {
		prefix = plaintext
	}
	return plaintext, hashHex, prefix, nil
}

func hashMCPToken(plaintext string) string {
	sum := sha256.Sum256([]byte(plaintext))
	return hex.EncodeToString(sum[:])
}

func validateTokenName(raw string) (string, error) {
	name := strings.TrimSpace(raw)
	n := utf8.RuneCountInString(name)
	if n < 1 || n > 64 {
		return "", fmt.Errorf("%w: name must be between 1 and 64 characters", ErrInvalidInput)
	}
	return name, nil
}

func normalizeCategories(raw []string) ([]string, error) {
	if len(raw) == 0 {
		return nil, fmt.Errorf("%w: at least one category must be selected", ErrInvalidInput)
	}
	seen := make(map[string]bool, len(raw))
	out := make([]string, 0, len(raw))
	for _, item := range raw {
		c := strings.ToLower(strings.TrimSpace(item))
		if !IsValidCategory(c) {
			return nil, fmt.Errorf("%w: unsupported category %q", ErrInvalidInput, item)
		}
		if !seen[c] {
			seen[c] = true
			out = append(out, c)
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("%w: at least one category must be selected", ErrInvalidInput)
	}
	return out, nil
}

func parseOptionalExpiresAt(raw string) (*time.Time, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, nil
	}
	ts, err := time.Parse(time.RFC3339, trimmed)
	if err != nil {
		return nil, fmt.Errorf("%w: expires_at must be RFC3339 timestamp", ErrInvalidInput)
	}
	utc := ts.UTC()
	return &utc, nil
}

func recordToTokenDTO(r *core.Record) TokenDTO {
	dto := TokenDTO{
		ID:          r.Id,
		Name:        r.GetString("name"),
		TokenPrefix: r.GetString("token_prefix"),
		Categories:  extractStringSliceField(r, "categories"),
		Enabled:     r.GetBool("enabled"),
		CreatedBy:   r.GetString("created_by"),
	}
	if ts := r.GetDateTime("expires_at").Time(); !ts.IsZero() {
		dto.ExpiresAt = ts.UTC().Format(time.RFC3339)
	}
	if ts := r.GetDateTime("last_used_at").Time(); !ts.IsZero() {
		dto.LastUsedAt = ts.UTC().Format(time.RFC3339)
	}
	if ts := r.GetDateTime("created").Time(); !ts.IsZero() {
		dto.Created = ts.UTC().Format(time.RFC3339)
	}
	if ts := r.GetDateTime("updated").Time(); !ts.IsZero() {
		dto.Updated = ts.UTC().Format(time.RFC3339)
	}
	return dto
}

func extractStringSliceField(r *core.Record, field string) []string {
	if sl := r.GetStringSlice(field); len(sl) > 0 {
		out := make([]string, len(sl))
		copy(out, sl)
		return out
	}
	raw := strings.TrimSpace(r.GetString(field))
	if raw == "" {
		return []string{}
	}
	var parsed []string
	if err := json.Unmarshal([]byte(raw), &parsed); err == nil {
		return parsed
	}
	return []string{raw}
}
