package secret

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/Derrors/ohmynet/internal/core/audit"
	"github.com/Derrors/ohmynet/migrations"

	"ganigeorgiev.com/pocketbase/dbx"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

var (
	// ErrNotFound 表示密钥记录不存在。
	ErrNotFound = errors.New("secret not found")
	// ErrAlreadyExists 表示同名密钥已存在。
	ErrAlreadyExists = errors.New("secret name already exists")
	// ErrInvalidInput 表示创建或更新参数非法。
	ErrInvalidInput = errors.New("invalid secret input")
)

type callerContextKey struct{}

// WithCaller 将调用模块名写入 context，供 Resolve 写入审计日志时标识调用方。
func WithCaller(ctx context.Context, module string) context.Context {
	return context.WithValue(ctx, callerContextKey{}, strings.TrimSpace(module))
}

// CallerFromContext 从 context 提取调用模块名。
func CallerFromContext(ctx context.Context) string {
	if ctx == nil {
		return "unknown"
	}
	if v, ok := ctx.Value(callerContextKey{}).(string); ok && v != "" {
		return v
	}
	return "unknown"
}

// Metadata 是对外暴露的密钥元数据，绝不包含明文、密文或 nonce。
type Metadata struct {
	ID          string    `json:"id"`
	Name        string    `json:"name"`
	Kind        string    `json:"kind"`
	Description string    `json:"description"`
	KeyVersion  int       `json:"key_version"`
	Created     time.Time `json:"created"`
	Updated     time.Time `json:"updated"`
}

// CreateInput 定义创建密钥的输入。
type CreateInput struct {
	Name        string `json:"name"`
	Kind        string `json:"kind"`
	Description string `json:"description"`
	Value       string `json:"value"`
}

// UpdateInput 定义更新密钥的输入；Value 为 nil 或空字符串表示保持原密文不变。
type UpdateInput struct {
	Name        *string `json:"name"`
	Kind        *string `json:"kind"`
	Description *string `json:"description"`
	Value       *string `json:"value"`
}

// Resolver 定义供后续业务模块依赖的内部只读解密接口。
type Resolver interface {
	Resolve(ctx context.Context, id string) (string, error)
}

// Service 管理加密密钥的持久化、元数据查询与内部解密。
type Service struct {
	app   core.App
	key   *MasterKey
	audit audit.Recorder
}

// NewService 创建密钥库服务实例。
func NewService(app core.App, key *MasterKey, recorder audit.Recorder) (*Service, error) {
	if key == nil || len(key.Bytes) != MasterKeySize {
		return nil, errors.New("valid 32-byte master key is required")
	}
	return &Service{
		app:   app,
		key:   key,
		audit: recorder,
	}, nil
}

// List 返回所有密钥的元数据列表（按创建时间倒序），永不含明文或密文。
func (s *Service) List(_ context.Context) ([]Metadata, error) {
	col, err := s.app.FindCollectionByNameOrId(migrations.CollectionSecrets)
	if err != nil {
		return nil, fmt.Errorf("find secrets collection: %w", err)
	}

	var records []*core.Record
	if err := s.app.RecordQuery(col).OrderBy("created DESC", "id DESC").All(&records); err != nil {
		return nil, fmt.Errorf("list secrets: %w", err)
	}

	items := make([]Metadata, 0, len(records))
	for _, r := range records {
		items = append(items, recordToMetadata(r))
	}
	return items, nil
}

// Get 返回单条密钥的元数据，永不含明文或密文。
func (s *Service) Get(_ context.Context, id string) (*Metadata, error) {
	rec, err := s.findByID(id)
	if err != nil {
		return nil, err
	}
	meta := recordToMetadata(rec)
	return &meta, nil
}

// Create 加密并保存一条新密钥。
func (s *Service) Create(ctx context.Context, actor, ip string, in CreateInput) (*Metadata, error) {
	name := strings.TrimSpace(in.Name)
	if name == "" {
		return nil, fmt.Errorf("%w: name is required", ErrInvalidInput)
	}
	if in.Value == "" {
		return nil, fmt.Errorf("%w: value is required", ErrInvalidInput)
	}

	col, err := s.app.FindCollectionByNameOrId(migrations.CollectionSecrets)
	if err != nil {
		return nil, fmt.Errorf("find secrets collection: %w", err)
	}

	if exists, err := s.nameExists(col, name, ""); err != nil {
		return nil, err
	} else if exists {
		return nil, ErrAlreadyExists
	}

	// 预先生成固定记录 ID，使加密 AAD 在首次保存前即与数据库记录 ID 绑定。
	recordID := core.GenerateDefaultRandomId()
	enc, err := encryptValue(s.key.Bytes, s.key.Version, recordID, in.Value)
	if err != nil {
		return nil, fmt.Errorf("encrypt secret: %w", err)
	}

	rec := core.NewRecord(col)
	rec.Id = recordID
	rec.Set("name", name)
	rec.Set("kind", strings.TrimSpace(in.Kind))
	rec.Set("description", strings.TrimSpace(in.Description))
	rec.Set("ciphertext", enc.Ciphertext)
	rec.Set("nonce", enc.Nonce)
	rec.Set("key_version", enc.KeyVersion)

	if err := s.app.Save(rec); err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "unique") {
			return nil, ErrAlreadyExists
		}
		return nil, fmt.Errorf("save secret: %w", err)
	}

	s.recordAudit(ctx, audit.Event{
		Actor:  actor,
		Action: audit.ActionSecretCreate,
		Target: rec.Id,
		Result: audit.ResultOK,
		Detail: map[string]any{
			"name":        name,
			"kind":        rec.GetString("kind"),
			"key_version": enc.KeyVersion,
		},
		IP: ip,
	})

	meta := recordToMetadata(rec)
	return &meta, nil
}

// Update 更新密钥元数据；当且仅当 in.Value 非空时重新加密密文，留空则保留原密文。
func (s *Service) Update(ctx context.Context, actor, ip, id string, in UpdateInput) (*Metadata, error) {
	rec, err := s.findByID(id)
	if err != nil {
		return nil, err
	}

	col := rec.Collection()
	updatedValue := false

	if in.Name != nil {
		name := strings.TrimSpace(*in.Name)
		if name == "" {
			return nil, fmt.Errorf("%w: name cannot be empty", ErrInvalidInput)
		}
		if name != rec.GetString("name") {
			if exists, err := s.nameExists(col, name, rec.Id); err != nil {
				return nil, err
			} else if exists {
				return nil, ErrAlreadyExists
			}
			rec.Set("name", name)
		}
	}
	if in.Kind != nil {
		rec.Set("kind", strings.TrimSpace(*in.Kind))
	}
	if in.Description != nil {
		rec.Set("description", strings.TrimSpace(*in.Description))
	}
	if in.Value != nil && *in.Value != "" {
		enc, err := encryptValue(s.key.Bytes, s.key.Version, rec.Id, *in.Value)
		if err != nil {
			return nil, fmt.Errorf("encrypt secret: %w", err)
		}
		rec.Set("ciphertext", enc.Ciphertext)
		rec.Set("nonce", enc.Nonce)
		rec.Set("key_version", enc.KeyVersion)
		updatedValue = true
	}

	if err := s.app.Save(rec); err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "unique") {
			return nil, ErrAlreadyExists
		}
		return nil, fmt.Errorf("update secret: %w", err)
	}

	s.recordAudit(ctx, audit.Event{
		Actor:  actor,
		Action: audit.ActionSecretUpdate,
		Target: rec.Id,
		Result: audit.ResultOK,
		Detail: map[string]any{
			"name":          rec.GetString("name"),
			"kind":          rec.GetString("kind"),
			"value_updated": updatedValue,
		},
		IP: ip,
	})

	meta := recordToMetadata(rec)
	return &meta, nil
}

// Delete 删除指定密钥记录。
func (s *Service) Delete(ctx context.Context, actor, ip, id string) error {
	rec, err := s.findByID(id)
	if err != nil {
		return err
	}
	name := rec.GetString("name")
	if err := s.app.Delete(rec); err != nil {
		return fmt.Errorf("delete secret: %w", err)
	}

	s.recordAudit(ctx, audit.Event{
		Actor:  actor,
		Action: audit.ActionSecretDelete,
		Target: id,
		Result: audit.ResultOK,
		Detail: map[string]any{
			"name": name,
		},
		IP: ip,
	})
	return nil
}

// Resolve 解密返回指定 ID 密钥的明文，供内部模块调用；每次调用均写入审计日志且绝不记录明文。
// 若主密钥不匹配或密文/AAD 校验失败，返回 ErrDecryptFailed 且绝不修改或删除原记录。
func (s *Service) Resolve(ctx context.Context, id string) (string, error) {
	caller := CallerFromContext(ctx)
	actor := audit.SystemActor(caller)

	rec, err := s.findByID(id)
	if err != nil {
		s.recordAudit(ctx, audit.Event{
			Actor:  actor,
			Action: audit.ActionSecretResolve,
			Target: id,
			Result: audit.ResultError,
			Detail: map[string]any{
				"module": caller,
				"reason": "not_found",
			},
		})
		return "", err
	}

	plaintext, err := decryptValue(
		s.key.Bytes,
		rec.Id,
		rec.GetString("ciphertext"),
		rec.GetString("nonce"),
	)
	if err != nil {
		s.recordAudit(ctx, audit.Event{
			Actor:  actor,
			Action: audit.ActionSecretResolve,
			Target: rec.Id,
			Result: audit.ResultError,
			Detail: map[string]any{
				"module":      caller,
				"name":        rec.GetString("name"),
				"key_version": rec.GetInt("key_version"),
				"reason":      "decrypt_failed",
			},
		})
		return "", fmt.Errorf("%w: secret %q (id=%s)", ErrDecryptFailed, rec.GetString("name"), rec.Id)
	}

	s.recordAudit(ctx, audit.Event{
		Actor:  actor,
		Action: audit.ActionSecretResolve,
		Target: rec.Id,
		Result: audit.ResultOK,
		Detail: map[string]any{
			"module":      caller,
			"name":        rec.GetString("name"),
			"key_version": rec.GetInt("key_version"),
		},
	})
	return plaintext, nil
}

func (s *Service) findByID(id string) (*core.Record, error) {
	id = strings.TrimSpace(id)
	if id == "" {
		return nil, ErrNotFound
	}
	rec, err := s.app.FindRecordById(migrations.CollectionSecrets, id)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("find secret %q: %w", id, err)
	}
	return rec, nil
}

func (s *Service) nameExists(col *core.Collection, name, excludeID string) (bool, error) {
	q := s.app.DB().Select("COUNT(*)").From(col.Name).Where(dbx.HashExp{"name": name})
	if excludeID != "" {
		q.AndWhere(dbx.Not(dbx.HashExp{"id": excludeID}))
	}
	var count int
	if err := q.Row(&count); err != nil {
		return false, fmt.Errorf("check secret name uniqueness: %w", err)
	}
	return count > 0, nil
}

func (s *Service) recordAudit(ctx context.Context, ev audit.Event) {
	if s.audit == nil {
		return
	}
	_ = s.audit.Record(ctx, ev)
}

func recordToMetadata(r *core.Record) Metadata {
	return Metadata{
		ID:          r.Id,
		Name:        r.GetString("name"),
		Kind:        r.GetString("kind"),
		Description: r.GetString("description"),
		KeyVersion:  r.GetInt("key_version"),
		Created:     r.GetDateTime("created").Time().UTC(),
		Updated:     r.GetDateTime("updated").Time().UTC(),
	}
}
