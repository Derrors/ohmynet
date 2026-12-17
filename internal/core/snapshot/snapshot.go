// Package snapshot 提供模块配置快照的持久化、去重保存、历史列表与统一 diff 能力。
package snapshot

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/Derrors/ohmynet/internal/core/collections"
	"github.com/Derrors/ohmynet/internal/core/secret"

	"ganigeorgiev.com/pocketbase/dbx"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

var (
	// ErrNotFound 表示指定的快照不存在。
	ErrNotFound = errors.New("snapshot not found")
	// ErrInvalidInput 表示保存快照时的必填字段缺失。
	ErrInvalidInput = errors.New("invalid snapshot input")
	// ErrEncryptionKeyRequired 表示保存或解密加密快照时未提供有效主密钥。
	ErrEncryptionKeyRequired = errors.New("master key is required for encrypted snapshot")
	// ErrEncryptedSnapshotDiffForbidden 表示禁止对加密快照执行明文 Diff（M3a §2.4）。
	ErrEncryptedSnapshotDiffForbidden = errors.New("diff is forbidden on encrypted snapshots")
)

// Snapshot 表示一次持久化配置快照。
// 当 Encrypted 为 true 时，对外返回的 Content 始终为空，防止含密全文通过 API 泄露。
type Snapshot struct {
	ID          string     `json:"id"`
	Module      string     `json:"module"`
	Target      string     `json:"target"`
	Content     string     `json:"content,omitempty"`
	ContentHash string     `json:"content_hash"`
	Encrypted   bool       `json:"encrypted"`
	Parent      string     `json:"parent"`
	CreatedBy   string     `json:"created_by"`
	AppliedAt   *time.Time `json:"applied_at,omitempty"`
	Note        string     `json:"note"`
	Created     time.Time  `json:"created"`
}

// SaveInput 定义保存新快照的参数。
type SaveInput struct {
	Module    string
	Target    string
	Content   string
	Encrypted bool
	CreatedBy string
	AppliedAt *time.Time
	Note      string
}

// Store 定义供业务模块依赖的快照存储接口。
type Store interface {
	Save(ctx context.Context, in SaveInput) (*Snapshot, bool, error)
	Get(ctx context.Context, id string) (*Snapshot, error)
	GetDecrypted(ctx context.Context, id string) (*Snapshot, string, error)
	List(ctx context.Context, target string) ([]Snapshot, error)
	Delete(ctx context.Context, module, target, id string) error
	DeleteByTarget(ctx context.Context, module, target string) (int, error)
	Diff(a, b Snapshot) string
}

// Service 实现基于 PocketBase snapshots 集合的快照存储。
type Service struct {
	app       core.App
	masterKey *secret.MasterKey
	saveMu    sync.Mutex
}

// NewService 创建快照服务实例（仅支持明文快照；含密快照请使用 NewServiceWithKey）。
func NewService(app core.App) *Service {
	return &Service{app: app}
}

// NewServiceWithKey 创建绑定主密钥的快照服务实例，支持 AES-256-GCM 加密快照（M3a D4）。
func NewServiceWithKey(app core.App, key *secret.MasterKey) *Service {
	return &Service{
		app:       app,
		masterKey: key,
	}
}

// Save 保存一条配置快照。若同 (module, target) 最新快照的 SHA-256 哈希与本次内容相同，
// 则不重复创建记录，直接返回该最新快照且 created=false。
// 查询最新快照、比对哈希与写入新记录在同一数据库事务内串行执行，避免并发保存导致 parent 链分叉。
func (s *Service) Save(_ context.Context, in SaveInput) (*Snapshot, bool, error) {
	module := strings.TrimSpace(in.Module)
	target := strings.TrimSpace(in.Target)
	if module == "" {
		return nil, false, fmt.Errorf("%w: module is required", ErrInvalidInput)
	}
	if target == "" {
		return nil, false, fmt.Errorf("%w: target is required", ErrInvalidInput)
	}

	if in.Encrypted && (s.masterKey == nil || len(s.masterKey.Bytes) != secret.MasterKeySize) {
		return nil, false, ErrEncryptionKeyRequired
	}

	hash := sha256Hex(in.Content)

	s.saveMu.Lock()
	defer s.saveMu.Unlock()

	var result Snapshot
	var created bool

	err := s.app.RunInTransaction(func(txApp core.App) error {
		col, err := txApp.FindCollectionByNameOrId(collections.CollectionSnapshots)
		if err != nil {
			return fmt.Errorf("find snapshots collection: %w", err)
		}

		var latestRecords []*core.Record
		err = txApp.RecordQuery(col).
			AndWhere(dbx.HashExp{"module": module, "target": target}).
			OrderBy("created DESC", "rowid DESC").
			Limit(1).
			All(&latestRecords)
		if err != nil {
			return fmt.Errorf("find latest snapshot: %w", err)
		}

		parentID := ""
		if len(latestRecords) > 0 {
			latest := recordToSnapshot(latestRecords[0])
			if latest.ContentHash == hash && latest.Encrypted == in.Encrypted {
				result = latest
				created = false
				return nil
			}
			parentID = latest.ID
		}

		rec := core.NewRecord(col)
		rec.Set("module", module)
		rec.Set("target", target)
		if in.Encrypted {
			recordID := core.GenerateDefaultRandomId()
			ciphertext, nonce, keyVersion, encErr := secret.SealRecord(s.masterKey, secret.SnapshotDomain(), recordID, in.Content)
			if encErr != nil {
				return fmt.Errorf("encrypt snapshot: %w", encErr)
			}
			rec.Id = recordID
			rec.Set("content", ciphertext)
			rec.Set("encrypted", true)
			rec.Set("nonce", nonce)
			rec.Set("key_version", keyVersion)
		} else {
			rec.Set("content", in.Content)
			rec.Set("encrypted", false)
		}
		rec.Set("content_hash", hash)
		rec.Set("parent", parentID)
		rec.Set("created_by", strings.TrimSpace(in.CreatedBy))
		if in.AppliedAt != nil && !in.AppliedAt.IsZero() {
			rec.Set("applied_at", in.AppliedAt.UTC())
		}
		rec.Set("note", strings.TrimSpace(in.Note))

		if err := txApp.Save(rec); err != nil {
			return fmt.Errorf("save snapshot: %w", err)
		}

		result = recordToSnapshot(rec)
		created = true
		return nil
	})
	if err != nil {
		return nil, false, err
	}

	return &result, created, nil
}

// Get 按 ID 获取单条快照元数据（加密快照的 Content 始终为空，绝不泄露明文或密文）。
func (s *Service) Get(_ context.Context, id string) (*Snapshot, error) {
	id = strings.TrimSpace(id)
	if id == "" {
		return nil, ErrNotFound
	}
	rec, err := s.app.FindRecordById(collections.CollectionSnapshots, id)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("get snapshot %q: %w", id, err)
	}
	snap := recordToSnapshot(rec)
	return &snap, nil
}

// GetDecrypted 仅供内部受控回滚路径读取快照正文；对于加密快照使用主密钥解密并校验记录 ID AAD。
func (s *Service) GetDecrypted(_ context.Context, id string) (*Snapshot, string, error) {
	id = strings.TrimSpace(id)
	if id == "" {
		return nil, "", ErrNotFound
	}
	rec, err := s.app.FindRecordById(collections.CollectionSnapshots, id)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, "", ErrNotFound
		}
		return nil, "", fmt.Errorf("get snapshot %q: %w", id, err)
	}
	snap := recordToSnapshot(rec)
	if !snap.Encrypted {
		return &snap, rec.GetString("content"), nil
	}
	if s.masterKey == nil || len(s.masterKey.Bytes) != secret.MasterKeySize {
		return nil, "", ErrEncryptionKeyRequired
	}
	plain, err := secret.OpenRecord(s.masterKey, secret.SnapshotDomain(), rec.Id, rec.GetString("content"), rec.GetString("nonce"))
	if err != nil {
		return nil, "", fmt.Errorf("decrypt snapshot %q: %w", id, err)
	}
	return &snap, plain, nil
}

// Delete 按 (module, target, id) 删除单条快照（用于撤销已逆序回滚步骤产生的 applied 快照）。
// 强制校验记录归属 (module, target)，防止跨模块或跨目标误删历史快照。
func (s *Service) Delete(_ context.Context, module, target, id string) error {
	module = strings.TrimSpace(module)
	target = strings.TrimSpace(target)
	if module == "" || target == "" {
		return fmt.Errorf("%w: module and target are required", ErrInvalidInput)
	}
	cleanID := strings.TrimSpace(id)
	if cleanID == "" {
		return nil
	}
	s.saveMu.Lock()
	defer s.saveMu.Unlock()

	rec, err := s.app.FindRecordById(collections.CollectionSnapshots, cleanID)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		return fmt.Errorf("find snapshot %q for deletion: %w", cleanID, err)
	}
	if rec.GetString("module") != module || rec.GetString("target") != target {
		return fmt.Errorf("%w: snapshot %q does not belong to (%s, %s)", ErrNotFound, cleanID, module, target)
	}
	if err := s.app.Delete(rec); err != nil {
		return fmt.Errorf("delete snapshot %q: %w", cleanID, err)
	}
	return nil
}

// DeleteByTarget 删除指定 (module, target) 下的全部快照（供实例删除时级联清理）。
func (s *Service) DeleteByTarget(_ context.Context, module, target string) (int, error) {
	module = strings.TrimSpace(module)
	target = strings.TrimSpace(target)
	if module == "" || target == "" {
		return 0, fmt.Errorf("%w: module and target are required", ErrInvalidInput)
	}
	s.saveMu.Lock()
	defer s.saveMu.Unlock()

	deleted := 0
	err := s.app.RunInTransaction(func(txApp core.App) error {
		col, err := txApp.FindCollectionByNameOrId(collections.CollectionSnapshots)
		if err != nil {
			return fmt.Errorf("find snapshots collection: %w", err)
		}
		var recs []*core.Record
		if err := txApp.RecordQuery(col).
			AndWhere(dbx.HashExp{"module": module, "target": target}).
			All(&recs); err != nil {
			return fmt.Errorf("list snapshots for deletion: %w", err)
		}
		for _, r := range recs {
			if err := txApp.Delete(r); err != nil {
				return fmt.Errorf("delete snapshot %s: %w", r.Id, err)
			}
			deleted++
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	return deleted, nil
}

// List 按 target 查询全部历史快照（按最新在前排序；加密快照的 Content 始终为空）。
func (s *Service) List(_ context.Context, target string) ([]Snapshot, error) {
	col, err := s.app.FindCollectionByNameOrId(collections.CollectionSnapshots)
	if err != nil {
		return nil, fmt.Errorf("find snapshots collection: %w", err)
	}

	var records []*core.Record
	if err := s.app.RecordQuery(col).
		AndWhere(dbx.HashExp{"target": strings.TrimSpace(target)}).
		OrderBy("created DESC", "rowid DESC").
		All(&records); err != nil {
		return nil, fmt.Errorf("list snapshots: %w", err)
	}

	items := make([]Snapshot, 0, len(records))
	for _, r := range records {
		items = append(items, recordToSnapshot(r))
	}
	return items, nil
}

// Diff 返回从快照 a 到快照 b 的统一 diff 文本；任一快照加密时返回空字符串。
func (s *Service) Diff(a, b Snapshot) string {
	return Diff(a, b)
}

// Diff 返回从快照 a 到快照 b 的统一 diff 文本；内容相同或任一快照加密时返回空字符串。
func Diff(a, b Snapshot) string {
	if a.Encrypted || b.Encrypted {
		return ""
	}
	labelA := formatSnapshotLabel("a", a)
	labelB := formatSnapshotLabel("b", b)
	return UnifiedDiff(labelA, a.Content, labelB, b.Content)
}

// DiffByID 按快照 ID 加载并生成统一 diff 文本；若任一快照已加密则拒绝并返回 ErrEncryptedSnapshotDiffForbidden。
func (s *Service) DiffByID(ctx context.Context, idA, idB string) (string, error) {
	a, err := s.Get(ctx, idA)
	if err != nil {
		return "", err
	}
	b, err := s.Get(ctx, idB)
	if err != nil {
		return "", err
	}
	if a.Encrypted || b.Encrypted {
		return "", ErrEncryptedSnapshotDiffForbidden
	}
	return Diff(*a, *b), nil
}

func formatSnapshotLabel(prefix string, snap Snapshot) string {
	name := snap.Target
	if name == "" {
		name = "snapshot"
	}
	if snap.ID != "" {
		return fmt.Sprintf("%s/%s (%s)", prefix, name, snap.ID)
	}
	return fmt.Sprintf("%s/%s", prefix, name)
}

func sha256Hex(content string) string {
	sum := sha256.Sum256([]byte(content))
	return hex.EncodeToString(sum[:])
}

func recordToSnapshot(r *core.Record) Snapshot {
	encrypted := r.GetBool("encrypted")
	content := r.GetString("content")
	if encrypted {
		content = ""
	}
	snap := Snapshot{
		ID:          r.Id,
		Module:      r.GetString("module"),
		Target:      r.GetString("target"),
		Content:     content,
		ContentHash: r.GetString("content_hash"),
		Encrypted:   encrypted,
		Parent:      r.GetString("parent"),
		CreatedBy:   r.GetString("created_by"),
		Note:        r.GetString("note"),
		Created:     r.GetDateTime("created").Time().UTC(),
	}
	if dt := r.GetDateTime("applied_at"); !dt.IsZero() {
		t := dt.Time().UTC()
		snap.AppliedAt = &t
	}
	return snap
}
