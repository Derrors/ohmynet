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

	"github.com/Derrors/ohmynet/migrations"

	"ganigeorgiev.com/pocketbase/dbx"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

var (
	// ErrNotFound 表示指定的快照不存在。
	ErrNotFound = errors.New("snapshot not found")
	// ErrInvalidInput 表示保存快照时的必填字段缺失。
	ErrInvalidInput = errors.New("invalid snapshot input")
)

// Snapshot 表示一次持久化配置快照。
type Snapshot struct {
	ID          string     `json:"id"`
	Module      string     `json:"module"`
	Target      string     `json:"target"`
	Content     string     `json:"content"`
	ContentHash string     `json:"content_hash"`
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
	CreatedBy string
	AppliedAt *time.Time
	Note      string
}

// Store 定义供业务模块依赖的快照存储接口。
type Store interface {
	Save(ctx context.Context, in SaveInput) (*Snapshot, bool, error)
	Get(ctx context.Context, id string) (*Snapshot, error)
	List(ctx context.Context, target string) ([]Snapshot, error)
	Diff(a, b Snapshot) string
}

// Service 实现基于 PocketBase snapshots 集合的快照存储。
type Service struct {
	app    core.App
	saveMu sync.Mutex
}

// NewService 创建快照服务实例。
func NewService(app core.App) *Service {
	return &Service{app: app}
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

	hash := sha256Hex(in.Content)

	s.saveMu.Lock()
	defer s.saveMu.Unlock()

	var result Snapshot
	var created bool

	err := s.app.RunInTransaction(func(txApp core.App) error {
		col, err := txApp.FindCollectionByNameOrId(migrations.CollectionSnapshots)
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
			if latest.ContentHash == hash {
				result = latest
				created = false
				return nil
			}
			parentID = latest.ID
		}

		rec := core.NewRecord(col)
		rec.Set("module", module)
		rec.Set("target", target)
		rec.Set("content", in.Content)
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

// Get 按 ID 获取单条快照。
func (s *Service) Get(_ context.Context, id string) (*Snapshot, error) {
	id = strings.TrimSpace(id)
	if id == "" {
		return nil, ErrNotFound
	}
	rec, err := s.app.FindRecordById(migrations.CollectionSnapshots, id)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("get snapshot %q: %w", id, err)
	}
	snap := recordToSnapshot(rec)
	return &snap, nil
}

// List 按 target 查询全部历史快照（按最新在前排序）。
func (s *Service) List(_ context.Context, target string) ([]Snapshot, error) {
	col, err := s.app.FindCollectionByNameOrId(migrations.CollectionSnapshots)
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

// Diff 返回从快照 a 到快照 b 的统一 diff 文本。
func (s *Service) Diff(a, b Snapshot) string {
	return Diff(a, b)
}

// Diff 返回从快照 a 到快照 b 的统一 diff 文本；内容相同时返回空字符串。
func Diff(a, b Snapshot) string {
	labelA := formatSnapshotLabel("a", a)
	labelB := formatSnapshotLabel("b", b)
	return UnifiedDiff(labelA, a.Content, labelB, b.Content)
}

// DiffByID 按快照 ID 加载并生成统一 diff 文本。
func (s *Service) DiffByID(ctx context.Context, idA, idB string) (string, error) {
	a, err := s.Get(ctx, idA)
	if err != nil {
		return "", err
	}
	b, err := s.Get(ctx, idB)
	if err != nil {
		return "", err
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
	snap := Snapshot{
		ID:          r.Id,
		Module:      r.GetString("module"),
		Target:      r.GetString("target"),
		Content:     r.GetString("content"),
		ContentHash: r.GetString("content_hash"),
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
