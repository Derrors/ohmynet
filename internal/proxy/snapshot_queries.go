package proxy

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/Derrors/ohmynet/internal/core/collections"

	"ganigeorgiev.com/pocketbase/dbx"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

const (
	proxySnapshotListLimit       = 50
	proxySnapshotDeleteBatchSize = 200
)

type proxySnapshotListRow struct {
	ID            string `db:"id"`
	Source        string `db:"source"`
	FetchedAt     string `db:"fetched_at"`
	Status        string `db:"status"`
	SHA256        string `db:"sha256"`
	NodeCount     int    `db:"node_count"`
	ParseWarnings string `db:"parse_warnings"`
	Error         string `db:"error"`
	Created       string `db:"created"`
}

type proxySnapshotMetaRow struct {
	ID        string `db:"id"`
	SHA256    string `db:"sha256"`
	NodeCount int    `db:"node_count"`
}

type proxySnapshotNodeCountRow struct {
	ID        string `db:"id"`
	NodeCount int    `db:"node_count"`
}

type proxySnapshotIDRow struct {
	ID string `db:"id"`
}

type proxySnapshotRetentionRow struct {
	ID        string `db:"id"`
	FetchedAt string `db:"fetched_at"`
}

// proxySnapshotListQuery 构造来源快照列表的显式最小列查询，严禁选择加密正文 content、nonce 与 key_version。
func proxySnapshotListQuery(db dbx.Builder, sourceID string, limit int) *dbx.SelectQuery {
	return db.Select("id", "source", "fetched_at", "status", "sha256", "node_count", "parse_warnings", "error", "created").
		From(collections.CollectionProxySnapshots).
		Where(dbx.HashExp{"source": sourceID}).
		OrderBy("fetched_at DESC", "created DESC", "id DESC").
		Limit(int64(limit))
}

// proxySnapshotMetaByIDQuery 构造按 ID 读取 SHA-256 与节点数的最小列查询。
func proxySnapshotMetaByIDQuery(db dbx.Builder, snapshotID string) *dbx.SelectQuery {
	return db.Select("id", "sha256", "node_count").
		From(collections.CollectionProxySnapshots).
		Where(dbx.HashExp{"id": snapshotID}).
		Limit(1)
}

// proxySnapshotNodeCountsQuery 构造批量读取多条快照节点数的最小列查询。
func proxySnapshotNodeCountsQuery(db dbx.Builder, snapshotIDs []string) *dbx.SelectQuery {
	vals := make([]any, 0, len(snapshotIDs))
	for _, id := range snapshotIDs {
		vals = append(vals, id)
	}
	return db.Select("id", "node_count").
		From(collections.CollectionProxySnapshots).
		Where(dbx.In("id", vals...))
}

// proxySnapshotOKExistsQuery 检查某条成功快照是否仍归属指定来源且状态为 ok（仅取 id 列）。
func proxySnapshotOKExistsQuery(db dbx.Builder, sourceID, snapshotID string) *dbx.SelectQuery {
	return db.Select("id").
		From(collections.CollectionProxySnapshots).
		Where(dbx.HashExp{"id": snapshotID, "source": sourceID, "status": SnapshotStatusOK}).
		Limit(1)
}

// proxySnapshotExcessOKIDsQuery 按确定性顺序分批查询超出保留上限的旧成功快照 ID（仅取 id 列），并排除受保护指针。
func proxySnapshotExcessOKIDsQuery(db dbx.Builder, sourceID, keepSnapID string, keepCount, limit int) *dbx.SelectQuery {
	var cond dbx.Expression
	if keepSnapID != "" {
		cond = dbx.And(
			dbx.HashExp{"source": sourceID, "status": SnapshotStatusOK},
			dbx.NewExp("id <> {:keep}", dbx.Params{"keep": keepSnapID}),
		)
	} else {
		cond = dbx.HashExp{"source": sourceID, "status": SnapshotStatusOK}
	}
	return db.Select("id").
		From(collections.CollectionProxySnapshots).
		Where(cond).
		OrderBy("fetched_at DESC", "created DESC", "id DESC").
		Offset(int64(keepCount)).
		Limit(int64(limit))
}

// proxySnapshotNonOKBatchQuery 按主键游标分批读取非成功快照的 id 与 fetched_at（不读正文与错误文本）。
func proxySnapshotNonOKBatchQuery(db dbx.Builder, sourceID, afterID string, limit int) *dbx.SelectQuery {
	return db.Select("id", "fetched_at").
		From(collections.CollectionProxySnapshots).
		Where(dbx.And(
			dbx.HashExp{"source": sourceID},
			dbx.NewExp("status <> {:ok}", dbx.Params{"ok": SnapshotStatusOK}),
			dbx.NewExp("id > {:after}", dbx.Params{"after": afterID}),
		)).
		OrderBy("id ASC").
		Limit(int64(limit))
}

// proxySnapshotIDsBatchQuery 按主键游标分批读取指定来源全部快照 ID（用于来源删除、覆盖导入与实例清理）。
func proxySnapshotIDsBatchQuery(db dbx.Builder, sourceID, afterID string, limit int) *dbx.SelectQuery {
	return db.Select("id").
		From(collections.CollectionProxySnapshots).
		Where(dbx.And(
			dbx.HashExp{"source": sourceID},
			dbx.NewExp("id > {:after}", dbx.Params{"after": afterID}),
		)).
		OrderBy("id ASC").
		Limit(int64(limit))
}

func (s *Service) loadSnapshotMeta(db dbx.Builder, snapshotID string) (sha string, nodeCount int, ok bool) {
	id := strings.TrimSpace(snapshotID)
	if id == "" {
		return "", 0, false
	}
	var row proxySnapshotMetaRow
	if err := proxySnapshotMetaByIDQuery(db, id).One(&row); err != nil {
		return "", 0, false
	}
	return row.SHA256, row.NodeCount, true
}

func (s *Service) loadSnapshotNodeCount(db dbx.Builder, snapshotID string) int {
	_, count, ok := s.loadSnapshotMeta(db, snapshotID)
	if !ok {
		return 0
	}
	return count
}

func (s *Service) loadSnapshotNodeCounts(db dbx.Builder, snapshotIDs []string) map[string]int {
	out := make(map[string]int)
	if len(snapshotIDs) == 0 {
		return out
	}
	unique := make([]string, 0, len(snapshotIDs))
	seen := make(map[string]struct{}, len(snapshotIDs))
	for _, raw := range snapshotIDs {
		id := strings.TrimSpace(raw)
		if id == "" {
			continue
		}
		if _, dup := seen[id]; dup {
			continue
		}
		seen[id] = struct{}{}
		unique = append(unique, id)
	}
	for start := 0; start < len(unique); start += proxySnapshotDeleteBatchSize {
		end := start + proxySnapshotDeleteBatchSize
		if end > len(unique) {
			end = len(unique)
		}
		var rows []proxySnapshotNodeCountRow
		if err := proxySnapshotNodeCountsQuery(db, unique[start:end]).All(&rows); err != nil {
			continue
		}
		for _, r := range rows {
			out[r.ID] = r.NodeCount
		}
	}
	return out
}

func (s *Service) loadSourceLastSuccessSnapshotID(db dbx.Builder, sourceID string) string {
	var row struct {
		LastSuccessSnapshot string `db:"last_success_snapshot"`
	}
	if err := db.Select("last_success_snapshot").
		From(collections.CollectionProxySources).
		Where(dbx.HashExp{"id": sourceID}).
		Limit(1).
		One(&row); err != nil {
		return ""
	}
	return strings.TrimSpace(row.LastSuccessSnapshot)
}

func deleteProxySnapshotIDs(dbApp core.App, snapCol *core.Collection, ids []string, stopOnError bool) (int, error) {
	deleted := 0
	var errs []error
	for _, id := range ids {
		rec := core.NewRecord(snapCol)
		rec.Id = id
		rec.MarkAsNotNew()
		if err := dbApp.Delete(rec); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				deleted++
				continue
			}
			if stopOnError {
				return deleted, fmt.Errorf("delete %s %s: %w", collections.CollectionProxySnapshots, id, err)
			}
			errs = append(errs, fmt.Errorf("delete %s %s: %w", collections.CollectionProxySnapshots, id, err))
			continue
		}
		deleted++
	}
	return deleted, errors.Join(errs...)
}

func (s *Service) deleteAllSnapshotsForSource(dbApp core.App, sourceID string, stopOnError bool) error {
	snapCol, err := dbApp.FindCollectionByNameOrId(collections.CollectionProxySnapshots)
	if err != nil {
		return fmt.Errorf("find %s collection: %w", collections.CollectionProxySnapshots, err)
	}
	var errs []error
	afterID := ""
	for {
		var rows []proxySnapshotIDRow
		if err := proxySnapshotIDsBatchQuery(dbApp.DB(), sourceID, afterID, proxySnapshotDeleteBatchSize).All(&rows); err != nil {
			errs = append(errs, fmt.Errorf("list %s for source %s: %w", collections.CollectionProxySnapshots, sourceID, err))
			break
		}
		if len(rows) == 0 {
			break
		}
		ids := make([]string, len(rows))
		for i, r := range rows {
			ids[i] = r.ID
		}
		afterID = rows[len(rows)-1].ID
		if _, delErr := deleteProxySnapshotIDs(dbApp, snapCol, ids, stopOnError); delErr != nil {
			if stopOnError {
				return delErr
			}
			errs = append(errs, delErr)
		}
		if len(rows) < proxySnapshotDeleteBatchSize {
			break
		}
	}
	return errors.Join(errs...)
}

func parseSnapshotTime(raw string) (time.Time, bool) {
	v := strings.TrimSpace(raw)
	if v == "" {
		return time.Time{}, false
	}
	for _, layout := range []string{
		time.RFC3339Nano,
		time.RFC3339,
		"2006-01-02 15:04:05.999999999Z07:00",
		"2006-01-02 15:04:05Z07:00",
		"2006-01-02 15:04:05.999999999",
		"2006-01-02 15:04:05",
	} {
		if t, err := time.Parse(layout, v); err == nil {
			return t.UTC(), true
		}
	}
	return time.Time{}, false
}

func parseSnapshotWarningsJSON(raw string) []string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || trimmed == "null" {
		return nil
	}
	var out []string
	if err := json.Unmarshal([]byte(trimmed), &out); err != nil {
		return nil
	}
	return out
}
