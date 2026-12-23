// Package audit 提供不可变审计日志的写入与分页查询能力。
package audit

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"math"
	"reflect"
	"strings"
	"time"

	"github.com/Derrors/ohmynet/internal/core/collections"
	"github.com/Derrors/ohmynet/internal/core/redact"
	"github.com/Derrors/ohmynet/internal/core/schedule"

	"ganigeorgiev.com/pocketbase/dbx"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

const (
	ResultOK    = "ok"
	ResultError = "error"

	ActionAuthSetup        = "auth.setup"
	ActionAuthLoginSuccess = "auth.login.success"
	ActionAuthLoginFailure = "auth.login.failure"
	ActionAuthLogout       = "auth.logout"
	ActionSecretCreate     = "secret.create"
	ActionSecretUpdate     = "secret.update"
	ActionSecretDelete     = "secret.delete"
	ActionSecretResolve    = "secret.resolve"
	ActionReconcileExecute = "reconcile.execute"
	ActionSystemUpdate     = "system.update.apply"

	// DefaultRetentionDays 为审计日志内部自动清理的默认保留天数（90 天），
	// HTTP API 仍严格禁止人工修改或删除审计日志。
	DefaultRetentionDays = 90

	defaultPruneInterval = 24 * time.Hour
	defaultPage          = 1
	defaultPerPage       = 20
	maxPerPage           = 100
)

// SystemActor 返回系统模块调用者标识（形如 "system:<module>"）。
func SystemActor(module string) string {
	module = strings.TrimSpace(module)
	if module == "" {
		module = "unknown"
	}
	return "system:" + module
}

// Event 表示待记录的一条审计事件。Detail 中不得包含任何凭据明文。
type Event struct {
	Time   time.Time
	Actor  string
	Action string
	Target string
	Result string
	Detail map[string]any
	IP     string
}

// Entry 表示持久化的审计日志条目。
type Entry struct {
	ID     string         `json:"id"`
	Time   time.Time      `json:"time"`
	Actor  string         `json:"actor"`
	Action string         `json:"action"`
	Target string         `json:"target"`
	Result string         `json:"result"`
	Detail map[string]any `json:"detail"`
	IP     string         `json:"ip"`
}

// QueryFilter 定义审计日志分页查询条件。
type QueryFilter struct {
	Action  string
	Actor   string
	From    *time.Time
	To      *time.Time
	Page    int
	PerPage int
}

// StoredQueryFilter 定义供 MCP 只读工具使用的审计日志查询条件（支持 module、action 前缀与上限 500 条）。
type StoredQueryFilter struct {
	Module       string
	ActionPrefix string
	From         *time.Time
	To           *time.Time
	Limit        int
}

// PageResult 表示审计日志的分页查询结果。
type PageResult struct {
	Page       int     `json:"page"`
	PerPage    int     `json:"perPage"`
	TotalItems int     `json:"totalItems"`
	TotalPages int     `json:"totalPages"`
	Items      []Entry `json:"items"`
}

// Recorder 定义其他模块依赖的审计写入接口。
type Recorder interface {
	Record(ctx context.Context, ev Event) error
}

func isNilRecorder(rec Recorder) bool {
	if rec == nil {
		return true
	}
	rv := reflect.ValueOf(rec)
	switch rv.Kind() {
	case reflect.Pointer, reflect.Interface, reflect.Func, reflect.Map, reflect.Slice:
		return rv.IsNil()
	default:
		return false
	}
}

// RecordOrWarn 调用 rec.Record 写入审计事件；若 rec 为 nil（含带类型的 nil 指针）则静默返回。
// 写入失败时以 Warn 级别记录事件标识与脱敏错误信息，不输出 Detail 明文。
func RecordOrWarn(ctx context.Context, rec Recorder, logger *slog.Logger, ev Event) {
	if isNilRecorder(rec) {
		return
	}
	if err := rec.Record(ctx, ev); err != nil {
		var redactKey []byte
		if svc, ok := rec.(*Service); ok && svc != nil {
			redactKey = svc.redactKey
			if logger == nil {
				logger = svc.logger
			}
		}
		if logger == nil {
			logger = slog.Default()
		}
		logger.Warn("failed to record audit event",
			"action", ev.Action,
			"actor", ev.Actor,
			"result", ev.Result,
			"error", redact.TextWithKey(redactKey, err.Error()),
		)
	}
}

// Service 实现审计日志的持久化、不可变保护、查询与按保留期自动清理。
type Service struct {
	app         core.App
	logger      *slog.Logger
	redactKey   []byte
	now         func() time.Time
	pruneRunner schedule.Runner
}

// NewService 创建审计服务实例。
func NewService(app core.App, logger *slog.Logger) *Service {
	if logger == nil {
		logger = slog.Default()
	}
	return &Service{
		app:       app,
		logger:    logger,
		redactKey: redact.DefaultHMACKey(),
		now:       time.Now,
	}
}

// SetClock 覆盖当前时间来源（仅供测试使用）。
func (s *Service) SetClock(fn func() time.Time) {
	if fn != nil {
		s.now = fn
	}
}

func (s *Service) currentTime() time.Time {
	if s != nil && s.now != nil {
		return s.now()
	}
	return time.Now()
}

// Start 启动每日审计日志留存清理任务（重复调用幂等）。
func (s *Service) Start(ctx context.Context) {
	if s == nil {
		return
	}
	s.pruneRunner.StartLoop(ctx, schedule.LoopOptions{
		Name:           "audit.prune",
		Interval:       defaultPruneInterval,
		RunImmediately: true,
		Logger:         s.logger,
	}, func(runCtx context.Context) {
		deleted, err := s.PruneOldLogs(runCtx, DefaultRetentionDays)
		if err != nil {
			s.logger.Warn("failed to prune old audit logs", "error", err)
			return
		}
		if deleted > 0 {
			s.logger.Info("pruned expired audit logs", "deleted", deleted, "retention_days", DefaultRetentionDays)
		}
	})
}

// Stop 优雅停止审计日志后台清理任务。
func (s *Service) Stop() {
	if s == nil {
		return
	}
	s.pruneRunner.Stop()
}

// PruneOldLogs 按内部保留期删除早于 retentionDays 天的过期审计日志；
// 该方法仅由控制面内部保留期任务调用，不改变 HTTP API 对审计日志的不可变限制。
func (s *Service) PruneOldLogs(ctx context.Context, retentionDays int) (int64, error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return 0, err
		}
	}
	if retentionDays <= 0 {
		retentionDays = DefaultRetentionDays
	}
	cutoff := formatPBTime(s.currentTime().UTC().AddDate(0, 0, -retentionDays))
	res, err := s.app.DB().NewQuery(
		"DELETE FROM {{" + collections.CollectionAuditLogs + "}} WHERE [[time]] != '' AND [[time]] < {:cutoff}",
	).Bind(dbx.Params{"cutoff": cutoff}).Execute()
	if err != nil {
		return 0, fmt.Errorf("prune old audit logs: %w", err)
	}
	n, _ := res.RowsAffected()
	return n, nil
}

// SetRedactKey 注入安装级脱敏 HMAC 密钥（用于审计详情兜底脱敏）。
func (s *Service) SetRedactKey(key []byte) {
	if len(key) == 0 {
		return
	}
	s.redactKey = append([]byte(nil), key...)
}

// RegisterHooks 注册集合请求钩子，禁止通过 API 修改或删除审计日志（包括 superuser）。
func (s *Service) RegisterHooks() {
	s.app.OnRecordUpdateRequest(collections.CollectionAuditLogs).BindFunc(func(e *core.RecordRequestEvent) error {
		return e.ForbiddenError("Audit logs are immutable and cannot be modified.", nil)
	})
	s.app.OnRecordDeleteRequest(collections.CollectionAuditLogs).BindFunc(func(e *core.RecordRequestEvent) error {
		return e.ForbiddenError("Audit logs are immutable and cannot be deleted.", nil)
	})
}

// Record 将审计事件写入 audit_logs 集合。
func (s *Service) Record(_ context.Context, ev Event) error {
	actor := strings.TrimSpace(ev.Actor)
	if actor == "" {
		actor = SystemActor("unknown")
	}

	col, err := s.app.FindCollectionByNameOrId(collections.CollectionAuditLogs)
	if err != nil {
		return fmt.Errorf("find audit_logs collection (action=%s, actor=%s): %w", ev.Action, actor, err)
	}

	ts := ev.Time.UTC()
	if ts.IsZero() {
		ts = time.Now().UTC()
	}

	result := ev.Result
	if result != ResultOK && result != ResultError {
		result = ResultOK
	}

	detail := redact.AuditDetailWithKey(s.redactKey, ev.Detail)
	target := ev.Target
	if target != "" && !redact.IsPublicURL(target) {
		target = redact.TextWithKey(s.redactKey, target)
	}

	rec := core.NewRecord(col)
	rec.Set("time", ts)
	rec.Set("actor", actor)
	rec.Set("action", ev.Action)
	rec.Set("target", target)
	rec.Set("result", result)
	rec.Set("detail", detail)
	rec.Set("ip", ev.IP)

	if err := s.app.Save(rec); err != nil {
		return fmt.Errorf("save audit log (action=%s, actor=%s): %w", ev.Action, actor, err)
	}

	return nil
}

// Query 按过滤条件分页查询审计日志（按时间倒序）。
func (s *Service) Query(_ context.Context, filter QueryFilter) (*PageResult, error) {
	col, err := s.app.FindCollectionByNameOrId(collections.CollectionAuditLogs)
	if err != nil {
		return nil, fmt.Errorf("find audit_logs collection: %w", err)
	}

	page := filter.Page
	if page < 1 {
		page = defaultPage
	}
	perPage := filter.PerPage
	if perPage < 1 {
		perPage = defaultPerPage
	}
	if perPage > maxPerPage {
		perPage = maxPerPage
	}

	var conds []string
	params := dbx.Params{}

	if action := strings.TrimSpace(filter.Action); action != "" {
		conds = append(conds, "[[action]] = {:action}")
		params["action"] = action
	}
	if actor := strings.TrimSpace(filter.Actor); actor != "" {
		conds = append(conds, "[[actor]] = {:actor}")
		params["actor"] = actor
	}
	if filter.From != nil {
		// PocketBase DateField 在 SQLite 中以 "2006-01-02 15:04:05.000Z" 文本格式存储。
		conds = append(conds, "[[time]] >= {:from}")
		params["from"] = formatPBTime(filter.From.UTC())
	}
	if filter.To != nil {
		conds = append(conds, "[[time]] <= {:to}")
		params["to"] = formatPBTime(filter.To.UTC())
	}

	whereClause := ""
	if len(conds) > 0 {
		whereClause = strings.Join(conds, " AND ")
	}

	var total int
	countQ := s.app.DB().Select("COUNT(*)").From(col.Name)
	if whereClause != "" {
		countQ.Where(dbx.NewExp(whereClause, params))
	}
	if err := countQ.Row(&total); err != nil {
		return nil, fmt.Errorf("count audit logs: %w", err)
	}

	offset := (page - 1) * perPage
	q := s.app.RecordQuery(col)
	if whereClause != "" {
		q.AndWhere(dbx.NewExp(whereClause, params))
	}
	q.OrderBy("time DESC", "id DESC").Limit(int64(perPage)).Offset(int64(offset))

	var records []*core.Record
	if err := q.All(&records); err != nil {
		return nil, fmt.Errorf("query audit logs: %w", err)
	}

	items := make([]Entry, 0, len(records))
	for _, r := range records {
		items = append(items, recordToEntry(r))
	}

	totalPages := 0
	if total > 0 {
		totalPages = int(math.Ceil(float64(total) / float64(perPage)))
	}

	return &PageResult{
		Page:       page,
		PerPage:    perPage,
		TotalItems: total,
		TotalPages: totalPages,
		Items:      items,
	}, nil
}

// QueryStored 供 MCP 只读工具查询已存储审计日志（支持 module、action 前缀、时间范围、limit 1..500）。
func (s *Service) QueryStored(_ context.Context, filter StoredQueryFilter) ([]Entry, int, error) {
	col, err := s.app.FindCollectionByNameOrId(collections.CollectionAuditLogs)
	if err != nil {
		return nil, 0, fmt.Errorf("find audit_logs collection: %w", err)
	}

	limit := filter.Limit
	if limit < 1 {
		limit = 50
	}
	if limit > 500 {
		limit = 500
	}

	var conds []string
	params := dbx.Params{}

	if mod := strings.TrimSpace(filter.Module); mod != "" {
		modPrefix := strings.TrimSuffix(mod, ".") + "."
		conds = append(conds, `[[action]] LIKE {:modPrefix} ESCAPE '\'`)
		params["modPrefix"] = escapeSQLLike(modPrefix) + "%"
	}
	if prefix := strings.TrimSpace(filter.ActionPrefix); prefix != "" {
		conds = append(conds, `[[action]] LIKE {:actionPrefix} ESCAPE '\'`)
		params["actionPrefix"] = escapeSQLLike(prefix) + "%"
	}
	if filter.From != nil {
		conds = append(conds, "[[time]] >= {:from}")
		params["from"] = formatPBTime(filter.From.UTC())
	}
	if filter.To != nil {
		conds = append(conds, "[[time]] <= {:to}")
		params["to"] = formatPBTime(filter.To.UTC())
	}

	whereClause := strings.Join(conds, " AND ")

	var total int
	countQ := s.app.DB().Select("COUNT(*)").From(col.Name)
	if whereClause != "" {
		countQ.Where(dbx.NewExp(whereClause, params))
	}
	if err := countQ.Row(&total); err != nil {
		return nil, 0, fmt.Errorf("count audit logs: %w", err)
	}

	q := s.app.RecordQuery(col)
	if whereClause != "" {
		q.AndWhere(dbx.NewExp(whereClause, params))
	}
	q.OrderBy("time DESC", "id DESC").Limit(int64(limit))

	var records []*core.Record
	if err := q.All(&records); err != nil {
		return nil, 0, fmt.Errorf("query stored audit logs: %w", err)
	}
	items := make([]Entry, 0, len(records))
	for _, r := range records {
		items = append(items, recordToEntry(r))
	}
	return items, total, nil
}

func escapeSQLLike(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `%`, `\%`)
	s = strings.ReplaceAll(s, `_`, `\_`)
	return s
}

func formatPBTime(t time.Time) string {
	return t.UTC().Format("2006-01-02 15:04:05.000Z")
}

func recordToEntry(r *core.Record) Entry {
	detail := map[string]any{}
	if raw := r.GetString("detail"); raw != "" && raw != "null" {
		_ = json.Unmarshal([]byte(raw), &detail)
	}
	return Entry{
		ID:     r.Id,
		Time:   r.GetDateTime("time").Time().UTC(),
		Actor:  r.GetString("actor"),
		Action: r.GetString("action"),
		Target: r.GetString("target"),
		Result: r.GetString("result"),
		Detail: detail,
		IP:     r.GetString("ip"),
	}
}
