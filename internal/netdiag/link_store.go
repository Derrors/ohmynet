package netdiag

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/Derrors/ohmynet/internal/core/audit"
	"github.com/Derrors/ohmynet/internal/core/collections"
	"github.com/Derrors/ohmynet/internal/core/settings"
	"github.com/Derrors/ohmynet/internal/netdiag/linkprobe"

	"ganigeorgiev.com/pocketbase/dbx"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

// ListLinkTargets 按 sort 升序、name 升序返回全部链路诊断目标。
func (s *Service) ListLinkTargets(_ context.Context) ([]LinkTarget, error) {
	col, err := s.app.FindCollectionByNameOrId(collections.CollectionLinkProbeTargets)
	if err != nil {
		return nil, fmt.Errorf("find %s collection: %w", collections.CollectionLinkProbeTargets, err)
	}
	var recs []*core.Record
	if err := s.app.RecordQuery(col).OrderBy("sort ASC", "name ASC", "id ASC").All(&recs); err != nil {
		return nil, fmt.Errorf("list link probe targets: %w", err)
	}
	out := make([]LinkTarget, 0, len(recs))
	for _, r := range recs {
		out = append(out, recordToLinkTarget(r))
	}
	return out, nil
}

// GetLinkTarget 按 ID 返回单个链路诊断目标。
func (s *Service) GetLinkTarget(_ context.Context, id string) (*LinkTarget, error) {
	id = strings.TrimSpace(id)
	if id == "" {
		return nil, ErrLinkTargetNotFound
	}
	rec, err := s.app.FindRecordById(collections.CollectionLinkProbeTargets, id)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrLinkTargetNotFound
		}
		return nil, ErrLinkTargetNotFound
	}
	t := recordToLinkTarget(rec)
	return &t, nil
}

// CreateLinkTarget 校验并创建链路诊断目标（受上限 20、CheckTargetIP、22 端口确认与 ICMP 能力约束）。
func (s *Service) CreateLinkTarget(ctx context.Context, actor, ip string, spec linkprobe.TargetSpec) (*LinkTarget, error) {
	s.linkTargetMu.Lock()
	created, err := s.createLinkTargetLocked(ctx, spec)
	s.linkTargetMu.Unlock()
	if err != nil {
		return nil, err
	}

	s.notifyLinkScheduler()

	if s.audit != nil {
		audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
			Actor:  actor,
			Action: "netdiag.link.target.create",
			Target: created.ID,
			Result: audit.ResultOK,
			Detail: map[string]any{
				"name":           created.Name,
				"kind":           created.Kind,
				"address":        linkprobe.SanitizeAddressForLog(created.Kind, created.Address),
				"paths":          created.Paths,
				"region":         created.Region,
				"frp_server":     created.FRPServer,
				"allow_ssh_port": created.AllowSSHPort,
				"enabled":        created.Enabled,
				"interval_sec":   created.IntervalSec,
			},
			IP: ip,
		})
	}
	return &created, nil
}

func (s *Service) createLinkTargetLocked(ctx context.Context, spec linkprobe.TargetSpec) (LinkTarget, error) {
	norm, err := linkprobe.ValidateTargetSpec(spec)
	if err != nil {
		return LinkTarget{}, err
	}
	if norm.Kind == linkprobe.KindICMP && !s.linkICMPCapability().Available {
		return LinkTarget{}, fmt.Errorf("%w: %s", ErrLinkICMPUnavailable, s.linkICMPCapability().Reason)
	}

	col, err := s.app.FindCollectionByNameOrId(collections.CollectionLinkProbeTargets)
	if err != nil {
		return LinkTarget{}, fmt.Errorf("find %s collection: %w", collections.CollectionLinkProbeTargets, err)
	}

	existing, err := s.ListLinkTargets(ctx)
	if err != nil {
		return LinkTarget{}, err
	}
	if len(existing) >= MaxLinkProbeTargets {
		return LinkTarget{}, ErrLinkTargetLimit
	}
	// 拒绝重复的（类型 + 规范化地址）组合，避免同一远端被多条记录叠加探测频率。
	for _, t := range existing {
		if t.Kind == norm.Kind && strings.EqualFold(t.Address, norm.Address) {
			return LinkTarget{}, ErrLinkTargetDuplicate
		}
	}

	pathsJSON, err := json.Marshal(norm.Paths)
	if err != nil {
		return LinkTarget{}, err
	}

	rec := core.NewRecord(col)
	applyTargetSpecToRecord(rec, norm, string(pathsJSON))
	if err := s.app.Save(rec); err != nil {
		return LinkTarget{}, fmt.Errorf("save link probe target: %w", err)
	}
	return recordToLinkTarget(rec), nil
}

// UpdateLinkTarget 校验并更新现有链路诊断目标。
func (s *Service) UpdateLinkTarget(ctx context.Context, actor, ip, id string, spec linkprobe.TargetSpec) (*LinkTarget, error) {
	id = strings.TrimSpace(id)
	if id == "" {
		return nil, ErrLinkTargetNotFound
	}
	norm, err := linkprobe.ValidateTargetSpec(spec)
	if err != nil {
		return nil, err
	}
	if norm.Kind == linkprobe.KindICMP && !s.linkICMPCapability().Available {
		return nil, fmt.Errorf("%w: %s", ErrLinkICMPUnavailable, s.linkICMPCapability().Reason)
	}
	pathsJSON, err := json.Marshal(norm.Paths)
	if err != nil {
		return nil, err
	}

	s.linkTargetMu.Lock()
	rec, err := s.app.FindRecordById(collections.CollectionLinkProbeTargets, id)
	if err != nil {
		s.linkTargetMu.Unlock()
		return nil, ErrLinkTargetNotFound
	}

	// 在锁内完成去重检查与保存，防止并发更新产生重复（类型 + 规范化地址）。
	existing, err := s.ListLinkTargets(ctx)
	if err != nil {
		s.linkTargetMu.Unlock()
		return nil, err
	}
	for _, t := range existing {
		if t.ID != id && t.Kind == norm.Kind && strings.EqualFold(t.Address, norm.Address) {
			s.linkTargetMu.Unlock()
			return nil, ErrLinkTargetDuplicate
		}
	}

	applyTargetSpecToRecord(rec, norm, string(pathsJSON))
	if err := s.app.Save(rec); err != nil {
		s.linkTargetMu.Unlock()
		return nil, fmt.Errorf("update link probe target: %w", err)
	}
	updated := recordToLinkTarget(rec)
	s.linkTargetMu.Unlock()

	s.notifyLinkScheduler()

	if s.audit != nil {
		audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
			Actor:  actor,
			Action: "netdiag.link.target.update",
			Target: updated.ID,
			Result: audit.ResultOK,
			Detail: map[string]any{
				"name":           updated.Name,
				"kind":           updated.Kind,
				"address":        linkprobe.SanitizeAddressForLog(updated.Kind, updated.Address),
				"paths":          updated.Paths,
				"region":         updated.Region,
				"frp_server":     updated.FRPServer,
				"allow_ssh_port": updated.AllowSSHPort,
				"enabled":        updated.Enabled,
				"interval_sec":   updated.IntervalSec,
			},
			IP: ip,
		})
	}
	return &updated, nil
}

// DeleteLinkTarget 删除链路诊断目标并级联清理其样本、小时聚合与去抖状态。
// 获取 linkEvalMu（再获取 linkTargetMu）与在途探测落盘及状态评估严格互斥，避免目标复活或残留孤儿样本。
func (s *Service) DeleteLinkTarget(ctx context.Context, actor, ip, id string) error {
	id = strings.TrimSpace(id)
	if id == "" {
		return ErrLinkTargetNotFound
	}

	s.linkEvalMu.Lock()
	defer s.linkEvalMu.Unlock()
	s.linkTargetMu.Lock()
	defer s.linkTargetMu.Unlock()

	rec, err := s.app.FindRecordById(collections.CollectionLinkProbeTargets, id)
	if err != nil {
		return ErrLinkTargetNotFound
	}
	name := rec.GetString("name")
	kind := rec.GetString("kind")

	// 在单事务内删除关联样本、小时聚合与目标记录，任何清理失败均回滚并返回错误。
	if err := s.app.RunInTransaction(func(txApp core.App) error {
		if _, qErr := txApp.DB().NewQuery("DELETE FROM " + collections.CollectionLinkProbeSamples + " WHERE target = {:id}").Bind(dbx.Params{"id": id}).Execute(); qErr != nil {
			return fmt.Errorf("delete link probe samples: %w", qErr)
		}
		if _, qErr := txApp.DB().NewQuery("DELETE FROM " + collections.CollectionLinkProbeHourly + " WHERE target = {:id}").Bind(dbx.Params{"id": id}).Execute(); qErr != nil {
			return fmt.Errorf("delete link probe hourly: %w", qErr)
		}
		if dErr := txApp.Delete(rec); dErr != nil {
			return fmt.Errorf("delete link probe target: %w", dErr)
		}
		return nil
	}); err != nil {
		return err
	}

	// 清理内存调度状态与持久化去抖状态
	s.linkMu.Lock()
	delete(s.linkLastProbeAt, id)
	delete(s.linkNextRunAt, id)
	delete(s.linkInflight, id)
	st := s.loadLinkPersistedStateLocked()
	delete(st.Paths, linkStateKey(id, linkprobe.PathDirect))
	delete(st.Paths, linkStateKey(id, linkprobe.PathProxy))
	saveErr := s.saveLinkPersistedStateLocked(st)
	s.linkMu.Unlock()
	if saveErr != nil && s.logger != nil {
		s.logger.Warn("save link persisted state after target delete failed", "target_id", id, "error", saveErr)
	}

	s.notifyLinkScheduler()

	if s.audit != nil {
		audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
			Actor:  actor,
			Action: "netdiag.link.target.delete",
			Target: id,
			Result: audit.ResultOK,
			Detail: map[string]any{
				"name": name,
				"kind": kind,
			},
			IP: ip,
		})
	}
	return nil
}

// ApplyRecommendedLinkTargets 幂等填入 7 个公开推荐目标（不修改全局开关，不重复添加已存在的 kind+address）。
func (s *Service) ApplyRecommendedLinkTargets(ctx context.Context, actor, ip string) ([]LinkTarget, int, error) {
	s.linkTargetMu.Lock()
	existing, err := s.ListLinkTargets(ctx)
	if err != nil {
		s.linkTargetMu.Unlock()
		return nil, 0, err
	}
	seen := make(map[string]bool, len(existing))
	for _, t := range existing {
		seen[t.Kind+"|"+strings.ToLower(t.Address)] = true
	}

	recs := RecommendedLinkTargets()
	toCreate := make([]linkprobe.TargetSpec, 0, len(recs))
	for _, r := range recs {
		key := r.Kind + "|" + strings.ToLower(r.Address)
		if !seen[key] {
			toCreate = append(toCreate, r)
		}
	}
	if len(existing)+len(toCreate) > MaxLinkProbeTargets {
		s.linkTargetMu.Unlock()
		return nil, 0, ErrLinkTargetLimit
	}

	createdList := make([]LinkTarget, 0, len(toCreate))
	for _, spec := range toCreate {
		created, cErr := s.createLinkTargetLocked(ctx, spec)
		if cErr != nil {
			s.linkTargetMu.Unlock()
			return nil, len(createdList), cErr
		}
		createdList = append(createdList, created)
	}
	all, listErr := s.ListLinkTargets(ctx)
	s.linkTargetMu.Unlock()

	if len(createdList) > 0 {
		s.notifyLinkScheduler()
		if s.audit != nil {
			for _, created := range createdList {
				audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
					Actor:  actor,
					Action: "netdiag.link.target.create",
					Target: created.ID,
					Result: audit.ResultOK,
					Detail: map[string]any{
						"name":           created.Name,
						"kind":           created.Kind,
						"address":        linkprobe.SanitizeAddressForLog(created.Kind, created.Address),
						"paths":          created.Paths,
						"region":         created.Region,
						"frp_server":     created.FRPServer,
						"allow_ssh_port": created.AllowSSHPort,
						"enabled":        created.Enabled,
						"interval_sec":   created.IntervalSec,
					},
					IP: ip,
				})
			}
		}
	}
	return all, len(createdList), listErr
}

// insertLinkSampleIfTargetExists 在持有 linkEvalMu 时确认目标仍存在再写入样本，
// 防止在途探测于 DeleteLinkTarget 之后写入孤儿样本。
func (s *Service) insertLinkSampleIfTargetExists(res linkprobe.ProbeResult) (bool, error) {
	s.linkEvalMu.Lock()
	defer s.linkEvalMu.Unlock()
	if _, err := s.app.FindRecordById(collections.CollectionLinkProbeTargets, res.TargetID); err != nil {
		return false, nil
	}
	if hook := s.afterSampleExistsCheckHook; hook != nil {
		hook(res.TargetID)
	}
	if err := s.InsertLinkSample(res); err != nil {
		return false, err
	}
	return true, nil
}

// InsertLinkSample 将单条探测样本写入 link_probe_samples（不存储真实 IP、响应头或响应体）。
func (s *Service) InsertLinkSample(res linkprobe.ProbeResult) error {
	col, err := s.app.FindCollectionByNameOrId(collections.CollectionLinkProbeSamples)
	if err != nil {
		return fmt.Errorf("find %s collection: %w", collections.CollectionLinkProbeSamples, err)
	}
	at := res.At.UTC()
	if at.IsZero() {
		at = s.now().UTC()
	}

	rec := core.NewRecord(col)
	rec.Set("target", res.TargetID)
	rec.Set("path", res.Path)
	rec.Set("at", at)
	rec.Set("ok", res.OK)
	rec.Set("error_category", res.ErrorCategory)
	rec.Set("dns_ms", nonNegative(res.DNSMs))
	rec.Set("connect_ms", nonNegative(res.ConnectMs))
	rec.Set("tls_ms", nonNegative(res.TLSMs))
	rec.Set("ttfb_ms", nonNegative(res.TTFBMs))
	rec.Set("total_ms", nonNegative(res.TotalMs))
	rec.Set("http_status", res.HTTPStatus)
	family := res.RemoteIPFamily
	if family != 4 && family != 6 {
		family = 0
	}
	rec.Set("remote_ip_family", family)

	if err := s.app.Save(rec); err != nil {
		return fmt.Errorf("save link probe sample: %w", err)
	}

	// 若写入了早于当前已聚合水位的样本（如乱序或回填），自动回拨水位确保下次聚合不会遗漏该小时。
	sampleHour := at.Truncate(time.Hour)
	s.linkMu.Lock()
	if !s.linkLastAggHour.IsZero() && sampleHour.Before(s.linkLastAggHour) {
		s.linkLastAggHour = sampleHour
	}
	s.linkMu.Unlock()
	return nil
}

// QueryLinkSamples 查询指定目标与路径在 [from, to] 区间内的样本（供 HTTP API 与 MCP 只读工具复用）：
//   - 时间跨度 > 48h 时自动改用 link_probe_hourly；
//   - 单次最多返回 2000 个点（超出时保留最新 2000 个点并置 Truncated=true）。
func (s *Service) QueryLinkSamples(_ context.Context, targetID, path string, from, to time.Time) (*LinkSamplesResponse, error) {
	targetID = strings.TrimSpace(targetID)
	path = strings.ToLower(strings.TrimSpace(path))
	if targetID == "" {
		return nil, fmt.Errorf("%w: target is required", ErrLinkInvalidQuery)
	}
	if path != linkprobe.PathDirect && path != linkprobe.PathProxy {
		return nil, fmt.Errorf("%w: path must be direct or proxy", ErrLinkInvalidQuery)
	}

	now := s.now().UTC()
	if to.IsZero() {
		to = now
	} else {
		to = to.UTC()
	}
	if from.IsZero() {
		from = to.Add(-24 * time.Hour)
	} else {
		from = from.UTC()
	}
	if from.After(to) {
		return nil, fmt.Errorf("%w: from must not be after to", ErrLinkInvalidQuery)
	}

	fromStr := from.Format(pbDateLayout)
	toStr := to.Format(pbDateLayout)

	out := &LinkSamplesResponse{
		TargetID: targetID,
		Path:     path,
		From:     from.Format(time.RFC3339),
		To:       to.Format(time.RFC3339),
	}

	if to.Sub(from) > LinkSamplesHourlyThreshold {
		out.Resolution = "hourly"
		col, err := s.app.FindCollectionByNameOrId(collections.CollectionLinkProbeHourly)
		if err != nil {
			return nil, err
		}
		var recs []*core.Record
		if err := s.app.RecordQuery(col).
			Where(dbx.NewExp("target = {:t} AND path = {:p} AND hour >= {:from} AND hour <= {:to}", dbx.Params{
				"t":    targetID,
				"p":    path,
				"from": from.Truncate(time.Hour).Format(pbDateLayout),
				"to":   toStr,
			})).
			OrderBy("hour DESC", "id DESC").
			Limit(LinkSamplesMaxPoints + 1).
			All(&recs); err != nil {
			return nil, fmt.Errorf("query link hourly samples: %w", err)
		}
		if len(recs) > LinkSamplesMaxPoints {
			out.Truncated = true
			recs = recs[:LinkSamplesMaxPoints]
		}
		points := make([]LinkHourlyPoint, len(recs))
		for i, r := range recs {
			cnt := r.GetInt("count")
			okCnt := r.GetInt("ok_count")
			loss := 0.0
			if cnt > 0 {
				loss = round4(float64(cnt-okCnt) / float64(cnt))
			}
			points[len(recs)-1-i] = LinkHourlyPoint{
				Hour:     r.GetDateTime("hour").Time().UTC().Format(time.RFC3339),
				Count:    cnt,
				OKCount:  okCnt,
				LossRate: loss,
				P50Ms:    round2(r.GetFloat("p50_ms")),
				P95Ms:    round2(r.GetFloat("p95_ms")),
				JitterMs: round2(r.GetFloat("jitter_ms")),
			}
		}
		out.Hourly = points
		return out, nil
	}

	out.Resolution = "raw"
	col, err := s.app.FindCollectionByNameOrId(collections.CollectionLinkProbeSamples)
	if err != nil {
		return nil, err
	}
	var recs []*core.Record
	if err := s.app.RecordQuery(col).
		Where(dbx.NewExp("target = {:t} AND path = {:p} AND at >= {:from} AND at <= {:to}", dbx.Params{
			"t":    targetID,
			"p":    path,
			"from": fromStr,
			"to":   toStr,
		})).
		OrderBy("at DESC", "id DESC").
		Limit(LinkSamplesMaxPoints + 1).
		All(&recs); err != nil {
		return nil, fmt.Errorf("query link raw samples: %w", err)
	}
	if len(recs) > LinkSamplesMaxPoints {
		out.Truncated = true
		recs = recs[:LinkSamplesMaxPoints]
	}
	points := make([]LinkSamplePoint, len(recs))
	for i, r := range recs {
		points[len(recs)-1-i] = recordToLinkSample(r)
	}
	out.Raw = points
	return out, nil
}

// RunLinkRetentionAndAggregation 执行小时级聚合与过期数据清理：
//  1. 稳态下仅扫描自上次聚合水位前 1 个安全小时以来的增量原始样本（冷启动首轮执行一次全量回填），
//     并批量单次查询已有 link_probe_hourly 记录以避免 N+1 查询及 O(7d) 重复全表扫描；
//  2. 删除超过 7 天的 link_probe_samples 原始样本；
//  3. 删除超过 90 天的 link_probe_hourly 小时聚合记录。
func (s *Service) RunLinkRetentionAndAggregation(_ context.Context) error {
	now := s.now().UTC()
	sampleCol, err := s.app.FindCollectionByNameOrId(collections.CollectionLinkProbeSamples)
	if err != nil {
		return err
	}
	hourlyCol, err := s.app.FindCollectionByNameOrId(collections.CollectionLinkProbeHourly)
	if err != nil {
		return err
	}

	s.linkMu.Lock()
	lastAggHour := s.linkLastAggHour
	s.linkMu.Unlock()

	curHour := now.Truncate(time.Hour)
	sampleQuery := s.app.RecordQuery(sampleCol)
	if !lastAggHour.IsZero() {
		// 稳态增量窗口：回退 1 个安全小时覆盖跨整点边界到达的样本，同时防止时钟回拨遗漏当前小时。
		sinceHour := lastAggHour.Add(-time.Hour)
		if curSafety := curHour.Add(-time.Hour); curSafety.Before(sinceHour) {
			sinceHour = curSafety
		}
		sampleQuery = sampleQuery.Where(dbx.NewExp("at >= {:since}", dbx.Params{
			"since": sinceHour.Format(pbDateLayout),
		}))
	}

	var samples []*core.Record
	if err := sampleQuery.OrderBy("at ASC", "id ASC").All(&samples); err != nil {
		return fmt.Errorf("load link samples for aggregation: %w", err)
	}

	buckets, keys, minHour, maxHour := aggregateLinkSamplesIntoBuckets(samples)
	if len(keys) > 0 {
		if err := s.upsertLinkHourlyBuckets(hourlyCol, buckets, keys, minHour, maxHour); err != nil {
			return err
		}
	}
	if err := s.pruneExpiredLinkRecords(now); err != nil {
		return err
	}

	s.linkMu.Lock()
	if s.linkLastAggHour.IsZero() || curHour.After(s.linkLastAggHour) {
		s.linkLastAggHour = curHour
	}
	s.linkMu.Unlock()
	return nil
}

type linkHourlyBucketKey struct {
	target string
	path   string
	hour   time.Time
}

type linkHourlyBucketAcc struct {
	count       int
	okCount     int
	okLatencies []float64
}

func aggregateLinkSamplesIntoBuckets(samples []*core.Record) (
	buckets map[linkHourlyBucketKey]*linkHourlyBucketAcc,
	keys []linkHourlyBucketKey,
	minHour time.Time,
	maxHour time.Time,
) {
	buckets = make(map[linkHourlyBucketKey]*linkHourlyBucketAcc)
	for _, r := range samples {
		at := r.GetDateTime("at").Time().UTC()
		if at.IsZero() {
			continue
		}
		h := at.Truncate(time.Hour)
		if minHour.IsZero() || h.Before(minHour) {
			minHour = h
		}
		if maxHour.IsZero() || h.After(maxHour) {
			maxHour = h
		}
		key := linkHourlyBucketKey{
			target: r.GetString("target"),
			path:   r.GetString("path"),
			hour:   h,
		}
		acc := buckets[key]
		if acc == nil {
			acc = &linkHourlyBucketAcc{}
			buckets[key] = acc
		}
		acc.count++
		if r.GetBool("ok") {
			acc.okCount++
			acc.okLatencies = append(acc.okLatencies, r.GetFloat("total_ms"))
		}
	}

	// 按固定顺序 upsert 以便测试输出确定。
	keys = make([]linkHourlyBucketKey, 0, len(buckets))
	for k := range buckets {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].target != keys[j].target {
			return keys[i].target < keys[j].target
		}
		if keys[i].path != keys[j].path {
			return keys[i].path < keys[j].path
		}
		return keys[i].hour.Before(keys[j].hour)
	})
	return buckets, keys, minHour, maxHour
}

func (s *Service) upsertLinkHourlyBuckets(
	hourlyCol *core.Collection,
	buckets map[linkHourlyBucketKey]*linkHourlyBucketAcc,
	keys []linkHourlyBucketKey,
	minHour, maxHour time.Time,
) error {
	// 单次批量加载窗口内全部已有小时聚合记录，彻底消除逐桶 N+1 查询。
	var existingRecs []*core.Record
	if err := s.app.RecordQuery(hourlyCol).
		Where(dbx.NewExp("hour >= {:minH} AND hour <= {:maxH}", dbx.Params{
			"minH": minHour.Format(pbDateLayout),
			"maxH": maxHour.Format(pbDateLayout),
		})).
		All(&existingRecs); err != nil {
		return fmt.Errorf("batch load existing hourly buckets: %w", err)
	}
	existingByKey := make(map[linkHourlyBucketKey]*core.Record, len(existingRecs))
	for _, r := range existingRecs {
		h := r.GetDateTime("hour").Time().UTC().Truncate(time.Hour)
		existingByKey[linkHourlyBucketKey{
			target: r.GetString("target"),
			path:   r.GetString("path"),
			hour:   h,
		}] = r
	}

	for _, k := range keys {
		acc := buckets[k]
		p50 := ComputePercentile(acc.okLatencies, 0.50)
		p95 := ComputePercentile(acc.okLatencies, 0.95)
		jitter := ComputeJitter(acc.okLatencies)

		rec, exists := existingByKey[k]
		if exists {
			if rec.GetInt("count") == acc.count &&
				rec.GetInt("ok_count") == acc.okCount &&
				rec.GetFloat("p50_ms") == p50 &&
				rec.GetFloat("p95_ms") == p95 &&
				rec.GetFloat("jitter_ms") == jitter {
				continue
			}
		} else {
			rec = core.NewRecord(hourlyCol)
			rec.Set("target", k.target)
			rec.Set("path", k.path)
			rec.Set("hour", k.hour)
		}
		rec.Set("count", acc.count)
		rec.Set("ok_count", acc.okCount)
		rec.Set("p50_ms", p50)
		rec.Set("p95_ms", p95)
		rec.Set("jitter_ms", jitter)
		if err := s.app.Save(rec); err != nil {
			return fmt.Errorf("upsert link hourly bucket: %w", err)
		}
	}
	return nil
}

func (s *Service) pruneExpiredLinkRecords(now time.Time) error {
	// 清理超过 7 天的原始样本
	rawCutoff := now.Add(-LinkSampleRetention).Format(pbDateLayout)
	if _, err := s.app.DB().NewQuery("DELETE FROM " + collections.CollectionLinkProbeSamples + " WHERE at < {:cutoff}").
		Bind(dbx.Params{"cutoff": rawCutoff}).Execute(); err != nil {
		return fmt.Errorf("prune expired link_probe_samples: %w", err)
	}

	// 清理超过 90 天的小时聚合
	hourlyCutoff := now.Add(-LinkHourlyRetention).Truncate(time.Hour).Format(pbDateLayout)
	if _, err := s.app.DB().NewQuery("DELETE FROM " + collections.CollectionLinkProbeHourly + " WHERE hour < {:cutoff}").
		Bind(dbx.Params{"cutoff": hourlyCutoff}).Execute(); err != nil {
		return fmt.Errorf("prune expired link_probe_hourly: %w", err)
	}
	return nil
}

func (s *Service) recentPathSamples(targetID, path string, limit int) ([]LinkSamplePoint, error) {
	col, err := s.app.FindCollectionByNameOrId(collections.CollectionLinkProbeSamples)
	if err != nil {
		return nil, err
	}
	var recs []*core.Record
	if err := s.app.RecordQuery(col).
		Where(dbx.NewExp("target = {:t} AND path = {:p}", dbx.Params{"t": targetID, "p": path})).
		OrderBy("at DESC", "id DESC").
		Limit(int64(limit)).
		All(&recs); err != nil {
		return nil, err
	}
	out := make([]LinkSamplePoint, len(recs))
	for i, r := range recs {
		out[len(recs)-1-i] = recordToLinkSample(r)
	}
	return out, nil
}

func (s *Service) baseline24hP50(targetID, path string, now time.Time) (*float64, error) {
	col, err := s.app.FindCollectionByNameOrId(collections.CollectionLinkProbeSamples)
	if err != nil {
		return nil, err
	}
	cutoff := now.UTC().Add(-LinkBaselineWindow).Format(pbDateLayout)
	var recs []*core.Record
	if err := s.app.RecordQuery(col).
		Where(dbx.NewExp("target = {:t} AND path = {:p} AND ok = 1 AND at >= {:cutoff}", dbx.Params{
			"t":      targetID,
			"p":      path,
			"cutoff": cutoff,
		})).
		All(&recs); err != nil {
		return nil, err
	}
	if len(recs) == 0 {
		return nil, nil
	}
	lat := make([]float64, 0, len(recs))
	for _, r := range recs {
		lat = append(lat, r.GetFloat("total_ms"))
	}
	v := ComputePercentile(lat, 0.50)
	return &v, nil
}

func (s *Service) latestTargetProbeTimeFromDB(targetID string) time.Time {
	col, err := s.app.FindCollectionByNameOrId(collections.CollectionLinkProbeSamples)
	if err != nil {
		return time.Time{}
	}
	var recs []*core.Record
	if err := s.app.RecordQuery(col).
		Where(dbx.NewExp("target = {:t}", dbx.Params{"t": targetID})).
		OrderBy("at DESC", "id DESC").
		Limit(1).
		All(&recs); err != nil || len(recs) == 0 {
		return time.Time{}
	}
	return recs[0].GetDateTime("at").Time().UTC()
}

func (s *Service) loadLinkPersistedStateLocked() LinkPersistedState {
	st := LinkPersistedState{
		Paths:           make(map[string]PathDebounceState),
		LastNotifyByKey: make(map[string]string),
	}
	if s.app == nil {
		return st
	}
	loaded, found, err := settings.Get[LinkPersistedState](s.app, LinkStateSettingsKey)
	if err != nil || !found {
		return st
	}
	if loaded.Paths == nil {
		loaded.Paths = make(map[string]PathDebounceState)
	}
	if loaded.LastNotifyByKey == nil {
		loaded.LastNotifyByKey = make(map[string]string)
	}
	return loaded
}

func (s *Service) saveLinkPersistedStateLocked(st LinkPersistedState) error {
	if s.app == nil {
		return nil
	}
	return settings.Set(s.app, LinkStateSettingsKey, st)
}

func linkStateKey(targetID, path string) string {
	return targetID + ":" + path
}

func applyTargetSpecToRecord(rec *core.Record, spec linkprobe.TargetSpec, pathsJSON string) {
	rec.Set("name", spec.Name)
	rec.Set("kind", spec.Kind)
	rec.Set("address", spec.Address)
	rec.Set("query_name", spec.QueryName)
	rec.Set("paths", pathsJSON)
	rec.Set("region", spec.Region)
	rec.Set("frp_server", spec.FRPServer)
	rec.Set("allow_ssh_port", spec.AllowSSHPort)
	rec.Set("enabled", spec.Enabled)
	rec.Set("interval_sec", spec.IntervalSec)
	rec.Set("sort", spec.Sort)
}

func recordToLinkTarget(rec *core.Record) LinkTarget {
	var paths []string
	if err := rec.UnmarshalJSONField("paths", &paths); err != nil || len(paths) == 0 {
		_ = json.Unmarshal([]byte(rec.GetString("paths")), &paths)
	}
	interval := rec.GetInt("interval_sec")
	if interval < linkprobe.MinIntervalSec {
		interval = linkprobe.DefaultIntervalSec
	}
	return LinkTarget{
		TargetSpec: linkprobe.TargetSpec{
			ID:           rec.Id,
			Name:         rec.GetString("name"),
			Kind:         rec.GetString("kind"),
			Address:      rec.GetString("address"),
			QueryName:    rec.GetString("query_name"),
			Paths:        paths,
			Region:       rec.GetString("region"),
			FRPServer:    rec.GetString("frp_server"),
			AllowSSHPort: rec.GetBool("allow_ssh_port"),
			Enabled:      rec.GetBool("enabled"),
			IntervalSec:  interval,
			Sort:         rec.GetInt("sort"),
		},
		Created: rec.GetString("created"),
		Updated: rec.GetString("updated"),
	}
}

func recordToLinkSample(rec *core.Record) LinkSamplePoint {
	return LinkSamplePoint{
		At:             rec.GetDateTime("at").Time().UTC().Format(time.RFC3339),
		OK:             rec.GetBool("ok"),
		ErrorCategory:  rec.GetString("error_category"),
		DNSMs:          round2(rec.GetFloat("dns_ms")),
		ConnectMs:      round2(rec.GetFloat("connect_ms")),
		TLSMs:          round2(rec.GetFloat("tls_ms")),
		TTFBMs:         round2(rec.GetFloat("ttfb_ms")),
		TotalMs:        round2(rec.GetFloat("total_ms")),
		HTTPStatus:     rec.GetInt("http_status"),
		RemoteIPFamily: rec.GetInt("remote_ip_family"),
	}
}

func nonNegative(v float64) float64 {
	if v < 0 {
		return 0
	}
	return round2(v)
}
