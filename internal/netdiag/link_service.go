package netdiag

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/Derrors/ohmynet/internal/core/audit"
	"github.com/Derrors/ohmynet/internal/core/notify"
	"github.com/Derrors/ohmynet/internal/netdiag/linkprobe"
	"github.com/Derrors/ohmynet/internal/netx"
)

const (
	// maxLinkIdleWake 为无待测目标或下次探测较远时的最大空闲唤醒上限（避免 1s 空轮询）。
	maxLinkIdleWake = 60 * time.Second
	// minLinkWakeDelay 为立即到期或调度重试的最小等待保护，防止异常条件下紧循环空转。
	minLinkWakeDelay = 50 * time.Millisecond
)

// SetFrpStatusReader 注入只读的 tunnel FrpServer 状态读取器（server 装配期调用，M6a §6）。
func (s *Service) SetFrpStatusReader(r FrpStatusReader) {
	s.linkDepsMu.Lock()
	s.frpStatusReader = r
	s.linkDepsMu.Unlock()
}

// SetNotifier 注入统一的 core/notify 通知下发器（M6a D11 / §6）。
func (s *Service) SetNotifier(n notify.Notifier) {
	s.linkDepsMu.Lock()
	s.notifier = n
	s.linkDepsMu.Unlock()
}

func (s *Service) getFrpStatusReader() FrpStatusReader {
	s.linkDepsMu.RLock()
	defer s.linkDepsMu.RUnlock()
	return s.frpStatusReader
}

func (s *Service) getNotifier() notify.Notifier {
	s.linkDepsMu.RLock()
	defer s.linkDepsMu.RUnlock()
	return s.notifier
}

func (s *Service) linkICMPCapability() netx.ICMPCapability {
	if s.linkProber == nil {
		return netx.ICMPCapability{Available: false, Reason: "link prober not initialized"}
	}
	return s.linkProber.ICMPCapability()
}

func (s *Service) notifyLinkScheduler() {
	if s.linkWake == nil {
		return
	}
	select {
	case s.linkWake <- struct{}{}:
	default:
	}
}

func (s *Service) currentLinkSettings() LinkSettings {
	cfg, _, err := LoadSettings(s.app)
	if err != nil || cfg.Link == nil {
		return DefaultLinkSettings()
	}
	return *cfg.Link
}

// GetLinkStatus 返回各「目标 × 路径」的当前去抖状态、最近一轮样本、窗口统计、综合定位结论与关联 frpc 状态。
// 该方法同时服务于 GET /api/netdiag/link/status 与 M6c MCP 只读工具（§4）。
func (s *Service) GetLinkStatus(ctx context.Context) (*LinkStatusResponse, error) {
	linkCfg := s.currentLinkSettings()
	targets, err := s.ListLinkTargets(ctx)
	if err != nil {
		return nil, err
	}

	frpServers := s.listFRPStatuses(ctx)
	frpByID := make(map[string]FrpServerStatus, len(frpServers))
	for _, fs := range frpServers {
		frpByID[fs.ID] = fs
	}

	s.linkMu.Lock()
	persisted := s.loadLinkPersistedStateLocked()
	s.linkMu.Unlock()

	now := s.now().UTC()
	proxyConfigured := strings.TrimSpace(linkCfg.ProxyURL) != ""
	statuses := make([]LinkTargetStatus, 0, len(targets))
	for _, t := range targets {
		ts := s.buildTargetStatus(t, linkCfg.WindowRounds, proxyConfigured, now, persisted, frpByID)
		statuses = append(statuses, ts)
	}

	diag := EvaluateDiagnosis(statuses)
	if persisted.DiagnosisCode == diag.Code && persisted.DiagnosisSince != "" {
		diag.Since = persisted.DiagnosisSince
	} else {
		diag.Since = now.Format(time.RFC3339)
	}

	return &LinkStatusResponse{
		Enabled:         linkCfg.Enabled,
		ProxyConfigured: proxyConfigured,
		WindowRounds:    linkCfg.WindowRounds,
		ICMPCapability:  s.linkICMPCapability(),
		Diagnosis:       diag,
		Targets:         statuses,
		FRPServers:      frpServers,
		UpdatedAt:       now.Format(time.RFC3339),
	}, nil
}

// RunLinkProbes 执行管理员手动「立即探测」（D3 / M2）：
//   - 若链路诊断总开关关闭，返回 ErrLinkProbeDisabled（HTTP 409），0 报文；
//   - 若指定 target_ids 中包含已禁用目标，返回 ErrLinkTargetDisabled（HTTP 409），0 报文；
//   - 若未指定 target_ids 则探测全部已启用目标；
//   - 受单目标 60 秒冷却限制：冷却期内的目标不发包，直接返回最近一轮缓存结果；
//   - 并发上限为 4 个目标（与自动调度共享信号量）。
func (s *Service) RunLinkProbes(ctx context.Context, actor, ip string, req LinkRunRequest) (*LinkRunResult, error) {
	linkCfg := s.currentLinkSettings()
	if !linkCfg.Enabled {
		return nil, ErrLinkProbeDisabled
	}
	allTargets, err := s.ListLinkTargets(ctx)
	if err != nil {
		return nil, err
	}

	byID := make(map[string]LinkTarget, len(allTargets))
	for _, t := range allTargets {
		byID[t.ID] = t
	}

	var selected []LinkTarget
	if len(req.TargetIDs) > 0 {
		seen := make(map[string]bool, len(req.TargetIDs))
		for _, rawID := range req.TargetIDs {
			id := strings.TrimSpace(rawID)
			if id == "" || seen[id] {
				continue
			}
			seen[id] = true
			t, ok := byID[id]
			if !ok {
				return nil, fmt.Errorf("%w: %s", ErrLinkTargetNotFound, id)
			}
			if !t.Enabled {
				return nil, fmt.Errorf("%w: %s", ErrLinkTargetDisabled, id)
			}
			selected = append(selected, t)
		}
	} else {
		for _, t := range allTargets {
			if t.Enabled {
				selected = append(selected, t)
			}
		}
	}

	now := s.now().UTC()
	var (
		dueTargets []LinkTarget
		cachedIDs  []string
		results    []linkprobe.ProbeResult
	)

	for _, t := range selected {
		if s.tryAcquireTargetRun(t.ID, t.IntervalSec, now, false) {
			dueTargets = append(dueTargets, t)
			continue
		}
		cachedIDs = append(cachedIDs, t.ID)
		results = append(results, s.cachedLatestResults(t)...)
	}

	executedIDs, freshResults, probedPairs := s.executeTargetBatch(ctx, dueTargets, linkCfg.ProxyURL)
	results = append(results, freshResults...)

	if len(probedPairs) > 0 {
		s.evaluateAndNotifyAfterProbe(ctx, probedPairs)
	}
	if len(executedIDs) > 0 {
		s.notifyLinkScheduler()
	}

	if s.audit != nil {
		audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
			Actor:  actor,
			Action: "netdiag.link.run",
			Target: "link_probe",
			Result: audit.ResultOK,
			Detail: map[string]any{
				"executed_count": len(executedIDs),
				"cached_count":   len(cachedIDs),
			},
			IP: ip,
		})
	}

	status, _ := s.GetLinkStatus(ctx)
	if executedIDs == nil {
		executedIDs = []string{}
	}
	if cachedIDs == nil {
		cachedIDs = []string{}
	}
	if results == nil {
		results = []linkprobe.ProbeResult{}
	}
	return &LinkRunResult{
		Executed: executedIDs,
		Cached:   cachedIDs,
		Results:  results,
		Status:   status,
	}, nil
}

// RunLinkSchedulerTick 执行单次调度检查（供后台定时协程与注入时钟的单元测试共用）：
//   - 总开关关闭时绝不发送任何探测报文（D12 / §3 #6）；
//   - 按各目标独立 interval_sec ±10% 偏移触发，且严格满足单目标 60 秒冷却与最多 4 并发；
//   - 每小时自动触发一次 D9 聚合与过期清理。
func (s *Service) RunLinkSchedulerTick(ctx context.Context) int {
	linkCfg := s.currentLinkSettings()
	now := s.now().UTC()

	// D9 周期维护：每小时触发一次小时聚合与 7d/90d 清理（即便探测开关关闭也清理已过期历史数据）。
	s.linkMu.Lock()
	needMaint := s.linkLastMaintAt.IsZero() || now.Sub(s.linkLastMaintAt) >= time.Hour
	if needMaint {
		s.linkLastMaintAt = now
	}
	s.linkMu.Unlock()
	if needMaint {
		if err := s.RunLinkRetentionAndAggregation(ctx); err != nil && s.logger != nil {
			s.logger.Warn("link probe retention/aggregation failed", "error", err)
		}
	}

	// D12 / §3 #6：总开关关闭时零报文。
	if !linkCfg.Enabled {
		return 0
	}

	targets, err := s.ListLinkTargets(ctx)
	if err != nil {
		if s.logger != nil {
			s.logger.Warn("link scheduler list targets failed", "error", err)
		}
		return 0
	}

	var due []LinkTarget
	for _, t := range targets {
		if !t.Enabled {
			continue
		}
		if s.tryAcquireTargetRun(t.ID, t.IntervalSec, now, true) {
			due = append(due, t)
		}
	}
	if len(due) == 0 {
		return 0
	}

	executedIDs, _, probedPairs := s.executeTargetBatch(ctx, due, linkCfg.ProxyURL)
	if len(probedPairs) > 0 {
		s.evaluateAndNotifyAfterProbe(ctx, probedPairs)
	}
	return len(executedIDs)
}

// runLinkSchedulerLoop 使用基于最近到期目标的动态 time.Timer 替代 1s 固定空轮询，
// 在无启用目标或下次到期较远时最多休眠 60s，并通过 s.linkWake 即时响应目标增删改、配置变更与手动触发。
// 测试中若显式配置了 LinkSchedTick > 0，则沿用该自定义短周期以便确定性加速验证。
func (s *Service) runLinkSchedulerLoop(ctx context.Context) {
	for {
		wait := s.linkSchedTick
		if wait <= 0 {
			wait = s.nextLinkWakeDelay(ctx)
		}
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			return
		case <-s.linkWake:
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			s.RunLinkSchedulerTick(ctx)
		case <-timer.C:
			s.RunLinkSchedulerTick(ctx)
		}
	}
}

// nextLinkWakeDelay 计算下一次链路调度唤醒的等待时长：
// 取「每小时聚合维护截止时间」与「全部已启用目标中最早到期探测时间」的最小值，并钳位在 [minLinkWakeDelay, maxLinkIdleWake]。
func (s *Service) nextLinkWakeDelay(ctx context.Context) time.Duration {
	now := s.now().UTC()
	earliest := now.Add(maxLinkIdleWake)

	s.linkMu.Lock()
	if s.linkLastMaintAt.IsZero() {
		earliest = now
	} else if maintDue := s.linkLastMaintAt.Add(time.Hour); maintDue.Before(earliest) {
		earliest = maintDue
	}
	s.linkMu.Unlock()

	if earliest.After(now) {
		linkCfg := s.currentLinkSettings()
		if linkCfg.Enabled {
			targets, err := s.ListLinkTargets(ctx)
			if err != nil {
				return maxLinkIdleWake
			}
			s.linkMu.Lock()
			for _, t := range targets {
				if !t.Enabled || s.linkInflight[t.ID] {
					continue
				}
				lastAt := s.linkLastProbeAt[t.ID]
				nextAt := s.linkNextRunAt[t.ID]
				var dueAt time.Time
				switch {
				case lastAt.IsZero() && nextAt.IsZero():
					dueAt = now
				default:
					dueAt = nextAt
					if !lastAt.IsZero() {
						cooldownDue := lastAt.Add(LinkTargetMinCooldown)
						if dueAt.IsZero() || cooldownDue.After(dueAt) {
							dueAt = cooldownDue
						}
					}
				}
				if dueAt.Before(earliest) {
					earliest = dueAt
				}
			}
			s.linkMu.Unlock()
		}
	}

	delay := earliest.Sub(now)
	if delay < minLinkWakeDelay {
		return minLinkWakeDelay
	}
	if delay > maxLinkIdleWake {
		return maxLinkIdleWake
	}
	return delay
}

// tryAcquireTargetRun 检查目标冷却与下次调度时间，并在满足条件时占用执行槽位。
// 回查 SQLite 最近样本时间在 linkMu 之外执行，避免持锁进行同步磁盘 I/O。
func (s *Service) tryAcquireTargetRun(targetID string, intervalSec int, now time.Time, scheduled bool) bool {
	s.linkMu.Lock()
	if s.linkInflight[targetID] {
		s.linkMu.Unlock()
		return false
	}
	lastAt := s.linkLastProbeAt[targetID]
	needDBLookup := lastAt.IsZero()
	s.linkMu.Unlock()

	var dbLast time.Time
	if needDBLookup {
		// 重启后回查 DB 最近样本时间，确保跨重启同样遵守单目标 60 秒下限。
		dbLast = s.latestTargetProbeTimeFromDB(targetID)
	}

	s.linkMu.Lock()
	defer s.linkMu.Unlock()

	if s.linkInflight[targetID] {
		return false
	}

	lastAt = s.linkLastProbeAt[targetID]
	if lastAt.IsZero() && !dbLast.IsZero() {
		lastAt = dbLast
		s.linkLastProbeAt[targetID] = dbLast
	}
	if !lastAt.IsZero() && now.Sub(lastAt) < LinkTargetMinCooldown {
		return false
	}

	if scheduled {
		nextAt := s.linkNextRunAt[targetID]
		if !nextAt.IsZero() && now.Before(nextAt) {
			return false
		}
	}

	s.linkInflight[targetID] = true
	s.linkLastProbeAt[targetID] = now
	s.linkNextRunAt[targetID] = now.Add(s.nextTargetDelay(intervalSec))
	return true
}

func (s *Service) nextTargetDelay(intervalSec int) time.Duration {
	if intervalSec < linkprobe.MinIntervalSec {
		intervalSec = linkprobe.DefaultIntervalSec
	}
	base := time.Duration(intervalSec) * time.Second
	jitter := s.sampleJitterFactor() // [-1, 1]
	// ±10% 随机偏移（§3 #6），并钳位到不低于 60s 以严格满足 D3。
	delay := time.Duration(float64(base) * (1.0 + jitter*0.10))
	if delay < LinkTargetMinCooldown {
		delay = LinkTargetMinCooldown
	}
	return delay
}

func (s *Service) sampleJitterFactor() float64 {
	if s.linkJitterFn != nil {
		v := s.linkJitterFn()
		if v < -1 {
			return -1
		}
		if v > 1 {
			return 1
		}
		return v
	}
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return 0
	}
	u := binary.BigEndian.Uint64(b[:])
	// 映射到 [-1.0, 1.0]
	return (float64(u)/float64(^uint64(0)))*2.0 - 1.0
}

func (s *Service) executeTargetBatch(ctx context.Context, targets []LinkTarget, proxyURL string) ([]string, []linkprobe.ProbeResult, map[string]bool) {
	if len(targets) == 0 {
		return nil, nil, nil
	}
	proxyURL = strings.TrimSpace(proxyURL)

	var (
		mu          sync.Mutex
		wg          sync.WaitGroup
		executedIDs = make([]string, 0, len(targets))
		results     = make([]linkprobe.ProbeResult, 0, len(targets)*2)
		probedPairs = make(map[string]bool)
	)

	for _, target := range targets {
		t := target
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() {
				s.linkMu.Lock()
				delete(s.linkInflight, t.ID)
				s.linkMu.Unlock()
			}()

			// 受 MaxConcurrentLinkTargets (4) 并发信号量限制（D3）
			select {
			case s.linkSem <- struct{}{}:
				defer func() { <-s.linkSem }()
			case <-ctx.Done():
				return
			}

			var targetResults []linkprobe.ProbeResult
			var targetPairs []string
			for _, p := range t.Paths {
				if p == linkprobe.PathProxy && proxyURL == "" {
					// §2：proxy_url 为空时标记为未配置代理，不探测
					continue
				}
				if s.linkProber == nil {
					continue
				}
				pr := s.linkProber.Probe(ctx, linkprobe.ProbeRequest{
					Target:   t.TargetSpec,
					Path:     p,
					ProxyURL: proxyURL,
				})
				if pr.At.IsZero() {
					pr.At = s.now().UTC()
				}
				inserted, err := s.insertLinkSampleIfTargetExists(pr)
				if err != nil && s.logger != nil {
					s.logger.Warn("insert link probe sample failed", "target_id", t.ID, "path", p, "error", err)
				}
				if !inserted {
					// 目标在探测进行期间已被删除：跳过样本写入与后续去抖评估，不留孤儿数据。
					continue
				}
				targetResults = append(targetResults, pr)
				targetPairs = append(targetPairs, linkStateKey(t.ID, p))
			}

			mu.Lock()
			executedIDs = append(executedIDs, t.ID)
			results = append(results, targetResults...)
			for _, k := range targetPairs {
				probedPairs[k] = true
			}
			mu.Unlock()
		}()
	}

	wg.Wait()
	return executedIDs, results, probedPairs
}

func (s *Service) cachedLatestResults(t LinkTarget) []linkprobe.ProbeResult {
	var out []linkprobe.ProbeResult
	for _, p := range t.Paths {
		samples, err := s.recentPathSamples(t.ID, p, 1)
		if err != nil || len(samples) == 0 {
			continue
		}
		latest := samples[len(samples)-1]
		at, _ := time.Parse(time.RFC3339, latest.At)
		out = append(out, linkprobe.ProbeResult{
			TargetID:       t.ID,
			Path:           p,
			At:             at,
			OK:             latest.OK,
			ErrorCategory:  latest.ErrorCategory,
			DNSMs:          latest.DNSMs,
			ConnectMs:      latest.ConnectMs,
			TLSMs:          latest.TLSMs,
			TTFBMs:         latest.TTFBMs,
			TotalMs:        latest.TotalMs,
			HTTPStatus:     latest.HTTPStatus,
			RemoteIPFamily: latest.RemoteIPFamily,
		})
	}
	return out
}

func (s *Service) evaluateAndNotifyAfterProbe(ctx context.Context, probedPairs map[string]bool) {
	s.linkEvalMu.Lock()
	defer s.linkEvalMu.Unlock()

	linkCfg := s.currentLinkSettings()
	targets, err := s.ListLinkTargets(ctx)
	if err != nil {
		return
	}
	if hook := s.afterEvalListTargetsHook; hook != nil {
		hook()
	}
	frpServers := s.listFRPStatuses(ctx)
	frpByID := make(map[string]FrpServerStatus, len(frpServers))
	for _, fs := range frpServers {
		frpByID[fs.ID] = fs
	}

	now := s.now().UTC()
	proxyConfigured := strings.TrimSpace(linkCfg.ProxyURL) != ""

	s.linkMu.Lock()
	st := s.loadLinkPersistedStateLocked()
	s.linkMu.Unlock()

	var transitions []LinkPathTransition
	statuses := make([]LinkTargetStatus, 0, len(targets))

	for _, t := range targets {
		ts := LinkTargetStatus{Target: t}
		if t.FRPServer != "" {
			if fs, ok := frpByID[t.FRPServer]; ok {
				cp := fs
				ts.FRPStatus = &cp
			}
		}

		for _, p := range t.Paths {
			samples, _ := s.recentPathSamples(t.ID, p, linkCfg.WindowRounds)
			baseline, _ := s.baseline24hP50(t.ID, p, now)
			ps := EvaluateRawPathWindow(p, proxyConfigured, samples, baseline)
			key := linkStateKey(t.ID, p)

			if probedPairs[key] || (p == linkprobe.PathProxy && !proxyConfigured) {
				next, oldSt, newSt, notifyKind := AdvanceDebounceState(st.Paths[key], ps.RawState, now)
				st.Paths[key] = next
				ps.State = next.ConfirmedState
				ps.StateSince = next.ConfirmedSince
				if notifyKind != "" {
					transitions = append(transitions, LinkPathTransition{
						TargetID:   t.ID,
						TargetName: t.Name,
						Region:     t.Region,
						Path:       p,
						From:       oldSt,
						To:         newSt,
						NotifyKind: notifyKind,
					})
				}
			} else if existing, ok := st.Paths[key]; ok && existing.ConfirmedState != "" {
				ps.State = existing.ConfirmedState
				ps.StateSince = existing.ConfirmedSince
			} else if p == linkprobe.PathProxy && !proxyConfigured {
				ps.State = LinkPathStateUnconfigured
			} else {
				// S3：未经 AdvanceDebounceState 确认的路径统一显示为 unknown，绝不越过状态机直接使用 raw state。
				ps.State = LinkPathStateUnknown
			}

			cp := ps
			if p == linkprobe.PathDirect {
				ts.Direct = &cp
			} else if p == linkprobe.PathProxy {
				ts.Proxy = &cp
			}
		}
		statuses = append(statuses, ts)
	}

	diag := EvaluateDiagnosis(statuses)
	prevDiagCode := st.DiagnosisCode
	diagChanged := prevDiagCode != diag.Code
	if diagChanged {
		st.DiagnosisCode = diag.Code
		st.DiagnosisSince = now.Format(time.RFC3339)
	} else if st.DiagnosisSince == "" {
		st.DiagnosisSince = now.Format(time.RFC3339)
	}

	var events []notify.Event
	if linkCfg.Notify {
		// 1. 单目标路径迁移/恢复通知（受 A1 规则 ③ intl+direct 抑制与 D11 30 分钟去重保护）。
		for _, tr := range transitions {
			if diag.Code == DiagIntlDirectRestricted &&
				tr.Region == linkprobe.RegionIntl &&
				tr.Path == linkprobe.PathDirect {
				continue
			}
			dedupKey := fmt.Sprintf("target:%s:%s:%s", tr.TargetID, tr.Path, tr.NotifyKind)
			if !allowNotifyWithDedup(st.LastNotifyByKey, dedupKey, now) {
				continue
			}
			st.LastNotifyByKey[dedupKey] = now.Format(time.RFC3339)
			events = append(events, buildTargetNotifyEvent(tr, now))
		}

		// 2. 综合定位结论变化通知（D11：规则 ③ 不通知；首次 no_data/healthy 不通知）。
		if diagChanged && diag.Code != DiagNoData && diag.Code != DiagIntlDirectRestricted {
			shouldSendDiag := diag.Alert || (diag.Code == DiagHealthy && isAlertingDiagnosisCode(prevDiagCode))
			if shouldSendDiag {
				dedupKey := fmt.Sprintf("diagnosis:%s", diag.Code)
				if allowNotifyWithDedup(st.LastNotifyByKey, dedupKey, now) {
					st.LastNotifyByKey[dedupKey] = now.Format(time.RFC3339)
					events = append(events, buildDiagnosisNotifyEvent(prevDiagCode, diag, now))
				}
			}
		}
	}

	pruneOldNotifyDedup(st.LastNotifyByKey, now)

	s.linkMu.Lock()
	_ = s.saveLinkPersistedStateLocked(st)
	s.linkMu.Unlock()

	notifier := s.getNotifier()
	if notifier != nil {
		for _, ev := range events {
			if err := notifier.Notify(ctx, ev); err != nil && s.logger != nil {
				s.logger.Warn("link probe notification failed", "event", ev.Event, "error", err)
			}
		}
	}
}

func (s *Service) buildTargetStatus(
	t LinkTarget,
	windowRounds int,
	proxyConfigured bool,
	now time.Time,
	persisted LinkPersistedState,
	frpByID map[string]FrpServerStatus,
) LinkTargetStatus {
	ts := LinkTargetStatus{Target: t}
	if t.FRPServer != "" {
		if fs, ok := frpByID[t.FRPServer]; ok {
			cp := fs
			ts.FRPStatus = &cp
		}
	}
	for _, p := range t.Paths {
		samples, _ := s.recentPathSamples(t.ID, p, windowRounds)
		baseline, _ := s.baseline24hP50(t.ID, p, now)
		ps := EvaluateRawPathWindow(p, proxyConfigured, samples, baseline)
		key := linkStateKey(t.ID, p)
		if p == linkprobe.PathProxy && !proxyConfigured {
			ps.State = LinkPathStateUnconfigured
		} else if len(samples) == 0 {
			ps.State = LinkPathStateUnknown
		} else if existing, ok := persisted.Paths[key]; ok && existing.ConfirmedState != "" && existing.ConfirmedState != LinkPathStateUnconfigured {
			ps.State = existing.ConfirmedState
			ps.StateSince = existing.ConfirmedSince
		} else {
			// S3：尚无已持久化去抖状态时统一返回 unknown，避免绕过 AdvanceDebounceState 暴露未去抖 raw state。
			ps.State = LinkPathStateUnknown
		}
		cp := ps
		if p == linkprobe.PathDirect {
			ts.Direct = &cp
		} else if p == linkprobe.PathProxy {
			ts.Proxy = &cp
		}
	}
	return ts
}

func (s *Service) listFRPStatuses(ctx context.Context) []FrpServerStatus {
	reader := s.getFrpStatusReader()
	if reader == nil {
		return []FrpServerStatus{}
	}
	list, err := reader.ListServerStatuses(ctx)
	if err != nil {
		if s.logger != nil {
			s.logger.Warn("read frp server statuses failed", "error", err)
		}
		return []FrpServerStatus{}
	}
	if list == nil {
		return []FrpServerStatus{}
	}
	return list
}

func allowNotifyWithDedup(lastByKey map[string]string, key string, now time.Time) bool {
	raw, ok := lastByKey[key]
	if !ok || raw == "" {
		return true
	}
	prev, err := time.Parse(time.RFC3339, raw)
	if err != nil {
		return true
	}
	return now.Sub(prev) >= LinkNotifyDedupWindow
}

func pruneOldNotifyDedup(lastByKey map[string]string, now time.Time) {
	cutoff := now.Add(-24 * time.Hour)
	for k, raw := range lastByKey {
		ts, err := time.Parse(time.RFC3339, raw)
		if err != nil || ts.Before(cutoff) {
			delete(lastByKey, k)
		}
	}
}

func isAlertingDiagnosisCode(code string) bool {
	return slices.Contains([]string{
		DiagLocalEgressDown,
		DiagDNSFailure,
		DiagVPSFailure,
		DiagProxyError,
		DiagPartialFailure,
	}, code)
}

func buildTargetNotifyEvent(tr LinkPathTransition, now time.Time) notify.Event {
	sev := notify.SeverityWarn
	evName := "link_target_" + tr.NotifyKind
	title := fmt.Sprintf("Link target %s (%s) %s", tr.TargetName, tr.Path, tr.NotifyKind)
	msg := fmt.Sprintf("Link probe target %s on %s path transitioned from %s to %s", tr.TargetName, tr.Path, tr.From, tr.To)
	switch tr.NotifyKind {
	case "down":
		sev = notify.SeverityCritical
	case "degraded":
		sev = notify.SeverityWarn
	case "recovered":
		sev = notify.SeverityInfo
	}
	return notify.Event{
		Module:     "netdiag",
		Event:      evName,
		Severity:   sev,
		TargetID:   tr.TargetID,
		TargetName: tr.TargetName,
		Title:      title,
		Message:    msg,
		Detail: map[string]any{
			"path":   tr.Path,
			"region": tr.Region,
			"from":   tr.From,
			"to":     tr.To,
		},
		OccurredAt: now,
	}
}

func buildDiagnosisNotifyEvent(prevCode string, diag LinkDiagnosis, now time.Time) notify.Event {
	sev := notify.SeverityWarn
	evName := "link_diagnosis_changed"
	if diag.Code == DiagLocalEgressDown || diag.Code == DiagVPSFailure {
		sev = notify.SeverityCritical
	} else if diag.Code == DiagHealthy {
		sev = notify.SeverityInfo
		evName = "link_diagnosis_recovered"
	}
	return notify.Event{
		Module:     "netdiag",
		Event:      evName,
		Severity:   sev,
		TargetID:   "link_diagnosis",
		TargetName: "Link Diagnostics",
		Title:      fmt.Sprintf("Link diagnosis: %s", diag.Code),
		Message:    diag.Summary,
		Detail: map[string]any{
			"previous_code": prevCode,
			"code":          diag.Code,
			"rule":          diag.Rule,
			"evidence":      diag.Evidence,
		},
		OccurredAt: now,
	}
}
