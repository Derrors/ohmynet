package device

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/Derrors/ohmynet/internal/core/audit"
	"github.com/Derrors/ohmynet/internal/core/collections"
	"github.com/Derrors/ohmynet/internal/core/notify"
	"github.com/Derrors/ohmynet/internal/core/secret"
	"github.com/Derrors/ohmynet/internal/device/adapter"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

type ontRefreshPlan struct {
	deviceID   string
	deviceName string
	cfg        *storedAdapterConfig
	prevStatus *AdapterStatus
	startGen   uint64
	startFP    ontConfigFingerprint
	now        time.Time
}

type ontDetectedMeta struct {
	family    string
	loginPath string
}

type ontRefreshOutcome struct {
	nextStatus           AdapterStatus
	wasAlert             bool
	hasOpticalSignal     bool
	lowPower             bool
	ponDown              bool
	escalatedAuthPaused  bool
	threshold            float64
	persistFamily        string
	persistLoginPath     string
	persistEndpoints     map[string]string
	allowPersistDetected bool
}

// RefreshONTAdapter 执行单台光猫的只读轮询或手动刷新：
//   - 距上次探测不足 5 分钟时直接返回缓存状态（取持久化 LastReadAt 与进程内探测时间的较大者，落盘失败也不绕过限频）；
//   - 登录失败或固件不受支持立即置 auto_poll_paused=true；登录后会话被挤掉/过期（session_expired）不暂停自动轮询；
//   - 网络读前后校验配置代数与关键字段摘要，若中途已解绑或重配则丢弃过期结果，绝不复活已解绑状态或覆写解除后的暂停态；
//   - 成功时写入 adapter_status 并更新设备的 last_seen；光功率低于阈值或 PON 未注册时发一次告警通知，恢复后再发一次。
func (s *Service) RefreshONTAdapter(ctx context.Context, actor, ip, deviceID string, manual bool) (*AdapterStatus, bool, error) {
	deviceID = strings.TrimSpace(deviceID)
	if deviceID == "" {
		return nil, false, ErrNotFound
	}

	s.ontPollMu.Lock()
	defer s.ontPollMu.Unlock()

	plan, cachedStatus, skipped, err := s.prepareONTAdapterRefresh(deviceID, manual)
	if err != nil || skipped {
		return cachedStatus, skipped, err
	}

	adp, detected, err := s.buildONTAdapterForRefresh(ctx, plan)
	if err != nil {
		return nil, false, err
	}

	if curSt, aborted := s.claimONTProbeAttempt(plan); aborted {
		return curSt, false, nil
	}

	snap, readErr := adp.ReadSnapshot(ctx)
	outcome := classifyONTRefreshOutcome(plan, snap, readErr, detected)

	if curSt, committed := s.commitONTRefreshResult(plan, outcome, readErr); !committed {
		return curSt, false, nil
	}

	s.dispatchONTRefreshSideEffects(ctx, actor, ip, manual, plan, outcome, readErr)
	return &outcome.nextStatus, false, nil
}

func (s *Service) prepareONTAdapterRefresh(deviceID string, manual bool) (*ontRefreshPlan, *AdapterStatus, bool, error) {
	s.writeMu.Lock()
	if !manual && s.ontConfiguring[deviceID] > 0 {
		var curSt *AdapterStatus
		if curRec, cErr := s.app.FindRecordById(collections.CollectionDevices, deviceID); cErr == nil {
			curSt = decodeAdapterStatus(curRec)
		}
		s.writeMu.Unlock()
		return nil, curSt, true, nil
	}
	rec, err := s.app.FindRecordById(collections.CollectionDevices, deviceID)
	if err != nil {
		s.writeMu.Unlock()
		return nil, nil, false, ErrNotFound
	}
	cfg := decodeStoredAdapterConfig(rec)
	if cfg == nil || cfg.Adapter == "" || cfg.Address == "" || cfg.PasswordSecretID == "" {
		s.writeMu.Unlock()
		return nil, nil, false, fmt.Errorf("%w: device has no configured ONT adapter", ErrConflict)
	}
	deviceName := rec.GetString("name")
	prevStatus := decodeAdapterStatus(rec)
	startGen := s.ontConfigGen[deviceID]
	startFP := ontConfigFingerprintOf(cfg)
	memLastAttempt := s.ontLastAttempt[deviceID]
	s.writeMu.Unlock()

	now := s.now().UTC()

	// 自动轮询：若处于禁用或已暂停状态，直接跳过。
	if !manual {
		if !cfg.Enabled || (prevStatus != nil && prevStatus.AutoPollPaused) {
			return nil, prevStatus, true, nil
		}
	}

	// 硬最小间隔 5 分钟（手动刷新与重试同样受约束），取持久化 LastReadAt 与进程内 lastAttempt 的较大者。
	minGap := time.Duration(MinONTPollIntervalSec) * time.Second
	if !manual && cfg.PollIntervalSec > MinONTPollIntervalSec {
		minGap = time.Duration(cfg.PollIntervalSec) * time.Second
	}
	latestAttempt := memLastAttempt
	if prevStatus != nil && prevStatus.LastReadAt != "" {
		if lastRead, pErr := time.Parse(time.RFC3339, prevStatus.LastReadAt); pErr == nil && lastRead.After(latestAttempt) {
			latestAttempt = lastRead
		}
	}
	if !latestAttempt.IsZero() && now.Sub(latestAttempt) < minGap {
		if prevStatus != nil {
			return nil, prevStatus, true, nil
		}
		return nil, &AdapterStatus{
			State:      ontAdapterStateIdle,
			LastReadAt: latestAttempt.Format(time.RFC3339),
		}, true, nil
	}

	return &ontRefreshPlan{
		deviceID:   deviceID,
		deviceName: deviceName,
		cfg:        cfg,
		prevStatus: prevStatus,
		startGen:   startGen,
		startFP:    startFP,
		now:        now,
	}, nil, false, nil
}

func (s *Service) buildONTAdapterForRefresh(ctx context.Context, plan *ontRefreshPlan) (adapter.ONTSnapshotReader, *ontDetectedMeta, error) {
	if s.secrets == nil {
		return nil, nil, fmt.Errorf("%w: secret service unavailable", ErrConflict)
	}
	password, err := s.secrets.Resolve(secret.WithCaller(ctx, ModuleName), plan.cfg.PasswordSecretID)
	if err != nil {
		return nil, nil, fmt.Errorf("resolve device secret: %w", err)
	}

	discSettings := s.GetDiscoverySettings()
	detected := &ontDetectedMeta{}
	onDetected := func(fam, lp string) {
		detected.family = fam
		detected.loginPath = lp
	}

	var adp adapter.ONTSnapshotReader
	if s.ontFactory != nil {
		adp, err = s.ontFactory(plan.cfg.Adapter, plan.cfg.Address, plan.cfg.Username, password, discSettings.Interface)
	} else {
		prevState := ""
		if plan.prevStatus != nil {
			prevState = plan.prevStatus.State
		}
		adp, err = s.buildDefaultONTAdapter(plan.cfg, password, discSettings.Interface, prevState, onDetected)
	}
	if err != nil {
		return nil, nil, err
	}
	return adp, detected, nil
}

// claimONTProbeAttempt 在发出实际网络探测前登记进程内探测时间，并二次确认配置尚未在解绑/重配中变更。
func (s *Service) claimONTProbeAttempt(plan *ontRefreshPlan) (*AdapterStatus, bool) {
	s.writeMu.Lock()
	if s.ontConfigGen[plan.deviceID] != plan.startGen {
		var curSt *AdapterStatus
		if curRec, cErr := s.app.FindRecordById(collections.CollectionDevices, plan.deviceID); cErr == nil {
			curSt = decodeAdapterStatus(curRec)
		}
		s.writeMu.Unlock()
		s.logger.Debug("aborting ONT adapter refresh before network probe because configuration changed",
			"device_id", plan.deviceID, "start_gen", plan.startGen)
		return curSt, true
	}
	s.ontLastAttempt[plan.deviceID] = plan.now
	s.writeMu.Unlock()
	return nil, false
}

func classifyONTRefreshOutcome(plan *ontRefreshPlan, snap *adapter.ONTSnapshot, readErr error, detected *ontDetectedMeta) ontRefreshOutcome {
	threshold := plan.cfg.LowRxPowerThresholdDBm
	if threshold == 0 {
		threshold = defaultLowRxPowerThreshold
	}
	out := ontRefreshOutcome{
		wasAlert:             plan.prevStatus != nil && plan.prevStatus.AlertActive,
		threshold:            threshold,
		allowPersistDetected: readErr == nil || adapter.ErrorCategory(readErr) != adapter.ErrCategoryUnsupportedFirmware,
	}
	if detected != nil {
		out.persistFamily = detected.family
		out.persistLoginPath = detected.loginPath
	}
	if snap != nil {
		if snap.FirmwareFamily != "" {
			out.persistFamily = snap.FirmwareFamily
		}
		if snap.LoginPath != "" {
			out.persistLoginPath = snap.LoginPath
		}
		out.persistEndpoints = snap.ResolvedEndpoints
	}

	if readErr != nil {
		populateONTRefreshErrorStatus(&out, plan.prevStatus, plan.now, readErr)
		return out
	}
	populateONTRefreshSuccessStatus(&out, plan.prevStatus, snap, plan.now, threshold)
	return out
}

func populateONTRefreshErrorStatus(out *ontRefreshOutcome, prevStatus *AdapterStatus, now time.Time, readErr error) {
	// 读取失败时保留上次元数据（如 LastSuccessAt、AlertActive/AlertReason），不误改告警状态。
	prevExpiredStreak := 0
	if prevStatus != nil {
		out.nextStatus = *prevStatus
		prevExpiredStreak = prevStatus.ConsecutiveSessionExpired
	}
	cat := adapter.ErrorCategory(readErr)
	out.nextStatus.LastReadAt = now.Format(time.RFC3339)
	out.nextStatus.State = cat
	out.nextStatus.ErrorCategory = cat
	out.nextStatus.ErrorMessage = sanitizeONTErrorMessage(cat, readErr)
	if cat == adapter.ErrCategoryAuthFailed || cat == adapter.ErrCategoryUnsupportedFirmware || cat == adapter.ErrCategoryRateLimited {
		// 登录失败、固件端点不受支持或光猫触发锁定/限流时立即暂停自动轮询，防止反复登录加剧锁定；
		// 连续会话失效计数不在此处清零（仅在读取成功、重配、解绑或密钥更新时清零）。
		out.nextStatus.AutoPollPaused = true
	} else if cat == adapter.ErrCategorySessionExpired {
		// 本次会话已解析过状态页后被挤掉/过期：累计连续次数；达到阈值后升级为 auth_failed 并暂停自动轮询与告警。
		out.nextStatus.ConsecutiveSessionExpired = prevExpiredStreak + 1
		if out.nextStatus.ConsecutiveSessionExpired >= MaxConsecutiveSessionExpired {
			out.nextStatus.State = adapter.ErrCategoryAuthFailed
			out.nextStatus.ErrorCategory = adapter.ErrCategoryAuthFailed
			out.nextStatus.AutoPollPaused = true
			out.nextStatus.ErrorMessage = fmt.Sprintf(
				"ONT session expired %d consecutive times; escalated to auth_failed and paused automatic polling until credentials are re-saved",
				out.nextStatus.ConsecutiveSessionExpired,
			)
			out.escalatedAuthPaused = true
		} else {
			out.nextStatus.AutoPollPaused = false
		}
	}
	// 其他错误（如 unreachable、parse_failed）保持 ConsecutiveSessionExpired 不变，避免穿插错误打断升级保护。
}

func populateONTRefreshSuccessStatus(out *ontRefreshOutcome, prevStatus *AdapterStatus, snap *adapter.ONTSnapshot, now time.Time, threshold float64) {
	// 读取成功时从空读数结构开始填，绝不把上一次的光功率/PON/WAN/uptime/型号带入本次成功结果。
	nextStatus := AdapterStatus{
		State:          ontAdapterStateOK,
		LastReadAt:     now.Format(time.RFC3339),
		LastSuccessAt:  now.Format(time.RFC3339),
		AutoPollPaused: false,
		Warnings:       append([]string(nil), snap.Warnings...),
	}
	if snap.Optical != nil {
		nextStatus.PONStatus = snap.Optical.PONStatus
		nextStatus.PONRegistered = snap.Optical.PONRegistered
		nextStatus.RxPowerDBm = snap.Optical.RxPowerDBm
		nextStatus.TxPowerDBm = snap.Optical.TxPowerDBm
		nextStatus.TemperatureC = snap.Optical.TemperatureC
		nextStatus.VoltageV = snap.Optical.VoltageV
		nextStatus.BiasCurrentMA = snap.Optical.BiasCurrentMA
	}
	if snap.WAN != nil {
		nextStatus.WANIPv4 = snap.WAN.IPv4
		nextStatus.WANIPv6 = snap.WAN.IPv6
		nextStatus.WANIPv6Prefix = snap.WAN.IPv6Prefix
		nextStatus.WANGateway = snap.WAN.Gateway
		nextStatus.WANIPv6Gateway = snap.WAN.IPv6Gateway
		nextStatus.WANConnectionState = snap.WAN.ConnectionState
		nextStatus.WANConnectionType = snap.WAN.ConnectionType
	}
	if snap.Uptime != nil {
		nextStatus.UptimeSeconds = snap.Uptime.UptimeSeconds
	}
	if snap.Device != nil {
		nextStatus.Model = snap.Device.Model
		nextStatus.FirmwareVersion = snap.Device.FirmwareVersion
		nextStatus.HardwareVersion = snap.Device.HardwareVersion
		nextStatus.PONMode = snap.Device.PONMode
	}

	// 在落盘前依据本次读数计算并持久化 alert_active 与 alert_reason，重启后仍严格保持一致。
	out.hasOpticalSignal = nextStatus.RxPowerDBm != nil || nextStatus.PONRegistered != nil
	if out.hasOpticalSignal {
		out.lowPower = nextStatus.RxPowerDBm != nil && *nextStatus.RxPowerDBm < threshold
		out.ponDown = nextStatus.PONRegistered != nil && !*nextStatus.PONRegistered
		if out.lowPower || out.ponDown {
			reasons := make([]string, 0, 2)
			if out.lowPower {
				reasons = append(reasons, fmt.Sprintf("rx power %.2f dBm below %.2f dBm", *nextStatus.RxPowerDBm, threshold))
			}
			if out.ponDown {
				reasons = append(reasons, fmt.Sprintf("PON unregistered (%s)", nextStatus.PONStatus))
			}
			nextStatus.AlertActive = true
			nextStatus.AlertReason = strings.Join(reasons, "; ")
		} else {
			nextStatus.AlertActive = false
			nextStatus.AlertReason = ""
		}
	} else if prevStatus != nil {
		// 本次成功读数未包含光模块数据时，保持先前的持久化告警状态，避免误发恢复或重复告警。
		nextStatus.AlertActive = prevStatus.AlertActive
		nextStatus.AlertReason = prevStatus.AlertReason
	}
	out.nextStatus = nextStatus
}

// commitONTRefreshResult 校验配置代数与摘要后持久化 adapter_status 及已识别的固件端点（unsupported_firmware 时不固化错误路径）。
func (s *Service) commitONTRefreshResult(plan *ontRefreshPlan, out ontRefreshOutcome, readErr error) (*AdapterStatus, bool) {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	freshRec, fErr := s.app.FindRecordById(collections.CollectionDevices, plan.deviceID)
	freshCfg := (*storedAdapterConfig)(nil)
	if fErr == nil {
		freshCfg = decodeStoredAdapterConfig(freshRec)
	}
	stale := fErr != nil ||
		freshRec.GetString("kind") != KindONT ||
		freshCfg == nil || freshCfg.Adapter == "" || freshCfg.Address == "" || freshCfg.PasswordSecretID == "" ||
		s.ontConfigGen[plan.deviceID] != plan.startGen ||
		ontConfigFingerprintOf(freshCfg) != plan.startFP
	if stale {
		var curStatus *AdapterStatus
		if fErr == nil {
			curStatus = decodeAdapterStatus(freshRec)
		}
		s.logger.Debug("discarding stale ONT adapter refresh result because adapter was detached or reconfigured",
			"device_id", plan.deviceID, "start_gen", plan.startGen)
		return curStatus, false
	}

	freshRec.Set("adapter_status", out.nextStatus)
	if readErr == nil {
		advanceLastSeen(freshRec, plan.now)
	}
	if out.allowPersistDetected && (out.persistFamily != "" || out.persistLoginPath != "" || len(out.persistEndpoints) > 0) {
		cfgChanged := false
		if out.persistFamily != "" && freshCfg.FirmwareFamily != out.persistFamily {
			freshCfg.FirmwareFamily = out.persistFamily
			cfgChanged = true
		}
		if out.persistLoginPath != "" && freshCfg.LoginPath != out.persistLoginPath {
			freshCfg.LoginPath = out.persistLoginPath
			cfgChanged = true
		}
		if len(out.persistEndpoints) > 0 {
			if freshCfg.ResolvedEndpoints == nil {
				freshCfg.ResolvedEndpoints = make(map[string]string, len(out.persistEndpoints))
			}
			for k, v := range out.persistEndpoints {
				if v != "" && freshCfg.ResolvedEndpoints[k] != v {
					freshCfg.ResolvedEndpoints[k] = v
					cfgChanged = true
				}
			}
		}
		if cfgChanged {
			freshRec.Set("adapter_config", freshCfg)
		}
	}
	if saveErr := s.app.Save(freshRec); saveErr != nil {
		s.logger.Warn("failed to persist ONT adapter status", "device_id", plan.deviceID, "error", saveErr)
	}
	return nil, true
}

func (s *Service) dispatchONTRefreshSideEffects(
	ctx context.Context,
	actor, ip string,
	manual bool,
	plan *ontRefreshPlan,
	out ontRefreshOutcome,
	readErr error,
) {
	if readErr == nil && out.hasOpticalSignal {
		s.emitONTNotification(ctx, plan.deviceID, plan.deviceName, out.threshold, out.wasAlert, out.lowPower, out.ponDown, &out.nextStatus, plan.now)
	}
	if out.escalatedAuthPaused && s.notifier != nil {
		_ = s.notifier.Notify(ctx, notify.Event{
			Module:     ModuleName,
			Event:      ontNotificationEventAuthPaused,
			Severity:   notify.SeverityWarn,
			TargetID:   plan.deviceID,
			TargetName: plan.deviceName,
			Title:      "ONT automatic polling paused after consecutive session expirations",
			Message:    out.nextStatus.ErrorMessage,
			Detail: map[string]any{
				"consecutive_session_expired": out.nextStatus.ConsecutiveSessionExpired,
				"threshold":                   MaxConsecutiveSessionExpired,
			},
			OccurredAt: plan.now,
		})
	}
	if manual {
		resTag := audit.ResultOK
		if readErr != nil {
			resTag = audit.ResultError
		}
		audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
			Actor:  actor,
			Action: ActionAdapterRefresh,
			Target: plan.deviceID,
			Result: resTag,
			IP:     ip,
			Detail: map[string]any{
				"state":            out.nextStatus.State,
				"error_category":   out.nextStatus.ErrorCategory,
				"auto_poll_paused": out.nextStatus.AutoPollPaused,
			},
		})
	}
}

// PollONTAdaptersOnce 遍历所有启用了光猫适配器的设备，按最小间隔与暂停状态执行一次只读轮询。
func (s *Service) PollONTAdaptersOnce(ctx context.Context) {
	col, err := s.app.FindCollectionByNameOrId(collections.CollectionDevices)
	if err != nil {
		return
	}
	var recs []*core.Record
	if err := s.app.RecordQuery(col).All(&recs); err != nil {
		return
	}
	for _, r := range recs {
		if ctx.Err() != nil {
			return
		}
		if r.GetString("kind") != KindONT {
			continue
		}
		s.writeMu.Lock()
		configuring := s.ontConfiguring[r.Id] > 0
		s.writeMu.Unlock()
		if configuring {
			continue
		}
		cfg := decodeStoredAdapterConfig(r)
		if cfg == nil || !cfg.Enabled {
			continue
		}
		if st := decodeAdapterStatus(r); st != nil && st.AutoPollPaused {
			continue
		}
		_, _, _ = s.RefreshONTAdapter(ctx, audit.SystemActor(ModuleName), "127.0.0.1", r.Id, false)
	}
}

func (s *Service) emitONTNotification(
	ctx context.Context,
	deviceID, deviceName string,
	thresholdDBm float64,
	wasAlert, lowPower, ponDown bool,
	nextStatus *AdapterStatus,
	now time.Time,
) {
	if s.notifier == nil || nextStatus == nil {
		return
	}
	alertNow := nextStatus.AlertActive
	if !wasAlert && alertNow {
		detail := map[string]any{"threshold_dbm": thresholdDBm}
		if lowPower && nextStatus.RxPowerDBm != nil {
			detail["rx_power_dbm"] = *nextStatus.RxPowerDBm
		}
		if ponDown {
			detail["pon_status"] = nextStatus.PONStatus
		}
		_ = s.notifier.Notify(ctx, notify.Event{
			Module:     ModuleName,
			Event:      ontNotificationEventAlert,
			Severity:   notify.SeverityWarn,
			TargetID:   deviceID,
			TargetName: deviceName,
			Title:      "ONT optical / PON alert",
			Message:    nextStatus.AlertReason,
			Detail:     detail,
			OccurredAt: now,
		})
	} else if wasAlert && !alertNow {
		detail := map[string]any{"threshold_dbm": thresholdDBm}
		if nextStatus.RxPowerDBm != nil {
			detail["rx_power_dbm"] = *nextStatus.RxPowerDBm
		}
		if nextStatus.PONStatus != "" {
			detail["pon_status"] = nextStatus.PONStatus
		}
		_ = s.notifier.Notify(ctx, notify.Event{
			Module:     ModuleName,
			Event:      ontNotificationEventRecovery,
			Severity:   notify.SeverityInfo,
			TargetID:   deviceID,
			TargetName: deviceName,
			Title:      "ONT optical / PON recovered",
			Message:    "ONT optical power and PON registration returned to normal",
			Detail:     detail,
			OccurredAt: now,
		})
	}
}

func sanitizeONTErrorMessage(category string, err error) string {
	var ae *adapter.AdapterError
	if errors.As(err, &ae) && ae.Message != "" {
		return ae.Message
	}
	switch category {
	case adapter.ErrCategoryAuthFailed:
		return "ONT authentication failed; automatic polling paused until credentials are re-saved"
	case adapter.ErrCategorySessionExpired:
		return "ONT session expired or was displaced after login; automatic polling will retry after the minimum interval"
	case adapter.ErrCategoryRateLimited:
		return "ONT web login is temporarily locked or rate limited; automatic polling paused until configuration is re-saved"
	case adapter.ErrCategoryParseFailed:
		return "ONT status page could not be parsed"
	case adapter.ErrCategoryUnsupportedFirmware:
		return "ONT firmware web interface is not supported"
	default:
		return "ONT management interface is unreachable"
	}
}
