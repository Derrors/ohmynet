package traffic

import (
	"context"
	"fmt"
	"strings"

	"github.com/Derrors/ohmynet/internal/core/audit"
	"github.com/Derrors/ohmynet/internal/core/secret"
	"github.com/Derrors/ohmynet/internal/core/settings"
	"github.com/Derrors/ohmynet/internal/geoip"
	"github.com/Derrors/ohmynet/internal/mihomo"
	"github.com/Derrors/ohmynet/internal/traffic/collector"
)

// -----------------------------------------------------------------------------
// Settings & Status
// -----------------------------------------------------------------------------

// faviconClearPendingLocked 报告对外可见的待清理/待核验/待持久确认或启动暂挂恢复状态（调用方须持有 s.settingsMu 读锁或写锁）。
// 只要启动暂挂目标尚未与有效 provider 原子同步恢复，对外始终保持 pending=true，消除「提前退警为已关闭且清空」的观察窗口。
func (s *Service) faviconClearPendingLocked() bool {
	if s.favicon != nil && s.favicon.ClearPending() {
		return true
	}
	return s.startupPendingProvider != ""
}

// GetFaviconConfig 返回只读网站图标开关视图（供已登录用户包括 viewer 查询，零出网请求）。
// 反映代理当前实际生效状态（含启动临时挂起与待清理/待核验/待持久确认状态）。
func (s *Service) GetFaviconConfig() FaviconConfigView {
	s.settingsMu.RLock()
	prov := s.settings.FaviconProvider
	if s.favicon != nil {
		prov = s.favicon.EffectiveProvider()
	}
	clearPending := s.faviconClearPendingLocked()
	s.settingsMu.RUnlock()
	if prov == "" {
		prov = FaviconProviderOff
	}
	return FaviconConfigView{
		Enabled:           prov != FaviconProviderOff,
		Provider:          prov,
		CacheClearPending: clearPending,
	}
}

// FetchFavicon 按当前配置代理拉取指定域名的网站图标；关闭时直接返回 ErrFaviconDisabled。
// 通过空 provider 交由 faviconProxy 在单锁内原子绑定当前生效配置与 clearGen，避免关闭竞态回写旧文件。
func (s *Service) FetchFavicon(ctx context.Context, domain string) (*FaviconResult, error) {
	return s.fetchFavicon(ctx, domain, "")
}

func (s *Service) fetchFavicon(ctx context.Context, domain, expectedProvider string) (*FaviconResult, error) {
	if s.favicon == nil {
		return nil, ErrFaviconDisabled
	}
	return s.favicon.FetchMatching(ctx, expectedProvider, domain)
}

// GetSettings 返回当前生效的流量与 GeoIP 配置及状态（若存在历史不安全 URL 则自动打码）。
func (s *Service) GetSettings() SettingsResponse {
	s.settingsMu.RLock()
	cfg := s.settings
	clearPending := s.faviconClearPendingLocked()
	s.settingsMu.RUnlock()
	return SettingsResponse{
		Settings:                 cfg.maskedForResponse(),
		GeoIPStatus:              s.geo.Status(),
		FaviconCacheClearPending: clearPending,
	}
}

// FindSecretReferences 返回引用指定 secretID 的流量/GeoIP 设置项（匹配 secret.RefChecker），
// 防止正在使用的 MaxMind License Key 在密钥库中被误删。
func (s *Service) FindSecretReferences(_ context.Context, secretID string) ([]string, error) {
	sid := strings.TrimSpace(secretID)
	if sid == "" {
		return nil, nil
	}
	s.settingsMu.RLock()
	currentRef := strings.TrimSpace(s.settings.GeoIPMaxMindLicenseSecret)
	s.settingsMu.RUnlock()
	if currentRef == sid {
		return []string{"traffic_settings:geoip_maxmind_license_secret"}, nil
	}
	if s.app != nil {
		stored, found, err := settings.Get[Settings](s.app, SettingsKey)
		if err != nil {
			return nil, err
		}
		if found && strings.TrimSpace(stored.GeoIPMaxMindLicenseSecret) == sid {
			return []string{"traffic_settings:geoip_maxmind_license_secret"}, nil
		}
	}
	return nil, nil
}

// persistFaviconClearIntent 在 clearMetaMu 串行保护下将已提交的待清理意图写入 traffic_meta。
func (s *Service) persistFaviconClearIntent(ctx context.Context) {
	if s.db == nil || s.favicon == nil {
		return
	}
	s.clearMetaMu.Lock()
	defer s.clearMetaMu.Unlock()
	if !s.favicon.ClearIntentPending() {
		return
	}
	if err := s.db.SetFaviconClearPending(ctx, true); err != nil {
		s.logger.Warn("failed to persist favicon clear pending intent", "error", err)
	}
}

// clearFaviconMetaIfDone 在 clearMetaMu 串行保护下按逻辑清理代次确认清除 traffic_meta 中的旧待清理标记：
//   - 若期间已提交新的关闭清理意图或清理代次已推进，则跳过删除并显式返回 clearConfirmSuperseded（绝不返回成功覆写新代状态）；
//   - 若底层写失败，返回 clearConfirmFailed 与错误，供 faviconProxy 保持 clearConfirmPending 按退避仅重试确认写；
//   - 仅当同代持久标记成功清除时返回 clearConfirmDone。
func (s *Service) clearFaviconMetaIfDone(ctx context.Context, expectedEpoch uint64) (clearConfirmOutcome, error) {
	if s.db == nil || s.favicon == nil {
		return clearConfirmDone, nil
	}
	s.clearMetaMu.Lock()
	defer s.clearMetaMu.Unlock()
	if s.favicon.ClearIntentPending() || s.favicon.ClearIntentEpoch() != expectedEpoch {
		// 期间已提交新的关闭清理意图或代次已推进：保留 traffic_meta='1' 并显式回报已被新代取代。
		return clearConfirmSuperseded, nil
	}
	if err := s.db.SetFaviconClearPending(ctx, false); err != nil {
		return clearConfirmFailed, err
	}
	return clearConfirmDone, nil
}

// resumeStartupFaviconIfUnchanged 在后台目录核验、旧清理或持久确认全部收敛后，
// 仅当启动阶段暂挂的已授权配置代次未被后续设置更新取代时，原子恢复原已授权的 favicon 服务商。
func (s *Service) resumeStartupFaviconIfUnchanged() {
	s.settingsWriteMu.Lock()
	defer s.settingsWriteMu.Unlock()
	s.resumeStartupFaviconLocked()
}

// resumeStartupFaviconLocked 是后台回调与同步更新失败路径共享的启动暂挂收敛状态机（调用方须已持有 s.settingsWriteMu）。
func (s *Service) resumeStartupFaviconLocked() {
	s.colMu.Lock()
	stopped := s.stopped
	s.colMu.Unlock()
	if stopped || s.favicon == nil {
		return
	}

	s.settingsMu.RLock()
	targetProv := s.startupPendingProvider
	targetGen := s.startupPendingGen
	curGen := s.settingsGen
	curProv := s.settings.FaviconProvider
	s.settingsMu.RUnlock()

	if targetProv == "" || targetProv == FaviconProviderOff || targetGen != curGen || curProv != targetProv {
		return
	}
	if err := s.favicon.EnsureClearCompleted(); err != nil {
		return
	}

	s.settingsMu.Lock()
	if s.startupPendingProvider == targetProv && s.startupPendingGen == s.settingsGen && s.settings.FaviconProvider == targetProv && !s.favicon.ClearPending() {
		s.favicon.setEnabledProviderSync(targetProv)
		s.startupPendingProvider = ""
		s.startupPendingGen = 0
	}
	s.settingsMu.Unlock()
}

// UpdateSettings 校验、持久化并热应用流量与 GeoIP 设置，同时写入审计日志。
func (s *Service) UpdateSettings(ctx context.Context, actor, sourceIP string, in Settings) (SettingsResponse, error) {
	return s.updateSettings(ctx, actor, sourceIP, in, true)
}

func (s *Service) updateSettings(ctx context.Context, actor, sourceIP string, in Settings, cumulativeProvided bool) (SettingsResponse, error) {
	s.settingsWriteMu.Lock()
	defer s.settingsWriteMu.Unlock()

	if !cumulativeProvided {
		s.settingsMu.RLock()
		in.RetentionCumulativeDays = s.settings.RetentionCumulativeDays
		s.settingsMu.RUnlock()
	}

	norm, err := normalizeAndValidateSettings(in, s.defaultMMDBDir)
	if err != nil {
		return SettingsResponse{}, err
	}
	if norm.GeoIPMaxMindLicenseSecret != "" && s.secrets != nil {
		if getter, ok := s.secrets.(interface {
			Get(ctx context.Context, id string) (*secret.Metadata, error)
		}); ok {
			meta, err := getter.Get(ctx, norm.GeoIPMaxMindLicenseSecret)
			if err != nil || meta == nil {
				return SettingsResponse{}, fmt.Errorf("%w: referenced geoip_maxmind_license_secret %q not found", ErrInvalidSettings, norm.GeoIPMaxMindLicenseSecret)
			}
			if !secret.IsKindAllowedForModule(geoip.ModuleName, meta.Kind) {
				return SettingsResponse{}, fmt.Errorf("%w: %w", ErrInvalidSettings, secret.ScopeMismatchError(geoip.ModuleName, norm.GeoIPMaxMindLicenseSecret, meta.Kind))
			}
		}
	}

	// 重新启用网站图标代理前必须先完成任何尚未结束的旧缓存清理，避免越过失败清理重建或复用旧缓存。
	ensuredClear := false
	if s.favicon != nil && norm.FaviconProvider != FaviconProviderOff {
		if err := s.favicon.EnsureClearCompleted(); err != nil {
			return SettingsResponse{}, fmt.Errorf("%w: %w", ErrFaviconClearPending, err)
		}
		ensuredClear = true
	}

	// 先持久化正式设置（唯一事实源）：保存失败时直接返回错误，不写 traffic_meta、不修改内存配置与代理状态，
	// 防止一次返回 500 的失败关闭请求在重启后留下未提交清理意图并误清有效缓存。
	// 若上述同步 EnsureClearCompleted 刚刚消耗了启动暂挂的最后一个 pending，则在此复用同一把 settingsWriteMu
	// 立即补做启动暂挂恢复，避免旧已授权 provider 停留在 off 且后台协程因无 pending 退出。
	if s.saveSettingsFn != nil {
		if err := s.saveSettingsFn(norm); err != nil {
			if ensuredClear {
				s.resumeStartupFaviconLocked()
			}
			return SettingsResponse{}, fmt.Errorf("save traffic settings: %w", err)
		}
	} else if s.app != nil {
		if err := settings.Set(s.app, SettingsKey, norm); err != nil {
			if ensuredClear {
				s.resumeStartupFaviconLocked()
			}
			return SettingsResponse{}, fmt.Errorf("save traffic settings: %w", err)
		}
	}

	// 在同一把 settingsMu 写锁内同步推进设置代次、清除启动暂挂状态并切换内存配置与代理生效 provider/代次（零磁盘 I/O），
	// 彻底闭合「配置已为 off 但代理仍按旧 provider 接收请求」的可见性窗口，并确保并发关闭决策绝不被启动恢复覆写。
	s.settingsMu.Lock()
	s.settingsGen++
	s.startupPendingProvider = ""
	s.startupPendingGen = 0
	if s.favicon != nil {
		if norm.FaviconProvider == FaviconProviderOff {
			s.favicon.disableSyncLocked()
		} else {
			s.favicon.setEnabledProviderSync(norm.FaviconProvider)
		}
	}
	s.settings = norm
	if hook := s.beforeSettingsUnlockHook; hook != nil {
		hook()
	}
	s.settingsMu.Unlock()

	// 仅在关闭设置已成功提交后才在独立于 favicons/ 目录的 traffic.db 中记录待清理意图并执行物理清理与持久确认；
	// 若目录只读、I/O 异常或持久确认写失败，则保留待完成屏障并由后台退避协程自动重试收敛。
	if s.favicon != nil && norm.FaviconProvider == FaviconProviderOff {
		s.persistFaviconClearIntent(ctx)
		if clearErr := s.favicon.ClearCache(); clearErr != nil {
			s.logger.Warn("favicon cache clear or confirmation incomplete; proxy disabled and clear remains pending until recovery",
				"error", clearErr)
		}
	}

	s.geo.UpdateConfig(norm.toGeoIPConfig(s.defaultMMDBDir))
	s.retention.UpdateConfig(norm.toRetentionConfig())
	s.repo.Router().SetMinuteRetentionDays(norm.RetentionMinuteDays)
	s.repo.Router().SetHourlyRetentionDays(norm.RetentionHourlyDays)

	if s.audit != nil {
		s.settingsMu.RLock()
		auditClearPending := s.faviconClearPendingLocked()
		s.settingsMu.RUnlock()
		audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
			Actor:  actor,
			Action: "traffic.settings.update",
			Target: SettingsKey,
			Result: audit.ResultOK,
			IP:     sourceIP,
			Detail: map[string]any{
				"retention_minute_days":       norm.RetentionMinuteDays,
				"retention_hourly_days":       norm.RetentionHourlyDays,
				"retention_cumulative_days":   norm.RetentionCumulativeDays,
				"auto_cleanup":                norm.AutoCleanup,
				"geoip_mode":                  norm.GeoIPMode,
				"geoip_auto_download":         norm.GeoIPAutoDownload,
				"favicon_provider":            norm.FaviconProvider,
				"favicon_cache_clear_pending": auditClearPending,
			},
		})
	}

	return s.GetSettings(), nil
}

// DownloadGeoIP 手动触发一次 MMDB 下载校验与热加载并写入审计日志。
func (s *Service) DownloadGeoIP(ctx context.Context, actor, sourceIP string) (*geoip.DownloadResult, error) {
	res, err := s.geo.DownloadMMDB(ctx)
	if s.audit != nil {
		result := audit.ResultOK
		detail := map[string]any{}
		if err != nil {
			result = audit.ResultError
			detail["error"] = err.Error()
		} else if res != nil {
			detail["updated"] = res.Updated
		}
		audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
			Actor:  actor,
			Action: "traffic.geoip.download",
			Target: "geoip_mmdb",
			Result: result,
			IP:     sourceIP,
			Detail: detail,
		})
	}
	return res, err
}

// Status 返回所有受管 mihomo 实例的采集状态、落库性能指标与 GeoIP 状态。
func (s *Service) Status(ctx context.Context) (StatusResponse, error) {
	var instances []mihomo.InstanceDTO
	if s.mihomo != nil {
		var err error
		instances, err = s.mihomo.ListInstances(ctx)
		if err != nil {
			return StatusResponse{}, err
		}
	}

	s.colMu.Lock()
	colMap := make(map[string]*collector.Collector, len(s.collectors))
	for id, c := range s.collectors {
		colMap[id] = c
	}
	s.colMu.Unlock()

	views := make([]InstanceStatusView, 0, len(instances))
	for _, inst := range instances {
		v := InstanceStatusView{
			InstanceID:     inst.ID,
			Name:           inst.Name,
			Enabled:        inst.Enabled,
			CollectTraffic: inst.CollectTraffic,
		}
		if s.mihomo != nil {
			hs := s.mihomo.HubStatus(inst.ID)
			v.Connected = hs.Connected
			v.DroppedSnapshots = hs.DroppedSnapshots
			v.ReconnectCount = hs.ReconnectCount
			v.LastMessageAt = hs.LastMessageAt
			v.LastError = hs.LastError
			v.LastErrorCode = hs.LastErrorCode
		}
		if c := colMap[inst.ID]; c != nil {
			cs := c.Status()
			v.CollectorRunning = cs.Running
			v.TrackedConnections = cs.TrackedConnections
			v.BufferSize = cs.BufferSize
			v.GeoBufferSize = cs.GeoBufferSize
			if cs.DroppedSnapshots > v.DroppedSnapshots {
				v.DroppedSnapshots = cs.DroppedSnapshots
			}
			v.CounterResets = cs.CounterResets
			v.BaselinedConnections = cs.BaselinedConnections
			v.CapacityEvictions = cs.CapacityEvictions
			v.OverflowDegraded = cs.OverflowDegraded
			v.OverflowBaselined = cs.OverflowBaselined
			v.LastSnapshotAt = cs.LastSnapshotAt
			v.LastFlushAt = cs.LastFlushAt
			v.LastFlushError = cs.LastFlushError
		}
		views = append(views, v)
	}

	return StatusResponse{
		Instances: views,
		Writer:    s.writer.Metrics(),
		GeoIP:     s.geo.Status(),
		WSClients: s.ws.ClientCount(),
	}, nil
}

// RevokeUser 断开指定用户的全部活跃流量 WebSocket 连接并作废其所有未消费票据。
func (s *Service) RevokeUser(userID string) int {
	if s == nil || s.ws == nil {
		return 0
	}
	return s.ws.RevokeUser(userID)
}

// RevokeUserIfTokenKeyChanged 仅断开并作废与当前用户 tokenKey 不匹配的旧会话 WS 与票据。
func (s *Service) RevokeUserIfTokenKeyChanged(userID, currentTokenKey string) int {
	if s == nil || s.ws == nil {
		return 0
	}
	return s.ws.RevokeUserIfTokenKeyChanged(userID, currentTokenKey)
}
