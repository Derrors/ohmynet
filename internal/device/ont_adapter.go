package device

import (
	"context"
	"errors"
	"fmt"
	"math"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/Derrors/ohmynet/internal/core/audit"
	"github.com/Derrors/ohmynet/internal/core/collections"
	"github.com/Derrors/ohmynet/internal/core/notify"
	"github.com/Derrors/ohmynet/internal/core/secret"
	"github.com/Derrors/ohmynet/internal/device/adapter"
	"github.com/Derrors/ohmynet/internal/device/adapter/zteont"

	"ganigeorgiev.com/pocketbase/dbx"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

const (
	// MinONTPollIntervalSec 为光猫轮询与手动刷新的硬下限（5 分钟）。
	MinONTPollIntervalSec = 300
	// MaxConsecutiveSessionExpired 为光猫连续会话失效后自动升级为 auth_failed 并暂停轮询的阈值。
	MaxConsecutiveSessionExpired   = 3
	defaultONTPollIntervalSec      = 300
	maxONTPollIntervalSec          = 86400
	defaultLowRxPowerThreshold     = -27.0
	minLowRxPowerThreshold         = -40.0
	maxLowRxPowerThreshold         = 0.0
	ontAdapterStateIdle            = "idle"
	ontAdapterStateOK              = "ok"
	ontNotificationEventAlert      = "ont_optical_alert"
	ontNotificationEventRecovery   = "ont_optical_recovered"
	ontNotificationEventAuthPaused = "ont_auth_paused"
)

// SecretManager 定义 device 模块管理 kind="device" 凭据所需的最小密钥库接口。
type SecretManager interface {
	Create(ctx context.Context, actor, ip string, in secret.CreateInput) (*secret.Metadata, error)
	Update(ctx context.Context, actor, ip, id string, in secret.UpdateInput) (*secret.Metadata, error)
	Delete(ctx context.Context, actor, ip, id string) error
	Resolve(ctx context.Context, id string) (string, error)
}

// ONTAdapterFactory 允许按配置构造光猫只读适配器（生产默认使用 zteont.NewAdapter，单元测试可注入替身）。
type ONTAdapterFactory func(adapterID, address, username, password, iface string) (adapter.ONTSnapshotReader, error)

// ONTAdapterConfigInput 为配置或更新光猫只读适配器的请求体（密码只进密钥库 kind=device，永不回传）。
type ONTAdapterConfigInput struct {
	Adapter                string   `json:"adapter"`
	Address                string   `json:"address"`
	Username               string   `json:"username"`
	AccountType            string   `json:"account_type,omitempty"` // 账号角色："user"（默认）| "admin"（review-ont-1 #4）
	Password               *string  `json:"password,omitempty"`     // 更新其他参数时可留空复用已有密钥；新建时必填
	PollIntervalSec        int      `json:"poll_interval_sec,omitempty"`
	LowRxPowerThresholdDBm *float64 `json:"low_rx_power_threshold_dbm,omitempty"`
	Enabled                bool     `json:"enabled"`
}

func (s *Service) buildDefaultONTAdapter(cfg *storedAdapterConfig, password, iface, prevState string, onDetected func(family, loginPath string)) (adapter.ONTSnapshotReader, error) {
	switch strings.ToLower(strings.TrimSpace(cfg.Adapter)) {
	case zteont.AdapterID:
		maxReqs := 0
		if raw := strings.TrimSpace(os.Getenv("OHMYNET_ZTEONT_MAX_REQUESTS")); raw != "" {
			if n, err := strconv.Atoi(raw); err == nil && n > 0 {
				maxReqs = n
			}
		}
		return zteont.NewAdapter(zteont.Config{
			NetMgr:             s.netMgr,
			Address:            cfg.Address,
			Username:           cfg.Username,
			Password:           password,
			AccountType:        cfg.AccountType,
			Interface:          iface,
			InsecureSkipVerify: true,
			FirmwareFamily:     cfg.FirmwareFamily,
			LoginPath:          cfg.LoginPath,
			ResolvedEndpoints:  cfg.ResolvedEndpoints,
			OnDetected:         onDetected,
			CaptureDir:         strings.TrimSpace(os.Getenv("OHMYNET_ZTEONT_CAPTURE_DIR")),
			MaxSessionRequests: maxReqs,
			Logger:             s.logger,
			PreviousState:      prevState,
			Clock:              s.now,
		})
	default:
		return nil, fmt.Errorf("%w: unsupported adapter %q", ErrInvalidInput, cfg.Adapter)
	}
}

// ontConfigFingerprint 记录影响光猫会话的关键配置摘要，与配置代数配合校验在途轮询是否已过期。
type ontConfigFingerprint struct {
	Adapter          string
	Address          string
	Username         string
	AccountType      string
	PasswordSecretID string
}

func ontConfigFingerprintOf(cfg *storedAdapterConfig) ontConfigFingerprint {
	if cfg == nil {
		return ontConfigFingerprint{}
	}
	return ontConfigFingerprint{
		Adapter:          cfg.Adapter,
		Address:          cfg.Address,
		Username:         cfg.Username,
		AccountType:      cfg.AccountType,
		PasswordSecretID: strings.TrimSpace(cfg.PasswordSecretID),
	}
}

// ConfigureONTAdapter 为 kind=ont 的设备关联或更新光猫只读适配器：
//   - 管理地址仅接受私网 IP 或 http(s)://<私网 IP>[:端口]，拒绝域名；
//   - 密码加密存入密钥库（kind=device，仅 device 模块可解密），且密钥写入在释放 writeMu 后执行，避免与密钥更新钩子重入死锁；
//   - 重新保存凭据后解除 auth_failed 自动轮询暂停状态，并递增配置代数以丢弃在途过期轮询结果。
func (s *Service) ConfigureONTAdapter(ctx context.Context, actor, ip, deviceID string, in ONTAdapterConfigInput) (*DeviceDTO, error) {
	deviceID = strings.TrimSpace(deviceID)
	if deviceID == "" {
		return nil, ErrNotFound
	}
	if s.secrets == nil {
		return nil, fmt.Errorf("%w: secret service is unavailable", ErrConflict)
	}

	adapterID := strings.ToLower(strings.TrimSpace(in.Adapter))
	if adapterID == "" {
		adapterID = zteont.AdapterID
	}
	if adapterID != zteont.AdapterID {
		return nil, fmt.Errorf("%w: unsupported ONT adapter %q (supported: %s)", ErrInvalidInput, in.Adapter, zteont.AdapterID)
	}

	normURL, _, addrErr := zteont.ValidateManagementAddress(in.Address)
	if addrErr != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidInput, addrErr)
	}
	username := strings.TrimSpace(in.Username)
	if username == "" || len(username) > 128 {
		return nil, fmt.Errorf("%w: username is required (max 128 chars)", ErrInvalidInput)
	}
	accountType, acctErr := zteont.NormalizeAccountType(in.AccountType)
	if acctErr != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidInput, acctErr)
	}

	pollSec := in.PollIntervalSec
	if pollSec == 0 {
		pollSec = defaultONTPollIntervalSec
	}
	if pollSec < MinONTPollIntervalSec || pollSec > maxONTPollIntervalSec {
		return nil, fmt.Errorf("%w: poll_interval_sec must be between %d and %d seconds", ErrInvalidInput, MinONTPollIntervalSec, maxONTPollIntervalSec)
	}

	threshold := defaultLowRxPowerThreshold
	if in.LowRxPowerThresholdDBm != nil {
		tVal := *in.LowRxPowerThresholdDBm
		if math.IsNaN(tVal) || math.IsInf(tVal, 0) || tVal < minLowRxPowerThreshold || tVal > maxLowRxPowerThreshold {
			return nil, fmt.Errorf("%w: low_rx_power_threshold_dbm must be between %.0f and %.0f dBm", ErrInvalidInput, minLowRxPowerThreshold, maxLowRxPowerThreshold)
		}
		threshold = math.Round(tVal*100) / 100
	}

	// 串行化同一服务上的光猫配置/解绑/删除操作，但绝不在持有 writeMu 时调用密钥库写操作。
	s.ontConfigMu.Lock()
	defer s.ontConfigMu.Unlock()

	s.writeMu.Lock()
	rec, err := s.app.FindRecordById(collections.CollectionDevices, deviceID)
	if err != nil {
		s.writeMu.Unlock()
		return nil, ErrNotFound
	}
	if rec.GetString("kind") != KindONT {
		s.writeMu.Unlock()
		return nil, fmt.Errorf("%w: ONT adapter can only be attached to devices with kind=ont", ErrInvalidInput)
	}
	prevCfg := decodeStoredAdapterConfig(rec)
	existingSecretID := ""
	if prevCfg != nil {
		existingSecretID = strings.TrimSpace(prevCfg.PasswordSecretID)
	}
	if s.ontConfiguring == nil {
		s.ontConfiguring = make(map[string]int)
	}
	// 在释放写锁并更新密钥前标记该设备处于配置写入中，防止密钥变更钩子提前解除暂停并唤醒调度器用旧地址/用户名抢跑。
	s.ontConfiguring[deviceID]++
	configuringCleared := false
	s.writeMu.Unlock()

	clearConfiguringLocked := func() {
		if configuringCleared {
			return
		}
		if s.ontConfiguring[deviceID] <= 1 {
			delete(s.ontConfiguring, deviceID)
		} else {
			s.ontConfiguring[deviceID]--
		}
		configuringCleared = true
	}
	defer func() {
		if !configuringCleared {
			s.writeMu.Lock()
			clearConfiguringLocked()
			s.writeMu.Unlock()
		}
	}()

	hasNewPassword := in.Password != nil && *in.Password != ""
	if !hasNewPassword && existingSecretID == "" {
		return nil, fmt.Errorf("%w: password is required when configuring ONT adapter for the first time", ErrInvalidInput)
	}

	secretID := existingSecretID
	passwordUpdated := false
	createdSecretID := ""
	updatedExistingSecret := false
	if hasNewPassword {
		plain := *in.Password
		if existingSecretID == "" {
			secName := fmt.Sprintf("device-ont-%s", deviceID)
			meta, cErr := s.secrets.Create(ctx, actor, ip, secret.CreateInput{
				Name:        secName,
				Kind:        secret.KindDevice,
				Description: "ONT web adapter credential (device module only)",
				Value:       plain,
			})
			if cErr != nil {
				return nil, fmt.Errorf("store ONT credential in secret vault: %w", cErr)
			}
			secretID = meta.ID
			createdSecretID = meta.ID
		} else {
			if _, uErr := s.secrets.Update(ctx, actor, ip, existingSecretID, secret.UpdateInput{
				Value: &plain,
			}); uErr != nil {
				return nil, fmt.Errorf("update ONT credential in secret vault: %w", uErr)
			}
			updatedExistingSecret = true
		}
		passwordUpdated = true
	}

	compensateCreatedSecret := func() {
		if createdSecretID == "" {
			return
		}
		if dErr := s.secrets.Delete(ctx, actor, ip, createdSecretID); dErr != nil {
			s.logger.Warn("failed to compensate newly created ONT secret after device save error",
				"device_id", deviceID, "secret_id", createdSecretID, "error", dErr)
		}
	}

	s.writeMu.Lock()
	rec, err = s.app.FindRecordById(collections.CollectionDevices, deviceID)
	if err != nil {
		s.writeMu.Unlock()
		compensateCreatedSecret()
		return nil, ErrNotFound
	}
	if rec.GetString("kind") != KindONT {
		s.writeMu.Unlock()
		compensateCreatedSecret()
		return nil, fmt.Errorf("%w: ONT adapter can only be attached to devices with kind=ont", ErrInvalidInput)
	}
	latestPrevCfg := decodeStoredAdapterConfig(rec)
	latestSecretID := ""
	if latestPrevCfg != nil {
		latestSecretID = strings.TrimSpace(latestPrevCfg.PasswordSecretID)
	}
	if latestSecretID != existingSecretID {
		s.writeMu.Unlock()
		compensateCreatedSecret()
		return nil, fmt.Errorf("%w: ONT adapter configuration changed concurrently", ErrConflict)
	}

	var persistedFamily string
	var persistedLoginPath string
	var persistedEndpoints map[string]string
	if latestPrevCfg != nil && latestPrevCfg.Address == normURL.String() {
		persistedFamily = latestPrevCfg.FirmwareFamily
		persistedLoginPath = latestPrevCfg.LoginPath
		if len(latestPrevCfg.ResolvedEndpoints) > 0 {
			persistedEndpoints = make(map[string]string, len(latestPrevCfg.ResolvedEndpoints))
			for k, v := range latestPrevCfg.ResolvedEndpoints {
				persistedEndpoints[k] = v
			}
		}
	}

	newCfg := storedAdapterConfig{
		Adapter:                adapterID,
		Address:                normURL.String(),
		Username:               username,
		AccountType:            accountType,
		PasswordSecretID:       secretID,
		PollIntervalSec:        pollSec,
		LowRxPowerThresholdDBm: threshold,
		Enabled:                in.Enabled,
		FirmwareFamily:         persistedFamily,
		LoginPath:              persistedLoginPath,
		ResolvedEndpoints:      persistedEndpoints,
	}

	caps := []string{
		string(adapter.CapOpticalStatus),
		string(adapter.CapWANStatus),
		string(adapter.CapUptime),
	}

	rec.Set("adapter", adapterID)
	rec.Set("capabilities", caps)
	rec.Set("adapter_config", newCfg)

	// 重新保存配置时清零连续会话失效计数；若更新了凭据/地址/账号角色或当前处于 rate_limited 暂停态，同步解除自动轮询暂停。
	curStatus := decodeAdapterStatus(rec)
	if curStatus == nil {
		curStatus = &AdapterStatus{State: ontAdapterStateIdle}
	} else {
		curStatus.ConsecutiveSessionExpired = 0
		if passwordUpdated ||
			curStatus.State == adapter.ErrCategoryRateLimited ||
			(latestPrevCfg != nil && (latestPrevCfg.Username != username || latestPrevCfg.Address != newCfg.Address || latestPrevCfg.AccountType != accountType)) {
			if curStatus.AutoPollPaused || curStatus.State == adapter.ErrCategoryAuthFailed || curStatus.State == adapter.ErrCategoryUnsupportedFirmware || curStatus.State == adapter.ErrCategorySessionExpired || curStatus.State == adapter.ErrCategoryRateLimited {
				curStatus.AutoPollPaused = false
				curStatus.State = ontAdapterStateIdle
				curStatus.ErrorCategory = ""
				curStatus.ErrorMessage = ""
			}
		}
	}
	rec.Set("adapter_status", curStatus)

	if saveErr := s.app.Save(rec); saveErr != nil {
		s.writeMu.Unlock()
		if createdSecretID != "" {
			// 新建密钥在释放 writeMu 后回滚删除，避免留下孤儿密钥。
			compensateCreatedSecret()
			return nil, fmt.Errorf("save ONT adapter config: %w", saveErr)
		}
		if updatedExistingSecret {
			// 既有密钥已更新且设备仍引用同一 secretID（引用保持一致），记录告警并返回明确错误提示用户重试保存配置。
			s.logger.Warn("ONT credential was updated in vault but saving device adapter config failed; reference remains consistent",
				"device_id", deviceID, "secret_id", existingSecretID, "error", saveErr)
			return nil, fmt.Errorf("ONT credential updated in vault, but saving device adapter config failed (retry save): %w", saveErr)
		}
		return nil, fmt.Errorf("save ONT adapter config: %w", saveErr)
	}

	s.ontConfigGen[deviceID]++
	clearConfiguringLocked()
	dto := recordToDTO(rec)
	s.writeMu.Unlock()

	audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
		Actor:  actor,
		Action: ActionAdapterConfigure,
		Target: deviceID,
		Result: audit.ResultOK,
		IP:     ip,
		Detail: map[string]any{
			"adapter":           adapterID,
			"poll_interval_sec": pollSec,
			"enabled":           in.Enabled,
			"password_updated":  passwordUpdated,
		},
	})
	s.signalSchedulerReset()
	return &dto, nil
}

// DetachONTAdapter 解除设备的光猫适配器配置，递增配置代数使在途轮询失效，并在释放写锁后清理不再使用的 device 凭据。
func (s *Service) DetachONTAdapter(ctx context.Context, actor, ip, deviceID string) (*DeviceDTO, error) {
	deviceID = strings.TrimSpace(deviceID)
	if deviceID == "" {
		return nil, ErrNotFound
	}

	s.ontConfigMu.Lock()
	defer s.ontConfigMu.Unlock()

	s.writeMu.Lock()
	rec, err := s.app.FindRecordById(collections.CollectionDevices, deviceID)
	if err != nil {
		s.writeMu.Unlock()
		return nil, ErrNotFound
	}

	var oldSecretID string
	if prev := decodeStoredAdapterConfig(rec); prev != nil {
		oldSecretID = strings.TrimSpace(prev.PasswordSecretID)
	}

	rec.Set("adapter", "")
	rec.Set("capabilities", []string{})
	rec.Set("adapter_config", nil)
	rec.Set("adapter_status", nil)
	if err := s.app.Save(rec); err != nil {
		s.writeMu.Unlock()
		return nil, fmt.Errorf("detach ONT adapter: %w", err)
	}

	s.ontConfigGen[deviceID]++
	dto := recordToDTO(rec)
	s.writeMu.Unlock()

	// 释放 writeMu 后再尝试删除关联的 device 密钥（容忍已被其他方式清理）。
	if oldSecretID != "" && s.secrets != nil {
		_ = s.secrets.Delete(ctx, actor, ip, oldSecretID)
	}

	audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
		Actor:  actor,
		Action: ActionAdapterConfigure,
		Target: deviceID,
		Result: audit.ResultOK,
		IP:     ip,
		Detail: map[string]any{"detached": true},
	})
	return &dto, nil
}

// CheckSecretReferences 供 secret.Service 在删除密钥前检查是否仍被设备适配器引用（遵循模块边界）。
func (s *Service) CheckSecretReferences(_ context.Context, secretID string) ([]string, error) {
	secretID = strings.TrimSpace(secretID)
	if secretID == "" {
		return nil, nil
	}
	col, err := s.app.FindCollectionByNameOrId(collections.CollectionDevices)
	if err != nil {
		return nil, nil
	}
	var recs []*core.Record
	if err := s.app.RecordQuery(col).All(&recs); err != nil {
		return nil, err
	}
	var refs []string
	for _, r := range recs {
		if cfg := decodeStoredAdapterConfig(r); cfg != nil && cfg.PasswordSecretID == secretID {
			refs = append(refs, fmt.Sprintf("device:%s(%s)", r.GetString("name"), r.Id))
		}
	}
	return refs, nil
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

	s.writeMu.Lock()
	if !manual && s.ontConfiguring[deviceID] > 0 {
		var curSt *AdapterStatus
		if curRec, cErr := s.app.FindRecordById(collections.CollectionDevices, deviceID); cErr == nil {
			curSt = decodeAdapterStatus(curRec)
		}
		s.writeMu.Unlock()
		return curSt, true, nil
	}
	rec, err := s.app.FindRecordById(collections.CollectionDevices, deviceID)
	if err != nil {
		s.writeMu.Unlock()
		return nil, false, ErrNotFound
	}
	cfg := decodeStoredAdapterConfig(rec)
	if cfg == nil || cfg.Adapter == "" || cfg.Address == "" || cfg.PasswordSecretID == "" {
		s.writeMu.Unlock()
		return nil, false, fmt.Errorf("%w: device has no configured ONT adapter", ErrConflict)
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
			return prevStatus, true, nil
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
			return prevStatus, true, nil
		}
		return &AdapterStatus{
			State:      ontAdapterStateIdle,
			LastReadAt: latestAttempt.Format(time.RFC3339),
		}, true, nil
	}

	if s.secrets == nil {
		return nil, false, fmt.Errorf("%w: secret service unavailable", ErrConflict)
	}
	password, err := s.secrets.Resolve(secret.WithCaller(ctx, ModuleName), cfg.PasswordSecretID)
	if err != nil {
		return nil, false, fmt.Errorf("resolve device secret: %w", err)
	}

	discSettings := s.GetDiscoverySettings()
	var (
		adp               adapter.ONTSnapshotReader
		detectedFamily    string
		detectedLoginPath string
	)
	onDetected := func(fam, lp string) {
		detectedFamily = fam
		detectedLoginPath = lp
	}
	if s.ontFactory != nil {
		adp, err = s.ontFactory(cfg.Adapter, cfg.Address, cfg.Username, password, discSettings.Interface)
	} else {
		prevState := ""
		if prevStatus != nil {
			prevState = prevStatus.State
		}
		adp, err = s.buildDefaultONTAdapter(cfg, password, discSettings.Interface, prevState, onDetected)
	}
	if err != nil {
		return nil, false, err
	}

	// 发出实际网络探测前登记进程内探测时间，并二次确认配置尚未在解绑/重配中变更。
	s.writeMu.Lock()
	if s.ontConfigGen[deviceID] != startGen {
		var curSt *AdapterStatus
		if curRec, cErr := s.app.FindRecordById(collections.CollectionDevices, deviceID); cErr == nil {
			curSt = decodeAdapterStatus(curRec)
		}
		s.writeMu.Unlock()
		s.logger.Debug("aborting ONT adapter refresh before network probe because configuration changed",
			"device_id", deviceID, "start_gen", startGen)
		return curSt, false, nil
	}
	s.ontLastAttempt[deviceID] = now
	s.writeMu.Unlock()

	snap, readErr := adp.ReadSnapshot(ctx)

	var (
		nextStatus          AdapterStatus
		wasAlert            = prevStatus != nil && prevStatus.AlertActive
		hasOpticalSignal    bool
		lowPower            bool
		ponDown             bool
		escalatedAuthPaused bool
		threshold           = cfg.LowRxPowerThresholdDBm
	)
	if threshold == 0 {
		threshold = defaultLowRxPowerThreshold
	}

	if readErr != nil {
		// 读取失败时保留上次元数据（如 LastSuccessAt、AlertActive/AlertReason），不误改告警状态。
		prevExpiredStreak := 0
		if prevStatus != nil {
			nextStatus = *prevStatus
			prevExpiredStreak = prevStatus.ConsecutiveSessionExpired
		}
		cat := adapter.ErrorCategory(readErr)
		nextStatus.LastReadAt = now.Format(time.RFC3339)
		nextStatus.State = cat
		nextStatus.ErrorCategory = cat
		nextStatus.ErrorMessage = sanitizeONTErrorMessage(cat, readErr)
		if cat == adapter.ErrCategoryAuthFailed || cat == adapter.ErrCategoryUnsupportedFirmware || cat == adapter.ErrCategoryRateLimited {
			// 登录失败、固件端点不受支持或光猫触发锁定/限流时立即暂停自动轮询，防止反复登录加剧锁定；
			// 连续会话失效计数不在此处清零（仅在读取成功、重配、解绑或密钥更新时清零）。
			nextStatus.AutoPollPaused = true
		} else if cat == adapter.ErrCategorySessionExpired {
			// 本次会话已解析过状态页后被挤掉/过期：累计连续次数；达到阈值后升级为 auth_failed 并暂停自动轮询与告警。
			nextStatus.ConsecutiveSessionExpired = prevExpiredStreak + 1
			if nextStatus.ConsecutiveSessionExpired >= MaxConsecutiveSessionExpired {
				nextStatus.State = adapter.ErrCategoryAuthFailed
				nextStatus.ErrorCategory = adapter.ErrCategoryAuthFailed
				nextStatus.AutoPollPaused = true
				nextStatus.ErrorMessage = fmt.Sprintf(
					"ONT session expired %d consecutive times; escalated to auth_failed and paused automatic polling until credentials are re-saved",
					nextStatus.ConsecutiveSessionExpired,
				)
				escalatedAuthPaused = true
			} else {
				nextStatus.AutoPollPaused = false
			}
		}
		// 其他错误（如 unreachable、parse_failed）保持 ConsecutiveSessionExpired 不变，避免穿插错误打断升级保护。
	} else {
		// 读取成功时从空读数结构开始填，绝不把上一次的光功率/PON/WAN/uptime/型号带入本次成功结果。
		nextStatus = AdapterStatus{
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
		hasOpticalSignal = nextStatus.RxPowerDBm != nil || nextStatus.PONRegistered != nil
		if hasOpticalSignal {
			lowPower = nextStatus.RxPowerDBm != nil && *nextStatus.RxPowerDBm < threshold
			ponDown = nextStatus.PONRegistered != nil && !*nextStatus.PONRegistered
			if lowPower || ponDown {
				reasons := make([]string, 0, 2)
				if lowPower {
					reasons = append(reasons, fmt.Sprintf("rx power %.2f dBm below %.2f dBm", *nextStatus.RxPowerDBm, threshold))
				}
				if ponDown {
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
	}

	// 持久化适配器状态（含 alert_active / alert_reason），同时持久化已识别的 firmware_family、login_path 与端点。
	// 当返回 unsupported_firmware 时不固化错误的 login_path，以免锁死错误路径。
	persistFamily := detectedFamily
	persistLoginPath := detectedLoginPath
	var persistEndpoints map[string]string
	if snap != nil {
		if snap.FirmwareFamily != "" {
			persistFamily = snap.FirmwareFamily
		}
		if snap.LoginPath != "" {
			persistLoginPath = snap.LoginPath
		}
		persistEndpoints = snap.ResolvedEndpoints
	}
	allowPersistDetected := readErr == nil || adapter.ErrorCategory(readErr) != adapter.ErrCategoryUnsupportedFirmware

	s.writeMu.Lock()
	freshRec, fErr := s.app.FindRecordById(collections.CollectionDevices, deviceID)
	freshCfg := (*storedAdapterConfig)(nil)
	if fErr == nil {
		freshCfg = decodeStoredAdapterConfig(freshRec)
	}
	stale := fErr != nil ||
		freshRec.GetString("kind") != KindONT ||
		freshCfg == nil || freshCfg.Adapter == "" || freshCfg.Address == "" || freshCfg.PasswordSecretID == "" ||
		s.ontConfigGen[deviceID] != startGen ||
		ontConfigFingerprintOf(freshCfg) != startFP
	if stale {
		var curStatus *AdapterStatus
		if fErr == nil {
			curStatus = decodeAdapterStatus(freshRec)
		}
		s.writeMu.Unlock()
		s.logger.Debug("discarding stale ONT adapter refresh result because adapter was detached or reconfigured",
			"device_id", deviceID, "start_gen", startGen)
		return curStatus, false, nil
	}

	freshRec.Set("adapter_status", nextStatus)
	if readErr == nil {
		advanceLastSeen(freshRec, now)
	}
	if allowPersistDetected && (persistFamily != "" || persistLoginPath != "" || len(persistEndpoints) > 0) {
		cfgChanged := false
		if persistFamily != "" && freshCfg.FirmwareFamily != persistFamily {
			freshCfg.FirmwareFamily = persistFamily
			cfgChanged = true
		}
		if persistLoginPath != "" && freshCfg.LoginPath != persistLoginPath {
			freshCfg.LoginPath = persistLoginPath
			cfgChanged = true
		}
		if len(persistEndpoints) > 0 {
			if freshCfg.ResolvedEndpoints == nil {
				freshCfg.ResolvedEndpoints = make(map[string]string, len(persistEndpoints))
			}
			for k, v := range persistEndpoints {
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
		s.logger.Warn("failed to persist ONT adapter status", "device_id", deviceID, "error", saveErr)
	}
	s.writeMu.Unlock()

	if readErr == nil && hasOpticalSignal {
		s.emitONTNotification(ctx, deviceID, deviceName, threshold, wasAlert, lowPower, ponDown, &nextStatus, now)
	}
	if escalatedAuthPaused && s.notifier != nil {
		_ = s.notifier.Notify(ctx, notify.Event{
			Module:     ModuleName,
			Event:      ontNotificationEventAuthPaused,
			Severity:   notify.SeverityWarn,
			TargetID:   deviceID,
			TargetName: deviceName,
			Title:      "ONT automatic polling paused after consecutive session expirations",
			Message:    nextStatus.ErrorMessage,
			Detail: map[string]any{
				"consecutive_session_expired": nextStatus.ConsecutiveSessionExpired,
				"threshold":                   MaxConsecutiveSessionExpired,
			},
			OccurredAt: now,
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
			Target: deviceID,
			Result: resTag,
			IP:     ip,
			Detail: map[string]any{
				"state":            nextStatus.State,
				"error_category":   nextStatus.ErrorCategory,
				"auto_poll_paused": nextStatus.AutoPollPaused,
			},
		})
	}

	return &nextStatus, false, nil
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

// NotifySecretChanged 供密钥库更新回调通知指定密钥已轮换：
// 若存在引用该密钥的 ONT 设备，递增配置代数使在途轮询结果失效，并解除因 auth_failed 触发的自动轮询暂停状态
// （保留 LastReadAt 与进程内限频以遵守 5 分钟保护），同时唤醒光猫轮询调度器以尽快使用新凭据刷新。
func (s *Service) NotifySecretChanged(secretID string) {
	secretID = strings.TrimSpace(secretID)
	if s == nil || s.app == nil || secretID == "" {
		return
	}

	s.writeMu.Lock()
	col, err := s.app.FindCollectionByNameOrId(collections.CollectionDevices)
	if err != nil {
		s.writeMu.Unlock()
		return
	}
	var recs []*core.Record
	if err := s.app.RecordQuery(col).Where(dbx.HashExp{"kind": KindONT}).All(&recs); err != nil {
		s.writeMu.Unlock()
		s.logger.Warn("failed to query ONT devices on secret change", "secret_id", secretID, "error", err)
		return
	}

	matched := 0
	unpaused := 0
	wokeCount := 0
	for _, rec := range recs {
		cfg := decodeStoredAdapterConfig(rec)
		if cfg == nil || strings.TrimSpace(cfg.PasswordSecretID) != secretID {
			continue
		}
		matched++
		s.ontConfigGen[rec.Id]++
		if s.ontConfiguring[rec.Id] > 0 {
			// ConfigureONTAdapter 正在进行密钥+设备配置更新，待设备记录落盘后再由其统一解除暂停并唤醒调度器。
			continue
		}
		curStatus := decodeAdapterStatus(rec)
		if curStatus != nil && (curStatus.AutoPollPaused || curStatus.ConsecutiveSessionExpired > 0 || curStatus.State == adapter.ErrCategoryAuthFailed || curStatus.State == adapter.ErrCategorySessionExpired || curStatus.State == adapter.ErrCategoryRateLimited) {
			curStatus.AutoPollPaused = false
			curStatus.ConsecutiveSessionExpired = 0
			curStatus.State = ontAdapterStateIdle
			curStatus.ErrorCategory = ""
			curStatus.ErrorMessage = ""
			rec.Set("adapter_status", curStatus)
			if saveErr := s.app.Save(rec); saveErr != nil {
				s.logger.Warn("failed to unpause ONT adapter after secret update",
					"device_id", rec.Id, "secret_id", secretID, "error", saveErr)
			} else {
				unpaused++
			}
		}
		wokeCount++
	}
	s.writeMu.Unlock()

	if wokeCount > 0 {
		s.logger.Info("device ONT secret updated; notified affected adapters",
			"secret_id", secretID,
			"affected_devices", matched,
			"unpaused_devices", unpaused,
		)
		s.signalONTSchedReset()
	}
}
