package device

import (
	"context"
	"fmt"
	"math"
	"net/url"
	"os"
	"strconv"
	"strings"

	"github.com/Derrors/ohmynet/internal/core/audit"
	"github.com/Derrors/ohmynet/internal/core/collections"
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
	AccountType            string   `json:"account_type,omitempty"` // 账号角色："user"（默认）| "admin"
	Password               *string  `json:"password,omitempty"`     // 更新其他参数时可留空复用已有密钥；新建时必填
	PollIntervalSec        int      `json:"poll_interval_sec,omitempty"`
	LowRxPowerThresholdDBm *float64 `json:"low_rx_power_threshold_dbm,omitempty"`
	Enabled                bool     `json:"enabled"`
}

type validatedONTAdapterConfig struct {
	adapterID   string
	normURL     *url.URL
	username    string
	accountType string
	pollSec     int
	threshold   float64
	enabled     bool
}

type ontSecretSyncOutcome struct {
	secretID              string
	createdSecretID       string
	passwordUpdated       bool
	updatedExistingSecret bool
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
	validated, err := validateONTAdapterConfigInput(in)
	if err != nil {
		return nil, err
	}

	// 串行化同一服务上的光猫配置/解绑/删除操作，但绝不在持有 writeMu 时调用密钥库写操作。
	s.ontConfigMu.Lock()
	defer s.ontConfigMu.Unlock()

	existingSecretID, err := s.beginONTAdapterConfigure(deviceID)
	if err != nil {
		return nil, err
	}
	configuringCleared := false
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

	secretOut, err := s.syncONTCredentialSecret(ctx, actor, ip, deviceID, existingSecretID, in.Password)
	if err != nil {
		return nil, err
	}

	dto, err := s.commitONTAdapterConfig(ctx, actor, ip, deviceID, existingSecretID, validated, secretOut, clearConfiguringLocked)
	if err != nil {
		return nil, err
	}

	audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
		Actor:  actor,
		Action: ActionAdapterConfigure,
		Target: deviceID,
		Result: audit.ResultOK,
		IP:     ip,
		Detail: map[string]any{
			"adapter":           validated.adapterID,
			"poll_interval_sec": validated.pollSec,
			"enabled":           validated.enabled,
			"password_updated":  secretOut.passwordUpdated,
		},
	})
	s.signalSchedulerReset()
	return dto, nil
}

func validateONTAdapterConfigInput(in ONTAdapterConfigInput) (validatedONTAdapterConfig, error) {
	adapterID := strings.ToLower(strings.TrimSpace(in.Adapter))
	if adapterID == "" {
		adapterID = zteont.AdapterID
	}
	if adapterID != zteont.AdapterID {
		return validatedONTAdapterConfig{}, fmt.Errorf("%w: unsupported ONT adapter %q (supported: %s)", ErrInvalidInput, in.Adapter, zteont.AdapterID)
	}

	normURL, _, addrErr := zteont.ValidateManagementAddress(in.Address)
	if addrErr != nil {
		return validatedONTAdapterConfig{}, fmt.Errorf("%w: %v", ErrInvalidInput, addrErr)
	}
	username := strings.TrimSpace(in.Username)
	if username == "" || len(username) > 128 {
		return validatedONTAdapterConfig{}, fmt.Errorf("%w: username is required (max 128 chars)", ErrInvalidInput)
	}
	accountType, acctErr := zteont.NormalizeAccountType(in.AccountType)
	if acctErr != nil {
		return validatedONTAdapterConfig{}, fmt.Errorf("%w: %v", ErrInvalidInput, acctErr)
	}

	pollSec := in.PollIntervalSec
	if pollSec == 0 {
		pollSec = defaultONTPollIntervalSec
	}
	if pollSec < MinONTPollIntervalSec || pollSec > maxONTPollIntervalSec {
		return validatedONTAdapterConfig{}, fmt.Errorf("%w: poll_interval_sec must be between %d and %d seconds", ErrInvalidInput, MinONTPollIntervalSec, maxONTPollIntervalSec)
	}

	threshold := defaultLowRxPowerThreshold
	if in.LowRxPowerThresholdDBm != nil {
		tVal := *in.LowRxPowerThresholdDBm
		if math.IsNaN(tVal) || math.IsInf(tVal, 0) || tVal < minLowRxPowerThreshold || tVal > maxLowRxPowerThreshold {
			return validatedONTAdapterConfig{}, fmt.Errorf("%w: low_rx_power_threshold_dbm must be between %.0f and %.0f dBm", ErrInvalidInput, minLowRxPowerThreshold, maxLowRxPowerThreshold)
		}
		threshold = math.Round(tVal*100) / 100
	}

	return validatedONTAdapterConfig{
		adapterID:   adapterID,
		normURL:     normURL,
		username:    username,
		accountType: accountType,
		pollSec:     pollSec,
		threshold:   threshold,
		enabled:     in.Enabled,
	}, nil
}

func (s *Service) beginONTAdapterConfigure(deviceID string) (string, error) {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	rec, err := s.app.FindRecordById(collections.CollectionDevices, deviceID)
	if err != nil {
		return "", ErrNotFound
	}
	if rec.GetString("kind") != KindONT {
		return "", fmt.Errorf("%w: ONT adapter can only be attached to devices with kind=ont", ErrInvalidInput)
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
	return existingSecretID, nil
}

func (s *Service) syncONTCredentialSecret(
	ctx context.Context,
	actor, ip, deviceID, existingSecretID string,
	password *string,
) (ontSecretSyncOutcome, error) {
	hasNewPassword := password != nil && *password != ""
	if !hasNewPassword && existingSecretID == "" {
		return ontSecretSyncOutcome{}, fmt.Errorf("%w: password is required when configuring ONT adapter for the first time", ErrInvalidInput)
	}

	out := ontSecretSyncOutcome{secretID: existingSecretID}
	if !hasNewPassword {
		return out, nil
	}

	plain := *password
	if existingSecretID == "" {
		secName := fmt.Sprintf("device-ont-%s", deviceID)
		meta, cErr := s.secrets.Create(ctx, actor, ip, secret.CreateInput{
			Name:        secName,
			Kind:        secret.KindDevice,
			Description: "ONT web adapter credential (device module only)",
			Value:       plain,
		})
		if cErr != nil {
			return ontSecretSyncOutcome{}, fmt.Errorf("store ONT credential in secret vault: %w", cErr)
		}
		out.secretID = meta.ID
		out.createdSecretID = meta.ID
	} else {
		if _, uErr := s.secrets.Update(ctx, actor, ip, existingSecretID, secret.UpdateInput{
			Value: &plain,
		}); uErr != nil {
			return ontSecretSyncOutcome{}, fmt.Errorf("update ONT credential in secret vault: %w", uErr)
		}
		out.updatedExistingSecret = true
	}
	out.passwordUpdated = true
	return out, nil
}

func (s *Service) commitONTAdapterConfig(
	ctx context.Context,
	actor, ip, deviceID, existingSecretID string,
	validated validatedONTAdapterConfig,
	secretOut ontSecretSyncOutcome,
	clearConfiguringLocked func(),
) (*DeviceDTO, error) {
	compensateCreatedSecret := func() {
		if secretOut.createdSecretID == "" {
			return
		}
		if dErr := s.secrets.Delete(ctx, actor, ip, secretOut.createdSecretID); dErr != nil {
			s.logger.Warn("failed to compensate newly created ONT secret after device save error",
				"device_id", deviceID, "secret_id", secretOut.createdSecretID, "error", dErr)
		}
	}

	s.writeMu.Lock()
	rec, err := s.app.FindRecordById(collections.CollectionDevices, deviceID)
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

	newCfg := buildStoredONTAdapterConfig(latestPrevCfg, validated, secretOut.secretID)
	caps := []string{
		string(adapter.CapOpticalStatus),
		string(adapter.CapWANStatus),
		string(adapter.CapUptime),
	}
	rec.Set("adapter", validated.adapterID)
	rec.Set("capabilities", caps)
	rec.Set("adapter_config", newCfg)
	rec.Set("adapter_status", resetONTAdapterStatusOnConfigure(decodeAdapterStatus(rec), latestPrevCfg, newCfg, secretOut.passwordUpdated))

	if saveErr := s.app.Save(rec); saveErr != nil {
		s.writeMu.Unlock()
		if secretOut.createdSecretID != "" {
			// 新建密钥在释放 writeMu 后回滚删除，避免留下孤儿密钥。
			compensateCreatedSecret()
			return nil, fmt.Errorf("save ONT adapter config: %w", saveErr)
		}
		if secretOut.updatedExistingSecret {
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
	return &dto, nil
}

func buildStoredONTAdapterConfig(prev *storedAdapterConfig, validated validatedONTAdapterConfig, secretID string) storedAdapterConfig {
	var persistedFamily string
	var persistedLoginPath string
	var persistedEndpoints map[string]string
	addr := validated.normURL.String()
	if prev != nil && prev.Address == addr {
		persistedFamily = prev.FirmwareFamily
		persistedLoginPath = prev.LoginPath
		if len(prev.ResolvedEndpoints) > 0 {
			persistedEndpoints = make(map[string]string, len(prev.ResolvedEndpoints))
			for k, v := range prev.ResolvedEndpoints {
				persistedEndpoints[k] = v
			}
		}
	}
	return storedAdapterConfig{
		Adapter:                validated.adapterID,
		Address:                addr,
		Username:               validated.username,
		AccountType:            validated.accountType,
		PasswordSecretID:       secretID,
		PollIntervalSec:        validated.pollSec,
		LowRxPowerThresholdDBm: validated.threshold,
		Enabled:                validated.enabled,
		FirmwareFamily:         persistedFamily,
		LoginPath:              persistedLoginPath,
		ResolvedEndpoints:      persistedEndpoints,
	}
}

// resetONTAdapterStatusOnConfigure 在重新保存配置时清零连续会话失效计数；
// 若更新了凭据/地址/账号角色或当前处于 rate_limited 暂停态，同步解除自动轮询暂停。
func resetONTAdapterStatusOnConfigure(curStatus *AdapterStatus, prevCfg *storedAdapterConfig, newCfg storedAdapterConfig, passwordUpdated bool) *AdapterStatus {
	if curStatus == nil {
		return &AdapterStatus{State: ontAdapterStateIdle}
	}
	curStatus.ConsecutiveSessionExpired = 0
	if passwordUpdated ||
		curStatus.State == adapter.ErrCategoryRateLimited ||
		(prevCfg != nil && (prevCfg.Username != newCfg.Username || prevCfg.Address != newCfg.Address || prevCfg.AccountType != newCfg.AccountType)) {
		if curStatus.AutoPollPaused || curStatus.State == adapter.ErrCategoryAuthFailed || curStatus.State == adapter.ErrCategoryUnsupportedFirmware || curStatus.State == adapter.ErrCategorySessionExpired || curStatus.State == adapter.ErrCategoryRateLimited {
			curStatus.AutoPollPaused = false
			curStatus.State = ontAdapterStateIdle
			curStatus.ErrorCategory = ""
			curStatus.ErrorMessage = ""
		}
	}
	return curStatus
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
