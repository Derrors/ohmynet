package device

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/Derrors/ohmynet/internal/core/audit"
	"github.com/Derrors/ohmynet/internal/core/notify"
	"github.com/Derrors/ohmynet/internal/core/secret"
	"github.com/Derrors/ohmynet/internal/device/adapter"
	"github.com/Derrors/ohmynet/internal/device/adapter/zteont"
	"github.com/Derrors/ohmynet/migrations"

	"ganigeorgiev.com/pocketbase/dbx"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

const (
	// MinONTPollIntervalSec 为光猫轮询与手动刷新的硬下限（M5 §4.2：5 分钟）。
	MinONTPollIntervalSec        = 300
	defaultONTPollIntervalSec    = 300
	maxONTPollIntervalSec        = 86400
	defaultLowRxPowerThreshold   = -27.0 // M5 §4.3 #6：默认 -27 dBm
	minLowRxPowerThreshold       = -40.0
	maxLowRxPowerThreshold       = 0.0
	ontAdapterStateIdle          = "idle"
	ontAdapterStateOK            = "ok"
	ontNotificationEventAlert    = "ont_optical_alert"
	ontNotificationEventRecovery = "ont_optical_recovered"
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

func (s *Service) buildDefaultONTAdapter(cfg *storedAdapterConfig, password, iface string, onDetected func(family, loginPath string)) (adapter.ONTSnapshotReader, error) {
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
			Clock:              s.now,
		})
	default:
		return nil, fmt.Errorf("%w: unsupported adapter %q", ErrInvalidInput, cfg.Adapter)
	}
}

// ConfigureONTAdapter 为 kind=ont 的设备关联或更新光猫只读适配器（M5 §4.2 / D8）：
//   - 管理地址仅接受私网 IP 或 http(s)://<私网 IP>[:端口]，拒绝域名；
//   - 密码加密存入密钥库（kind=device，仅 device 模块可解密），绝不明文落库或进日志；
//   - 重新保存凭据后解除 auth_failed 自动轮询暂停状态。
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

	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	rec, err := s.app.FindRecordById(migrations.CollectionDevices, deviceID)
	if err != nil {
		return nil, ErrNotFound
	}
	if rec.GetString("kind") != KindONT {
		return nil, fmt.Errorf("%w: ONT adapter can only be attached to devices with kind=ont", ErrInvalidInput)
	}

	prevCfg := decodeStoredAdapterConfig(rec)
	secretID := ""
	if prevCfg != nil {
		secretID = strings.TrimSpace(prevCfg.PasswordSecretID)
	}

	passwordUpdated := false
	createdSecretID := ""
	if in.Password != nil && *in.Password != "" {
		plain := *in.Password
		if secretID == "" {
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
			if _, uErr := s.secrets.Update(ctx, actor, ip, secretID, secret.UpdateInput{
				Value: &plain,
			}); uErr != nil {
				return nil, fmt.Errorf("update ONT credential in secret vault: %w", uErr)
			}
		}
		passwordUpdated = true
	} else if secretID == "" {
		return nil, fmt.Errorf("%w: password is required when configuring ONT adapter for the first time", ErrInvalidInput)
	}

	var persistedFamily string
	var persistedLoginPath string
	var persistedEndpoints map[string]string
	if prevCfg != nil && prevCfg.Address == normURL.String() {
		persistedFamily = prevCfg.FirmwareFamily
		persistedLoginPath = prevCfg.LoginPath
		if len(prevCfg.ResolvedEndpoints) > 0 {
			persistedEndpoints = make(map[string]string, len(prevCfg.ResolvedEndpoints))
			for k, v := range prevCfg.ResolvedEndpoints {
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

	// D8 & review-ont-1 #2/#4：用户重新保存凭据（或变更用户名/地址/账号角色）后解除自动轮询暂停状态。
	curStatus := decodeAdapterStatus(rec)
	if curStatus == nil {
		curStatus = &AdapterStatus{State: ontAdapterStateIdle}
	} else if passwordUpdated || (prevCfg != nil && (prevCfg.Username != username || prevCfg.Address != newCfg.Address || prevCfg.AccountType != accountType)) {
		if curStatus.AutoPollPaused || curStatus.State == adapter.ErrCategoryAuthFailed || curStatus.State == adapter.ErrCategoryUnsupportedFirmware {
			curStatus.AutoPollPaused = false
			curStatus.State = ontAdapterStateIdle
			curStatus.ErrorCategory = ""
			curStatus.ErrorMessage = ""
		}
	}
	rec.Set("adapter_status", curStatus)

	if err := s.app.Save(rec); err != nil {
		// M3：Save 失败时回滚刚刚新建的 kind=device 密钥，绝不留下孤儿密钥。
		if createdSecretID != "" {
			_ = s.secrets.Delete(ctx, actor, ip, createdSecretID)
		}
		return nil, fmt.Errorf("save ONT adapter config: %w", err)
	}

	dto := recordToDTO(rec)
	s.recordAudit(ctx, audit.Event{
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

// DetachONTAdapter 解除设备的光猫适配器配置，并清理不再使用的 device 凭据。
func (s *Service) DetachONTAdapter(ctx context.Context, actor, ip, deviceID string) (*DeviceDTO, error) {
	deviceID = strings.TrimSpace(deviceID)
	if deviceID == "" {
		return nil, ErrNotFound
	}

	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	rec, err := s.app.FindRecordById(migrations.CollectionDevices, deviceID)
	if err != nil {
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
		return nil, fmt.Errorf("detach ONT adapter: %w", err)
	}

	// 先解绑再尝试删除关联的 device 密钥（容忍已被其他方式清理）
	if oldSecretID != "" && s.secrets != nil {
		_ = s.secrets.Delete(ctx, actor, ip, oldSecretID)
	}

	dto := recordToDTO(rec)
	s.recordAudit(ctx, audit.Event{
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
	col, err := s.app.FindCollectionByNameOrId(migrations.CollectionDevices)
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

// RefreshONTAdapter 执行单台光猫的只读轮询或手动刷新（M5 §4.2 / §4.3 / D8）：
//   - 距上次读取不足 5 分钟时直接返回缓存状态（不触碰光猫，手动重试同样遵守）；
//   - 登录失败一次立即置 state=auth_failed 且 auto_poll_paused=true，停止后续自动轮询；
//   - 成功时写入 adapter_status 并更新设备的 last_seen；
//   - 光功率低于阈值或 PON 未注册时发一次告警通知，恢复后再发一次，不重复通知。
func (s *Service) RefreshONTAdapter(ctx context.Context, actor, ip, deviceID string, manual bool) (*AdapterStatus, bool, error) {
	deviceID = strings.TrimSpace(deviceID)
	if deviceID == "" {
		return nil, false, ErrNotFound
	}

	s.ontPollMu.Lock()
	defer s.ontPollMu.Unlock()

	rec, err := s.app.FindRecordById(migrations.CollectionDevices, deviceID)
	if err != nil {
		return nil, false, ErrNotFound
	}
	cfg := decodeStoredAdapterConfig(rec)
	if cfg == nil || cfg.Adapter == "" || cfg.Address == "" || cfg.PasswordSecretID == "" {
		return nil, false, fmt.Errorf("%w: device has no configured ONT adapter", ErrConflict)
	}

	now := s.now().UTC()
	prevStatus := decodeAdapterStatus(rec)

	// 自动轮询：若处于禁用或 auth_failed 暂停状态，直接跳过。
	if !manual {
		if !cfg.Enabled || (prevStatus != nil && prevStatus.AutoPollPaused) {
			return prevStatus, true, nil
		}
	}

	// §4.2 & D8：硬最小间隔 5 分钟（手动刷新与重试同样受约束，不足 5 分钟返回缓存）。
	minGap := time.Duration(MinONTPollIntervalSec) * time.Second
	if !manual && cfg.PollIntervalSec > MinONTPollIntervalSec {
		minGap = time.Duration(cfg.PollIntervalSec) * time.Second
	}
	if prevStatus != nil && prevStatus.LastReadAt != "" {
		if lastRead, pErr := time.Parse(time.RFC3339, prevStatus.LastReadAt); pErr == nil && now.Sub(lastRead) < minGap {
			return prevStatus, true, nil
		}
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
		adp, err = s.buildDefaultONTAdapter(cfg, password, discSettings.Interface, onDetected)
	}
	if err != nil {
		return nil, false, err
	}

	snap, readErr := adp.ReadSnapshot(ctx)

	var (
		nextStatus       AdapterStatus
		wasAlert         = prevStatus != nil && prevStatus.AlertActive
		hasOpticalSignal bool
		lowPower         bool
		ponDown          bool
		threshold        = cfg.LowRxPowerThresholdDBm
	)
	if threshold == 0 {
		threshold = defaultLowRxPowerThreshold
	}

	if readErr != nil {
		// 读取失败时保留上次元数据（如 LastSuccessAt、AlertActive/AlertReason），不误改告警状态（M1）。
		if prevStatus != nil {
			nextStatus = *prevStatus
		}
		cat := adapter.ErrorCategory(readErr)
		nextStatus.LastReadAt = now.Format(time.RFC3339)
		nextStatus.State = cat
		nextStatus.ErrorCategory = cat
		nextStatus.ErrorMessage = sanitizeONTErrorMessage(cat, readErr)
		if cat == adapter.ErrCategoryAuthFailed || cat == adapter.ErrCategoryUnsupportedFirmware {
			// D8 & review-ont-1 #2：登录失败或登录端点不支持（404/405）立即停止自动轮询！
			nextStatus.AutoPollPaused = true
		}
	} else {
		// M2：读取成功时从空读数结构开始填，绝不把上一次的光功率/PON/WAN/uptime/型号带入本次成功结果。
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

		// M1：在落盘前依据本次读数计算并持久化 alert_active 与 alert_reason，重启后仍严格保持一致。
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

	// 持久化适配器状态（含 alert_active / alert_reason），同时持久化已识别的 firmware_family、login_path 与端点（§4.3 #5 / qa.md A1 #1-#2 / review-ont-1 #1）。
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
	freshRec, fErr := s.app.FindRecordById(migrations.CollectionDevices, deviceID)
	if fErr == nil {
		freshRec.Set("adapter_status", nextStatus)
		if readErr == nil {
			advanceLastSeen(freshRec, now)
		}
		if allowPersistDetected && (persistFamily != "" || persistLoginPath != "" || len(persistEndpoints) > 0) {
			if freshCfg := decodeStoredAdapterConfig(freshRec); freshCfg != nil {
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
		}
		if saveErr := s.app.Save(freshRec); saveErr != nil {
			s.logger.Warn("failed to persist ONT adapter status", "device_id", deviceID, "error", saveErr)
		}
	}
	s.writeMu.Unlock()

	if readErr == nil && hasOpticalSignal {
		s.emitONTNotification(ctx, deviceID, rec.GetString("name"), threshold, wasAlert, lowPower, ponDown, &nextStatus, now)
	}

	if manual {
		resTag := audit.ResultOK
		if readErr != nil {
			resTag = audit.ResultError
		}
		s.recordAudit(ctx, audit.Event{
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
	col, err := s.app.FindCollectionByNameOrId(migrations.CollectionDevices)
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
	case adapter.ErrCategoryRateLimited:
		return "ONT login or status endpoint is rate limited"
	case adapter.ErrCategoryParseFailed:
		return "ONT status page could not be parsed"
	case adapter.ErrCategoryUnsupportedFirmware:
		return "ONT firmware web interface is not supported"
	default:
		return "ONT management interface is unreachable"
	}
}

// NotifySecretChanged 供密钥库更新回调（Wave 3 server/hooks.go 接入）通知指定密钥已轮换：
// 若存在引用该密钥的 ONT 设备，解除其因 auth_failed 触发的自动轮询暂停状态（仍保留 LastReadAt 遵守 D8 5 分钟保护），
// 并唤醒光猫轮询调度器以尽快使用新凭据刷新。
func (s *Service) NotifySecretChanged(secretID string) {
	secretID = strings.TrimSpace(secretID)
	if s == nil || s.app == nil || secretID == "" {
		return
	}

	s.writeMu.Lock()
	col, err := s.app.FindCollectionByNameOrId(migrations.CollectionDevices)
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
	for _, rec := range recs {
		cfg := decodeStoredAdapterConfig(rec)
		if cfg == nil || strings.TrimSpace(cfg.PasswordSecretID) != secretID {
			continue
		}
		matched++
		curStatus := decodeAdapterStatus(rec)
		if curStatus != nil && (curStatus.AutoPollPaused || curStatus.State == adapter.ErrCategoryAuthFailed) {
			curStatus.AutoPollPaused = false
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
	}
	s.writeMu.Unlock()

	if matched > 0 {
		s.logger.Info("device ONT secret updated; notified affected adapters",
			"secret_id", secretID,
			"affected_devices", matched,
			"unpaused_devices", unpaused,
		)
		s.signalONTSchedReset()
	}
}

// MarshalAdapterConfigForLog 仅用于测试断言序列化结果中绝不包含凭据（非生产日志路径）。
func MarshalAdapterConfigForLog(v *AdapterConfigView) string {
	b, _ := json.Marshal(v)
	return string(b)
}
