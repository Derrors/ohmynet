package device

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/Derrors/ohmynet/internal/core/audit"
	"github.com/Derrors/ohmynet/internal/core/collections"
	"github.com/Derrors/ohmynet/internal/core/notify"
	"github.com/Derrors/ohmynet/internal/core/reconcile"
	"github.com/Derrors/ohmynet/internal/core/schedule"
	"github.com/Derrors/ohmynet/internal/device/adapter/upnpigd"
	"github.com/Derrors/ohmynet/internal/netx"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

// DefaultLastSeenPersistInterval 为仅 last_seen 推进（无实质属性/IP 变更）时的最小落盘间隔，
// 避免每分钟邻居表轮询反复全量重写 devices 与 device_observations 造成 SQLite WAL 写放大。
const DefaultLastSeenPersistInterval = 5 * time.Minute

// ServiceConfig 配置设备服务依赖。
type ServiceConfig struct {
	App                     core.App
	Audit                   *audit.Service
	Secrets                 SecretManager
	Notifier                notify.Notifier
	Logger                  *slog.Logger
	NetMgr                  *netx.Manager
	Reconciler              *reconcile.Executor
	PortMapper              *upnpigd.Client
	AdminPort               func() int
	OUILookup               OUILookupFunc
	DiscoveryDeps           DiscoveryRunnerDeps
	ONTFactory              ONTAdapterFactory
	Netdiag                 NetdiagTopologyProvider
	Clock                   func() time.Time
	LastSeenPersistInterval time.Duration // 0 使用 DefaultLastSeenPersistInterval；负值禁用节流
}

// Service 管理受管设备清单（CRUD、唯一性校验、发现观测合并、待确认与忽略流程、光猫适配器、拓扑、端口映射、调度与审计）。
type Service struct {
	app                     core.App
	audit                   *audit.Service
	secrets                 SecretManager
	notifier                notify.Notifier
	logger                  *slog.Logger
	netMgr                  *netx.Manager
	ouiLookup               OUILookupFunc
	ontFactory              ONTAdapterFactory
	adminPort               func() int
	now                     func() time.Time
	lastSeenPersistInterval time.Duration

	netdiagMu sync.RWMutex
	netdiag   NetdiagTopologyProvider

	portMapperMu sync.RWMutex
	portMapper   *upnpigd.Client

	pmStateMu          sync.Mutex
	pmLastObserve      map[string]time.Time
	pmLastNotify       map[string]time.Time
	pmLastManualScan   time.Time
	pmLastAutoScan     time.Time
	pmCachedOrphans    []PortMappingOrphanEntry
	pmLastOrphanScanAt time.Time
	pmAppliedMutations map[string]portMappingStepMutation

	// 锁顺序约定：ontConfigMu -> writeMu；ontPollMu -> writeMu；
	// 持有 writeMu 时禁止调用 secrets 写接口或反向获取 ontConfigMu/ontPollMu，避免与密钥变更钩子重入死锁。
	writeMu sync.Mutex

	trafficHintMu       sync.RWMutex
	unmatchedTrafficIPs []string

	discDepsMu sync.RWMutex
	discDeps   DiscoveryRunnerDeps
	discState  discoveryState

	ontConfigMu    sync.Mutex
	ontPollMu      sync.Mutex
	ontConfigGen   map[string]uint64    // 由 writeMu 保护：配置变更/解绑/删除/密钥轮换时递增，用于丢弃在途过期轮询结果
	ontLastAttempt map[string]time.Time // 由 writeMu 保护：进程内光猫探测时间，防止落盘失败绕过 5 分钟限频
	ontConfiguring map[string]int       // 由 writeMu 保护：配置写入进行中的光猫设备计数，防止密钥钩子提前唤醒调度器用旧配置抢跑

	discRunner    schedule.Runner
	ontRunner     schedule.Runner
	pmRunner      schedule.Runner
	schedReset    chan struct{}
	ontSchedReset chan struct{}
	pmSchedReset  chan struct{}
}

// NewService 创建设备管理服务。
func NewService(cfg ServiceConfig) (*Service, error) {
	if cfg.App == nil {
		return nil, errors.New("device service requires non-nil app")
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}
	nowFn := cfg.Clock
	if nowFn == nil {
		nowFn = time.Now
	}
	notifier := cfg.Notifier
	if notifier == nil {
		notifier = notify.NewAuditLogNotifier(cfg.Audit, logger)
	}
	lastSeenInterval := cfg.LastSeenPersistInterval
	if lastSeenInterval == 0 {
		lastSeenInterval = DefaultLastSeenPersistInterval
	} else if lastSeenInterval < 0 {
		lastSeenInterval = 0
	}
	svc := &Service{
		app:                     cfg.App,
		audit:                   cfg.Audit,
		secrets:                 cfg.Secrets,
		notifier:                notifier,
		logger:                  logger,
		netMgr:                  cfg.NetMgr,
		portMapper:              cfg.PortMapper,
		adminPort:               cfg.AdminPort,
		ouiLookup:               cfg.OUILookup,
		ontFactory:              cfg.ONTFactory,
		netdiag:                 cfg.Netdiag,
		now:                     nowFn,
		lastSeenPersistInterval: lastSeenInterval,
		discDeps:                cfg.DiscoveryDeps,
		pmLastObserve:           make(map[string]time.Time),
		pmLastNotify:            make(map[string]time.Time),
		pmAppliedMutations:      make(map[string]portMappingStepMutation),
		ontConfigGen:            make(map[string]uint64),
		ontLastAttempt:          make(map[string]time.Time),
		ontConfiguring:          make(map[string]int),
		schedReset:              make(chan struct{}, 1),
		ontSchedReset:           make(chan struct{}, 1),
		pmSchedReset:            make(chan struct{}, 1),
	}
	if cfg.Reconciler != nil {
		if err := cfg.Reconciler.Register(svc.PortMappingModule()); err != nil {
			return nil, fmt.Errorf("register port mapping module: %w", err)
		}
	}
	return svc, nil
}

func (s *Service) lookupOUI(mac string) string {
	if s.ouiLookup == nil || mac == "" || IsRandomizedMAC(mac) {
		return ""
	}
	return strings.TrimSpace(s.ouiLookup(mac))
}

func (s *Service) setUnmatchedTrafficIPs(ips []string) {
	s.trafficHintMu.Lock()
	if len(ips) == 0 {
		s.unmatchedTrafficIPs = nil
	} else {
		s.unmatchedTrafficIPs = append([]string(nil), ips...)
	}
	s.trafficHintMu.Unlock()
}

// UnmatchedTrafficIPs 返回最近一轮发现中「有流量但邻居表与设备清单中不存在」的源 IP 提示列表。
func (s *Service) UnmatchedTrafficIPs() []string {
	s.trafficHintMu.RLock()
	defer s.trafficHintMu.RUnlock()
	if len(s.unmatchedTrafficIPs) == 0 {
		return []string{}
	}
	return append([]string(nil), s.unmatchedTrafficIPs...)
}

// List 按名称升序返回全部设备记录（并附带当前手动 IP 冲突提示）。
func (s *Service) List(_ context.Context) ([]DeviceDTO, error) {
	col, err := s.app.FindCollectionByNameOrId(collections.CollectionDevices)
	if err != nil {
		return nil, fmt.Errorf("find %s collection: %w", collections.CollectionDevices, err)
	}
	var recs []*core.Record
	if err := s.app.RecordQuery(col).OrderBy("name ASC", "id ASC").All(&recs); err != nil {
		return nil, fmt.Errorf("list devices: %w", err)
	}
	items := make([]DeviceDTO, 0, len(recs))
	for _, r := range recs {
		items = append(items, recordToDTO(r))
	}
	s.attachIPConflicts(items)
	return items, nil
}

// Get 按 ID 返回单个设备。
func (s *Service) Get(_ context.Context, id string) (*DeviceDTO, error) {
	id = strings.TrimSpace(id)
	if id == "" {
		return nil, ErrNotFound
	}
	rec, err := s.app.FindRecordById(collections.CollectionDevices, id)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, ErrNotFound
	}
	items := []DeviceDTO{recordToDTO(rec)}
	// 当需精确计算跨设备手动冲突时仅在设备有 MAC 时比对全表
	if items[0].MAC != "" {
		if all, lErr := s.List(context.Background()); lErr == nil {
			for i := range all {
				if all[i].ID == id {
					return &all[i], nil
				}
			}
		}
	}
	return &items[0], nil
}

// LookupName 按设备 ID 查询设备名称，供跨模块轻量只读关联使用（不存在时返回 "", false, nil）。
func (s *Service) LookupName(_ context.Context, id string) (string, bool, error) {
	cleanID := strings.TrimSpace(id)
	if cleanID == "" {
		return "", false, nil
	}
	rec, err := s.app.FindRecordById(collections.CollectionDevices, cleanID)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return "", false, nil
		}
		return "", false, err
	}
	if rec == nil {
		return "", false, nil
	}
	return rec.GetString("name"), true, nil
}

// Create 新建手动设备记录，执行类型/MAC/IP 规范化、跨设备 MAC/IP 冲突校验并写入审计日志。
func (s *Service) Create(ctx context.Context, actor, ip string, in CreateInput) (*DeviceDTO, error) {
	name := strings.TrimSpace(in.Name)
	if name == "" {
		return nil, fmt.Errorf("%w: name is required", ErrInvalidInput)
	}
	if utf8.RuneCountInString(name) > maxNameLength {
		return nil, fmt.Errorf("%w: name exceeds %d characters", ErrInvalidInput, maxNameLength)
	}
	kind, err := ValidateKind(in.Kind, true)
	if err != nil {
		return nil, err
	}
	mac, err := NormalizeMAC(in.MAC)
	if err != nil {
		return nil, err
	}
	ips, err := NormalizeIPs(in.IPs)
	if err != nil {
		return nil, err
	}
	hostname := strings.TrimSpace(in.Hostname)
	if utf8.RuneCountInString(hostname) > maxHostnameLength {
		return nil, fmt.Errorf("%w: hostname exceeds %d characters", ErrInvalidInput, maxHostnameLength)
	}
	hostname = sanitizeHostname(hostname)
	vendor := strings.TrimSpace(in.Vendor)
	if utf8.RuneCountInString(vendor) > maxVendorLength {
		return nil, fmt.Errorf("%w: vendor exceeds %d characters", ErrInvalidInput, maxVendorLength)
	}
	model := strings.TrimSpace(in.Model)
	if utf8.RuneCountInString(model) > maxModelLength {
		return nil, fmt.Errorf("%w: model exceeds %d characters", ErrInvalidInput, maxModelLength)
	}
	notes := strings.TrimSpace(in.Notes)
	if utf8.RuneCountInString(notes) > maxNotesLength {
		return nil, fmt.Errorf("%w: notes exceeds %d characters", ErrInvalidInput, maxNotesLength)
	}
	site := strings.TrimSpace(in.Site)
	if utf8.RuneCountInString(site) > maxSiteLength {
		return nil, fmt.Errorf("%w: site exceeds %d characters", ErrInvalidInput, maxSiteLength)
	}

	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	col, err := s.app.FindCollectionByNameOrId(collections.CollectionDevices)
	if err != nil {
		return nil, fmt.Errorf("find %s collection: %w", collections.CollectionDevices, err)
	}
	if err := s.checkUniquenessLocked(col, "", mac, nil, ips); err != nil {
		return nil, err
	}

	randomized := IsRandomizedMAC(mac)
	vendorSource := ""
	if vendor != "" {
		vendorSource = VendorSourceManual
	} else if mac != "" && !randomized {
		if v := s.lookupOUI(mac); v != "" {
			vendor = truncateRunes(v, maxVendorLength)
			vendorSource = VendorSourceOUI
		}
	}
	modelSource := ""
	if model != "" {
		modelSource = ModelSourceManual
	}
	hostnameSource := ""
	if hostname != "" {
		hostnameSource = HostnameSourceManual
	}

	rec := core.NewRecord(col)
	rec.Set("name", name)
	rec.Set("name_source", NameSourceManual)
	rec.Set("kind", kind)
	rec.Set("kind_source", KindSourceManual)
	rec.Set("mac", mac)
	rec.Set("alias_macs", []string{})
	rec.Set("ips", ips)
	rec.Set("discovered_ips", []DiscoveredIP{})
	rec.Set("source", SourceManual)
	rec.Set("confirmed", true)
	rec.Set("hostname", hostname)
	rec.Set("hostname_source", hostnameSource)
	rec.Set("mac_randomized", randomized)
	rec.Set("vendor", vendor)
	rec.Set("vendor_source", vendorSource)
	rec.Set("model", model)
	rec.Set("model_source", modelSource)
	rec.Set("notes", notes)
	rec.Set("site", site)

	if err := s.app.Save(rec); err != nil {
		if isUniqueConstraintErr(err) {
			return nil, fmt.Errorf("%w: MAC address %q is already in use", ErrConflict, mac)
		}
		return nil, fmt.Errorf("save device: %w", err)
	}

	if err := s.stripManualIPsFromOtherDiscoveredLocked(col, rec.Id, ips); err != nil {
		s.logger.Warn("failed to strip manual IPs from other discovered devices", "device_id", rec.Id, "error", err)
	}

	dto := recordToDTO(rec)
	audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
		Actor:  actor,
		Action: ActionDeviceCreate,
		Target: dto.ID,
		Result: audit.ResultOK,
		IP:     ip,
		Detail: map[string]any{
			"name":     dto.Name,
			"kind":     dto.Kind,
			"mac":      dto.MAC,
			"ip_count": len(dto.IPs),
		},
	})
	return &dto, nil
}

// Update 更新设备记录（支持全量或部分字段），保持 MAC 与 IP 跨设备唯一并写入审计日志。
func (s *Service) Update(ctx context.Context, actor, ip, id string, in UpdateInput) (*DeviceDTO, error) {
	id = strings.TrimSpace(id)
	if id == "" {
		return nil, ErrNotFound
	}

	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	col, err := s.app.FindCollectionByNameOrId(collections.CollectionDevices)
	if err != nil {
		return nil, fmt.Errorf("find %s collection: %w", collections.CollectionDevices, err)
	}
	rec, err := s.app.FindRecordById(col, id)
	if err != nil {
		return nil, ErrNotFound
	}

	fields, err := s.buildUpdatedDeviceFieldsLocked(rec, recordToDTO(rec), in)
	if err != nil {
		return nil, err
	}
	if err := s.checkUniquenessLocked(col, rec.Id, fields.mac, fields.aliasMACs, fields.ips); err != nil {
		return nil, err
	}

	applyUpdatedDeviceFields(rec, fields)
	stripManualIPsFromDeviceDiscovered(rec, fields.ips)

	if err := s.app.Save(rec); err != nil {
		if isUniqueConstraintErr(err) {
			return nil, fmt.Errorf("%w: MAC address %q is already in use", ErrConflict, fields.mac)
		}
		return nil, fmt.Errorf("update device: %w", err)
	}

	if err := s.stripManualIPsFromOtherDiscoveredLocked(col, rec.Id, fields.ips); err != nil {
		s.logger.Warn("failed to strip manual IPs from other discovered devices", "device_id", rec.Id, "error", err)
	}

	dto := recordToDTO(rec)
	audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
		Actor:  actor,
		Action: ActionDeviceUpdate,
		Target: dto.ID,
		Result: audit.ResultOK,
		IP:     ip,
		Detail: map[string]any{
			"name":     dto.Name,
			"kind":     dto.Kind,
			"mac":      dto.MAC,
			"ip_count": len(dto.IPs),
		},
	})
	return &dto, nil
}

type updatedDeviceFields struct {
	name           string
	nameSource     string
	kind           string
	kindSource     string
	mac            string
	aliasMACs      []string
	ips            []string
	hostname       string
	hostnameSource string
	vendor         string
	vendorSource   string
	model          string
	modelSource    string
	notes          string
	site           string
}

func (s *Service) buildUpdatedDeviceFieldsLocked(rec *core.Record, cur DeviceDTO, in UpdateInput) (updatedDeviceFields, error) {
	f := updatedDeviceFields{
		name:           cur.Name,
		nameSource:     cur.NameSource,
		kind:           cur.Kind,
		kindSource:     cur.KindSource,
		mac:            cur.MAC,
		aliasMACs:      append([]string(nil), cur.AliasMACs...),
		ips:            cur.IPs,
		hostname:       cur.Hostname,
		hostnameSource: cur.HostnameSource,
		vendor:         cur.Vendor,
		vendorSource:   cur.VendorSource,
		model:          cur.Model,
		modelSource:    cur.ModelSource,
		notes:          cur.Notes,
		site:           cur.Site,
	}

	if in.Name != nil {
		f.name = strings.TrimSpace(*in.Name)
		if f.name == "" {
			return updatedDeviceFields{}, fmt.Errorf("%w: name cannot be empty", ErrInvalidInput)
		}
		if utf8.RuneCountInString(f.name) > maxNameLength {
			return updatedDeviceFields{}, fmt.Errorf("%w: name exceeds %d characters", ErrInvalidInput, maxNameLength)
		}
		// 仅在名称相对原值发生实际变更时置为 manual，避免完整编辑表单只改备注时误锁待确认设备名称。
		if f.name != cur.Name {
			f.nameSource = NameSourceManual
		}
	}
	if in.Kind != nil {
		k, err := ValidateKind(*in.Kind, false)
		if err != nil {
			return updatedDeviceFields{}, err
		}
		f.kind = k
		// 仅在设备类型相对原值发生实际变更时置为 manual。
		if f.kind != cur.Kind {
			f.kindSource = KindSourceManual
		}
	}
	if in.MAC != nil {
		m, err := NormalizeMAC(*in.MAC)
		if err != nil {
			return updatedDeviceFields{}, err
		}
		f.mac = m
		// 若新主 MAC 原先在 alias_macs 中，自动去重
		normAliases, aErr := NormalizeAliasMACs(f.mac, f.aliasMACs)
		if aErr != nil {
			return updatedDeviceFields{}, aErr
		}
		f.aliasMACs = normAliases
	}
	if in.AliasMACs != nil {
		normAliases, err := NormalizeAliasMACs(f.mac, *in.AliasMACs)
		if err != nil {
			return updatedDeviceFields{}, err
		}
		f.aliasMACs = normAliases
	}
	if in.IPs != nil {
		normIPs, err := NormalizeIPs(*in.IPs)
		if err != nil {
			return updatedDeviceFields{}, err
		}
		f.ips = normIPs
	}
	if in.ResetVendorAuto != nil && *in.ResetVendorAuto {
		// 用户主动点击「恢复自动识别」将 vendor_source 改回 oui 并立即尝试用 OUI 填充。
		f.vendor = ""
		f.vendorSource = VendorSourceOUI
		if f.mac != "" && !IsRandomizedMAC(f.mac) {
			if v := s.lookupOUI(f.mac); v != "" {
				f.vendor = truncateRunes(v, maxVendorLength)
			}
		}
	} else if in.Vendor != nil {
		v := strings.TrimSpace(*in.Vendor)
		if utf8.RuneCountInString(v) > maxVendorLength {
			return updatedDeviceFields{}, fmt.Errorf("%w: vendor exceeds %d characters", ErrInvalidInput, maxVendorLength)
		}
		// 用户清空 vendor 也视为手动编辑，vendor_source 保持 manual，OUI 不再回填。
		f.vendor = v
		f.vendorSource = VendorSourceManual
	}
	if in.ResetModelAuto != nil && *in.ResetModelAuto {
		f.model, f.modelSource = s.lookupObservedModelLocked(rec, f.mac, f.aliasMACs, f.ips)
	} else if in.Model != nil {
		m := strings.TrimSpace(*in.Model)
		if utf8.RuneCountInString(m) > maxModelLength {
			return updatedDeviceFields{}, fmt.Errorf("%w: model exceeds %d characters", ErrInvalidInput, maxModelLength)
		}
		f.model = m
		f.modelSource = ModelSourceManual
	}
	if in.ResetHostnameAuto != nil && *in.ResetHostnameAuto {
		f.hostname, f.hostnameSource = s.lookupObservedHostnameLocked(rec, f.mac, f.aliasMACs, f.ips)
	} else if in.Hostname != nil {
		rawHost := strings.TrimSpace(*in.Hostname)
		if utf8.RuneCountInString(rawHost) > maxHostnameLength {
			return updatedDeviceFields{}, fmt.Errorf("%w: hostname exceeds %d characters", ErrInvalidInput, maxHostnameLength)
		}
		// 用户清空 hostname 也视为手动编辑，hostname_source 保持 manual，发现流程不再回填。
		f.hostname = sanitizeHostname(rawHost)
		f.hostnameSource = HostnameSourceManual
	}
	if in.Notes != nil {
		f.notes = strings.TrimSpace(*in.Notes)
		if utf8.RuneCountInString(f.notes) > maxNotesLength {
			return updatedDeviceFields{}, fmt.Errorf("%w: notes exceeds %d characters", ErrInvalidInput, maxNotesLength)
		}
	}
	if in.Site != nil {
		f.site = strings.TrimSpace(*in.Site)
		if utf8.RuneCountInString(f.site) > maxSiteLength {
			return updatedDeviceFields{}, fmt.Errorf("%w: site exceeds %d characters", ErrInvalidInput, maxSiteLength)
		}
	}
	return f, nil
}

func applyUpdatedDeviceFields(rec *core.Record, f updatedDeviceFields) {
	rec.Set("name", f.name)
	rec.Set("name_source", f.nameSource)
	rec.Set("kind", f.kind)
	rec.Set("kind_source", f.kindSource)
	rec.Set("mac", f.mac)
	rec.Set("alias_macs", f.aliasMACs)
	rec.Set("mac_randomized", IsRandomizedMAC(f.mac))
	rec.Set("ips", f.ips)
	rec.Set("hostname", f.hostname)
	rec.Set("hostname_source", f.hostnameSource)
	rec.Set("vendor", f.vendor)
	rec.Set("vendor_source", f.vendorSource)
	rec.Set("model", f.model)
	rec.Set("model_source", f.modelSource)
	rec.Set("notes", f.notes)
	rec.Set("site", f.site)
}

// stripManualIPsFromDeviceDiscovered 在新设置的手动 IP 同时存在于本设备 discovered_ips 时清理重复项。
func stripManualIPsFromDeviceDiscovered(rec *core.Record, ips []string) {
	if len(ips) == 0 {
		return
	}
	dips := decodeDiscoveredIPsField(rec)
	if len(dips) == 0 {
		return
	}
	manualSet := make(map[string]struct{}, len(ips))
	for _, ipItem := range ips {
		manualSet[ipItem] = struct{}{}
	}
	kept := make([]DiscoveredIP, 0, len(dips))
	for _, d := range dips {
		if _, dup := manualSet[d.IP]; !dup {
			kept = append(kept, d)
		}
	}
	rec.Set("discovered_ips", kept)
}

// Delete 删除设备记录、在释放设备写锁后清理关联的光猫 device 凭据，并写入审计日志。
func (s *Service) Delete(ctx context.Context, actor, ip, id string) error {
	id = strings.TrimSpace(id)
	if id == "" {
		return ErrNotFound
	}

	s.ontConfigMu.Lock()
	defer s.ontConfigMu.Unlock()

	s.writeMu.Lock()
	rec, err := s.app.FindRecordById(collections.CollectionDevices, id)
	if err != nil {
		s.writeMu.Unlock()
		return ErrNotFound
	}
	name := rec.GetString("name")
	var oldSecretID string
	if prev := decodeStoredAdapterConfig(rec); prev != nil {
		oldSecretID = strings.TrimSpace(prev.PasswordSecretID)
	}

	// 先删设备记录释放引用检查并递增配置代数（令任何在途光猫刷新丢弃结果），再释放 writeMu 删除密钥。
	if err := s.app.Delete(rec); err != nil {
		s.writeMu.Unlock()
		return fmt.Errorf("delete device: %w", err)
	}
	s.ontConfigGen[id]++
	delete(s.ontLastAttempt, id)
	s.writeMu.Unlock()

	if oldSecretID != "" && s.secrets != nil {
		if dErr := s.secrets.Delete(ctx, actor, ip, oldSecretID); dErr != nil {
			s.logger.Warn("failed to delete ONT adapter secret after deleting device", "device_id", id, "error", dErr)
		}
	}

	audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
		Actor:  actor,
		Action: ActionDeviceDelete,
		Target: id,
		Result: audit.ResultOK,
		IP:     ip,
		Detail: map[string]any{
			"name": name,
		},
	})
	return nil
}

// checkUniquenessLocked 校验主 MAC、全部 alias_macs 与手动 IP 的全局唯一性（冲突返回 ErrConflict / 409）。
func (s *Service) checkUniquenessLocked(col *core.Collection, excludeID, mac string, aliasMACs, ips []string) error {
	wantMACs := make(map[string]struct{}, 1+len(aliasMACs))
	if mac != "" {
		wantMACs[mac] = struct{}{}
	}
	for _, am := range aliasMACs {
		if norm, err := NormalizeMAC(am); err == nil && norm != "" {
			wantMACs[norm] = struct{}{}
		}
	}

	wantIPs := make(map[string]struct{}, len(ips))
	for _, addr := range ips {
		wantIPs[addr] = struct{}{}
	}

	if len(wantMACs) == 0 && len(wantIPs) == 0 {
		return nil
	}

	var all []*core.Record
	if err := s.app.RecordQuery(col).All(&all); err != nil {
		return fmt.Errorf("check device uniqueness: %w", err)
	}
	for _, r := range all {
		if r.Id == excludeID {
			continue
		}
		if len(wantMACs) > 0 {
			if existingMAC, err := NormalizeMAC(r.GetString("mac")); err == nil && existingMAC != "" {
				if _, conflict := wantMACs[existingMAC]; conflict {
					return fmt.Errorf("%w: MAC address %q is already assigned to device %q (%s)",
						ErrConflict, existingMAC, r.GetString("name"), r.Id)
				}
			}
			for _, existingAlias := range decodeStringArrayField(r, "alias_macs") {
				if normAlias, err := NormalizeMAC(existingAlias); err == nil && normAlias != "" {
					if _, conflict := wantMACs[normAlias]; conflict {
						return fmt.Errorf("%w: MAC address %q is already assigned as alias to device %q (%s)",
							ErrConflict, normAlias, r.GetString("name"), r.Id)
					}
				}
			}
		}
		if len(wantIPs) > 0 {
			for _, existingIP := range decodeStringArrayField(r, "ips") {
				norm, err := NormalizeIP(existingIP)
				if err != nil {
					norm = existingIP
				}
				if _, conflict := wantIPs[norm]; conflict {
					return fmt.Errorf("%w: IP address %q is already assigned to device %q (%s)",
						ErrConflict, norm, r.GetString("name"), r.Id)
				}
			}
		}
	}
	return nil
}

type storedAdapterConfig struct {
	Adapter                string            `json:"adapter"`
	Address                string            `json:"address"`
	Username               string            `json:"username"`
	AccountType            string            `json:"account_type,omitempty"`
	PasswordSecretID       string            `json:"password_secret_id,omitempty"`
	PollIntervalSec        int               `json:"poll_interval_sec"`
	LowRxPowerThresholdDBm float64           `json:"low_rx_power_threshold_dbm"`
	Enabled                bool              `json:"enabled"`
	FirmwareFamily         string            `json:"firmware_family,omitempty"`
	LoginPath              string            `json:"login_path,omitempty"`
	ResolvedEndpoints      map[string]string `json:"resolved_endpoints,omitempty"`
}

func decodeStoredAdapterConfig(r *core.Record) *storedAdapterConfig {
	raw := strings.TrimSpace(r.GetString("adapter_config"))
	if raw == "" || raw == "null" {
		return nil
	}
	var cfg storedAdapterConfig
	if err := json.Unmarshal([]byte(raw), &cfg); err != nil {
		return nil
	}
	if cfg.Adapter == "" && cfg.Address == "" && cfg.Username == "" && cfg.PasswordSecretID == "" {
		return nil
	}
	return &cfg
}

func decodeAdapterStatus(r *core.Record) *AdapterStatus {
	raw := strings.TrimSpace(r.GetString("adapter_status"))
	if raw == "" || raw == "null" {
		return nil
	}
	var st AdapterStatus
	if err := json.Unmarshal([]byte(raw), &st); err != nil {
		return nil
	}
	if st.State == "" && st.LastReadAt == "" && st.ErrorCategory == "" {
		return nil
	}
	return &st
}

func recordToDTO(r *core.Record) DeviceDTO {
	kind := r.GetString("kind")
	if kind == "" {
		kind = KindClient
	}
	source := r.GetString("source")
	confirmed := r.GetBool("confirmed")
	if source == "" {
		source = SourceManual
		confirmed = true
	}
	ips := decodeStringArrayField(r, "ips")
	if ips == nil {
		ips = []string{}
	}
	aliasMACs := decodeStringArrayField(r, "alias_macs")
	if aliasMACs == nil {
		aliasMACs = []string{}
	}
	discoveredIPs := decodeDiscoveredIPsField(r)
	caps := decodeStringArrayField(r, "capabilities")
	firstSeen := ""
	if dt := r.GetDateTime("first_seen"); !dt.IsZero() {
		firstSeen = dt.String()
	}
	lastSeen := ""
	if dt := r.GetDateTime("last_seen"); !dt.IsZero() {
		lastSeen = dt.String()
	}

	var adapterCfgView *AdapterConfigView
	if sc := decodeStoredAdapterConfig(r); sc != nil {
		acctType := strings.TrimSpace(sc.AccountType)
		if acctType == "" {
			acctType = "user"
		}
		adapterCfgView = &AdapterConfigView{
			Adapter:                sc.Adapter,
			Address:                sc.Address,
			Username:               sc.Username,
			AccountType:            acctType,
			PasswordSet:            strings.TrimSpace(sc.PasswordSecretID) != "",
			PollIntervalSec:        sc.PollIntervalSec,
			LowRxPowerThresholdDBm: sc.LowRxPowerThresholdDBm,
			Enabled:                sc.Enabled,
		}
	}

	return DeviceDTO{
		ID:             r.Id,
		Name:           r.GetString("name"),
		NameSource:     r.GetString("name_source"),
		Kind:           kind,
		KindSource:     r.GetString("kind_source"),
		MAC:            r.GetString("mac"),
		AliasMACs:      aliasMACs,
		IPs:            ips,
		DiscoveredIPs:  discoveredIPs,
		Source:         source,
		Confirmed:      confirmed,
		Hostname:       r.GetString("hostname"),
		HostnameSource: r.GetString("hostname_source"),
		MACRandomized:  r.GetBool("mac_randomized"),
		Vendor:         r.GetString("vendor"),
		VendorSource:   r.GetString("vendor_source"),
		Model:          r.GetString("model"),
		ModelSource:    r.GetString("model_source"),
		Adapter:        r.GetString("adapter"),
		AdapterConfig:  adapterCfgView,
		AdapterStatus:  decodeAdapterStatus(r),
		Capabilities:   caps,
		FirstSeen:      firstSeen,
		LastSeen:       lastSeen,
		Notes:          r.GetString("notes"),
		Site:           r.GetString("site"),
		Created:        r.GetDateTime("created").String(),
		Updated:        r.GetDateTime("updated").String(),
	}
}

func decodeStringArrayField(r *core.Record, field string) []string {
	raw := strings.TrimSpace(r.GetString(field))
	if raw == "" || raw == "null" {
		return nil
	}
	var out []string
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		return nil
	}
	return out
}

func isUniqueConstraintErr(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "unique") || strings.Contains(msg, "constraint failed")
}
