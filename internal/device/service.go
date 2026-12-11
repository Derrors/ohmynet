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
	"github.com/Derrors/ohmynet/internal/core/notify"
	"github.com/Derrors/ohmynet/internal/netx"
	"github.com/Derrors/ohmynet/migrations"

	"ganigeorgiev.com/pocketbase/dbx"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

// ServiceConfig 配置设备服务依赖。
type ServiceConfig struct {
	App           core.App
	Audit         *audit.Service
	Secrets       SecretManager
	Notifier      notify.Notifier
	Logger        *slog.Logger
	NetMgr        *netx.Manager
	OUILookup     OUILookupFunc
	DiscoveryDeps DiscoveryRunnerDeps
	ONTFactory    ONTAdapterFactory
	Netdiag       NetdiagTopologyProvider
	Clock         func() time.Time
}

// Service 管理受管设备清单（CRUD、唯一性校验、发现观测合并、待确认与忽略流程、光猫适配器、拓扑、调度与审计）。
type Service struct {
	app        core.App
	audit      *audit.Service
	secrets    SecretManager
	notifier   notify.Notifier
	logger     *slog.Logger
	netMgr     *netx.Manager
	ouiLookup  OUILookupFunc
	ontFactory ONTAdapterFactory
	now        func() time.Time

	netdiagMu sync.RWMutex
	netdiag   NetdiagTopologyProvider

	writeMu sync.Mutex

	trafficHintMu       sync.RWMutex
	unmatchedTrafficIPs []string

	discDepsMu sync.RWMutex
	discDeps   DiscoveryRunnerDeps
	discState  discoveryState

	ontPollMu      sync.Mutex
	ontAlertMu     sync.Mutex
	ontAlertActive map[string]bool

	schedMu       sync.Mutex
	schedCancel   context.CancelFunc
	schedDone     chan struct{}
	ontSchedDone  chan struct{}
	schedReset    chan struct{}
	ontSchedReset chan struct{}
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
	return &Service{
		app:            cfg.App,
		audit:          cfg.Audit,
		secrets:        cfg.Secrets,
		notifier:       notifier,
		logger:         logger,
		netMgr:         cfg.NetMgr,
		ouiLookup:      cfg.OUILookup,
		ontFactory:     cfg.ONTFactory,
		netdiag:        cfg.Netdiag,
		now:            nowFn,
		discDeps:       cfg.DiscoveryDeps,
		ontAlertActive: make(map[string]bool),
		schedReset:     make(chan struct{}, 1),
		ontSchedReset:  make(chan struct{}, 1),
	}, nil
}

// SetOUILookup 动态注入或替换 OUI 厂商查询函数。
func (s *Service) SetOUILookup(fn OUILookupFunc) {
	s.writeMu.Lock()
	s.ouiLookup = fn
	s.writeMu.Unlock()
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

// UnmatchedTrafficIPs 返回最近一轮发现中「有流量但邻居表与设备清单中不存在」的源 IP 提示列表（§3.1 #4）。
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
	col, err := s.app.FindCollectionByNameOrId(migrations.CollectionDevices)
	if err != nil {
		return nil, fmt.Errorf("find %s collection: %w", migrations.CollectionDevices, err)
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
	rec, err := s.app.FindRecordById(migrations.CollectionDevices, id)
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
	vendor := strings.TrimSpace(in.Vendor)
	if utf8.RuneCountInString(vendor) > maxVendorLength {
		return nil, fmt.Errorf("%w: vendor exceeds %d characters", ErrInvalidInput, maxVendorLength)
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

	col, err := s.app.FindCollectionByNameOrId(migrations.CollectionDevices)
	if err != nil {
		return nil, fmt.Errorf("find %s collection: %w", migrations.CollectionDevices, err)
	}
	if err := s.checkUniquenessLocked(col, "", mac, ips); err != nil {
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

	rec := core.NewRecord(col)
	rec.Set("name", name)
	rec.Set("kind", kind)
	rec.Set("mac", mac)
	rec.Set("ips", ips)
	rec.Set("discovered_ips", []DiscoveredIP{})
	rec.Set("source", SourceManual)
	rec.Set("confirmed", true)
	rec.Set("mac_randomized", randomized)
	rec.Set("vendor", vendor)
	rec.Set("vendor_source", vendorSource)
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
	s.recordAudit(ctx, audit.Event{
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

	col, err := s.app.FindCollectionByNameOrId(migrations.CollectionDevices)
	if err != nil {
		return nil, fmt.Errorf("find %s collection: %w", migrations.CollectionDevices, err)
	}
	rec, err := s.app.FindRecordById(col, id)
	if err != nil {
		return nil, ErrNotFound
	}

	cur := recordToDTO(rec)
	name := cur.Name
	kind := cur.Kind
	mac := cur.MAC
	ips := cur.IPs
	vendor := cur.Vendor
	vendorSource := cur.VendorSource
	notes := cur.Notes
	site := cur.Site

	if in.Name != nil {
		name = strings.TrimSpace(*in.Name)
		if name == "" {
			return nil, fmt.Errorf("%w: name cannot be empty", ErrInvalidInput)
		}
		if utf8.RuneCountInString(name) > maxNameLength {
			return nil, fmt.Errorf("%w: name exceeds %d characters", ErrInvalidInput, maxNameLength)
		}
	}
	if in.Kind != nil {
		k, err := ValidateKind(*in.Kind, false)
		if err != nil {
			return nil, err
		}
		kind = k
	}
	if in.MAC != nil {
		m, err := NormalizeMAC(*in.MAC)
		if err != nil {
			return nil, err
		}
		mac = m
	}
	if in.IPs != nil {
		normIPs, err := NormalizeIPs(*in.IPs)
		if err != nil {
			return nil, err
		}
		ips = normIPs
	}
	if in.Vendor != nil {
		v := strings.TrimSpace(*in.Vendor)
		if utf8.RuneCountInString(v) > maxVendorLength {
			return nil, fmt.Errorf("%w: vendor exceeds %d characters", ErrInvalidInput, maxVendorLength)
		}
		vendor = v
		if vendor != "" {
			vendorSource = VendorSourceManual
		} else {
			vendorSource = ""
		}
	}
	if in.Notes != nil {
		notes = strings.TrimSpace(*in.Notes)
		if utf8.RuneCountInString(notes) > maxNotesLength {
			return nil, fmt.Errorf("%w: notes exceeds %d characters", ErrInvalidInput, maxNotesLength)
		}
	}
	if in.Site != nil {
		site = strings.TrimSpace(*in.Site)
		if utf8.RuneCountInString(site) > maxSiteLength {
			return nil, fmt.Errorf("%w: site exceeds %d characters", ErrInvalidInput, maxSiteLength)
		}
	}

	if err := s.checkUniquenessLocked(col, rec.Id, mac, ips); err != nil {
		return nil, err
	}

	rec.Set("name", name)
	rec.Set("kind", kind)
	rec.Set("mac", mac)
	rec.Set("mac_randomized", IsRandomizedMAC(mac))
	rec.Set("ips", ips)
	rec.Set("vendor", vendor)
	rec.Set("vendor_source", vendorSource)
	rec.Set("notes", notes)
	rec.Set("site", site)

	// 若新设置的手动 IP 也在本设备的 discovered_ips 中，从 discovered_ips 清理避免重复。
	if len(ips) > 0 {
		dips := decodeDiscoveredIPsField(rec)
		if len(dips) > 0 {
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
	}

	if err := s.app.Save(rec); err != nil {
		if isUniqueConstraintErr(err) {
			return nil, fmt.Errorf("%w: MAC address %q is already in use", ErrConflict, mac)
		}
		return nil, fmt.Errorf("update device: %w", err)
	}

	if err := s.stripManualIPsFromOtherDiscoveredLocked(col, rec.Id, ips); err != nil {
		s.logger.Warn("failed to strip manual IPs from other discovered devices", "device_id", rec.Id, "error", err)
	}

	dto := recordToDTO(rec)
	s.recordAudit(ctx, audit.Event{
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

// Delete 删除设备记录并写入审计日志。
func (s *Service) Delete(ctx context.Context, actor, ip, id string) error {
	id = strings.TrimSpace(id)
	if id == "" {
		return ErrNotFound
	}

	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	rec, err := s.app.FindRecordById(migrations.CollectionDevices, id)
	if err != nil {
		return ErrNotFound
	}
	name := rec.GetString("name")
	if err := s.app.Delete(rec); err != nil {
		return fmt.Errorf("delete device: %w", err)
	}

	s.recordAudit(ctx, audit.Event{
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

func (s *Service) checkUniquenessLocked(col *core.Collection, excludeID, mac string, ips []string) error {
	if mac != "" {
		q := s.app.RecordQuery(col).Where(dbx.HashExp{"mac": mac})
		if excludeID != "" {
			q = q.AndWhere(dbx.NewExp("id != {:id}", dbx.Params{"id": excludeID}))
		}
		var dup []*core.Record
		if err := q.Limit(1).All(&dup); err != nil {
			return fmt.Errorf("check device mac uniqueness: %w", err)
		}
		if len(dup) > 0 {
			return fmt.Errorf("%w: MAC address %q is already assigned to device %q (%s)",
				ErrConflict, mac, dup[0].GetString("name"), dup[0].Id)
		}
	}

	if len(ips) == 0 {
		return nil
	}

	want := make(map[string]struct{}, len(ips))
	for _, addr := range ips {
		want[addr] = struct{}{}
	}

	var all []*core.Record
	if err := s.app.RecordQuery(col).All(&all); err != nil {
		return fmt.Errorf("check device IP uniqueness: %w", err)
	}
	for _, r := range all {
		if r.Id == excludeID {
			continue
		}
		for _, existingIP := range decodeStringArrayField(r, "ips") {
			norm, err := NormalizeIP(existingIP)
			if err != nil {
				norm = existingIP
			}
			if _, conflict := want[norm]; conflict {
				return fmt.Errorf("%w: IP address %q is already assigned to device %q (%s)",
					ErrConflict, norm, r.GetString("name"), r.Id)
			}
		}
	}
	return nil
}

type storedAdapterConfig struct {
	Adapter                string  `json:"adapter"`
	Address                string  `json:"address"`
	Username               string  `json:"username"`
	PasswordSecretID       string  `json:"password_secret_id,omitempty"`
	PollIntervalSec        int     `json:"poll_interval_sec"`
	LowRxPowerThresholdDBm float64 `json:"low_rx_power_threshold_dbm"`
	Enabled                bool    `json:"enabled"`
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
		adapterCfgView = &AdapterConfigView{
			Adapter:                sc.Adapter,
			Address:                sc.Address,
			Username:               sc.Username,
			PasswordSet:            strings.TrimSpace(sc.PasswordSecretID) != "",
			PollIntervalSec:        sc.PollIntervalSec,
			LowRxPowerThresholdDBm: sc.LowRxPowerThresholdDBm,
			Enabled:                sc.Enabled,
		}
	}

	return DeviceDTO{
		ID:            r.Id,
		Name:          r.GetString("name"),
		Kind:          kind,
		MAC:           r.GetString("mac"),
		IPs:           ips,
		DiscoveredIPs: discoveredIPs,
		Source:        source,
		Confirmed:     confirmed,
		Hostname:      r.GetString("hostname"),
		MACRandomized: r.GetBool("mac_randomized"),
		Vendor:        r.GetString("vendor"),
		VendorSource:  r.GetString("vendor_source"),
		Adapter:       r.GetString("adapter"),
		AdapterConfig: adapterCfgView,
		AdapterStatus: decodeAdapterStatus(r),
		Capabilities:  caps,
		FirstSeen:     firstSeen,
		LastSeen:      lastSeen,
		Notes:         r.GetString("notes"),
		Site:          r.GetString("site"),
		Created:       r.GetDateTime("created").String(),
		Updated:       r.GetDateTime("updated").String(),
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

func (s *Service) recordAudit(ctx context.Context, ev audit.Event) {
	if s.audit == nil {
		return
	}
	if err := s.audit.Record(ctx, ev); err != nil {
		s.logger.Warn("failed to record device audit event", "action", ev.Action, "target", ev.Target, "error", err)
	}
}
