package device

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/Derrors/ohmynet/internal/core/audit"
	"github.com/Derrors/ohmynet/internal/core/collections"
	"github.com/Derrors/ohmynet/internal/core/schedule"
	"github.com/Derrors/ohmynet/internal/netx"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

const (
	// activeQueryMinInterval 强制执行主动查询频率上限：mDNS 与 SSDP 主动查询合计每分钟最多 1 次。
	activeQueryMinInterval = 60 * time.Second
	// subnetScanManualMinInterval 强制执行手动触发子网主动探测的最小冷却间隔（5 分钟）。
	subnetScanManualMinInterval = 300 * time.Second
	defaultTrafficWindow        = 10 * time.Minute
)

// ErrDiscoveryDisabled 表示设备发现总开关处于关闭状态。
var ErrDiscoveryDisabled = errors.New("device discovery is disabled")

// SourceRunStats 表示单个发现来源单轮运行的脱敏统计计数。
type SourceRunStats struct {
	TotalRows         int `json:"total_rows,omitempty"`
	AcceptedRows      int `json:"accepted_rows,omitempty"`
	RejectedLocations int `json:"rejected_locations,omitempty"`
	LinkLocalRows     int `json:"link_local_rows,omitempty"`
	CacheHits         int `json:"cache_hits,omitempty"`
	QueriesSent       int `json:"queries_sent,omitempty"`
	PacketsReceived   int `json:"packets_received,omitempty"`
}

// DiscoveryRunnerDeps 注入各发现来源实现，保持 device 包不反向依赖 discovery/traffic 子包。
type DiscoveryRunnerDeps struct {
	SubnetScan func(ctx context.Context, ifaceName string, now time.Time) (SourceRunStats, error)
	Neighbors  func(ctx context.Context, ifaceName string, now time.Time) ([]ObservationInput, SourceRunStats, error)
	LocalHost  func(ctx context.Context, ifaceName string, now time.Time) ([]ObservationInput, error)
	MDNS       func(ctx context.Context, ifaceName string, now time.Time) ([]ObservationInput, SourceRunStats, error)
	SSDP       func(ctx context.Context, ifaceName string, now time.Time) ([]ObservationInput, SourceRunStats, error)
	PTR        func(ctx context.Context, ifaceName string, ips []string, now time.Time) ([]ObservationInput, SourceRunStats, error)
	Traffic    func(ctx context.Context, window time.Duration, now time.Time) ([]ObservationInput, error)
}

// DiscoveryRunSummary 记录单轮发现的脱敏汇总统计（不含任何 MAC 或 IP 明细）。
type DiscoveryRunSummary struct {
	RunAt                   string         `json:"run_at"`
	DurationMS              int64          `json:"duration_ms"`
	ActiveQueried           bool           `json:"active_queried"`
	ActiveRateLimited       bool           `json:"active_rate_limited"`
	SubnetScanned           bool           `json:"subnet_scanned"`
	SubnetScanRateLimited   bool           `json:"subnet_scan_rate_limited"`
	SubnetScanStats         SourceRunStats `json:"subnet_scan_stats"`
	NeighborStats           SourceRunStats `json:"neighbor_stats"`
	MDNSStats               SourceRunStats `json:"mdns_stats"`
	SSDPStats               SourceRunStats `json:"ssdp_stats"`
	PTRStats                SourceRunStats `json:"ptr_stats"`
	TrafficRows             int            `json:"traffic_rows"`
	CreatedDevices          int            `json:"created_devices"`
	UpdatedDevices          int            `json:"updated_devices"`
	IgnoredMACs             int            `json:"ignored_macs"`
	IPMoves                 int            `json:"ip_moves"`
	ExpiredIPs              int            `json:"expired_ips"`
	ConflictCount           int            `json:"conflict_count"`
	UnmatchedTrafficIPCount int            `json:"unmatched_traffic_ip_count"`
	SourceErrors            []string       `json:"source_errors,omitempty"`
}

// DiscoveryStatusDTO 返回给前端与状态接口的脱敏发现运行态。
type DiscoveryStatusDTO struct {
	Settings               DiscoverySettings    `json:"settings"`
	Running                bool                 `json:"running"`
	LastRun                *DiscoveryRunSummary `json:"last_run,omitempty"`
	LastActiveQueryAt      string               `json:"last_active_query_at,omitempty"`
	LastSubnetScanAt       string               `json:"last_subnet_scan_at,omitempty"`
	TotalRejectedSSDP      int64                `json:"total_rejected_ssdp_locations"`
	TotalRuns              int64                `json:"total_runs"`
	TotalActiveRounds      int64                `json:"total_active_rounds"`
	TotalSubnetScanRounds  int64                `json:"total_subnet_scan_rounds"`
	AvailableInterfaces    []string             `json:"available_interfaces"`
	DefaultEgressInterface string               `json:"default_egress_interface,omitempty"`
}

type discoveryState struct {
	mu                    sync.Mutex
	running               bool
	lastActiveQueryAt     time.Time
	lastSubnetScanAt      time.Time
	lastPruneAt           time.Time
	lastRun               *DiscoveryRunSummary
	totalRejectedSSDP     int64
	totalRuns             int64
	totalActiveRounds     int64
	totalSubnetScanRounds int64
}

// SetDiscoveryDeps 注入发现来源实现（通常在 server 启动时调用）。
func (s *Service) SetDiscoveryDeps(deps DiscoveryRunnerDeps) {
	s.discDepsMu.Lock()
	s.discDeps = deps
	s.discDepsMu.Unlock()
}

func (s *Service) getDiscoveryDeps() DiscoveryRunnerDeps {
	s.discDepsMu.RLock()
	defer s.discDepsMu.RUnlock()
	return s.discDeps
}

// Start 启动设备发现、光猫适配器与 UPnP 端口映射续租后台调度器（相应开关关闭时零发包）。
func (s *Service) Start(ctx context.Context) {
	s.discRunner.Start(ctx, "device.discovery", s.logger, s.discoveryLoop)
	s.ontRunner.StartLoop(ctx, schedule.LoopOptions{
		Name:     "device.ont_poll",
		Interval: time.Minute,
		Wake:     s.ontSchedReset,
		Logger:   s.logger,
	}, s.PollONTAdaptersOnce)
	s.pmRunner.Start(ctx, "device.port_mapping", s.logger, s.portMappingLoop)
}

// Stop 停止设备发现、光猫适配器与端口映射后台轮询并等待所有协程安全退出。
func (s *Service) Stop() {
	s.discRunner.Stop()
	s.ontRunner.Stop()
	s.pmRunner.Stop()
}

func (s *Service) signalPortMappingReset() {
	select {
	case s.pmSchedReset <- struct{}{}:
	default:
	}
}

func (s *Service) signalONTSchedReset() {
	select {
	case s.ontSchedReset <- struct{}{}:
	default:
	}
}

func (s *Service) signalSchedulerReset() {
	select {
	case s.schedReset <- struct{}{}:
	default:
	}
	s.signalONTSchedReset()
}

func (s *Service) discoveryLoop(ctx context.Context) {
	for {
		st := s.GetDiscoverySettings()
		if !st.Enabled {
			// 总开关关闭时绝不执行任何查询，仅等待停止或设置变更信号。
			select {
			case <-ctx.Done():
				return
			case <-s.schedReset:
				continue
			}
		}

		interval := time.Duration(st.NeighborIntervalSec) * time.Second
		if interval < time.Duration(minNeighborIntervalSec)*time.Second {
			interval = time.Duration(minNeighborIntervalSec) * time.Second
		}

		// 立即跑一轮（主动查询仍受 ActiveIntervalSec 与每分钟上限约束）
		_, _ = s.RunDiscoveryTick(ctx, false)

		timer := time.NewTimer(interval)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-s.schedReset:
			timer.Stop()
			continue
		case <-timer.C:
		}
	}
}

// RunDiscoveryNow 由管理员手动触发一轮发现（要求总开关已开启；主动查询依然严格受每分钟 1 次上限约束）。
func (s *Service) RunDiscoveryNow(ctx context.Context, actor, ip string) (*DiscoveryRunSummary, error) {
	st := s.GetDiscoverySettings()
	if !st.Enabled {
		return nil, ErrDiscoveryDisabled
	}
	sum, err := s.RunDiscoveryTick(ctx, true)
	if err != nil {
		return nil, err
	}
	audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
		Actor:  actor,
		Action: ActionDiscoveryRun,
		Target: DiscoverySettingsKey,
		Result: audit.ResultOK,
		IP:     ip,
		Detail: map[string]any{
			"active_queried":           sum.ActiveQueried,
			"active_rate_limited":      sum.ActiveRateLimited,
			"subnet_scanned":           sum.SubnetScanned,
			"subnet_scan_rate_limited": sum.SubnetScanRateLimited,
			"created_devices":          sum.CreatedDevices,
			"updated_devices":          sum.UpdatedDevices,
		},
	})
	return sum, nil
}

// RunDiscoveryTick 执行单实例保护的一轮设备发现：
//   - 总开关关闭时立即返回（不发任何报文）；
//   - 单实例互斥，避免重叠执行；
//   - 主动查询（mDNS + SSDP）合并计频，任何情况下每分钟最多 1 次；
//   - 单个来源失败不影响其余来源；每轮仅输出 1 条不含 MAC/IP 的汇总 debug 日志。
func (s *Service) RunDiscoveryTick(ctx context.Context, manual bool) (*DiscoveryRunSummary, error) {
	st := s.GetDiscoverySettings()
	if !st.Enabled {
		return nil, ErrDiscoveryDisabled
	}

	now := s.now().UTC()
	slot, err := s.acquireDiscoveryTickSlot(st, now, manual)
	if err != nil {
		return nil, err
	}
	defer func() {
		s.discState.mu.Lock()
		s.discState.running = false
		s.discState.mu.Unlock()
	}()

	start := time.Now()
	sum := &DiscoveryRunSummary{
		RunAt:                 now.Format(time.RFC3339),
		ActiveQueried:         slot.runActive,
		ActiveRateLimited:     slot.activeRateLimited,
		SubnetScanned:         slot.runSubnetScan,
		SubnetScanRateLimited: slot.subnetScanRateLimited,
	}
	allObs := s.collectDiscoveryObservations(ctx, st, now, slot.runActive, slot.runSubnetScan, sum)
	gatewayIPs := s.resolveDiscoveryGatewayIPs(st.Interface)

	mergeRes, err := s.ApplyObservations(ctx, allObs, MergeOptions{
		Now:        now,
		IPv4TTL:    st.ipv4TTL(),
		IPv6TTL:    st.ipv6TTL(),
		GatewayIPs: gatewayIPs,
	})
	if err != nil {
		return nil, err
	}

	if slot.needPrune {
		if _, pErr := s.PruneOldObservations(ctx, DefaultObservationRetentionDays); pErr != nil {
			sum.SourceErrors = append(sum.SourceErrors, "prune: "+pErr.Error())
		}
	}

	sum.DurationMS = time.Since(start).Milliseconds()
	sum.CreatedDevices = mergeRes.CreatedDevices
	sum.UpdatedDevices = mergeRes.UpdatedDevices
	sum.IgnoredMACs = mergeRes.IgnoredMACs
	sum.IPMoves = mergeRes.IPMoves
	sum.ExpiredIPs = mergeRes.ExpiredIPs
	sum.ConflictCount = len(mergeRes.Conflicts)
	sum.UnmatchedTrafficIPCount = len(mergeRes.UnmatchedTrafficIPs)

	s.recordDiscoveryRunStats(sum, slot.runActive, slot.runSubnetScan)
	return sum, nil
}

type discoveryTickSlot struct {
	runActive             bool
	activeRateLimited     bool
	runSubnetScan         bool
	subnetScanRateLimited bool
	needPrune             bool
}

func (s *Service) acquireDiscoveryTickSlot(st DiscoverySettings, now time.Time, manual bool) (discoveryTickSlot, error) {
	s.discState.mu.Lock()
	defer s.discState.mu.Unlock()

	if s.discState.running {
		return discoveryTickSlot{}, fmt.Errorf("%w: discovery run already in progress", ErrConflict)
	}
	s.discState.running = true

	var slot discoveryTickSlot
	// 判断本轮是否允许发起主动查询（mDNS / SSDP / PTR）
	wantActive := st.MDNSEnabled || st.SSDPEnabled || st.PTREnabled
	if wantActive {
		minGap := activeQueryMinInterval
		if !manual {
			cfgGap := time.Duration(st.ActiveIntervalSec) * time.Second
			if cfgGap > minGap {
				minGap = cfgGap
			}
		}
		if s.discState.lastActiveQueryAt.IsZero() || now.Sub(s.discState.lastActiveQueryAt) >= minGap {
			slot.runActive = true
			s.discState.lastActiveQueryAt = now
		} else if manual {
			slot.activeRateLimited = true
		}
	}

	// 判断本轮是否允许发起受控低频同网段主动探测（手动最小冷却 5 分钟，后台最小 10 分钟/按配置周期）
	if st.SubnetScanEnabled {
		minGap := subnetScanManualMinInterval
		if !manual {
			cfgGap := time.Duration(st.SubnetScanIntervalSec) * time.Second
			minBg := time.Duration(MinSubnetScanIntervalSec) * time.Second
			if cfgGap < minBg {
				cfgGap = minBg
			}
			minGap = cfgGap
		}
		if s.discState.lastSubnetScanAt.IsZero() || now.Sub(s.discState.lastSubnetScanAt) >= minGap {
			slot.runSubnetScan = true
			s.discState.lastSubnetScanAt = now
		} else if manual {
			slot.subnetScanRateLimited = true
		}
	}

	slot.needPrune = s.discState.lastPruneAt.IsZero() || now.Sub(s.discState.lastPruneAt) >= 6*time.Hour
	if slot.needPrune {
		s.discState.lastPruneAt = now
	}
	return slot, nil
}

func (s *Service) collectDiscoveryObservations(ctx context.Context, st DiscoverySettings, now time.Time, runActive, runSubnetScan bool, sum *DiscoveryRunSummary) []ObservationInput {
	deps := s.getDiscoveryDeps()
	allObs := make([]ObservationInput, 0, 32)

	// 若开启受控子网主动探测且本轮命中周期：先触发内核 ARP 解析，再立即读取邻居表以在同一轮收敛新发现设备。
	if runSubnetScan && st.SubnetScanEnabled && deps.SubnetScan != nil {
		sst, err := deps.SubnetScan(ctx, st.Interface, now)
		sum.SubnetScanStats = sst
		if err != nil {
			sum.SourceErrors = append(sum.SourceErrors, "subnet_scan: "+err.Error())
		}
	}

	if st.NeighborEnabled && deps.Neighbors != nil {
		obs, nst, err := deps.Neighbors(ctx, st.Interface, now)
		sum.NeighborStats = nst
		if err != nil {
			sum.SourceErrors = append(sum.SourceErrors, "neighbor: "+err.Error())
		} else {
			allObs = append(allObs, obs...)
		}
	}
	if st.NeighborEnabled && deps.LocalHost != nil {
		if obs, err := deps.LocalHost(ctx, st.Interface, now); err == nil && len(obs) > 0 {
			allObs = append(allObs, obs...)
		}
	}
	if runActive && st.MDNSEnabled && deps.MDNS != nil {
		obs, mst, err := deps.MDNS(ctx, st.Interface, now)
		sum.MDNSStats = mst
		if err != nil {
			sum.SourceErrors = append(sum.SourceErrors, "mdns: "+err.Error())
		} else {
			allObs = append(allObs, obs...)
		}
	}
	if runActive && st.SSDPEnabled && deps.SSDP != nil {
		obs, sst, err := deps.SSDP(ctx, st.Interface, now)
		sum.SSDPStats = sst
		if err != nil {
			sum.SourceErrors = append(sum.SourceErrors, "ssdp: "+err.Error())
		} else {
			allObs = append(allObs, obs...)
		}
	}
	if runActive && st.PTREnabled && deps.PTR != nil {
		ptrIPs := s.collectPTRCandidateIPs(allObs)
		if len(ptrIPs) > 0 {
			obs, pst, err := deps.PTR(ctx, st.Interface, ptrIPs, now)
			sum.PTRStats = pst
			if err != nil {
				sum.SourceErrors = append(sum.SourceErrors, "ptr: "+err.Error())
			} else {
				allObs = append(allObs, obs...)
			}
		}
	}
	if st.TrafficEnabled && deps.Traffic != nil {
		obs, err := deps.Traffic(ctx, defaultTrafficWindow, now)
		if err != nil {
			sum.SourceErrors = append(sum.SourceErrors, "traffic: "+err.Error())
		} else {
			sum.TrafficRows = len(obs)
			allObs = append(allObs, obs...)
		}
	}
	return allObs
}

func (s *Service) resolveDiscoveryGatewayIPs(iface string) []string {
	var gatewayIPs []string
	if s.netMgr == nil {
		return nil
	}
	if eg, egErr := s.netMgr.PhysicalEgressFor(iface); egErr == nil && eg != nil {
		if eg.GatewayV4.IsValid() {
			gatewayIPs = append(gatewayIPs, eg.GatewayV4.Unmap().String())
		}
		if eg.GatewayV6.IsValid() && !eg.GatewayV6.IsLinkLocalUnicast() {
			gatewayIPs = append(gatewayIPs, eg.GatewayV6.Unmap().String())
		}
	}
	return gatewayIPs
}

func (s *Service) recordDiscoveryRunStats(sum *DiscoveryRunSummary, runActive, runSubnetScan bool) {
	s.discState.mu.Lock()
	copySum := *sum
	s.discState.lastRun = &copySum
	s.discState.totalRuns++
	if runActive {
		s.discState.totalActiveRounds++
	}
	if runSubnetScan {
		s.discState.totalSubnetScanRounds++
	}
	s.discState.totalRejectedSSDP += int64(sum.SSDPStats.RejectedLocations)
	s.discState.mu.Unlock()

	// 每轮仅输出一条汇总 debug 日志，严禁含任何 MAC 或 IP 明细。
	s.logger.Debug("device discovery round completed",
		"duration_ms", sum.DurationMS,
		"active_queried", sum.ActiveQueried,
		"subnet_scanned", sum.SubnetScanned,
		"subnet_scan_probes", sum.SubnetScanStats.QueriesSent,
		"neighbor_accepted", sum.NeighborStats.AcceptedRows,
		"mdns_accepted", sum.MDNSStats.AcceptedRows,
		"ssdp_accepted", sum.SSDPStats.AcceptedRows,
		"ssdp_rejected_locations", sum.SSDPStats.RejectedLocations,
		"ptr_accepted", sum.PTRStats.AcceptedRows,
		"traffic_rows", sum.TrafficRows,
		"created_devices", sum.CreatedDevices,
		"updated_devices", sum.UpdatedDevices,
		"expired_ips", sum.ExpiredIPs,
		"conflicts", sum.ConflictCount,
		"errors", len(sum.SourceErrors),
	)
}

// collectPTRCandidateIPs 从当前轮已采集观测中筛出需要 PTR 反查的非链路本地 IP，
// 排除本轮已获 mDNS/SSDP 主机名的地址，以及数据库中已有 mDNS/SSDP 主机名或用户已命名的设备。
func (s *Service) collectPTRCandidateIPs(obs []ObservationInput) []string {
	excludedIPs := make(map[string]struct{}, len(obs))
	excludedMACs := make(map[string]struct{})

	for _, item := range obs {
		src := strings.ToLower(strings.TrimSpace(item.Source))
		if src != ObsSourceMDNS && src != ObsSourceSSDP {
			continue
		}
		if sanitizeHostname(item.Hostname) == "" {
			continue
		}
		if ipNorm, _, isLL, ok := NormalizeDiscoveryIP(item.IP); ok && !isLL {
			excludedIPs[ipNorm] = struct{}{}
		}
		if mac, err := NormalizeMAC(item.MAC); err == nil && mac != "" {
			excludedMACs[mac] = struct{}{}
		}
	}

	if s != nil && s.app != nil {
		if devCol, err := s.app.FindCollectionByNameOrId(collections.CollectionDevices); err == nil {
			var recs []*core.Record
			if err := s.app.RecordQuery(devCol).All(&recs); err == nil {
				for _, rec := range recs {
					if !shouldExcludeDeviceFromPTR(rec) {
						continue
					}
					if mac, mErr := NormalizeMAC(rec.GetString("mac")); mErr == nil && mac != "" {
						excludedMACs[mac] = struct{}{}
					}
					for _, rawAlias := range decodeStringArrayField(rec, "alias_macs") {
						if mac, mErr := NormalizeMAC(rawAlias); mErr == nil && mac != "" {
							excludedMACs[mac] = struct{}{}
						}
					}
					for _, rawIP := range decodeStringArrayField(rec, "ips") {
						if ipNorm, _, isLL, ok := NormalizeDiscoveryIP(rawIP); ok && !isLL {
							excludedIPs[ipNorm] = struct{}{}
						}
					}
					for _, dip := range decodeDiscoveredIPsField(rec) {
						if ipNorm, _, isLL, ok := NormalizeDiscoveryIP(dip.IP); ok && !isLL {
							excludedIPs[ipNorm] = struct{}{}
						}
					}
				}
			}
		}
	}

	// 若当前轮观测把某排除 MAC 映射到新 IP，也排除该 IP。
	for _, item := range obs {
		mac, err := NormalizeMAC(item.MAC)
		if err != nil || mac == "" {
			continue
		}
		if _, ex := excludedMACs[mac]; ex {
			if ipNorm, _, isLL, ok := NormalizeDiscoveryIP(item.IP); ok && !isLL {
				excludedIPs[ipNorm] = struct{}{}
			}
		}
	}

	seen := make(map[string]struct{}, len(obs))
	out := make([]string, 0, len(obs))
	for _, item := range obs {
		ipNorm, _, isLL, ok := NormalizeDiscoveryIP(item.IP)
		if !ok || isLL {
			continue
		}
		if _, skip := excludedIPs[ipNorm]; skip {
			continue
		}
		if _, dup := seen[ipNorm]; dup {
			continue
		}
		seen[ipNorm] = struct{}{}
		out = append(out, ipNorm)
	}
	return out
}

func shouldExcludeDeviceFromPTR(rec *core.Record) bool {
	if rec == nil {
		return false
	}
	// 用户已命名（含手动创建、已确认或手动改名）或已手动维护主机名的设备无需 PTR 反查。
	if strings.TrimSpace(rec.GetString("name_source")) == NameSourceManual || rec.GetBool("confirmed") {
		return true
	}
	hs := strings.ToLower(strings.TrimSpace(rec.GetString("hostname_source")))
	if hs == HostnameSourceManual {
		return true
	}
	// 数据库中已有 mDNS 或 SSDP 更高优先级主机名的设备无需 PTR 反查。
	if sanitizeHostname(rec.GetString("hostname")) != "" {
		if hs == HostnameSourceMDNS || hs == HostnameSourceSSDP {
			return true
		}
	}
	return false
}

// GetDiscoveryStatus 返回脱敏的发现运行状态、累计统计与可选物理网卡列表。
func (s *Service) GetDiscoveryStatus() DiscoveryStatusDTO {
	st := s.GetDiscoverySettings()

	s.discState.mu.Lock()
	running := s.discState.running
	var lastRun *DiscoveryRunSummary
	if s.discState.lastRun != nil {
		cp := *s.discState.lastRun
		lastRun = &cp
	}
	lastActive := ""
	if !s.discState.lastActiveQueryAt.IsZero() {
		lastActive = s.discState.lastActiveQueryAt.UTC().Format(time.RFC3339)
	}
	lastSubnetScan := ""
	if !s.discState.lastSubnetScanAt.IsZero() {
		lastSubnetScan = s.discState.lastSubnetScanAt.UTC().Format(time.RFC3339)
	}
	totalRejected := s.discState.totalRejectedSSDP
	totalRuns := s.discState.totalRuns
	totalActive := s.discState.totalActiveRounds
	totalSubnetScans := s.discState.totalSubnetScanRounds
	s.discState.mu.Unlock()

	ifaces := []string{}
	defaultIface := ""
	if s.netMgr != nil {
		if links, err := netx.ListPhysicalLinks(s.netMgr.Sys()); err == nil {
			for _, lk := range links {
				ifaces = append(ifaces, lk.Name)
			}
		}
		if eg, err := s.netMgr.PhysicalEgress(); err == nil && eg != nil {
			defaultIface = eg.Interface
		}
	}

	return DiscoveryStatusDTO{
		Settings:               st,
		Running:                running,
		LastRun:                lastRun,
		LastActiveQueryAt:      lastActive,
		LastSubnetScanAt:       lastSubnetScan,
		TotalRejectedSSDP:      totalRejected,
		TotalRuns:              totalRuns,
		TotalActiveRounds:      totalActive,
		TotalSubnetScanRounds:  totalSubnetScans,
		AvailableInterfaces:    ifaces,
		DefaultEgressInterface: defaultIface,
	}
}
