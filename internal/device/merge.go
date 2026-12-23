package device

import (
	"context"
	"fmt"
	"maps"
	"sort"
	"strings"
	"time"

	"github.com/Derrors/ohmynet/internal/core/collections"

	"ganigeorgiev.com/pocketbase/dbx"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

type obsUpsertKey struct {
	mac    string
	ip     string
	source string
}

type pendingObservation struct {
	mac       string
	ip        string
	source    string
	hostname  string
	iface     string
	detail    map[string]any
	firstSeen time.Time
	lastSeen  time.Time
}

type ipMoveLogEvent struct {
	family       int
	fromDeviceID string
	toDeviceID   string
}

// observationMergeRound 持有单轮 ApplyObservations 事务内的索引与增量状态。
type observationMergeRound struct {
	svc                 *Service
	devCol              *core.Collection
	obsCol              *core.Collection
	now                 time.Time
	ipv4TTL             time.Duration
	ipv6TTL             time.Duration
	lastSeenThrottle    time.Duration
	ignoredSet          map[string]bool
	gatewayIPSet        map[string]bool
	devByID             map[string]*core.Record
	devByMAC            map[string]*core.Record
	manualIPOwner       map[string]*core.Record
	discIPsByID         map[string][]DiscoveredIP
	discIPOwner         map[string]string
	ontIPSet            map[string]bool
	dirtyIDs            map[string]bool
	createdIDs          map[string]bool
	conflictKeySeen     map[string]bool
	unmatchedTrafficSet map[string]struct{}
	pendingObs          map[obsUpsertKey]*pendingObservation
	pendingObsOrder     []obsUpsertKey
	res                 *MergeResult
	moveLogs            []ipMoveLogEvent
	firstObsErr         error
	totalObsWrite       int
}

func (s *Service) effectiveLastSeenThrottle(ipv4TTL, ipv6TTL time.Duration) time.Duration {
	interval := s.lastSeenPersistInterval
	if interval <= 0 {
		return 0
	}
	// 节流窗口绝不超过最短 TTL 的 1/4，确保活跃 IP 与在线状态不会因节流而被误判过期。
	for _, ttl := range []time.Duration{ipv4TTL, ipv6TTL} {
		if ttl > 0 && interval > ttl/4 {
			interval = ttl / 4
		}
	}
	return interval
}

// ApplyObservations 将一轮发现观测按规则原子合并到设备清单与观测表（整轮单事务，中途出错整轮回滚）：
//   - 永不改写用户维护的 name、kind、notes、手动 ips 以及手动设置过的 vendor；
//   - 以 MAC 为设备主键归并 IPv4 与轮换中的 IPv6 隐私地址；超 TTL 仅移除 discovered_ips；
//   - 未知且未被忽略的 MAC 创建 source=discovered、confirmed=false 的待确认设备；
//   - 随机 MAC 标记 mac_randomized=true，不做 OUI 查询；
//   - 同一 IP 只出现在一个设备的 discovered_ips；与另一设备手动 ips 冲突时以手动为准且不写入；
//     mDNS hostname 优先于 SSDP；traffic 无 MAC 观测仅刷新已知 IP 的 last_seen，不创建新设备。
func (s *Service) ApplyObservations(ctx context.Context, obs []ObservationInput, opts MergeOptions) (*MergeResult, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	now := opts.Now.UTC()
	if now.IsZero() {
		now = s.now().UTC()
	}
	ipv4TTL := opts.IPv4TTL
	if ipv4TTL <= 0 {
		ipv4TTL = DefaultIPv4TTL
	}
	ipv6TTL := opts.IPv6TTL
	if ipv6TTL <= 0 {
		ipv6TTL = DefaultIPv6TTL
	}

	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	var (
		res           *MergeResult
		moveLogs      []ipMoveLogEvent
		firstObsErr   error
		totalObsWrite int
	)

	err := s.app.RunInTransaction(func(txApp core.App) error {
		round, loadErr := s.loadObservationMergeRound(txApp, now, ipv4TTL, ipv6TTL, len(obs), opts.GatewayIPs)
		if loadErr != nil {
			return loadErr
		}
		if err := round.processOrderedObservations(ctx, txApp, orderObservationsBySourcePriority(obs)); err != nil {
			return err
		}
		round.pruneExpiredIPs()
		if err := round.persistRoundChanges(txApp); err != nil {
			return err
		}
		res = round.res
		moveLogs = round.moveLogs
		firstObsErr = round.firstObsErr
		totalObsWrite = round.totalObsWrite
		return nil
	})
	if err != nil {
		return nil, err
	}

	s.logAndRecordMergeOutcome(res, moveLogs, totalObsWrite, firstObsErr)
	return res, nil
}

func (s *Service) loadObservationMergeRound(
	txApp core.App,
	now time.Time,
	ipv4TTL, ipv6TTL time.Duration,
	obsCap int,
	gatewayIPs []string,
) (*observationMergeRound, error) {
	devCol, err := txApp.FindCollectionByNameOrId(collections.CollectionDevices)
	if err != nil {
		return nil, fmt.Errorf("find %s collection: %w", collections.CollectionDevices, err)
	}
	obsCol, err := txApp.FindCollectionByNameOrId(collections.CollectionDeviceObservations)
	if err != nil {
		return nil, fmt.Errorf("find %s collection: %w", collections.CollectionDeviceObservations, err)
	}
	ignoredSet, err := s.loadIgnoredMACSetLocked(txApp)
	if err != nil {
		return nil, err
	}
	var allDevs []*core.Record
	if err := txApp.RecordQuery(devCol).All(&allDevs); err != nil {
		return nil, fmt.Errorf("load devices for merge: %w", err)
	}

	round := &observationMergeRound{
		svc:                 s,
		devCol:              devCol,
		obsCol:              obsCol,
		now:                 now,
		ipv4TTL:             ipv4TTL,
		ipv6TTL:             ipv6TTL,
		lastSeenThrottle:    s.effectiveLastSeenThrottle(ipv4TTL, ipv6TTL),
		ignoredSet:          ignoredSet,
		gatewayIPSet:        make(map[string]bool, len(gatewayIPs)),
		devByID:             make(map[string]*core.Record, len(allDevs)),
		devByMAC:            make(map[string]*core.Record, len(allDevs)),
		manualIPOwner:       make(map[string]*core.Record, len(allDevs)*2),
		discIPsByID:         make(map[string][]DiscoveredIP, len(allDevs)),
		discIPOwner:         make(map[string]string, len(allDevs)*2),
		ontIPSet:            make(map[string]bool),
		dirtyIDs:            make(map[string]bool),
		createdIDs:          make(map[string]bool),
		conflictKeySeen:     make(map[string]bool),
		unmatchedTrafficSet: make(map[string]struct{}),
		pendingObs:          make(map[obsUpsertKey]*pendingObservation),
		pendingObsOrder:     make([]obsUpsertKey, 0, obsCap),
		res:                 &MergeResult{},
		moveLogs:            make([]ipMoveLogEvent, 0),
	}

	for _, gw := range gatewayIPs {
		if norm, gwErr := NormalizeIP(gw); gwErr == nil && norm != "" {
			round.gatewayIPSet[norm] = true
		}
	}
	for _, rec := range allDevs {
		round.indexExistingDevice(rec)
	}
	return round, nil
}

func (r *observationMergeRound) indexExistingDevice(rec *core.Record) {
	r.devByID[rec.Id] = rec
	ontBound := isONTBoundRecord(rec)
	if m, mErr := NormalizeMAC(rec.GetString("mac")); mErr == nil && m != "" {
		r.devByMAC[m] = rec
	}
	// 同时按 alias_macs 建立 MAC 索引，确保合并进附属 MAC 的随机/多网卡 MAC 归并回原设备。
	for _, am := range decodeStringArrayField(rec, "alias_macs") {
		if nm, aErr := NormalizeMAC(am); aErr == nil && nm != "" {
			if _, exists := r.devByMAC[nm]; !exists {
				r.devByMAC[nm] = rec
			}
		}
	}
	for _, ipStr := range decodeStringArrayField(rec, "ips") {
		if norm, ipErr := NormalizeIP(ipStr); ipErr == nil {
			if _, exists := r.manualIPOwner[norm]; !exists {
				r.manualIPOwner[norm] = rec
			}
			if ontBound {
				r.ontIPSet[norm] = true
			}
		}
	}
	dips := decodeDiscoveredIPsField(rec)
	r.discIPsByID[rec.Id] = dips
	for _, d := range dips {
		if d.IP != "" {
			r.discIPOwner[d.IP] = rec.Id
			if ontBound {
				r.ontIPSet[d.IP] = true
			}
		}
	}
	if ontBound {
		if cfg := decodeStoredAdapterConfig(rec); cfg != nil {
			if addrIP := extractHostIPFromAddress(cfg.Address); addrIP != "" {
				r.ontIPSet[addrIP] = true
			}
		}
	}
}

func (r *observationMergeRound) queueObservation(mac, ip, source, hostname string, detail map[string]any, iface string, observedAt time.Time) {
	key := obsUpsertKey{mac: mac, ip: ip, source: source}
	entry, ok := r.pendingObs[key]
	if !ok {
		entry = &pendingObservation{
			mac:       mac,
			ip:        ip,
			source:    source,
			firstSeen: observedAt,
			lastSeen:  observedAt,
		}
		r.pendingObs[key] = entry
		r.pendingObsOrder = append(r.pendingObsOrder, key)
	}
	if hostname != "" {
		entry.hostname = hostname
	}
	if trimmedIface := strings.TrimSpace(iface); trimmedIface != "" {
		entry.iface = trimmedIface
	}
	if len(detail) > 0 {
		if entry.detail == nil {
			entry.detail = make(map[string]any, len(detail))
		}
		maps.Copy(entry.detail, detail)
	}
	if observedAt.Before(entry.firstSeen) {
		entry.firstSeen = observedAt
	}
	if observedAt.After(entry.lastSeen) {
		entry.lastSeen = observedAt
	}
}

// orderObservationsBySourcePriority 按 neighbor → mdns → ssdp → ptr → traffic 的确定性优先级排序：
// 同轮内先由邻居表建立 MAC↔IP 映射，再由 mDNS/SSDP/PTR 补充主机名、型号与详情，最后由 traffic 刷新 last_seen。
func orderObservationsBySourcePriority(obs []ObservationInput) []ObservationInput {
	ordered := make([]ObservationInput, len(obs))
	copy(ordered, obs)
	sourceOrder := func(raw string) int {
		switch strings.ToLower(strings.TrimSpace(raw)) {
		case ObsSourceNeighbor:
			return 0
		case ObsSourceMDNS:
			return 1
		case ObsSourceSSDP:
			return 2
		case ObsSourcePTR:
			return 3
		case ObsSourceTraffic:
			return 4
		default:
			return 5
		}
	}
	sort.SliceStable(ordered, func(i, j int) bool {
		return sourceOrder(ordered[i].Source) < sourceOrder(ordered[j].Source)
	})
	return ordered
}

func (r *observationMergeRound) processOrderedObservations(ctx context.Context, txApp core.App, ordered []ObservationInput) error {
	for _, item := range ordered {
		if err := ctx.Err(); err != nil {
			return err
		}
		src := normalizeObsSource(item.Source)
		if src == "" {
			continue
		}
		obsAt := item.ObservedAt.UTC()
		if obsAt.IsZero() {
			obsAt = r.now
		}
		if src == ObsSourceTraffic {
			r.applyTrafficObservation(item, obsAt)
			continue
		}
		if err := r.applyDiscoveryObservation(txApp, item, src, obsAt); err != nil {
			return err
		}
	}
	return nil
}

func (r *observationMergeRound) applyTrafficObservation(item ObservationInput, obsAt time.Time) {
	ipNorm, fam, isLL, ok := NormalizeDiscoveryIP(item.IP)
	if !ok || isLL || fam == 0 {
		return
	}
	var target *core.Record
	if owner, exists := r.manualIPOwner[ipNorm]; exists {
		target = owner
	} else if ownerID, exists := r.discIPOwner[ipNorm]; exists {
		target = r.devByID[ownerID]
	}
	if target == nil {
		r.unmatchedTrafficSet[ipNorm] = struct{}{}
		return
	}
	r.queueObservation(target.GetString("mac"), ipNorm, ObsSourceTraffic, "", item.Detail, item.Interface, obsAt)
	if advanceLastSeenThrottled(target, obsAt, r.lastSeenThrottle, r.dirtyIDs[target.Id]) {
		r.dirtyIDs[target.Id] = true
	}
	if _, isManual := r.manualIPOwner[ipNorm]; !isManual {
		updated, changed := upsertDiscoveredIPThrottled(r.discIPsByID[target.Id], ipNorm, fam, ObsSourceTraffic, obsAt, r.lastSeenThrottle)
		if changed {
			r.discIPsByID[target.Id] = updated
			r.dirtyIDs[target.Id] = true
		}
	}
}

// resolveDiscoveryIdentity 解析非 traffic 观测的 MAC 与规范化 IP：
// 若 mDNS/SSDP/PTR 仅携带 IP（未附带 MAC），通过已有设备的 IP 反查 MAC，绝不凭无 MAC 的 IP 建新设备。
func (r *observationMergeRound) resolveDiscoveryIdentity(item ObservationInput) (mac, ipNorm, linkLocal string, fam int, ipOK, ok bool) {
	if strings.TrimSpace(item.MAC) != "" {
		if IsInvalidDiscoveryMAC(item.MAC) {
			return "", "", "", 0, false, false
		}
		m, mErr := NormalizeMAC(item.MAC)
		if mErr != nil || m == "" {
			return "", "", "", 0, false, false
		}
		mac = m
	}

	ipNorm, fam, isLL, ipOK := NormalizeDiscoveryIP(item.IP)
	if isLL && ipOK {
		linkLocal = ipNorm
		ipNorm = ""
		ipOK = false
	}
	if item.LinkLocalIP != "" {
		if llNorm, _, llFlag, llOK := NormalizeDiscoveryIP(item.LinkLocalIP); llOK && llFlag {
			linkLocal = llNorm
		}
	}

	if mac == "" && ipOK {
		if owner, exists := r.manualIPOwner[ipNorm]; exists {
			mac = owner.GetString("mac")
		} else if ownerID, exists := r.discIPOwner[ipNorm]; exists && r.devByID[ownerID] != nil {
			mac = r.devByID[ownerID].GetString("mac")
		}
	}
	if mac == "" {
		return "", "", "", 0, false, false
	}
	return mac, ipNorm, linkLocal, fam, ipOK, true
}

func (r *observationMergeRound) applyDiscoveryObservation(txApp core.App, item ObservationInput, src string, obsAt time.Time) error {
	mac, ipNorm, linkLocal, fam, ipOK, ok := r.resolveDiscoveryIdentity(item)
	if !ok {
		return nil
	}
	if r.ignoredSet[mac] {
		r.res.IgnoredMACs++
		return nil
	}

	hostname := sanitizeHostname(item.Hostname)
	detail := cloneDetailMap(item.Detail)
	if linkLocal != "" {
		if detail == nil {
			detail = map[string]any{}
		}
		detail["link_local_ipv6"] = linkLocal
	}

	obsIP := ipNorm
	if obsIP == "" && linkLocal != "" {
		obsIP = linkLocal
	}
	r.queueObservation(mac, obsIP, src, hostname, detail, item.Interface, obsAt)

	obsModel := extractModelFromDetail(detail)
	obsManufacturer := extractManufacturerFromDetail(detail)

	rec, exists := r.devByMAC[mac]
	if !exists {
		var err error
		rec, err = r.createDiscoveredDevice(txApp, mac, ipNorm, src, hostname, obsModel, obsManufacturer, detail, obsAt)
		if err != nil {
			return err
		}
	} else {
		r.updateExistingDevice(rec, mac, ipNorm, src, hostname, obsModel, obsManufacturer, detail, obsAt)
	}

	if ipOK && ipNorm != "" {
		r.assignDiscoveredIP(rec, mac, ipNorm, fam, src, obsAt)
	}
	return nil
}

func (r *observationMergeRound) createDiscoveredDevice(
	txApp core.App,
	mac, ipNorm, src, hostname, obsModel, obsManufacturer string,
	detail map[string]any,
	obsAt time.Time,
) (*core.Record, error) {
	randomized := IsRandomizedMAC(mac)
	vendor := ""
	vendorSource := ""
	if !randomized {
		if v := r.svc.lookupOUI(mac); v != "" {
			vendor = truncateRunes(v, maxVendorLength)
			vendorSource = VendorSourceOUI
		}
	}
	if vendor == "" && obsManufacturer != "" {
		if vs := vendorSourceForObs(src); vs != "" {
			vendor = obsManufacturer
			vendorSource = vs
		}
	}
	model := ""
	modelSource := ""
	if obsModel != "" {
		if ms := modelSourceForObs(src); ms != "" {
			model = obsModel
			modelSource = ms
		}
	}
	kind := KindClient
	if inferred := inferDiscoveredKind(ipNorm, hostname, model, detail, r.gatewayIPSet, ipNorm != "" && r.ontIPSet[ipNorm]); inferred != "" {
		kind = inferred
	}

	rec := core.NewRecord(r.devCol)
	rec.Set("name", preferredPendingName(hostname, model, mac))
	rec.Set("name_source", NameSourceAuto)
	rec.Set("kind", kind)
	rec.Set("kind_source", KindSourceAuto)
	rec.Set("mac", mac)
	rec.Set("alias_macs", []string{})
	rec.Set("ips", []string{})
	rec.Set("source", SourceDiscovered)
	rec.Set("confirmed", false)
	rec.Set("mac_randomized", randomized)
	rec.Set("vendor", vendor)
	rec.Set("vendor_source", vendorSource)
	rec.Set("model", model)
	rec.Set("model_source", modelSource)
	if hostname != "" {
		rec.Set("hostname", hostname)
		rec.Set("hostname_source", hostnameSourceForObs(src))
	}
	rec.Set("first_seen", obsAt)
	rec.Set("last_seen", obsAt)
	rec.Set("discovered_ips", []DiscoveredIP{})

	if err := txApp.Save(rec); err != nil {
		return nil, fmt.Errorf("create discovered device for %s: %w", mac, err)
	}
	r.devByID[rec.Id] = rec
	r.devByMAC[mac] = rec
	r.discIPsByID[rec.Id] = nil
	r.createdIDs[rec.Id] = true
	r.res.CreatedDevices++
	return rec, nil
}

// updateExistingDevice 严格只更新已有设备的发现字段，绝不触碰 name、kind、notes、手动 ips、site 以及手动设置过的 vendor/model。
func (r *observationMergeRound) updateExistingDevice(
	rec *core.Record,
	mac, ipNorm, src, hostname, obsModel, obsManufacturer string,
	detail map[string]any,
	obsAt time.Time,
) {
	// 当通过 alias_macs 匹配到原设备时，mac_randomized 与 OUI 归属以主 MAC 为准，避免随机附属 MAC 覆盖主 MAC 标记。
	primaryMAC, _ := NormalizeMAC(rec.GetString("mac"))
	if primaryMAC == "" {
		primaryMAC = mac
	}
	prevHostname := strings.TrimSpace(rec.GetString("hostname"))
	prevModel := strings.TrimSpace(rec.GetString("model"))

	randomized := IsRandomizedMAC(primaryMAC)
	if rec.GetBool("mac_randomized") != randomized {
		rec.Set("mac_randomized", randomized)
		r.dirtyIDs[rec.Id] = true
	}
	if !randomized {
		curVendor := strings.TrimSpace(rec.GetString("vendor"))
		curVendorSrc := strings.TrimSpace(rec.GetString("vendor_source"))
		// 用户手动维护过（包括主动清空使 vendor="" 且 vendor_source="manual"）绝不回填 OUI。
		if curVendorSrc != VendorSourceManual && (curVendor == "" || curVendorSrc == VendorSourceOUI) {
			if v := r.svc.lookupOUI(primaryMAC); v != "" {
				v = truncateRunes(v, maxVendorLength)
				if v != curVendor || curVendorSrc != VendorSourceOUI {
					rec.Set("vendor", v)
					rec.Set("vendor_source", VendorSourceOUI)
					r.dirtyIDs[rec.Id] = true
				}
			}
		}
	}
	if strings.TrimSpace(rec.GetString("vendor")) == "" &&
		strings.TrimSpace(rec.GetString("vendor_source")) != VendorSourceManual &&
		obsManufacturer != "" {
		if vs := vendorSourceForObs(src); vs != "" {
			rec.Set("vendor", obsManufacturer)
			rec.Set("vendor_source", vs)
			r.dirtyIDs[rec.Id] = true
		}
	}
	if obsModel != "" && shouldReplaceModel(rec.GetString("model"), rec.GetString("model_source"), obsModel, src) {
		rec.Set("model", obsModel)
		rec.Set("model_source", modelSourceForObs(src))
		r.dirtyIDs[rec.Id] = true
	}
	if hostname != "" && shouldReplaceHostname(rec.GetString("hostname"), rec.GetString("hostname_source"), hostname, src) {
		rec.Set("hostname", hostname)
		rec.Set("hostname_source", hostnameSourceForObs(src))
		r.dirtyIDs[rec.Id] = true
	}
	// 对尚未确认的自动发现设备：仅当名称/类型仍非用户手动维护时，才升级自动建议名称或进行高置信度类型推断；
	// 若用户已手动编辑名称、类型或已确认，绝不覆盖。
	if !rec.GetBool("confirmed") && rec.GetString("source") == SourceDiscovered {
		curName := strings.TrimSpace(rec.GetString("name"))
		curHostname := strings.TrimSpace(rec.GetString("hostname"))
		curModel := strings.TrimSpace(rec.GetString("model"))
		if strings.TrimSpace(rec.GetString("name_source")) != NameSourceManual {
			desiredName := preferredPendingName(curHostname, curModel, primaryMAC)
			if desiredName != "" && desiredName != curName && isAutoPendingName(curName, primaryMAC, prevHostname, prevModel) {
				rec.Set("name", desiredName)
				rec.Set("name_source", NameSourceAuto)
				r.dirtyIDs[rec.Id] = true
			}
		}
		curKind := strings.TrimSpace(rec.GetString("kind"))
		if !isONTBoundRecord(rec) && strings.TrimSpace(rec.GetString("kind_source")) != KindSourceManual && (curKind == "" || curKind == KindClient) {
			if inferred := inferDiscoveredKind(ipNorm, curHostname, curModel, detail, r.gatewayIPSet, ipNorm != "" && r.ontIPSet[ipNorm]); inferred != "" && inferred != curKind {
				rec.Set("kind", inferred)
				rec.Set("kind_source", KindSourceAuto)
				r.dirtyIDs[rec.Id] = true
			}
		}
	}
	if rec.GetDateTime("first_seen").IsZero() {
		rec.Set("first_seen", obsAt)
		r.dirtyIDs[rec.Id] = true
	}
	if advanceLastSeenThrottled(rec, obsAt, r.lastSeenThrottle, r.dirtyIDs[rec.Id]) {
		r.dirtyIDs[rec.Id] = true
	}
}

func (r *observationMergeRound) assignDiscoveredIP(rec *core.Record, mac, ipNorm string, fam int, src string, obsAt time.Time) {
	if manualOwner, isManual := r.manualIPOwner[ipNorm]; isManual {
		if manualOwner.Id != rec.Id {
			// 手动 ips 与另一设备发现 IP 冲突，以手动为准，不写入 discovered_ips。
			ck := ipNorm + "|" + rec.Id + "|" + manualOwner.Id
			if !r.conflictKeySeen[ck] {
				r.conflictKeySeen[ck] = true
				r.res.Conflicts = append(r.res.Conflicts, IPConflict{
					IP:                 ipNorm,
					ManualDeviceID:     manualOwner.Id,
					ManualDeviceName:   manualOwner.GetString("name"),
					DiscoveredDeviceID: rec.Id,
					DiscoveredMAC:      mac,
				})
			}
		}
		return
	}
	// IP 换了 MAC 时从旧设备的 discovered_ips 移除。
	if prevOwnerID, owned := r.discIPOwner[ipNorm]; owned && prevOwnerID != rec.Id {
		filtered, removed := removeDiscoveredIP(r.discIPsByID[prevOwnerID], ipNorm)
		if removed {
			r.discIPsByID[prevOwnerID] = filtered
			r.dirtyIDs[prevOwnerID] = true
			r.res.IPMoves++
			r.moveLogs = append(r.moveLogs, ipMoveLogEvent{
				family:       fam,
				fromDeviceID: prevOwnerID,
				toDeviceID:   rec.Id,
			})
		}
	}
	updated, changed := upsertDiscoveredIPThrottled(r.discIPsByID[rec.Id], ipNorm, fam, src, obsAt, r.lastSeenThrottle)
	if changed {
		r.discIPsByID[rec.Id] = updated
		r.discIPOwner[ipNorm] = rec.Id
		r.dirtyIDs[rec.Id] = true
	}
}

func (r *observationMergeRound) pruneExpiredIPs() {
	// 按 TTL 淘汰所有设备的过期 discovered_ips（手动 ips 永不受 TTL 影响）。
	for id, dips := range r.discIPsByID {
		if len(dips) == 0 {
			continue
		}
		kept, expired := pruneExpiredDiscoveredIPs(dips, r.now, r.ipv4TTL, r.ipv6TTL)
		if expired > 0 {
			r.discIPsByID[id] = kept
			r.dirtyIDs[id] = true
			r.res.ExpiredIPs += expired
		}
	}
}

func (r *observationMergeRound) persistRoundChanges(txApp core.App) error {
	// 在同一事务内批量落盘聚合去重后的观测记录，消除逐条观测开独立事务的写放大；
	// 任何单条 upsert 失败均累计并在轮末汇总告警，绝不静默丢弃。
	if len(r.pendingObsOrder) > 0 {
		existingObs, loadErr := loadExistingObservationsForKeys(txApp, r.obsCol, r.pendingObsOrder)
		if loadErr != nil {
			return fmt.Errorf("load existing device observations: %w", loadErr)
		}
		for _, key := range r.pendingObsOrder {
			entry := r.pendingObs[key]
			wrote, err := r.svc.savePendingObservationTx(txApp, r.obsCol, existingObs[key], entry, r.lastSeenThrottle)
			if err != nil {
				r.res.ObservationUpsertErrors++
				if r.firstObsErr == nil {
					r.firstObsErr = err
				}
			} else if wrote {
				r.totalObsWrite++
			}
		}
	}

	dirtyList := make([]string, 0, len(r.dirtyIDs))
	for id := range r.dirtyIDs {
		dirtyList = append(dirtyList, id)
	}
	sort.Strings(dirtyList)
	for _, id := range dirtyList {
		rec := r.devByID[id]
		if rec == nil {
			continue
		}
		dips := r.discIPsByID[id]
		if dips == nil {
			dips = []DiscoveredIP{}
		}
		rec.Set("discovered_ips", dips)
		if err := txApp.Save(rec); err != nil {
			return fmt.Errorf("save merged device %s: %w", id, err)
		}
		if !r.createdIDs[id] {
			r.res.UpdatedDevices++
		}
	}

	if len(r.unmatchedTrafficSet) > 0 {
		r.res.UnmatchedTrafficIPs = make([]string, 0, len(r.unmatchedTrafficSet))
		for ip := range r.unmatchedTrafficSet {
			r.res.UnmatchedTrafficIPs = append(r.res.UnmatchedTrafficIPs, ip)
		}
		sort.Strings(r.res.UnmatchedTrafficIPs)
	}
	return nil
}

func (s *Service) logAndRecordMergeOutcome(res *MergeResult, moveLogs []ipMoveLogEvent, totalObsWrite int, firstObsErr error) {
	for _, mv := range moveLogs {
		s.logger.Info("discovered IP moved to another device",
			"family", mv.family,
			"from_device_id", mv.fromDeviceID,
			"to_device_id", mv.toDeviceID,
		)
	}
	if res.ObservationUpsertErrors > 0 {
		s.logger.Warn("device observation upsert errors during merge round",
			"failed_count", res.ObservationUpsertErrors,
			"total_observations", totalObsWrite,
			"first_error", firstObsErr.Error(),
		)
	}
	s.setUnmatchedTrafficIPs(res.UnmatchedTrafficIPs)
}

// PruneOldObservations 清理超过 retentionDays 天（默认 30 天）的 device_observations 观测记录。
func (s *Service) PruneOldObservations(_ context.Context, retentionDays int) (int64, error) {
	if retentionDays <= 0 {
		retentionDays = DefaultObservationRetentionDays
	}
	cutoff := s.now().UTC().AddDate(0, 0, -retentionDays).Format("2006-01-02 15:04:05.000Z")
	res, err := s.app.DB().NewQuery(
		"DELETE FROM {{" + collections.CollectionDeviceObservations + "}} WHERE [[last_seen]] != '' AND [[last_seen]] < {:cutoff}",
	).Bind(dbx.Params{"cutoff": cutoff}).Execute()
	if err != nil {
		return 0, fmt.Errorf("prune old device observations: %w", err)
	}
	n, _ := res.RowsAffected()
	return n, nil
}

// ListObservations 返回指定设备关联的原始观测记录（按 last_seen 降序）。
func (s *Service) ListObservations(_ context.Context, deviceID string, limit int) ([]ObservationDTO, error) {
	deviceID = strings.TrimSpace(deviceID)
	if deviceID == "" {
		return nil, ErrNotFound
	}
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	rec, err := s.app.FindRecordById(collections.CollectionDevices, deviceID)
	if err != nil {
		return nil, ErrNotFound
	}
	obsCol, err := s.app.FindCollectionByNameOrId(collections.CollectionDeviceObservations)
	if err != nil {
		return nil, fmt.Errorf("find %s collection: %w", collections.CollectionDeviceObservations, err)
	}

	macs := make([]any, 0, 1+maxAliasMACsPerDev)
	if mac := strings.TrimSpace(rec.GetString("mac")); mac != "" {
		macs = append(macs, mac)
	}
	for _, am := range decodeStringArrayField(rec, "alias_macs") {
		if nm, mErr := NormalizeMAC(am); mErr == nil && nm != "" {
			macs = append(macs, nm)
		}
	}
	var recs []*core.Record
	if len(macs) > 0 {
		if err := s.app.RecordQuery(obsCol).
			Where(dbx.In("mac", macs...)).
			OrderBy("last_seen DESC", "id DESC").
			Limit(int64(limit)).
			All(&recs); err != nil {
			return nil, fmt.Errorf("list observations by mac: %w", err)
		}
	} else {
		ips := decodeStringArrayField(rec, "ips")
		if len(ips) == 0 {
			return []ObservationDTO{}, nil
		}
		vals := make([]any, 0, len(ips))
		for _, ip := range ips {
			vals = append(vals, ip)
		}
		if err := s.app.RecordQuery(obsCol).
			Where(dbx.In("ip", vals...)).
			OrderBy("last_seen DESC", "id DESC").
			Limit(int64(limit)).
			All(&recs); err != nil {
			return nil, fmt.Errorf("list observations by ips: %w", err)
		}
	}

	out := make([]ObservationDTO, 0, len(recs))
	for _, r := range recs {
		out = append(out, observationRecordToDTO(r))
	}
	return out, nil
}

func loadExistingObservationsForKeys(txApp core.App, obsCol *core.Collection, keys []obsUpsertKey) (map[obsUpsertKey]*core.Record, error) {
	out := make(map[obsUpsertKey]*core.Record, len(keys))
	macSet := make(map[string]struct{}, len(keys))
	for _, k := range keys {
		macSet[k.mac] = struct{}{}
	}
	macs := make([]any, 0, len(macSet))
	for m := range macSet {
		macs = append(macs, m)
	}
	// 分批按 mac IN (...) 预加载，避免超出 SQLite 参数上限，同时消除逐条 SELECT 放大。
	const chunkSize = 200
	for start := 0; start < len(macs); start += chunkSize {
		end := start + chunkSize
		if end > len(macs) {
			end = len(macs)
		}
		var recs []*core.Record
		if err := txApp.RecordQuery(obsCol).
			Where(dbx.In("mac", macs[start:end]...)).
			All(&recs); err != nil {
			return nil, err
		}
		for _, r := range recs {
			k := obsUpsertKey{
				mac:    r.GetString("mac"),
				ip:     r.GetString("ip"),
				source: r.GetString("source"),
			}
			if _, exists := out[k]; !exists {
				out[k] = r
			}
		}
	}
	return out, nil
}

func (s *Service) savePendingObservationTx(
	txApp core.App,
	obsCol *core.Collection,
	existing *core.Record,
	entry *pendingObservation,
	lastSeenThrottle time.Duration,
) (bool, error) {
	var rec *core.Record
	if existing != nil {
		rec = existing
		changed := false
		if entry.hostname != "" && entry.hostname != rec.GetString("hostname") {
			rec.Set("hostname", entry.hostname)
			changed = true
		}
		if entry.iface != "" {
			ifaceNorm := truncateRunes(entry.iface, 64)
			if ifaceNorm != rec.GetString("interface") {
				rec.Set("interface", ifaceNorm)
				changed = true
			}
		}
		if len(entry.detail) > 0 {
			existingDetail := decodeMapField(rec, "detail")
			if detailMapChanges(existingDetail, entry.detail) {
				merged := make(map[string]any, len(existingDetail)+len(entry.detail))
				maps.Copy(merged, existingDetail)
				maps.Copy(merged, entry.detail)
				rec.Set("detail", boundDetailMap(merged))
				changed = true
			}
		}
		if prev := rec.GetDateTime("first_seen").Time(); prev.IsZero() || entry.firstSeen.Before(prev) {
			rec.Set("first_seen", entry.firstSeen)
			changed = true
		}
		if advanceLastSeenThrottled(rec, entry.lastSeen, lastSeenThrottle, changed) {
			changed = true
		}
		if !changed {
			return false, nil
		}
	} else {
		rec = core.NewRecord(obsCol)
		rec.Set("mac", entry.mac)
		rec.Set("ip", entry.ip)
		rec.Set("source", entry.source)
		rec.Set("hostname", entry.hostname)
		rec.Set("interface", truncateRunes(entry.iface, 64))
		if len(entry.detail) > 0 {
			rec.Set("detail", boundDetailMap(entry.detail))
		}
		rec.Set("first_seen", entry.firstSeen)
		rec.Set("last_seen", entry.lastSeen)
	}
	if err := txApp.Save(rec); err != nil {
		return false, err
	}
	return true, nil
}

func (s *Service) loadIgnoredMACSetLocked(app core.App) (map[string]bool, error) {
	col, err := app.FindCollectionByNameOrId(collections.CollectionDeviceIgnoredMACs)
	if err != nil {
		return nil, fmt.Errorf("find %s collection: %w", collections.CollectionDeviceIgnoredMACs, err)
	}
	var recs []*core.Record
	if err := app.RecordQuery(col).All(&recs); err != nil {
		return nil, fmt.Errorf("list ignored macs: %w", err)
	}
	set := make(map[string]bool, len(recs))
	for _, r := range recs {
		if m, err := NormalizeMAC(r.GetString("mac")); err == nil && m != "" {
			set[m] = true
		}
	}
	return set, nil
}

// stripManualIPsFromOtherDiscoveredLocked 在用户手动分配 ips 后，立即从其他设备的 discovered_ips 中移除相同 IP（手动优先）。
func (s *Service) stripManualIPsFromOtherDiscoveredLocked(col *core.Collection, ownerID string, manualIPs []string) error {
	if len(manualIPs) == 0 {
		return nil
	}
	want := make(map[string]struct{}, len(manualIPs))
	for _, ip := range manualIPs {
		want[ip] = struct{}{}
	}
	var all []*core.Record
	if err := s.app.RecordQuery(col).All(&all); err != nil {
		return err
	}
	for _, r := range all {
		if r.Id == ownerID {
			continue
		}
		dips := decodeDiscoveredIPsField(r)
		if len(dips) == 0 {
			continue
		}
		kept := make([]DiscoveredIP, 0, len(dips))
		changed := false
		for _, d := range dips {
			if _, hit := want[d.IP]; hit {
				changed = true
				continue
			}
			kept = append(kept, d)
		}
		if changed {
			r.Set("discovered_ips", kept)
			if err := s.app.Save(r); err != nil {
				return err
			}
		}
	}
	return nil
}

// attachIPConflicts 计算并返回每个设备当前存在的「发现观测 IP 与另一设备手动 IP 冲突」提示。
func (s *Service) attachIPConflicts(items []DeviceDTO) {
	if len(items) == 0 {
		return
	}
	manualOwner := make(map[string]DeviceDTO)
	devIdxByMAC := make(map[string]int, len(items))
	for i, d := range items {
		if d.MAC != "" {
			devIdxByMAC[d.MAC] = i
		}
		for _, ip := range d.IPs {
			if norm, err := NormalizeIP(ip); err == nil {
				manualOwner[norm] = d
			}
		}
	}
	if len(manualOwner) == 0 || len(devIdxByMAC) == 0 {
		return
	}

	obsCol, err := s.app.FindCollectionByNameOrId(collections.CollectionDeviceObservations)
	if err != nil {
		return
	}
	cutoff := s.now().UTC().Add(-DefaultIPv4TTL).Format("2006-01-02 15:04:05.000Z")
	var obsRecs []*core.Record
	if err := s.app.RecordQuery(obsCol).
		Where(dbx.NewExp("mac != '' AND ip != '' AND last_seen >= {:cutoff}", dbx.Params{"cutoff": cutoff})).
		All(&obsRecs); err != nil {
		return
	}

	seen := make(map[string]bool)
	for _, o := range obsRecs {
		mac := strings.TrimSpace(o.GetString("mac"))
		ipNorm, _, isLL, ok := NormalizeDiscoveryIP(o.GetString("ip"))
		if !ok || isLL || mac == "" {
			continue
		}
		owner, isManual := manualOwner[ipNorm]
		if !isManual {
			continue
		}
		idx, hasDev := devIdxByMAC[mac]
		if !hasDev || items[idx].ID == owner.ID {
			continue
		}
		key := items[idx].ID + "|" + ipNorm + "|" + owner.ID
		if seen[key] {
			continue
		}
		seen[key] = true
		items[idx].IPConflicts = append(items[idx].IPConflicts, IPConflict{
			IP:                 ipNorm,
			ManualDeviceID:     owner.ID,
			ManualDeviceName:   owner.Name,
			DiscoveredDeviceID: items[idx].ID,
			DiscoveredMAC:      mac,
		})
	}
}
