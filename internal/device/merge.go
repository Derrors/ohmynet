package device

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"net/url"
	"slices"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Derrors/ohmynet/internal/core/redact"
	"github.com/Derrors/ohmynet/migrations"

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
		devCol, err := txApp.FindCollectionByNameOrId(migrations.CollectionDevices)
		if err != nil {
			return fmt.Errorf("find %s collection: %w", migrations.CollectionDevices, err)
		}
		obsCol, err := txApp.FindCollectionByNameOrId(migrations.CollectionDeviceObservations)
		if err != nil {
			return fmt.Errorf("find %s collection: %w", migrations.CollectionDeviceObservations, err)
		}

		ignoredSet, err := s.loadIgnoredMACSetLocked(txApp)
		if err != nil {
			return err
		}

		var allDevs []*core.Record
		if err := txApp.RecordQuery(devCol).All(&allDevs); err != nil {
			return fmt.Errorf("load devices for merge: %w", err)
		}

		devByID := make(map[string]*core.Record, len(allDevs))
		devByMAC := make(map[string]*core.Record, len(allDevs))
		manualIPOwner := make(map[string]*core.Record, len(allDevs)*2)
		discIPsByID := make(map[string][]DiscoveredIP, len(allDevs))
		discIPOwner := make(map[string]string, len(allDevs)*2)
		ontIPSet := make(map[string]bool)
		dirtyIDs := make(map[string]bool)

		for _, rec := range allDevs {
			devByID[rec.Id] = rec
			ontBound := isONTBoundRecord(rec)
			if m, mErr := NormalizeMAC(rec.GetString("mac")); mErr == nil && m != "" {
				devByMAC[m] = rec
			}
			// 同时按 alias_macs 建立 MAC 索引，确保合并进附属 MAC 的随机/多网卡 MAC 归并回原设备。
			for _, am := range decodeStringArrayField(rec, "alias_macs") {
				if nm, aErr := NormalizeMAC(am); aErr == nil && nm != "" {
					if _, exists := devByMAC[nm]; !exists {
						devByMAC[nm] = rec
					}
				}
			}
			for _, ipStr := range decodeStringArrayField(rec, "ips") {
				if norm, ipErr := NormalizeIP(ipStr); ipErr == nil {
					if _, exists := manualIPOwner[norm]; !exists {
						manualIPOwner[norm] = rec
					}
					if ontBound {
						ontIPSet[norm] = true
					}
				}
			}
			dips := decodeDiscoveredIPsField(rec)
			discIPsByID[rec.Id] = dips
			for _, d := range dips {
				if d.IP != "" {
					discIPOwner[d.IP] = rec.Id
					if ontBound {
						ontIPSet[d.IP] = true
					}
				}
			}
			if ontBound {
				if cfg := decodeStoredAdapterConfig(rec); cfg != nil {
					if addrIP := extractHostIPFromAddress(cfg.Address); addrIP != "" {
						ontIPSet[addrIP] = true
					}
				}
			}
		}

		roundRes := &MergeResult{}
		conflictKeySeen := make(map[string]bool)
		unmatchedTrafficSet := make(map[string]struct{})
		createdIDs := make(map[string]bool)
		pendingObs := make(map[obsUpsertKey]*pendingObservation)
		pendingObsOrder := make([]obsUpsertKey, 0, len(obs))
		roundMoves := make([]ipMoveLogEvent, 0)

		queueObservation := func(mac, ip, source, hostname string, detail map[string]any, iface string, observedAt time.Time) {
			key := obsUpsertKey{mac: mac, ip: ip, source: source}
			entry, ok := pendingObs[key]
			if !ok {
				entry = &pendingObservation{
					mac:       mac,
					ip:        ip,
					source:    source,
					firstSeen: observedAt,
					lastSeen:  observedAt,
				}
				pendingObs[key] = entry
				pendingObsOrder = append(pendingObsOrder, key)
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

		gatewayIPSet := make(map[string]bool, len(opts.GatewayIPs))
		for _, gw := range opts.GatewayIPs {
			if norm, gwErr := NormalizeIP(gw); gwErr == nil && norm != "" {
				gatewayIPSet[norm] = true
			}
		}

		// 按 neighbor → mdns → ssdp → ptr → traffic 的确定性优先级排序：
		// 同轮内先由邻居表建立 MAC↔IP 映射，再由 mDNS/SSDP/PTR 补充主机名、型号与详情，最后由 traffic 刷新 last_seen。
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
				obsAt = now
			}

			if src == ObsSourceTraffic {
				ipNorm, fam, isLL, ok := NormalizeDiscoveryIP(item.IP)
				if !ok || isLL || fam == 0 {
					continue
				}
				var target *core.Record
				if owner, exists := manualIPOwner[ipNorm]; exists {
					target = owner
				} else if ownerID, exists := discIPOwner[ipNorm]; exists {
					target = devByID[ownerID]
				}
				if target == nil {
					unmatchedTrafficSet[ipNorm] = struct{}{}
					continue
				}
				queueObservation(target.GetString("mac"), ipNorm, ObsSourceTraffic, "", item.Detail, item.Interface, obsAt)
				if advanceLastSeen(target, obsAt) {
					dirtyIDs[target.Id] = true
				}
				if _, isManual := manualIPOwner[ipNorm]; !isManual {
					updated, changed := upsertDiscoveredIP(discIPsByID[target.Id], ipNorm, fam, ObsSourceTraffic, obsAt)
					if changed {
						discIPsByID[target.Id] = updated
						dirtyIDs[target.Id] = true
					}
				}
				continue
			}

			// 非 traffic 来源（neighbor / mdns / ssdp）：尝试按 MAC 归并；
			// 若 mDNS/SSDP 仅携带 IP（未附带 MAC），则通过已有设备的 IP 反查 MAC，绝不凭无 MAC 的 IP 建新设备。
			mac := ""
			if strings.TrimSpace(item.MAC) != "" {
				if IsInvalidDiscoveryMAC(item.MAC) {
					continue
				}
				m, mErr := NormalizeMAC(item.MAC)
				if mErr != nil || m == "" {
					continue
				}
				mac = m
			}

			ipNorm, fam, isLL, ipOK := NormalizeDiscoveryIP(item.IP)
			linkLocal := ""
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
				if owner, exists := manualIPOwner[ipNorm]; exists {
					mac = owner.GetString("mac")
				} else if ownerID, exists := discIPOwner[ipNorm]; exists && devByID[ownerID] != nil {
					mac = devByID[ownerID].GetString("mac")
				}
			}
			if mac == "" {
				continue
			}

			if ignoredSet[mac] {
				roundRes.IgnoredMACs++
				continue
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
			queueObservation(mac, obsIP, src, hostname, detail, item.Interface, obsAt)

			obsModel := extractModelFromDetail(detail)
			obsManufacturer := extractManufacturerFromDetail(detail)

			rec, exists := devByMAC[mac]
			if !exists {
				randomized := IsRandomizedMAC(mac)
				vendor := ""
				vendorSource := ""
				if !randomized {
					if v := s.lookupOUI(mac); v != "" {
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
				if inferred := inferDiscoveredKind(ipNorm, hostname, model, detail, gatewayIPSet, ipNorm != "" && ontIPSet[ipNorm]); inferred != "" {
					kind = inferred
				}

				rec = core.NewRecord(devCol)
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
					return fmt.Errorf("create discovered device for %s: %w", mac, err)
				}
				devByID[rec.Id] = rec
				devByMAC[mac] = rec
				discIPsByID[rec.Id] = nil
				createdIDs[rec.Id] = true
				roundRes.CreatedDevices++
			} else {
				// 对已确认或手动维护的设备，严格只更新发现字段，绝不触碰 name、kind、notes、手动 ips、site 以及手动设置过的 vendor/model。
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
					dirtyIDs[rec.Id] = true
				}
				if !randomized {
					curVendor := strings.TrimSpace(rec.GetString("vendor"))
					curVendorSrc := strings.TrimSpace(rec.GetString("vendor_source"))
					// 用户手动维护过（包括主动清空使 vendor="" 且 vendor_source="manual"）绝不回填 OUI。
					if curVendorSrc != VendorSourceManual && (curVendor == "" || curVendorSrc == VendorSourceOUI) {
						if v := s.lookupOUI(primaryMAC); v != "" {
							v = truncateRunes(v, maxVendorLength)
							if v != curVendor || curVendorSrc != VendorSourceOUI {
								rec.Set("vendor", v)
								rec.Set("vendor_source", VendorSourceOUI)
								dirtyIDs[rec.Id] = true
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
						dirtyIDs[rec.Id] = true
					}
				}
				if obsModel != "" && shouldReplaceModel(rec.GetString("model"), rec.GetString("model_source"), obsModel, src) {
					rec.Set("model", obsModel)
					rec.Set("model_source", modelSourceForObs(src))
					dirtyIDs[rec.Id] = true
				}
				if hostname != "" && shouldReplaceHostname(rec.GetString("hostname"), rec.GetString("hostname_source"), hostname, src) {
					rec.Set("hostname", hostname)
					rec.Set("hostname_source", hostnameSourceForObs(src))
					dirtyIDs[rec.Id] = true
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
							dirtyIDs[rec.Id] = true
						}
					}
					curKind := strings.TrimSpace(rec.GetString("kind"))
					if !isONTBoundRecord(rec) && strings.TrimSpace(rec.GetString("kind_source")) != KindSourceManual && (curKind == "" || curKind == KindClient) {
						if inferred := inferDiscoveredKind(ipNorm, curHostname, curModel, detail, gatewayIPSet, ipNorm != "" && ontIPSet[ipNorm]); inferred != "" && inferred != curKind {
							rec.Set("kind", inferred)
							rec.Set("kind_source", KindSourceAuto)
							dirtyIDs[rec.Id] = true
						}
					}
				}
				if rec.GetDateTime("first_seen").IsZero() {
					rec.Set("first_seen", obsAt)
					dirtyIDs[rec.Id] = true
				}
				if advanceLastSeen(rec, obsAt) {
					dirtyIDs[rec.Id] = true
				}
			}

			if ipOK && ipNorm != "" {
				if manualOwner, isManual := manualIPOwner[ipNorm]; isManual {
					if manualOwner.Id != rec.Id {
						// 手动 ips 与另一设备发现 IP 冲突，以手动为准，不写入 discovered_ips。
						ck := ipNorm + "|" + rec.Id + "|" + manualOwner.Id
						if !conflictKeySeen[ck] {
							conflictKeySeen[ck] = true
							roundRes.Conflicts = append(roundRes.Conflicts, IPConflict{
								IP:                 ipNorm,
								ManualDeviceID:     manualOwner.Id,
								ManualDeviceName:   manualOwner.GetString("name"),
								DiscoveredDeviceID: rec.Id,
								DiscoveredMAC:      mac,
							})
						}
					}
				} else {
					// IP 换了 MAC 时从旧设备的 discovered_ips 移除。
					if prevOwnerID, owned := discIPOwner[ipNorm]; owned && prevOwnerID != rec.Id {
						filtered, removed := removeDiscoveredIP(discIPsByID[prevOwnerID], ipNorm)
						if removed {
							discIPsByID[prevOwnerID] = filtered
							dirtyIDs[prevOwnerID] = true
							roundRes.IPMoves++
							roundMoves = append(roundMoves, ipMoveLogEvent{
								family:       fam,
								fromDeviceID: prevOwnerID,
								toDeviceID:   rec.Id,
							})
						}
					}
					updated, changed := upsertDiscoveredIP(discIPsByID[rec.Id], ipNorm, fam, src, obsAt)
					if changed {
						discIPsByID[rec.Id] = updated
						discIPOwner[ipNorm] = rec.Id
						dirtyIDs[rec.Id] = true
					}
				}
			}
		}

		// 按 TTL 淘汰所有设备的过期 discovered_ips（手动 ips 永不受 TTL 影响）。
		for id, dips := range discIPsByID {
			if len(dips) == 0 {
				continue
			}
			kept, expired := pruneExpiredDiscoveredIPs(dips, now, ipv4TTL, ipv6TTL)
			if expired > 0 {
				discIPsByID[id] = kept
				dirtyIDs[id] = true
				roundRes.ExpiredIPs += expired
			}
		}

		// 在同一事务内批量落盘聚合去重后的观测记录，消除逐条观测开独立事务的写放大；
		// 任何单条 upsert 失败均累计并在轮末汇总告警，绝不静默丢弃。
		if len(pendingObsOrder) > 0 {
			existingObs, loadErr := loadExistingObservationsForKeys(txApp, obsCol, pendingObsOrder)
			if loadErr != nil {
				return fmt.Errorf("load existing device observations: %w", loadErr)
			}
			for _, key := range pendingObsOrder {
				entry := pendingObs[key]
				if err := s.savePendingObservationTx(txApp, obsCol, existingObs[key], entry); err != nil {
					roundRes.ObservationUpsertErrors++
					if firstObsErr == nil {
						firstObsErr = err
					}
				}
			}
			totalObsWrite = len(pendingObsOrder)
		}

		dirtyList := make([]string, 0, len(dirtyIDs))
		for id := range dirtyIDs {
			dirtyList = append(dirtyList, id)
		}
		sort.Strings(dirtyList)
		for _, id := range dirtyList {
			rec := devByID[id]
			if rec == nil {
				continue
			}
			dips := discIPsByID[id]
			if dips == nil {
				dips = []DiscoveredIP{}
			}
			rec.Set("discovered_ips", dips)
			if err := txApp.Save(rec); err != nil {
				return fmt.Errorf("save merged device %s: %w", id, err)
			}
			if !createdIDs[id] {
				roundRes.UpdatedDevices++
			}
		}

		if len(unmatchedTrafficSet) > 0 {
			roundRes.UnmatchedTrafficIPs = make([]string, 0, len(unmatchedTrafficSet))
			for ip := range unmatchedTrafficSet {
				roundRes.UnmatchedTrafficIPs = append(roundRes.UnmatchedTrafficIPs, ip)
			}
			sort.Strings(roundRes.UnmatchedTrafficIPs)
		}

		res = roundRes
		moveLogs = roundMoves
		return nil
	})
	if err != nil {
		return nil, err
	}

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
	return res, nil
}

// PruneOldObservations 清理超过 retentionDays 天（默认 30 天）的 device_observations 观测记录（M5 §2）。
func (s *Service) PruneOldObservations(_ context.Context, retentionDays int) (int64, error) {
	if retentionDays <= 0 {
		retentionDays = DefaultObservationRetentionDays
	}
	cutoff := s.now().UTC().AddDate(0, 0, -retentionDays).Format("2006-01-02 15:04:05.000Z")
	res, err := s.app.DB().NewQuery(`
		DELETE FROM {{device_observations}}
		WHERE [[last_seen]] != '' AND [[last_seen]] < {:cutoff}
	`).Bind(dbx.Params{"cutoff": cutoff}).Execute()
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
	rec, err := s.app.FindRecordById(migrations.CollectionDevices, deviceID)
	if err != nil {
		return nil, ErrNotFound
	}
	obsCol, err := s.app.FindCollectionByNameOrId(migrations.CollectionDeviceObservations)
	if err != nil {
		return nil, fmt.Errorf("find %s collection: %w", migrations.CollectionDeviceObservations, err)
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
) error {
	var rec *core.Record
	if existing != nil {
		rec = existing
		if entry.hostname != "" {
			rec.Set("hostname", entry.hostname)
		}
		if entry.iface != "" {
			rec.Set("interface", truncateRunes(entry.iface, 64))
		}
		if len(entry.detail) > 0 {
			merged := decodeMapField(rec, "detail")
			if merged == nil {
				merged = map[string]any{}
			}
			maps.Copy(merged, entry.detail)
			rec.Set("detail", boundDetailMap(merged))
		}
		if prev := rec.GetDateTime("first_seen").Time(); prev.IsZero() || entry.firstSeen.Before(prev) {
			rec.Set("first_seen", entry.firstSeen)
		}
		if prev := rec.GetDateTime("last_seen").Time(); prev.IsZero() || entry.lastSeen.After(prev) {
			rec.Set("last_seen", entry.lastSeen)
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
	return txApp.Save(rec)
}

func (s *Service) loadIgnoredMACSetLocked(app core.App) (map[string]bool, error) {
	col, err := app.FindCollectionByNameOrId(migrations.CollectionDeviceIgnoredMACs)
	if err != nil {
		return nil, fmt.Errorf("find %s collection: %w", migrations.CollectionDeviceIgnoredMACs, err)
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

// stripManualIPsFromOtherDiscoveredLocked 在用户手动分配 ips 后，立即从其他设备的 discovered_ips 中移除相同 IP（§3.2 手动优先）。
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

// attachIPConflicts 计算并返回每个设备当前存在的「发现观测 IP 与另一设备手动 IP 冲突」提示（§3.2）。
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

	obsCol, err := s.app.FindCollectionByNameOrId(migrations.CollectionDeviceObservations)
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

func upsertDiscoveredIP(list []DiscoveredIP, ip string, family int, source string, seenAt time.Time) ([]DiscoveredIP, bool) {
	seenStr := seenAt.UTC().Format(time.RFC3339)
	out := make([]DiscoveredIP, len(list))
	copy(out, list)

	for i := range out {
		if out[i].IP == ip {
			changed := false
			if out[i].Family != family {
				out[i].Family = family
				changed = true
			}
			prevTime, _ := time.Parse(time.RFC3339, out[i].LastSeen)
			if prevTime.IsZero() || seenAt.After(prevTime) {
				out[i].LastSeen = seenStr
				changed = true
			}
			if source != "" && !slices.Contains(out[i].Sources, source) {
				out[i].Sources = append(out[i].Sources, source)
				sort.Strings(out[i].Sources)
				changed = true
			}
			return out, changed
		}
	}

	sources := []string{}
	if source != "" {
		sources = []string{source}
	}
	out = append(out, DiscoveredIP{
		IP:       ip,
		Family:   family,
		LastSeen: seenStr,
		Sources:  sources,
	})
	// 严格限制单个设备的 discovered_ips 条数上限（M5 §2），超出时淘汰最久未见的条目。
	if len(out) > maxDiscoveredIPsPerDev {
		sort.SliceStable(out, func(i, j int) bool {
			ti, _ := time.Parse(time.RFC3339, out[i].LastSeen)
			tj, _ := time.Parse(time.RFC3339, out[j].LastSeen)
			if !ti.Equal(tj) {
				return ti.After(tj)
			}
			return out[i].IP < out[j].IP
		})
		out = out[:maxDiscoveredIPsPerDev]
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Family != out[j].Family {
			return out[i].Family < out[j].Family
		}
		return out[i].IP < out[j].IP
	})
	return out, true
}

func removeDiscoveredIP(list []DiscoveredIP, ip string) ([]DiscoveredIP, bool) {
	kept := make([]DiscoveredIP, 0, len(list))
	removed := false
	for _, item := range list {
		if item.IP == ip {
			removed = true
			continue
		}
		kept = append(kept, item)
	}
	return kept, removed
}

func pruneExpiredDiscoveredIPs(list []DiscoveredIP, now time.Time, ipv4TTL, ipv6TTL time.Duration) ([]DiscoveredIP, int) {
	kept := make([]DiscoveredIP, 0, len(list))
	expired := 0
	for _, item := range list {
		ts, err := time.Parse(time.RFC3339, item.LastSeen)
		if err != nil || ts.IsZero() {
			kept = append(kept, item)
			continue
		}
		ttl := ipv4TTL
		if item.Family == 6 {
			ttl = ipv6TTL
		}
		if now.Sub(ts) > ttl {
			expired++
			continue
		}
		kept = append(kept, item)
	}
	return kept, expired
}

func normalizeObsSource(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case ObsSourceNeighbor:
		return ObsSourceNeighbor
	case ObsSourceMDNS:
		return ObsSourceMDNS
	case ObsSourceSSDP:
		return ObsSourceSSDP
	case ObsSourcePTR:
		return ObsSourcePTR
	case ObsSourceTraffic:
		return ObsSourceTraffic
	default:
		return ""
	}
}

func hostnameSourceForObs(src string) string {
	switch src {
	case ObsSourceMDNS:
		return HostnameSourceMDNS
	case ObsSourceSSDP:
		return HostnameSourceSSDP
	case ObsSourcePTR:
		return HostnameSourcePTR
	default:
		return ""
	}
}

func hostnameSourceRank(src string) int {
	switch strings.ToLower(strings.TrimSpace(src)) {
	case HostnameSourceMDNS:
		return 3
	case HostnameSourceSSDP:
		return 2
	case HostnameSourcePTR:
		return 1
	default:
		return 0
	}
}

// shouldReplaceHostname 落实优先级：mDNS > SSDP > PTR。
func shouldReplaceHostname(curHost, curSrc, newHost, obsSource string) bool {
	if newHost == "" {
		return false
	}
	newSrc := hostnameSourceForObs(obsSource)
	if newSrc == "" {
		return false
	}
	if curHost == "" {
		return true
	}
	curRank := hostnameSourceRank(curSrc)
	newRank := hostnameSourceRank(newSrc)
	if newRank > curRank {
		return true
	}
	if newRank == curRank {
		return curHost != newHost || curSrc != newSrc
	}
	return false
}

func vendorSourceForObs(src string) string {
	switch src {
	case ObsSourceMDNS:
		return VendorSourceMDNS
	case ObsSourceSSDP:
		return VendorSourceSSDP
	default:
		return ""
	}
}

func modelSourceForObs(src string) string {
	switch src {
	case ObsSourceMDNS:
		return ModelSourceMDNS
	case ObsSourceSSDP:
		return ModelSourceSSDP
	default:
		return ""
	}
}

func modelSourceRank(src string) int {
	switch strings.ToLower(strings.TrimSpace(src)) {
	case ModelSourceMDNS:
		return 2
	case ModelSourceSSDP:
		return 1
	default:
		return 0
	}
}

// shouldReplaceModel 落实设备型号合并优先级：mDNS > SSDP；永不覆盖手动维护（含手动清空）的型号（D1）。
func shouldReplaceModel(curModel, curSrc, newModel, obsSource string) bool {
	if newModel == "" {
		return false
	}
	if strings.TrimSpace(curSrc) == ModelSourceManual {
		return false
	}
	newSrc := modelSourceForObs(obsSource)
	if newSrc == "" {
		return false
	}
	if strings.TrimSpace(curModel) == "" {
		return true
	}
	curRank := modelSourceRank(curSrc)
	newRank := modelSourceRank(newSrc)
	if newRank > curRank {
		return true
	}
	if newRank == curRank {
		return curModel != newModel || curSrc != newSrc
	}
	return false
}

func extractModelFromDetail(detail map[string]any) string {
	if len(detail) == 0 {
		return ""
	}
	for _, key := range []string{"model", "modelName", "model_name"} {
		if raw, ok := detail[key]; ok {
			if s, isStr := raw.(string); isStr {
				if clean := redact.SanitizeDisplayString(s, maxModelLength); clean != "" {
					return clean
				}
			}
		}
	}
	return ""
}

func extractManufacturerFromDetail(detail map[string]any) string {
	if len(detail) == 0 {
		return ""
	}
	if raw, ok := detail["manufacturer"]; ok {
		if s, isStr := raw.(string); isStr {
			return redact.SanitizeDisplayString(s, maxVendorLength)
		}
	}
	return ""
}

func extractStringSliceFromDetail(detail map[string]any, key string) []string {
	if len(detail) == 0 {
		return nil
	}
	raw, ok := detail[key]
	if !ok || raw == nil {
		return nil
	}
	switch v := raw.(type) {
	case []string:
		return v
	case []any:
		out := make([]string, 0, len(v))
		for _, item := range v {
			if s, ok := item.(string); ok && s != "" {
				out = append(out, s)
			}
		}
		return out
	default:
		return nil
	}
}

func (s *Service) lookupObservedModelLocked(rec *core.Record, mac string, aliasMACs, ips []string) (string, string) {
	obsCol, err := s.app.FindCollectionByNameOrId(migrations.CollectionDeviceObservations)
	if err != nil {
		return "", ""
	}
	macs := make([]any, 0, 1+len(aliasMACs))
	if m, mErr := NormalizeMAC(mac); mErr == nil && m != "" {
		macs = append(macs, m)
	}
	for _, am := range aliasMACs {
		if nm, mErr := NormalizeMAC(am); mErr == nil && nm != "" {
			macs = append(macs, nm)
		}
	}

	var recs []*core.Record
	if len(macs) > 0 {
		if err := s.app.RecordQuery(obsCol).
			Where(dbx.In("mac", macs...)).
			OrderBy("last_seen DESC", "id DESC").
			Limit(50).
			All(&recs); err != nil {
			return "", ""
		}
	} else {
		allIPs := make([]any, 0, len(ips)+4)
		seenIP := make(map[string]struct{})
		for _, ip := range ips {
			if norm, nErr := NormalizeIP(ip); nErr == nil && norm != "" {
				if _, dup := seenIP[norm]; !dup {
					seenIP[norm] = struct{}{}
					allIPs = append(allIPs, norm)
				}
			}
		}
		if rec != nil {
			for _, dip := range decodeDiscoveredIPsField(rec) {
				if dip.IP != "" {
					if _, dup := seenIP[dip.IP]; !dup {
						seenIP[dip.IP] = struct{}{}
						allIPs = append(allIPs, dip.IP)
					}
				}
			}
		}
		if len(allIPs) == 0 {
			return "", ""
		}
		if err := s.app.RecordQuery(obsCol).
			Where(dbx.In("ip", allIPs...)).
			OrderBy("last_seen DESC", "id DESC").
			Limit(50).
			All(&recs); err != nil {
			return "", ""
		}
	}

	bestModel := ""
	bestSource := ""
	bestRank := 0
	for _, r := range recs {
		src := normalizeObsSource(r.GetString("source"))
		ms := modelSourceForObs(src)
		rank := modelSourceRank(ms)
		if rank == 0 || rank <= bestRank {
			continue
		}
		m := extractModelFromDetail(decodeMapField(r, "detail"))
		if m == "" {
			continue
		}
		bestModel = m
		bestSource = ms
		bestRank = rank
		if bestRank >= 2 {
			break
		}
	}
	return bestModel, bestSource
}

func defaultDiscoveredName(hostname, mac string) string {
	if hostname != "" {
		return truncateRunes(hostname, maxNameLength)
	}
	clean := strings.ReplaceAll(mac, ":", "")
	if len(clean) >= 6 {
		return "Device-" + strings.ToUpper(clean[len(clean)-6:])
	}
	return "Device"
}

func preferredPendingName(hostname, model, mac string) string {
	if hostname != "" {
		return truncateRunes(hostname, maxNameLength)
	}
	if model != "" {
		return truncateRunes(model, maxNameLength)
	}
	return defaultDiscoveredName("", mac)
}

// isAutoPendingName 判断待确认设备当前名称是否仍为系统自动生成的占位符或上一轮发现建议；
// 若用户已手动修改过名称则返回 false，确保发现流程不覆盖用户输入。
func isAutoPendingName(curName, mac, prevHostname, prevModel string) bool {
	if curName == "" {
		return true
	}
	if curName == defaultDiscoveredName("", mac) {
		return true
	}
	if prevHostname != "" && curName == truncateRunes(prevHostname, maxNameLength) {
		return true
	}
	if prevModel != "" && curName == truncateRunes(prevModel, maxNameLength) {
		return true
	}
	return false
}

func isONTBoundRecord(rec *core.Record) bool {
	if rec == nil {
		return false
	}
	if strings.TrimSpace(rec.GetString("kind")) == KindONT {
		return true
	}
	if strings.TrimSpace(rec.GetString("adapter_type")) != "" {
		return true
	}
	return decodeStoredAdapterConfig(rec) != nil
}

func extractHostIPFromAddress(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	if norm, err := NormalizeIP(trimmed); err == nil {
		return norm
	}
	u, err := url.Parse(trimmed)
	if err != nil || u.Hostname() == "" {
		return ""
	}
	if norm, err := NormalizeIP(u.Hostname()); err == nil {
		return norm
	}
	return ""
}

// inferDiscoveredKind 根据高置信度信号为尚未确认的自动发现设备推断类型（router / host），否则返回空串保持默认 client。
// 规则：
//  1. 已绑定光猫的设备绝不因默认网关或 SSDP IGD 信号被改判为 router；
//  2. 仅出现 _smb._tcp / _afpovertcp._tcp / _nfs._tcp 文件共享服务不足以判定为 host（桌面端开启共享同样会广播）；
//  3. 客户端关键词按词边界匹配，避免 watchtower / netwatch-server 等服务器名称误命中 watch。
func inferDiscoveredKind(ipNorm, hostname, model string, detail map[string]any, gatewayIPSet map[string]bool, isONTBound bool) string {
	// 1. 路由器高置信度信号：命中物理出口默认网关 IP，或 SSDP 上报 InternetGatewayDevice / WANDevice（已绑定光猫时豁免）
	if !isONTBound {
		if ipNorm != "" && gatewayIPSet[ipNorm] {
			return KindRouter
		}
		for _, key := range []string{"deviceType", "st"} {
			if raw, ok := detail[key]; ok {
				if s, isStr := raw.(string); isStr {
					lower := strings.ToLower(s)
					if strings.Contains(lower, "internetgatewaydevice") ||
						strings.Contains(lower, ":wandevice:") ||
						strings.Contains(lower, ":wanconnectiondevice:") {
						return KindRouter
					}
				}
			}
		}
	}

	// 2. 服务器 / NAS 高置信度信号（排除常见个人终端设备以免 MacBook/iPhone 等误判）
	if looksLikeClientDevice(hostname, model) {
		return ""
	}
	if hasHostnameToken(hostname,
		"nas", "fnos", "synology", "diskstation", "qnap", "truenas",
		"unraid", "openmediavault", "omv", "proxmox", "pve", "esxi", "server",
	) {
		return KindHost
	}
	return ""
}

var clientSingleWordMarkers = map[string]struct{}{
	"iphone":     {},
	"ipad":       {},
	"macbook":    {},
	"macbookpro": {},
	"macbookair": {},
	"imac":       {},
	"appletv":    {},
	"homepod":    {},
	"watch":      {},
	"pixel":      {},
	"galaxy":     {},
	"android":    {},
	"xiaomi":     {},
	"redmi":      {},
	"huawei":     {},
	"oppo":       {},
	"vivo":       {},
	"laptop":     {},
	"phone":      {},
	"tablet":     {},
}

func looksLikeClientDevice(hostname, model string) bool {
	tokens := splitAlnumTokens(hostname + " " + model)
	for i, tok := range tokens {
		if _, ok := clientSingleWordMarkers[tok]; ok {
			return true
		}
		// 支持双词短语 "apple tv" / "apple watch"
		if tok == "apple" && i+1 < len(tokens) && (tokens[i+1] == "tv" || tokens[i+1] == "watch") {
			return true
		}
		// 兼容型号数字后缀（如 iPhone15,2 / Watch6,1 / MacBookPro18,1 / Pixel8）：
		// 仅允许完整关键词后紧跟纯数字，不匹配 watchtower / netwatch 等普通词。
		for marker := range clientSingleWordMarkers {
			if len(tok) > len(marker) && strings.HasPrefix(tok, marker) && isAllASCIIZeroToNine(tok[len(marker):]) {
				return true
			}
		}
	}
	return false
}

func splitAlnumTokens(raw string) []string {
	return strings.FieldsFunc(strings.ToLower(raw), func(r rune) bool {
		return !((r >= 'a' && r <= 'z') || (r >= '0' && r <= '9'))
	})
}

func isAllASCIIZeroToNine(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func hasHostnameToken(hostname string, targets ...string) bool {
	if hostname == "" {
		return false
	}
	tokens := splitAlnumTokens(hostname)
	for _, tok := range tokens {
		for _, target := range targets {
			if tok == target {
				return true
			}
		}
	}
	return false
}

func sanitizeHostname(raw string) string {
	s := redact.SanitizeDisplayString(raw, maxHostnameLength)
	s = strings.TrimSuffix(s, ".")
	if strings.HasSuffix(strings.ToLower(s), ".local") {
		s = s[:len(s)-len(".local")]
	}
	return redact.SanitizeDisplayString(s, maxHostnameLength)
}

func truncateRunes(s string, maxRunes int) string {
	if maxRunes <= 0 || utf8.RuneCountInString(s) <= maxRunes {
		return s
	}
	var b strings.Builder
	count := 0
	for _, r := range s {
		if count >= maxRunes {
			break
		}
		b.WriteRune(r)
		count++
	}
	return b.String()
}

func advanceLastSeen(rec *core.Record, t time.Time) bool {
	if t.IsZero() {
		return false
	}
	prev := rec.GetDateTime("last_seen").Time()
	if prev.IsZero() || t.After(prev) {
		rec.Set("last_seen", t)
		return true
	}
	return false
}

func cloneDetailMap(in map[string]any) map[string]any {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string]any, len(in))
	maps.Copy(out, in)
	return out
}

func boundDetailMap(in map[string]any) map[string]any {
	if len(in) == 0 {
		return nil
	}
	b, err := json.Marshal(in)
	if err == nil && len(b) <= maxObsDetailBytes {
		return in
	}
	keys := make([]string, 0, len(in))
	for k := range in {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make(map[string]any, len(in))
	for _, k := range keys {
		out[k] = in[k]
		if cur, mErr := json.Marshal(out); mErr == nil && len(cur) > maxObsDetailBytes {
			delete(out, k)
			out["_truncated"] = true
			break
		}
	}
	return out
}

func decodeDiscoveredIPsField(r *core.Record) []DiscoveredIP {
	raw := strings.TrimSpace(r.GetString("discovered_ips"))
	if raw == "" || raw == "null" {
		return []DiscoveredIP{}
	}
	var out []DiscoveredIP
	if err := json.Unmarshal([]byte(raw), &out); err != nil || out == nil {
		return []DiscoveredIP{}
	}
	return out
}

func decodeMapField(r *core.Record, field string) map[string]any {
	raw := strings.TrimSpace(r.GetString(field))
	if raw == "" || raw == "null" {
		return nil
	}
	var out map[string]any
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		return nil
	}
	return out
}

func observationRecordToDTO(r *core.Record) ObservationDTO {
	var firstSeen, lastSeen string
	if dt := r.GetDateTime("first_seen"); !dt.IsZero() {
		firstSeen = dt.String()
	}
	if dt := r.GetDateTime("last_seen"); !dt.IsZero() {
		lastSeen = dt.String()
	}
	return ObservationDTO{
		ID:        r.Id,
		MAC:       r.GetString("mac"),
		IP:        r.GetString("ip"),
		Source:    r.GetString("source"),
		Hostname:  r.GetString("hostname"),
		Detail:    decodeMapField(r, "detail"),
		Interface: r.GetString("interface"),
		FirstSeen: firstSeen,
		LastSeen:  lastSeen,
	}
}
