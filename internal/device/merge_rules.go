package device

import (
	"bytes"
	"encoding/json"
	"maps"
	"net/url"
	"slices"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Derrors/ohmynet/internal/core/collections"
	"github.com/Derrors/ohmynet/internal/core/redact"

	"ganigeorgiev.com/pocketbase/dbx"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

func upsertDiscoveredIP(list []DiscoveredIP, ip string, family int, source string, seenAt time.Time) ([]DiscoveredIP, bool) {
	return upsertDiscoveredIPThrottled(list, ip, family, source, seenAt, 0)
}

func upsertDiscoveredIPThrottled(list []DiscoveredIP, ip string, family int, source string, seenAt time.Time, lastSeenThrottle time.Duration) ([]DiscoveredIP, bool) {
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
			if source != "" && !slices.Contains(out[i].Sources, source) {
				out[i].Sources = append(out[i].Sources, source)
				sort.Strings(out[i].Sources)
				changed = true
			}
			prevTime, _ := time.Parse(time.RFC3339, out[i].LastSeen)
			if prevTime.IsZero() || (seenAt.After(prevTime) && (changed || lastSeenThrottle <= 0 || seenAt.Sub(prevTime) >= lastSeenThrottle)) {
				out[i].LastSeen = seenStr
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
	// 严格限制单个设备的 discovered_ips 条数上限，超出时淘汰最久未见的条目。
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

// shouldReplaceHostname 落实优先级：mDNS > SSDP > PTR；永不覆盖手动维护（含手动清空）的主机名。
func shouldReplaceHostname(curHost, curSrc, newHost, obsSource string) bool {
	if newHost == "" {
		return false
	}
	if strings.TrimSpace(curSrc) == HostnameSourceManual {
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

// shouldReplaceModel 落实设备型号合并优先级：mDNS > SSDP；永不覆盖手动维护（含手动清空）的型号。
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

func (s *Service) queryRecentObservationsLocked(rec *core.Record, mac string, aliasMACs, ips []string) []*core.Record {
	obsCol, err := s.app.FindCollectionByNameOrId(collections.CollectionDeviceObservations)
	if err != nil {
		return nil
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
			return nil
		}
		return recs
	}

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
		return nil
	}
	if err := s.app.RecordQuery(obsCol).
		Where(dbx.In("ip", allIPs...)).
		OrderBy("last_seen DESC", "id DESC").
		Limit(50).
		All(&recs); err != nil {
		return nil
	}
	return recs
}

func (s *Service) lookupObservedModelLocked(rec *core.Record, mac string, aliasMACs, ips []string) (string, string) {
	recs := s.queryRecentObservationsLocked(rec, mac, aliasMACs, ips)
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

func (s *Service) lookupObservedHostnameLocked(rec *core.Record, mac string, aliasMACs, ips []string) (string, string) {
	recs := s.queryRecentObservationsLocked(rec, mac, aliasMACs, ips)
	bestHost := ""
	bestSource := ""
	bestRank := 0
	for _, r := range recs {
		src := normalizeObsSource(r.GetString("source"))
		hs := hostnameSourceForObs(src)
		rank := hostnameSourceRank(hs)
		if rank == 0 || rank <= bestRank {
			continue
		}
		h := sanitizeHostname(r.GetString("hostname"))
		if h == "" {
			continue
		}
		bestHost = h
		bestSource = hs
		bestRank = rank
		if bestRank >= 3 {
			break
		}
	}
	return bestHost, bestSource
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
	if strings.TrimSpace(rec.GetString("adapter")) != "" {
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

	// 2. 本机控制面宿主机（自发现标记）直接识别为服务器 / NAS
	if rawLocal, ok := detail["local_host"]; ok {
		if isLocal, isBool := rawLocal.(bool); isBool && isLocal {
			return KindHost
		}
	}

	// 3. 服务器 / NAS 高置信度信号（排除常见个人终端设备以免 MacBook/iPhone 等误判）
	if looksLikeClientDevice(hostname, model) {
		return ""
	}
	if hasHostnameToken(hostname,
		"nas", "fnos", "synology", "diskstation", "qnap", "truenas",
		"unraid", "openmediavault", "omv", "proxmox", "pve", "esxi", "server",
	) {
		return KindHost
	}
	// 4. 网管/轻管理交换机高置信度信号（排除任天堂 Nintendo Switch 游戏机误判）
	if looksLikeNetworkSwitch(hostname, model) {
		return KindSwitch
	}
	return ""
}

func looksLikeNetworkSwitch(hostname, model string) bool {
	combined := strings.ToLower(hostname + " " + model)
	if strings.Contains(combined, "nintendo") {
		return false
	}
	tokens := splitAlnumTokens(combined)
	for _, tok := range tokens {
		switch tok {
		case "usw", "se106", "se109", "sg105", "sg108", "sg116", "sg2008", "sg2210", "sg3210":
			return true
		}
		if strings.HasPrefix(tok, "usw") && len(tok) > 3 && isAllASCIIZeroToNine(tok[3:]) {
			return true
		}
		if (strings.HasPrefix(tok, "crs") || strings.HasPrefix(tok, "css")) && len(tok) >= 6 && isAllASCIIZeroToNine(tok[3:6]) {
			return true
		}
	}
	return false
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
			if tok == target || (len(tok) > len(target) && strings.HasPrefix(tok, target) && isAllASCIIZeroToNine(tok[len(target):])) {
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
	return advanceLastSeenThrottled(rec, t, 0, true)
}

func advanceLastSeenThrottled(rec *core.Record, t time.Time, throttle time.Duration, forceIfAfter bool) bool {
	if t.IsZero() {
		return false
	}
	prev := rec.GetDateTime("last_seen").Time()
	if prev.IsZero() {
		rec.Set("last_seen", t)
		return true
	}
	if !t.After(prev) {
		return false
	}
	if !forceIfAfter && throttle > 0 && t.Sub(prev) < throttle {
		return false
	}
	rec.Set("last_seen", t)
	return true
}

func detailMapChanges(existing, incoming map[string]any) bool {
	if len(incoming) == 0 {
		return false
	}
	if len(existing) == 0 {
		return true
	}
	merged := make(map[string]any, len(existing)+len(incoming))
	maps.Copy(merged, existing)
	maps.Copy(merged, incoming)
	oldB, err1 := json.Marshal(boundDetailMap(existing))
	newB, err2 := json.Marshal(boundDetailMap(merged))
	if err1 != nil || err2 != nil {
		return true
	}
	return !bytes.Equal(oldB, newB)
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
