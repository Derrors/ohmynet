package zteont

import (
	"fmt"
	"math"
	"net/netip"
	"strconv"
	"strings"

	"github.com/Derrors/ohmynet/internal/core/redact"
	"github.com/Derrors/ohmynet/internal/device/adapter"
)

// ParseWANStatusFromParams 从单个 WAN 实例的键值表严格按白名单提取只读字段：
// 仅提取连接状态、IPv4/IPv6 地址与前缀、网关、连接类型。
// 不再回退到通用键 "Status"；所有字符串截断至 64 字符并去除控制字符。
// 严禁提取或存储 PPPoE 用户名、密码、序列号、LOID、MAC 或 DNS。
func ParseWANStatusFromParams(params map[string]string) *adapter.WANStatus {
	if len(params) == 0 {
		return nil
	}
	st := &adapter.WANStatus{}
	found := false

	if raw := firstParam(params, "ExternalIPAddress", "WanIPAddress", "WANIPv4", "IPv4Address", "IPAddress", "Frm_IPAddress", "IP地址", "IPv4地址", "IP"); raw != "" {
		if ip, ok := parseValidWANIP(raw, 4); ok {
			st.IPv4 = ip
			found = true
		}
	}
	if raw := firstParam(params, "IPv6Address", "Gua1", "GUA", "WanIPv6Address", "WANIPv6", "IPv6IPAddress", "Frm_IPv6Address", "IPv6地址", "IPv6全局地址", "IPv6单播地址"); raw != "" {
		if ip, ok := parseValidWANIP(raw, 6); ok {
			st.IPv6 = ip
			found = true
		}
	}
	if raw := firstParam(params, "IPv6Prefix", "Prefix", "PDPrefix", "IPv6PD", "PrefixDelegation", "GuaPrefix", "Frm_IPv6Prefix", "IPv6前缀", "获取前缀", "前缀", "PD前缀", "IPv6地址前缀"); raw != "" {
		if pfx, ok := parseValidWANIPv6Prefix(raw); ok {
			st.IPv6Prefix = pfx
			found = true
		}
	}
	if raw := firstParam(params, "DefaultGateway", "GateWay", "Gateway", "IPv4Gateway", "WanGateway", "Frm_GateWay", "Frm_Gateway", "默认网关", "网关", "IPv4网关", "IPv4默认网关"); raw != "" {
		if gw, ok := parseValidWANIP(raw, 4); ok {
			st.Gateway = gw
			found = true
		} else if gw6, ok := parseValidWANIPv6Gateway(raw); ok {
			// IPv6 WAN 页的表头同样使用「网关」一词，按地址族分发到 IPv6Gateway。
			st.IPv6Gateway = gw6
			found = true
		}
	}
	if st.IPv6Gateway == "" {
		if raw := firstParam(params, "IPv6Gateway", "Gateway6", "IPv6DefaultGateway", "GateWay6", "Frm_IPv6Gateway", "IPv6默认网关", "IPv6网关"); raw != "" {
			if gw6, ok := parseValidWANIPv6Gateway(raw); ok {
				st.IPv6Gateway = gw6
				found = true
			}
		}
	}
	if raw := firstParam(params, "ConnStatus", "ConnectionStatus", "WanConnStatus", "ConnectionState", "IPv6ConnStatus", "Frm_ConnStatus", "连接状态", "IPv4连接状态", "IPv6连接状态"); raw != "" {
		if clean := redact.SanitizeDisplayString(raw, maxPageStringLen); clean != "" {
			st.ConnectionState = clean
			found = true
		}
	}
	if raw := firstParam(params, "ConnType", "ConnectionType", "AddressingType", "TransType", "LinkMode", "AccessMode", "Frm_ConnType", "模式", "连接类型", "连接模式", "封装类型", "IP获取方式", "地址获取方式", "GUA获取方式"); raw != "" {
		if clean := redact.SanitizeDisplayString(raw, maxPageStringLen); clean != "" {
			st.ConnectionType = clean
			found = true
		}
	}
	if !found {
		return nil
	}
	return st
}

// MergeWANStatus 合并来自 IPv4 WAN 页与 IPv6 WAN 页的白名单 WAN 状态字段。
func MergeWANStatus(base, extra *adapter.WANStatus) *adapter.WANStatus {
	if base == nil && extra == nil {
		return nil
	}
	out := &adapter.WANStatus{}
	if base != nil {
		*out = *base
	}
	if extra != nil {
		if out.IPv4 == "" {
			out.IPv4 = extra.IPv4
		}
		if out.IPv6 == "" {
			out.IPv6 = extra.IPv6
		}
		if out.IPv6Prefix == "" {
			out.IPv6Prefix = extra.IPv6Prefix
		}
		if out.Gateway == "" {
			out.Gateway = extra.Gateway
		}
		if out.IPv6Gateway == "" {
			out.IPv6Gateway = extra.IPv6Gateway
		}
		if out.ConnectionState == "" {
			out.ConnectionState = extra.ConnectionState
		}
		if out.ConnectionType == "" {
			out.ConnectionType = extra.ConnectionType
		}
	}
	return out
}

// ParseWANStatusFromLuaXML 从 Lua/XML WAN 状态页解析多实例并优先挑选 INTERNET 实例。
// 当无法唯一识别 INTERNET 实例或仅存在 TR-069/VOICE/IPTV 等非 INTERNET 实例时，返回 nil 与告警。
func ParseWANStatusFromLuaXML(data []byte) (*adapter.WANStatus, []string, error) {
	instances, err := ParseLuaXMLInstances(data)
	if err != nil {
		return nil, nil, err
	}
	if len(instances) == 0 {
		return nil, nil, nil
	}
	selected, warn := selectInternetWANInstance(instances)
	var warnings []string
	if warn != "" {
		warnings = append(warnings, warn)
	}
	if selected == nil {
		return nil, warnings, nil
	}
	return ParseWANStatusFromParams(selected), warnings, nil
}

// ParseWANStatusFromGCH 从经典 .gch WAN 状态页解析并筛选 INTERNET 实例。
func ParseWANStatusFromGCH(data []byte) (*adapter.WANStatus, []string) {
	text := decodeONTHTMLToUTF8(data)
	params := parseGCHParamsFromText(text)
	if len(params) == 0 {
		return nil, nil
	}

	// 检查是否存在按数字后缀分组的多实例键（如 WANCName0/IPAddress0、WANCName1/IPAddress1）。
	grouped := make(map[string]map[string]string)
	idxOrder := make([]string, 0, 4)
	for k, v := range params {
		m := gchIndexedKey.FindStringSubmatch(k)
		if len(m) != 3 {
			continue
		}
		base, idx := m[1], m[2]
		// 跳过 IPv4 / IPv6 / Gua1 / Gateway6 这类天然以数字结尾的非索引字段名
		if strings.EqualFold(k, "IPv4") || strings.EqualFold(k, "IPv6") || strings.EqualFold(k, "Gua1") ||
			strings.EqualFold(k, "WANIPv4") || strings.EqualFold(k, "WANIPv6") ||
			strings.EqualFold(k, "Gateway6") || strings.EqualFold(k, "GateWay6") {
			continue
		}
		if _, ok := grouped[idx]; !ok {
			grouped[idx] = make(map[string]string)
			idxOrder = append(idxOrder, idx)
		}
		grouped[idx][base] = v
	}

	// 仅统计包含有效 WAN 描述符或白名单 WAN 字段的索引分组，防止 DNS1/DNS2/DNS3 等辅助键被误判为多个 WAN 实例。
	var validIdxOrder []string
	for _, idx := range idxOrder {
		grp := grouped[idx]
		if wanInstanceDescriptor(grp) != "" || ParseWANStatusFromParams(grp) != nil {
			validIdxOrder = append(validIdxOrder, idx)
		}
	}

	var instances []map[string]string
	if len(validIdxOrder) >= 2 {
		// 按数字升序排列实例，保证确定性
		for i := 0; i < len(validIdxOrder); i++ {
			for j := i + 1; j < len(validIdxOrder); j++ {
				ai, _ := strconv.Atoi(validIdxOrder[i])
				aj, _ := strconv.Atoi(validIdxOrder[j])
				if aj < ai {
					validIdxOrder[i], validIdxOrder[j] = validIdxOrder[j], validIdxOrder[i]
				}
			}
		}
		for _, idx := range validIdxOrder {
			instances = append(instances, grouped[idx])
		}
	} else {
		// 若 HTML 中按多个 <table> 分块渲染不同 WAN 实例（如 TR069 / INTERNET / VOIP），逐块提取实例
		var tableInsts []map[string]string
		for _, tbl := range gchTableBlockRe.FindAllString(text, 32) {
			sub := parseGCHParamsFromText(tbl)
			if len(sub) == 0 {
				continue
			}
			if wanInstanceDescriptor(sub) != "" || ParseWANStatusFromParams(sub) != nil {
				tableInsts = append(tableInsts, sub)
			}
		}
		if len(tableInsts) >= 2 {
			instances = tableInsts
		} else {
			instances = []map[string]string{params}
		}
	}

	selected, warn := selectInternetWANInstance(instances)
	var warnings []string
	if warn != "" {
		warnings = append(warnings, warn)
	}
	if selected == nil {
		return nil, warnings
	}
	return ParseWANStatusFromParams(selected), warnings
}

func selectInternetWANInstance(instances []map[string]string) (map[string]string, string) {
	if len(instances) == 0 {
		return nil, ""
	}

	var internetCands []map[string]string
	for _, inst := range instances {
		if isInternetWANInstance(inst) {
			internetCands = append(internetCands, inst)
		}
	}

	if len(internetCands) > 0 {
		// 优先选择已连接且具备有效 WAN 地址/前缀的 INTERNET 实例；其次选具备有效 WAN 地址/前缀的 INTERNET 实例。
		for _, inst := range internetCands {
			ws := ParseWANStatusFromParams(inst)
			if ws != nil && isWANConnected(ws.ConnectionState) && (ws.IPv4 != "" || ws.IPv6 != "" || ws.IPv6Prefix != "") {
				return inst, ""
			}
		}
		for _, inst := range internetCands {
			ws := ParseWANStatusFromParams(inst)
			if ws != nil && (ws.IPv4 != "" || ws.IPv6 != "" || ws.IPv6Prefix != "") {
				return inst, ""
			}
		}
		return internetCands[0], ""
	}

	if len(instances) == 1 {
		if isExplicitNonInternetWANInstance(instances[0]) {
			return nil, "wan_status only contains non-INTERNET WAN instance (e.g. TR069/VOICE/IPTV); WAN address omitted"
		}
		return instances[0], ""
	}

	return nil, "multiple WAN instances found without an INTERNET instance; WAN address omitted"
}

func wanInstanceDescriptor(inst map[string]string) string {
	parts := make([]string, 0, 4)
	for _, k := range []string{"ServList", "ServiceList", "WANCName", "WanName", "ConnName", "Name", "ServiceType", "Mode", "ConnType", "PPP", "连接名称", "业务类型", "WAN名称", "服务类型"} {
		if v := firstParam(inst, k); v != "" {
			parts = append(parts, strings.ToUpper(v))
		}
	}
	return strings.Join(parts, " ")
}

func isInternetWANInstance(inst map[string]string) bool {
	desc := wanInstanceDescriptor(inst)
	return strings.Contains(desc, "INTERNET")
}

func isExplicitNonInternetWANInstance(inst map[string]string) bool {
	desc := wanInstanceDescriptor(inst)
	if desc == "" || strings.Contains(desc, "INTERNET") {
		return false
	}
	for _, marker := range []string{"TR069", "VOICE", "VOIP", "IPTV", "OTHER", "MGMT", "MANAGEMENT"} {
		if strings.Contains(desc, marker) {
			return true
		}
	}
	return false
}

func isWANConnected(state string) bool {
	s := strings.ToLower(strings.TrimSpace(state))
	return s == "connected" || s == "up" || s == "连接" || strings.Contains(s, "已连接")
}

func firstParam(params map[string]string, keys ...string) string {
	for _, k := range keys {
		if v, ok := params[k]; ok {
			if trimmed := strings.TrimSpace(v); trimmed != "" {
				return trimmed
			}
		}
	}
	// 兜底大小写不敏感匹配
	lowerMap := make(map[string]string, len(params))
	for k, v := range params {
		lowerMap[strings.ToLower(strings.TrimSpace(k))] = strings.TrimSpace(v)
	}
	for _, k := range keys {
		if v := lowerMap[strings.ToLower(k)]; v != "" {
			return v
		}
	}
	return ""
}

func interpretPONRegistered(raw string) (bool, bool) {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" {
		return false, false
	}
	switch {
	case strings.Contains(s, "o5"),
		strings.Contains(s, "registered") && !strings.Contains(s, "unregistered") && !strings.Contains(s, "not"),
		strings.Contains(s, "已注册"),
		strings.Contains(s, "正常"),
		s == "up",
		s == "connected",
		s == "5",
		s == "1":
		return true, true
	case strings.Contains(s, "o1"),
		strings.Contains(s, "o2"),
		strings.Contains(s, "o3"),
		strings.Contains(s, "o4"),
		strings.Contains(s, "o6"),
		strings.Contains(s, "o7"),
		strings.Contains(s, "unregistered"),
		strings.Contains(s, "not registered"),
		strings.Contains(s, "未注册"),
		strings.Contains(s, "offline"),
		s == "down",
		s == "0":
		return false, true
	default:
		return false, false
	}
}

// parseOpticalPowerDBm 显式区分 dBm、mW、uW 单位换算：
//   - 无单位或标注 "dBm"：按 dBm 解析（不做有歧义的 0.1 dBm 整数猜测，超出 [-40, +10] 由 ValidateOpticalRanges 置空告警）；
//   - 标注 "mW"：按 10*log10(mW) 换算为 dBm（非正值置空并告警）；
//   - 标注 "uW"/"µW"/"μW"：按 10*log10(uW/1000) 换算为 dBm（非正值置空并告警）；
//   - 其余无法识别的单位：一律置空并告警，防止误把非 dBm 数值当 dBm 写入导致低光告警失效。
func parseOpticalPowerDBm(raw string) (float64, bool, string) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return 0, false, ""
	}
	loc := floatExtract.FindStringIndex(trimmed)
	if loc == nil {
		return 0, false, fmt.Sprintf("unparseable optical power value %q, cleared", redact.SanitizeDisplayString(trimmed, 32))
	}
	numStr := trimmed[loc[0]:loc[1]]
	v, err := strconv.ParseFloat(numStr, 64)
	if err != nil || math.IsNaN(v) || math.IsInf(v, 0) {
		return 0, false, "invalid numeric optical power, cleared"
	}

	prefix := strings.TrimSpace(trimmed[:loc[0]])
	suffix := strings.TrimSpace(trimmed[loc[1]:])
	if prefix != "" {
		// 若数字前有非空白未知修饰词，按无法识别单位保守置空
		return 0, false, fmt.Sprintf("unrecognized optical power prefix %q, cleared", redact.SanitizeDisplayString(prefix, 16))
	}
	unit := strings.ToLower(strings.Trim(suffix, "()[]"))
	switch unit {
	case "", "dbm":
		return math.Round(v*100) / 100, true, ""
	case "mw":
		if v <= 0 {
			return 0, false, "non-positive mW optical power, cleared"
		}
		dbm := 10.0 * math.Log10(v)
		return math.Round(dbm*100) / 100, true, ""
	case "uw", "µw", "μw":
		if v <= 0 {
			return 0, false, "non-positive uW optical power, cleared"
		}
		dbm := 10.0 * math.Log10(v/1000.0)
		return math.Round(dbm*100) / 100, true, ""
	default:
		return 0, false, fmt.Sprintf("unrecognized optical power unit %q, cleared", redact.SanitizeDisplayString(unit, 16))
	}
}

func parseTemperatureC(raw string) (float64, bool) {
	m := floatExtract.FindString(raw)
	if m == "" {
		return 0, false
	}
	v, err := strconv.ParseFloat(m, 64)
	if err != nil || math.IsNaN(v) || math.IsInf(v, 0) {
		return 0, false
	}
	// 部分光猫以 1/256 °C 原始整数存储（例如 11520 = 45.0 °C）
	if !strings.Contains(raw, ".") && v >= 2000 && v <= 40000 {
		v = v / 256.0
	}
	return math.Round(v*100) / 100, true
}

func parseVoltageV(raw string) (float64, bool) {
	m := floatExtract.FindString(raw)
	if m == "" {
		return 0, false
	}
	v, err := strconv.ParseFloat(m, 64)
	if err != nil || math.IsNaN(v) || math.IsInf(v, 0) {
		return 0, false
	}
	lower := strings.ToLower(raw)
	// 显式区分 µV/微伏（如 3304000 uV -> 3.304 V）与 mV/毫伏（如 3300 mV -> 3.3 V）
	if strings.Contains(lower, "uv") || strings.Contains(lower, "µv") || strings.Contains(lower, "μv") || strings.Contains(raw, "微伏") {
		v = v / 1000000.0
	} else if strings.Contains(lower, "mv") || strings.Contains(raw, "毫伏") {
		v = v / 1000.0
	} else if !strings.Contains(lower, "v") && v >= 1000 && v <= 6000 {
		v = v / 1000.0
	}
	return math.Round(v*1000) / 1000, true
}

func parseBiasCurrentMA(raw string) (float64, bool) {
	m := floatExtract.FindString(raw)
	if m == "" {
		return 0, false
	}
	v, err := strconv.ParseFloat(m, 64)
	if err != nil || math.IsNaN(v) || math.IsInf(v, 0) {
		return 0, false
	}
	lower := strings.ToLower(raw)
	if strings.Contains(lower, "ua") || strings.Contains(lower, "µa") || strings.Contains(lower, "μa") || strings.Contains(raw, "微安") {
		v = v / 1000.0
	}
	return math.Round(v*100) / 100, true
}

func parseUptimeSeconds(raw string) (uint64, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return 0, false
	}
	if n, err := strconv.ParseUint(s, 10, 64); err == nil {
		return n, true
	}
	if m := uptimeHMSRe.FindStringSubmatch(s); len(m) == 4 {
		h, _ := strconv.ParseUint(m[1], 10, 64)
		mi, _ := strconv.ParseUint(m[2], 10, 64)
		sec, _ := strconv.ParseUint(m[3], 10, 64)
		return h*3600 + mi*60 + sec, true
	}
	if m := uptimeDHMRe.FindStringSubmatch(s); len(m) == 5 && (m[1] != "" || m[2] != "" || m[3] != "" || m[4] != "") {
		d, _ := strconv.ParseUint(m[1], 10, 64)
		h, _ := strconv.ParseUint(m[2], 10, 64)
		mi, _ := strconv.ParseUint(m[3], 10, 64)
		sec, _ := strconv.ParseUint(m[4], 10, 64)
		return d*86400 + h*3600 + mi*60 + sec, true
	}
	return 0, false
}

func parseValidWANIP(raw string, family int) (string, bool) {
	// 处理带前缀长度的地址如 2001:db8::1/64
	s := strings.TrimSpace(raw)
	if idx := strings.IndexByte(s, '/'); idx >= 0 {
		s = s[:idx]
	}
	ip, err := netip.ParseAddr(s)
	if err != nil || ip.Zone() != "" {
		return "", false
	}
	ip = ip.Unmap()
	if ip.IsUnspecified() || ip.IsLoopback() || ip.IsMulticast() || ip.IsLinkLocalUnicast() {
		return "", false
	}
	if family == 4 && !ip.Is4() {
		return "", false
	}
	if family == 6 && !ip.Is6() {
		return "", false
	}
	return ip.String(), true
}

func parseValidWANIPv6Prefix(raw string) (string, bool) {
	s := strings.TrimSpace(raw)
	if s == "" || !strings.Contains(s, "/") {
		return "", false
	}
	p, err := netip.ParsePrefix(s)
	if err != nil || !p.Addr().Is6() || p.Addr().Zone() != "" || p.Bits() <= 0 || p.Bits() > 128 {
		return "", false
	}
	addr := p.Addr().Unmap()
	if addr.IsUnspecified() || addr.IsLoopback() || addr.IsMulticast() || addr.IsLinkLocalUnicast() {
		return "", false
	}
	return p.Masked().String(), true
}

func parseValidWANIPv6Gateway(raw string) (string, bool) {
	// IPv6 网关常为运营商 BRAS 的 link-local 地址（fe80::/10），允许合法单播 IPv6（禁止 zone/unspecified/loopback/multicast）。
	s := strings.TrimSpace(raw)
	if idx := strings.IndexByte(s, '/'); idx >= 0 {
		s = s[:idx]
	}
	ip, err := netip.ParseAddr(s)
	if err != nil || !ip.Is6() || ip.Zone() != "" {
		return "", false
	}
	ip = ip.Unmap()
	if ip.IsUnspecified() || ip.IsLoopback() || ip.IsMulticast() {
		return "", false
	}
	return ip.String(), true
}

func safeParseErr(msg string) error {
	return &adapter.AdapterError{Category: adapter.ErrCategoryParseFailed, Message: fmt.Sprintf("ONT parse error: %s", msg)}
}
