package zteont

import (
	"bytes"
	"encoding/xml"
	"fmt"
	"io"
	"math"
	"net/netip"
	"regexp"
	"strconv"
	"strings"

	"github.com/Derrors/ohmynet/internal/device/adapter"
)

var (
	// 匹配经典 ZTE .gch 页面中的 Transfer_meaning('Key','Val') / setValue("Key","Val") 脚本赋值。
	gchTransferRe = regexp.MustCompile(`Transfer_meaning\(\s*['"]([^'"]{1,64})['"]\s*,\s*['"]([^'"]{0,256})['"]\s*\)`)
	gchInputValRe = regexp.MustCompile(`(?i)id\s*=\s*["'](Frm_[A-Za-z0-9_]{1,64})["'][^>]*value\s*=\s*["']([^"']{0,256})["']`)
	gchTableKVRe  = regexp.MustCompile(`(?is)<td[^>]*>\s*([^<]{1,64})\s*</td>\s*<td[^>]*>\s*([^<]{0,128})\s*</td>`)
	uptimeHMSRe   = regexp.MustCompile(`(\d+)\s*:\s*(\d+)\s*:\s*(\d+)`)
	uptimeDHMRe   = regexp.MustCompile(`(?i)(?:(\d+)\s*(?:days?|d|天))?\s*(?:(\d+)\s*(?:hours?|hrs?|h|小时|时))?\s*(?:(\d+)\s*(?:minutes?|mins?|m|分|分钟))?\s*(?:(\d+)\s*(?:seconds?|secs?|s|秒))?`)
	floatExtract  = regexp.MustCompile(`[-+]?\d+(?:\.\d+)?`)
)

// ParseLuaXMLParams 解析中兴现代 Lua/XML 响应中的键值对：
// 同时支持 `<ParaName>K</ParaName><ParaValue>V</ParaValue>` 以及顶层简单元素 `<Tag>Val</Tag>`。
func ParseLuaXMLParams(data []byte) (map[string]string, error) {
	if len(bytes.TrimSpace(data)) == 0 {
		return nil, &adapter.AdapterError{Category: adapter.ErrCategoryParseFailed, Message: "empty XML payload"}
	}
	dec := xml.NewDecoder(bytes.NewReader(data))
	dec.Strict = false

	params := make(map[string]string)
	var (
		currentTag  string
		pendingName string
		sawRoot     bool
	)

	for {
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, &adapter.AdapterError{Category: adapter.ErrCategoryParseFailed, Message: "malformed XML payload"}
		}
		switch t := tok.(type) {
		case xml.StartElement:
			sawRoot = true
			currentTag = t.Name.Local
		case xml.CharData:
			val := strings.TrimSpace(string(t))
			if currentTag == "" || val == "" {
				continue
			}
			switch currentTag {
			case "ParaName":
				pendingName = val
			case "ParaValue":
				if pendingName != "" {
					if _, exists := params[pendingName]; !exists {
						params[pendingName] = val
					}
					pendingName = ""
				}
			default:
				if _, exists := params[currentTag]; !exists {
					params[currentTag] = val
				}
			}
		case xml.EndElement:
			currentTag = ""
		}
	}

	if !sawRoot {
		return nil, &adapter.AdapterError{Category: adapter.ErrCategoryParseFailed, Message: "payload is not valid XML"}
	}
	return params, nil
}

// ParseGCHParams 从经典 ZTE .gch HTML/JS 页面提取键值映射。
func ParseGCHParams(data []byte) map[string]string {
	text := string(data)
	out := make(map[string]string)

	for _, m := range gchTransferRe.FindAllStringSubmatch(text, 256) {
		k := strings.TrimSpace(m[1])
		v := strings.TrimSpace(m[2])
		if k != "" {
			if _, exists := out[k]; !exists {
				out[k] = v
			}
		}
	}
	for _, m := range gchInputValRe.FindAllStringSubmatch(text, 64) {
		k := strings.TrimSpace(m[1])
		v := strings.TrimSpace(m[2])
		if k != "" {
			if _, exists := out[k]; !exists {
				out[k] = v
			}
		}
	}
	for _, m := range gchTableKVRe.FindAllStringSubmatch(text, 128) {
		k := strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(m[1]), ":"))
		v := strings.TrimSpace(m[2])
		if k != "" && v != "" {
			if _, exists := out[k]; !exists {
				out[k] = v
			}
		}
	}
	return out
}

// ParseOpticalFromParams 从通用 ZTE 键值表提取光模块与 PON 状态，并执行 M5 §4.3 #3 物理范围校验。
func ParseOpticalFromParams(params map[string]string) (*adapter.OpticalStatus, []string) {
	if len(params) == 0 {
		return nil, nil
	}
	st := &adapter.OpticalStatus{}
	foundAny := false

	if raw := firstParam(params, "RegStatus", "PonStatus", "PONStatus", "OnuState", "PonRegStatus", "LOIDStatus", "PON状态", "注册状态"); raw != "" {
		st.PONStatus = raw
		if reg, known := interpretPONRegistered(raw); known {
			st.PONRegistered = &reg
		}
		foundAny = true
	}

	if raw := firstParam(params, "RxPower", "RxOpticalPower", "RXPower", "ReceivePower", "接收光功率"); raw != "" {
		if v, ok := parseOpticalPowerDBm(raw); ok {
			st.RxPowerDBm = &v
			foundAny = true
		}
	}
	if raw := firstParam(params, "TxPower", "TxOpticalPower", "TXPower", "TransmitPower", "发送光功率"); raw != "" {
		if v, ok := parseOpticalPowerDBm(raw); ok {
			st.TxPowerDBm = &v
			foundAny = true
		}
	}
	if raw := firstParam(params, "Temp", "Temperature", "TransceiverTemperature", "OptTemp", "工作温度"); raw != "" {
		if v, ok := parseTemperatureC(raw); ok {
			st.TemperatureC = &v
			foundAny = true
		}
	}
	if raw := firstParam(params, "Volt", "Voltage", "SupplyVoltage", "OptVolt", "工作电压"); raw != "" {
		if v, ok := parseVoltageV(raw); ok {
			st.VoltageV = &v
			foundAny = true
		}
	}
	if raw := firstParam(params, "Current", "BiasCurrent", "TxBiasCurrent", "OptCurrent", "偏置电流"); raw != "" {
		if v, ok := parseBiasCurrentMA(raw); ok {
			st.BiasCurrentMA = &v
			foundAny = true
		}
	}

	if !foundAny {
		return nil, nil
	}
	warnings := adapter.ValidateOpticalRanges(st)
	return st, warnings
}

// ParseDeviceInfoAndUptimeFromParams 从通用 ZTE 键值表提取型号、固件版本与在线时长。
func ParseDeviceInfoAndUptimeFromParams(params map[string]string) (*adapter.DeviceInfo, *adapter.UptimeStatus) {
	if len(params) == 0 {
		return nil, nil
	}
	info := &adapter.DeviceInfo{Vendor: "ZTE"}
	hasInfo := false
	if m := firstParam(params, "ModelName", "ProductName", "DevModel", "DeviceModel", "设备型号"); m != "" {
		info.Model = m
		hasInfo = true
	}
	if fw := firstParam(params, "SoftwareVer", "SoftwareVersion", "SwVer", "软件版本"); fw != "" {
		info.FirmwareVersion = fw
		hasInfo = true
	}

	var up *adapter.UptimeStatus
	if raw := firstParam(params, "PowerOnTime", "UpTime", "SysUpTime", "DeviceUpTime", "运行时间", "在线时长"); raw != "" {
		if secs, ok := parseUptimeSeconds(raw); ok {
			up = &adapter.UptimeStatus{UptimeSeconds: &secs}
		}
	}

	if !hasInfo {
		info = nil
	}
	return info, up
}

// ParseWANStatusFromParams 从通用 ZTE 键值表提取只读 WAN IPv4/IPv6 与连接状态。
func ParseWANStatusFromParams(params map[string]string) *adapter.WANStatus {
	if len(params) == 0 {
		return nil
	}
	st := &adapter.WANStatus{}
	found := false

	if raw := firstParam(params, "IPAddress", "ExternalIPAddress", "WanIPAddress", "WANIPv4", "IPv4Address", "IP地址"); raw != "" {
		if ip, ok := parseValidWANIP(raw, 4); ok {
			st.IPv4 = ip
			found = true
		}
	}
	if raw := firstParam(params, "IPv6Address", "Gua1", "WanIPv6Address", "WANIPv6", "IPv6地址"); raw != "" {
		if ip, ok := parseValidWANIP(raw, 6); ok {
			st.IPv6 = ip
			found = true
		}
	}
	if raw := firstParam(params, "ConnStatus", "ConnectionStatus", "WanConnStatus", "Status", "连接状态"); raw != "" {
		st.ConnectionState = raw
		found = true
	}
	if !found {
		return nil
	}
	return st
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

func parseOpticalPowerDBm(raw string) (float64, bool) {
	m := floatExtract.FindString(raw)
	if m == "" {
		return 0, false
	}
	v, err := strconv.ParseFloat(m, 64)
	if err != nil || math.IsNaN(v) || math.IsInf(v, 0) {
		return 0, false
	}
	lower := strings.ToLower(raw)
	// 部分 ZTE 固件以 0.0001 mW 整数返回光功率（如 "158" 表示 0.0158 mW ≈ -18.01 dBm），仅在显式标明 uW/mW 时换算；
	// 直接标明 dBm 或常规浮点（含负数）按 dBm 解析，超范围由 ValidateOpticalRanges 置空并告警。
	if strings.Contains(lower, "uw") && v > 0 {
		dbm := 10.0 * math.Log10(v/1000.0)
		return math.Round(dbm*100) / 100, true
	}
	return math.Round(v*100) / 100, true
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
	// 若明确为 mV（如 3300 mV）或原始 100uV 单位（如 33000）则换算为 V
	if strings.Contains(lower, "mv") {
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
	if strings.Contains(lower, "ua") {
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
	if err != nil {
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

func safeParseErr(msg string) error {
	return &adapter.AdapterError{Category: adapter.ErrCategoryParseFailed, Message: fmt.Sprintf("ONT parse error: %s", msg)}
}
