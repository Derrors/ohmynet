package zteont

import (
	"bytes"
	"encoding/xml"
	"html"
	"io"
	"math"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/Derrors/ohmynet/internal/core/redact"
	"github.com/Derrors/ohmynet/internal/device/adapter"
	"golang.org/x/text/encoding/simplifiedchinese"
)

const (
	// maxPageStringLen 限制从光猫页面提取的所有字符串字段最大长度（64 字符）。
	maxPageStringLen = 64
)

var (
	// 匹配经典 ZTE .gch 页面中的 Transfer_meaning('Key','Val') 脚本赋值与表格/DOM 元素。
	gchTransferRe    = regexp.MustCompile(`Transfer_meaning\(\s*['"]([^'"]{1,64})['"]\s*,\s*['"]([^'"]{0,256})['"]\s*\)`)
	gchInputValRe    = regexp.MustCompile(`(?i)id\s*=\s*["'](Frm_[A-Za-z0-9_]{1,64})["'][^>]*value\s*=\s*["']([^"']{0,256})["']`)
	gchTableKVRe     = regexp.MustCompile(`(?is)<(?:td|th)[^>]*>\s*([^<]{1,64})\s*</(?:td|th)>\s*<td[^>]*>\s*([^<]{0,256})\s*</td>`)
	gchTableInputRe  = regexp.MustCompile(`(?is)<(?:td|th)[^>]*>\s*([^<]{1,64})\s*</(?:td|th)>\s*<td[^>]*>\s*<input\b[^>]*\bvalue\s*=\s*["']([^"']{0,256})["'][^>]*>\s*</td>`)
	gchElemIDTextRe  = regexp.MustCompile(`(?is)<(?:td|span|div|font)\b[^>]*\bid\s*=\s*["'](Frm_[A-Za-z0-9_]{1,64})["'][^>]*>\s*([^<]{0,256})\s*</(?:td|span|div|font)>`)
	gchSetFontRe     = regexp.MustCompile(`(?i)setFont\(\s*['"]((?:Frm|Fnt)_[A-Za-z0-9_]{1,64})['"]\s*,\s*['"]([^'"]{1,128})['"]\s*\)`)
	gchJSInnerHTMLRe = regexp.MustCompile(`(?i)(?:getElementById|getObj)\(\s*['"]((?:Frm|Fnt)_[A-Za-z0-9_]{1,64})['"]\s*\)\s*\.innerHTML\s*=\s*['"]([^'"]{1,128})['"]`)
	gchModelVarRe    = regexp.MustCompile(`(?i)\bvar\s+modelName\s*=\s*["']([^"']{1,128})["']`)
	gchLosInfoVarRe  = regexp.MustCompile(`(?i)\bvar\s+LosInfo\s*=\s*["'](\d+)["']`)
	gchRxPowerVarRe  = regexp.MustCompile(`(?i)\bvar\s+RxPower\s*=\s*["']([-+]?\d+(?:\.\d+)?)["']`)
	gchTxPowerVarRe  = regexp.MustCompile(`(?i)\bvar\s+TxPower\s*=\s*["']([-+]?\d+(?:\.\d+)?)["']`)
	gchPowerDiv10kRe = regexp.MustCompile(`(?i)(?:RxPower|TxPower)\s*/\s*10000\b`)
	gchPonUpCase2Re  = regexp.MustCompile(`(?is)case\s*["']2["']\s*:\s*\{?\s*setFont\(\s*["']Fnt_PonUpTime["']\s*,\s*["'](\d+)["']\s*\)`)
	gchIndexedKey    = regexp.MustCompile(`^([A-Za-z_][A-Za-z0-9_]*?)(\d+)$`)
	gchTableBlockRe  = regexp.MustCompile(`(?is)<table\b[^>]*>.*?</table>`)
	uptimeHMSRe      = regexp.MustCompile(`(\d+)\s*:\s*(\d+)\s*:\s*(\d+)`)
	uptimeDHMRe      = regexp.MustCompile(`(?i)(?:(\d+)\s*(?:days?|d|天))?\s*(?:(\d+)\s*(?:hours?|hrs?|h|小时|时))?\s*(?:(\d+)\s*(?:minutes?|mins?|m|分|分钟))?\s*(?:(\d+)\s*(?:seconds?|secs?|s|秒))?`)
	floatExtract     = regexp.MustCompile(`[-+]?\d+(?:\.\d+)?`)

	// 匹配 /unicom.html 中指向 template.gch 的主内容 iframe（不带 query）。
	gchTemplateFrameRe = regexp.MustCompile(`(?is)<iframe\b[^>]*\bsrc\s*=\s*["']/?template\.gch["']`)

	// 经典 .gch（含运营商定制 JS 动态表单）解析正则。
	gchJSElemAssignRe = regexp.MustCompile(`(?i)(?:getElementById|getObj)\(\s*['"]([A-Za-z_][A-Za-z0-9_]{0,63})['"]\s*\)\s*\.value\s*=\s*['"]([^'"]{0,256})['"]`)
	gchJSAttrNameRe   = regexp.MustCompile(`(?i)\bname\s*:\s*['"]([A-Za-z_][A-Za-z0-9_]{0,63})['"]`)
	gchHTMLInputNmRe  = regexp.MustCompile(`(?i)<input\b[^>]*\bname\s*=\s*['"]([A-Za-z_][A-Za-z0-9_]{0,63})['"]`)
	gchLockCondRe     = regexp.MustCompile(`(?is)if\s*\(\s*(\d+)\s*(==|>=)\s*(\d+)(?:\s*\|\|\s*(\d+)\s*(==|>=)\s*(\d+))?\s*\)\s*\{\s*SetDisable\s*\(`)
)

// hasGCHTemplateFrame 检查 /unicom.html 是否包含指向 template.gch（无 query）的 iframe。
func hasGCHTemplateFrame(body []byte) bool {
	if len(body) == 0 {
		return false
	}
	return gchTemplateFrameRe.Match(body)
}

// decodeONTHTMLToUTF8 将非 UTF-8（GB2312/GB18030）光猫页面解码为 UTF-8 字符串，供解析器与脱敏器统一使用。
func decodeONTHTMLToUTF8(raw []byte) string {
	if len(raw) == 0 {
		return ""
	}
	if !utf8.Valid(raw) {
		if out, err := simplifiedchinese.GB18030.NewDecoder().Bytes(raw); err == nil && len(out) > 0 {
			return string(out)
		}
	}
	return string(raw)
}

func cleanHTMLCellText(raw string) string {
	if raw == "" {
		return ""
	}
	s := html.UnescapeString(raw)
	s = strings.ReplaceAll(s, "\u00a0", " ")
	return strings.TrimSpace(s)
}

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

// ParseLuaXMLInstances 解析中兴 Lua/XML 响应中的多个 `<Instance>` 块（用于多 WAN 实例筛选）。
// 若响应中不含 `<Instance>` 元素，则回退为单元素扁平映射。
func ParseLuaXMLInstances(data []byte) ([]map[string]string, error) {
	if len(bytes.TrimSpace(data)) == 0 {
		return nil, &adapter.AdapterError{Category: adapter.ErrCategoryParseFailed, Message: "empty XML payload"}
	}
	dec := xml.NewDecoder(bytes.NewReader(data))
	dec.Strict = false

	var (
		sawRoot     bool
		inInstance  bool
		currentInst map[string]string
		instances   []map[string]string
		topParams   = make(map[string]string)
		currentTag  string
		pendingName string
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
			if strings.EqualFold(t.Name.Local, "Instance") {
				inInstance = true
				currentInst = make(map[string]string)
				pendingName = ""
			}
		case xml.CharData:
			val := strings.TrimSpace(string(t))
			if currentTag == "" || val == "" {
				continue
			}
			target := topParams
			if inInstance && currentInst != nil {
				target = currentInst
			}
			switch currentTag {
			case "ParaName":
				pendingName = val
			case "ParaValue":
				if pendingName != "" {
					if _, exists := target[pendingName]; !exists {
						target[pendingName] = val
					}
					pendingName = ""
				}
			default:
				if _, exists := target[currentTag]; !exists {
					target[currentTag] = val
				}
			}
		case xml.EndElement:
			if strings.EqualFold(t.Name.Local, "Instance") && inInstance {
				if len(currentInst) > 0 {
					instances = append(instances, currentInst)
				}
				inInstance = false
				currentInst = nil
				pendingName = ""
			}
			currentTag = ""
		}
	}

	if !sawRoot {
		return nil, &adapter.AdapterError{Category: adapter.ErrCategoryParseFailed, Message: "payload is not valid XML"}
	}
	if len(instances) > 0 {
		return instances, nil
	}
	if len(topParams) > 0 {
		return []map[string]string{topParams}, nil
	}
	return nil, nil
}

// ParseGCHParams 从经典 ZTE .gch HTML/JS 页面提取键值映射（自动解码 GB2312/GB18030 与 HTML 数值字符实体）。
func ParseGCHParams(data []byte) map[string]string {
	text := decodeONTHTMLToUTF8(data)
	return parseGCHParamsFromText(text)
}

func parseGCHParamsFromText(text string) map[string]string {
	out := make(map[string]string)
	put := func(k, v string) {
		k = strings.TrimSpace(k)
		v = strings.TrimSpace(v)
		if k == "" || v == "" {
			return
		}
		if _, exists := out[k]; !exists {
			out[k] = v
		}
	}

	for _, m := range gchTransferRe.FindAllStringSubmatch(text, 256) {
		k := strings.TrimSpace(m[1])
		v := cleanHTMLCellText(m[2])
		if k != "" {
			if _, exists := out[k]; !exists {
				out[k] = v
			}
		}
	}
	for _, m := range gchInputValRe.FindAllStringSubmatch(text, 64) {
		put(m[1], cleanHTMLCellText(m[2]))
	}
	for _, m := range gchElemIDTextRe.FindAllStringSubmatch(text, 128) {
		put(m[1], cleanHTMLCellText(m[2]))
	}
	for _, m := range gchSetFontRe.FindAllStringSubmatch(text, 64) {
		put(m[1], cleanHTMLCellText(m[2]))
	}
	for _, m := range gchJSInnerHTMLRe.FindAllStringSubmatch(text, 64) {
		put(m[1], cleanHTMLCellText(m[2]))
	}
	for _, m := range gchTableKVRe.FindAllStringSubmatch(text, 128) {
		k := cleanHTMLCellText(m[1])
		k = strings.TrimSpace(strings.TrimSuffix(strings.TrimSuffix(k, ":"), "："))
		v := cleanHTMLCellText(m[2])
		put(k, v)
	}
	for _, m := range gchTableInputRe.FindAllStringSubmatch(text, 128) {
		k := cleanHTMLCellText(m[1])
		k = strings.TrimSpace(strings.TrimSuffix(strings.TrimSuffix(k, ":"), "："))
		v := cleanHTMLCellText(m[2])
		put(k, v)
	}
	return out
}

// ParseDeviceInfoFromTemplateGCH 从 /template.gch 内嵌 TABLE_DEV 提取白名单设备只读信息：
// 仅解析型号（Frm_ModelName / var modelName）、软件版本（Frm_SoftwareVer）、硬件版本（Frm_HardwareVer）与 PON 模式（Frm_PonMode）；
// 严格不解析、不存储 Frm_SerialNumber、运营商、区域码或批次号；uptime 留空。
func ParseDeviceInfoFromTemplateGCH(data []byte) *adapter.DeviceInfo {
	if len(data) == 0 {
		return nil
	}
	text := decodeONTHTMLToUTF8(data)
	idVals := make(map[string]string, 4)
	for _, m := range gchElemIDTextRe.FindAllStringSubmatch(text, 128) {
		id := strings.TrimSpace(m[1])
		switch id {
		case "Frm_ModelName", "Frm_SoftwareVer", "Frm_HardwareVer", "Frm_PonMode":
			if val := cleanHTMLCellText(m[2]); val != "" {
				if _, exists := idVals[id]; !exists {
					idVals[id] = val
				}
			}
		}
	}

	info := &adapter.DeviceInfo{Vendor: "ZTE"}
	found := false

	modelRaw := idVals["Frm_ModelName"]
	if modelRaw == "" {
		if m := gchModelVarRe.FindStringSubmatch(text); len(m) == 2 {
			modelRaw = cleanHTMLCellText(m[1])
		}
	}
	if clean := redact.SanitizeDisplayString(modelRaw, maxPageStringLen); clean != "" {
		info.Model = clean
		found = true
	}
	if clean := redact.SanitizeDisplayString(idVals["Frm_SoftwareVer"], maxPageStringLen); clean != "" {
		info.FirmwareVersion = clean
		found = true
	}
	if clean := redact.SanitizeDisplayString(idVals["Frm_HardwareVer"], maxPageStringLen); clean != "" {
		info.HardwareVersion = clean
		found = true
	}
	if clean := redact.SanitizeDisplayString(idVals["Frm_PonMode"], maxPageStringLen); clean != "" {
		info.PONMode = clean
		found = true
	}
	if !found {
		return nil
	}
	return info
}

// gchLoginFormSpec 描述从经典 .gch（含运营商定制 JS 动态表单）登录页解析出的字段与签名模式。
type gchLoginFormSpec struct {
	UsesSHA256Random bool
	HasUsernameInput bool
	LoginToken       string
	LoginCheckToken  string
	Fields           map[string]bool
}

func (f gchLoginFormSpec) hasField(name string) bool {
	return f.Fields[name]
}

// parseGCHLoginForm 解析 .gch 登录页中的隐藏/可见表单字段、令牌值与 SHA-256 随机盐逻辑，
// 仅记录页面表单实际出现的登录字段，绝不额外编造字段。
func parseGCHLoginForm(data []byte) gchLoginFormSpec {
	text := string(data)
	lower := strings.ToLower(text)
	spec := gchLoginFormSpec{
		Fields: make(map[string]bool),
	}

	knownLoginFields := map[string]string{
		"frm_logintoken":      "Frm_Logintoken",
		"frm_loginchecktoken": "Frm_Loginchecktoken",
		"userrandomnum":       "UserRandomNum",
		"action":              "action",
		"username":            "Username",
		"password":            "Password",
		"right":               "Right",
		"_cu_url":             "_cu_url",
		"accounttype":         "accountType",
	}
	recordField := func(rawName string) {
		if canon, ok := knownLoginFields[strings.ToLower(strings.TrimSpace(rawName))]; ok {
			spec.Fields[canon] = true
		}
	}

	for _, m := range gchHTMLInputNmRe.FindAllStringSubmatch(text, 64) {
		recordField(m[1])
	}
	for _, m := range gchJSAttrNameRe.FindAllStringSubmatch(text, 64) {
		recordField(m[1])
	}
	for _, m := range gchInputValRe.FindAllStringSubmatch(text, 64) {
		id := strings.TrimSpace(m[1])
		val := strings.TrimSpace(m[2])
		recordField(id)
		switch {
		case strings.EqualFold(id, "Frm_Logintoken") && spec.LoginToken == "":
			spec.LoginToken = val
		case strings.EqualFold(id, "Frm_Loginchecktoken") && spec.LoginCheckToken == "":
			spec.LoginCheckToken = val
		}
	}
	for _, m := range gchJSElemAssignRe.FindAllStringSubmatch(text, 64) {
		id := strings.TrimSpace(m[1])
		val := strings.TrimSpace(m[2])
		recordField(id)
		switch {
		case strings.EqualFold(id, "Frm_Logintoken") && val != "":
			spec.LoginToken = val
		case strings.EqualFold(id, "Frm_Loginchecktoken") && val != "":
			spec.LoginCheckToken = val
		}
	}

	spec.HasUsernameInput = strings.Contains(lower, "frm_username")
	spec.UsesSHA256Random = strings.Contains(lower, "userrandomnum") && strings.Contains(lower, "sha256")
	return spec
}

// isGCHLoginPageLocked 检测 .gch 登录页是否已处于登录失败锁定期（含运营商定制版 3 次失败锁 60 秒条件）。
func isGCHLoginPageLocked(params map[string]string, body []byte) bool {
	if isONTResponseLocked(params, body) {
		return true
	}
	text := string(body)
	for _, m := range gchLockCondRe.FindAllStringSubmatch(text, 8) {
		// m[1] op m[3] || m[4] op m[6]
		if evalLockPair(m[1], m[2], m[3]) || evalLockPair(m[4], m[5], m[6]) {
			return true
		}
	}
	return false
}

func evalLockPair(leftStr, op, rightStr string) bool {
	if leftStr == "" || rightStr == "" {
		return false
	}
	left, err1 := strconv.Atoi(leftStr)
	right, err2 := strconv.Atoi(rightStr)
	if err1 != nil || err2 != nil || right <= 0 {
		return false
	}
	switch op {
	case "==", ">=":
		return left >= right
	default:
		return false
	}
}

// ParseOpticalAndUptimeFromGCH 解析经典/运营商定制 ZTE .gch 上行光模块页（pon_status_link_info_t.gch）：
//   - 显式依据页面脚本中的 /10000 换算公式解析 RxPower/TxPower（绝不对无公式整数做猜测）；
//   - 显式依据表头单位（微伏/微安/度）将供电电压换算为 V、偏置电流换算为 mA；
//   - 仅读取 LoidState 状态枚举（0/1/2），绝不读取 PonLoid 或 LoidPasswd；
//   - 若页面处于已注册已认证（LoidState=="2"）且包含 PON 连接时长 Fnt_PonUpTime，一并返回 UptimeStatus。
func ParseOpticalAndUptimeFromGCH(data []byte) (*adapter.OpticalStatus, *adapter.UptimeStatus, []string) {
	if len(data) == 0 {
		return nil, nil, nil
	}
	text := decodeONTHTMLToUTF8(data)
	kv := parseGCHParamsFromText(text)

	// 针对明确标注「微伏」「微安」的表头补齐显式单位，避免按无单位原始值误判。
	for k, v := range kv {
		if strings.Contains(k, "电压") && (strings.Contains(k, "微伏") || strings.Contains(strings.ToLower(k), "uv")) {
			kv["Frm_Volt"] = v + " uV"
		}
		if strings.Contains(k, "电流") && (strings.Contains(k, "微安") || strings.Contains(strings.ToLower(k), "ua")) {
			kv["Frm_Current"] = v + " uA"
		}
	}

	opt, warnings := ParseOpticalFromParams(kv)
	if opt == nil {
		opt = &adapter.OpticalStatus{}
	}
	foundAny := opt.PONStatus != "" || opt.PONRegistered != nil || opt.RxPowerDBm != nil ||
		opt.TxPowerDBm != nil || opt.TemperatureC != nil || opt.VoltageV != nil || opt.BiasCurrentMA != nil

	// 检测 LosInfo（光路中断标志）与显式 /10000 缩放的 RxPower/TxPower JS 变量。
	losActive := false
	if m := gchLosInfoVarRe.FindStringSubmatch(text); len(m) == 2 && m[1] == "1" {
		losActive = true
		reg := false
		opt.PONStatus = "光路中断(LOS)"
		opt.PONRegistered = &reg
		opt.RxPowerDBm = nil
		opt.TxPowerDBm = nil
		foundAny = true
	}
	if !losActive && gchPowerDiv10kRe.MatchString(text) {
		if opt.RxPowerDBm == nil {
			if m := gchRxPowerVarRe.FindStringSubmatch(text); len(m) == 2 {
				if raw, err := strconv.ParseFloat(m[1], 64); err == nil && !math.IsNaN(raw) && !math.IsInf(raw, 0) {
					v := math.Round((raw/10000.0)*100) / 100
					opt.RxPowerDBm = &v
					foundAny = true
				}
			}
		}
		if opt.TxPowerDBm == nil {
			if m := gchTxPowerVarRe.FindStringSubmatch(text); len(m) == 2 {
				if raw, err := strconv.ParseFloat(m[1], 64); err == nil && !math.IsNaN(raw) && !math.IsInf(raw, 0) {
					v := math.Round((raw/10000.0)*100) / 100
					opt.TxPowerDBm = &v
					foundAny = true
				}
			}
		}
	}

	// 仅读取 LoidState 状态枚举（0/1/2），严禁读取 PonLoid/LoidPasswd。
	loidState := strings.TrimSpace(kv["LoidState"])
	if !losActive && loidState != "" && opt.PONStatus == "" {
		switch loidState {
		case "2":
			reg := true
			opt.PONStatus = "已注册已认证"
			opt.PONRegistered = &reg
			foundAny = true
		case "1":
			reg := false
			opt.PONStatus = "已注册未认证"
			opt.PONRegistered = &reg
			foundAny = true
		case "0":
			reg := false
			opt.PONStatus = "未注册未认证"
			opt.PONRegistered = &reg
			foundAny = true
		}
	}

	// 若页面在已注册已认证状态（case "2"）提供 PON 连接时长（Fnt_PonUpTime，单位秒），提取为 UptimeStatus。
	var uptime *adapter.UptimeStatus
	if loidState == "2" {
		if m := gchPonUpCase2Re.FindStringSubmatch(text); len(m) == 2 {
			if secs, err := strconv.ParseUint(m[1], 10, 64); err == nil && secs > 0 {
				uptime = &adapter.UptimeStatus{UptimeSeconds: &secs}
			}
		}
	}

	if !foundAny {
		return nil, uptime, warnings
	}
	// 对本次补充解析出的 RxPower/TxPower 再次执行物理范围校验。
	warnings = append(warnings, adapter.ValidateOpticalRanges(opt)...)
	return opt, uptime, warnings
}

// ParseOpticalFromParams 从通用 ZTE 键值表提取光模块与 PON 状态，执行单位换算、字符串清洗截断与物理范围校验。
func ParseOpticalFromParams(params map[string]string) (*adapter.OpticalStatus, []string) {
	if len(params) == 0 {
		return nil, nil
	}
	st := &adapter.OpticalStatus{}
	foundAny := false
	var warnings []string

	if raw := firstParam(params, "RegStatus", "Frm_RegStatus", "PonStatus", "PONStatus", "OnuState", "PonRegStatus", "LinkState", "PonLinkStatus", "OpticalState", "LOIDStatus", "PON状态", "注册状态", "PON注册状态", "上行链路状态", "光链路状态", "ONU状态", "认证状态"); raw != "" {
		clean := redact.SanitizeDisplayString(raw, maxPageStringLen)
		if clean != "" {
			st.PONStatus = clean
			if reg, known := interpretPONRegistered(clean); known {
				st.PONRegistered = &reg
			}
			foundAny = true
		}
	}

	if raw := firstParam(params, "RxPower", "Frm_RxPower", "RxOpticalPower", "RXPower", "ReceivePower", "RxPowerValue", "RecvPower", "接收光功率", "光接收功率", "输入光功率"); raw != "" {
		v, ok, warn := parseOpticalPowerDBm(raw)
		if warn != "" {
			warnings = append(warnings, "rx_power_dbm: "+warn)
		}
		if ok {
			st.RxPowerDBm = &v
			foundAny = true
		}
	}
	if raw := firstParam(params, "TxPower", "Frm_TxPower", "TxOpticalPower", "TXPower", "TransmitPower", "TxPowerValue", "SendPower", "发送光功率", "发射光功率", "光发送功率", "输出光功率"); raw != "" {
		v, ok, warn := parseOpticalPowerDBm(raw)
		if warn != "" {
			warnings = append(warnings, "tx_power_dbm: "+warn)
		}
		if ok {
			st.TxPowerDBm = &v
			foundAny = true
		}
	}
	if raw := firstParam(params, "Temp", "Temperature", "Frm_Temp", "Frm_Temperature", "TransceiverTemperature", "OptTemp", "工作温度", "光模块温度", "温度"); raw != "" {
		if v, ok := parseTemperatureC(raw); ok {
			st.TemperatureC = &v
			foundAny = true
		}
	}
	if raw := firstParam(params, "Volt", "Voltage", "Frm_Volt", "Frm_Voltage", "SupplyVoltage", "OptVolt", "工作电压", "供电电压", "电压"); raw != "" {
		if v, ok := parseVoltageV(raw); ok {
			st.VoltageV = &v
			foundAny = true
		}
	}
	if raw := firstParam(params, "Current", "BiasCurrent", "Frm_Current", "Frm_BiasCurrent", "TxBiasCurrent", "OptCurrent", "偏置电流", "工作电流", "发送偏置电流"); raw != "" {
		if v, ok := parseBiasCurrentMA(raw); ok {
			st.BiasCurrentMA = &v
			foundAny = true
		}
	}

	if !foundAny {
		return nil, warnings
	}
	warnings = append(warnings, adapter.ValidateOpticalRanges(st)...)
	return st, warnings
}

// ParseDeviceInfoAndUptimeFromParams 从设备信息页键值表提取型号、固件版本与在线时长（所有字符串均经截断清洗）。
func ParseDeviceInfoAndUptimeFromParams(params map[string]string) (*adapter.DeviceInfo, *adapter.UptimeStatus) {
	if len(params) == 0 {
		return nil, nil
	}
	info := &adapter.DeviceInfo{Vendor: "ZTE"}
	hasInfo := false
	if m := firstParam(params, "ModelName", "ProductName", "DevModel", "DeviceModel", "设备型号"); m != "" {
		if clean := redact.SanitizeDisplayString(m, maxPageStringLen); clean != "" {
			info.Model = clean
			hasInfo = true
		}
	}
	if fw := firstParam(params, "SoftwareVer", "SoftwareVersion", "SwVer", "软件版本"); fw != "" {
		if clean := redact.SanitizeDisplayString(fw, maxPageStringLen); clean != "" {
			info.FirmwareVersion = clean
			hasInfo = true
		}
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
