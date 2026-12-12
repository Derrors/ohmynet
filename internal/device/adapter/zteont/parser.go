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
	"unicode/utf8"

	"github.com/Derrors/ohmynet/internal/core/redact"
	"github.com/Derrors/ohmynet/internal/device/adapter"
	"golang.org/x/text/encoding/simplifiedchinese"
)

const (
	// maxPageStringLen 限制从光猫页面提取的所有字符串字段最大长度（M5 review M7：64 字符）。
	maxPageStringLen = 64
)

var (
	// 匹配经典 ZTE .gch 页面中的 Transfer_meaning('Key','Val') 脚本赋值。
	gchTransferRe = regexp.MustCompile(`Transfer_meaning\(\s*['"]([^'"]{1,64})['"]\s*,\s*['"]([^'"]{0,256})['"]\s*\)`)
	gchInputValRe = regexp.MustCompile(`(?i)id\s*=\s*["'](Frm_[A-Za-z0-9_]{1,64})["'][^>]*value\s*=\s*["']([^"']{0,256})["']`)
	gchTableKVRe  = regexp.MustCompile(`(?is)<td[^>]*>\s*([^<]{1,64})\s*</td>\s*<td[^>]*>\s*([^<]{0,128})\s*</td>`)
	gchIndexedKey = regexp.MustCompile(`^([A-Za-z_][A-Za-z0-9_]*?)(\d+)$`)
	uptimeHMSRe   = regexp.MustCompile(`(\d+)\s*:\s*(\d+)\s*:\s*(\d+)`)
	uptimeDHMRe   = regexp.MustCompile(`(?i)(?:(\d+)\s*(?:days?|d|天))?\s*(?:(\d+)\s*(?:hours?|hrs?|h|小时|时))?\s*(?:(\d+)\s*(?:minutes?|mins?|m|分|分钟))?\s*(?:(\d+)\s*(?:seconds?|secs?|s|秒))?`)
	floatExtract  = regexp.MustCompile(`[-+]?\d+(?:\.\d+)?`)

	// qa.md A1 #3、review-ont-1 #5、qa.md A4 #5 & A5：落盘前强制脱敏的敏感字段名与值形态规则。
	captureSensitiveKeyRe  = regexp.MustCompile(`(?i)pass|pwd|psk|key|secret|token|checktoken|randomnum|username|user_name|loid|serial|gpon_?sn|pon_?sn|dev_?sn|product_?sn|dev_?id|device_?id|equip_?id|sn$|macaddr|mac_addr|_mac$|^mac$|wan_?ip|ip_?addr|ipv4|ipv6|gateway|dns|序列号|设备标识|逻辑标识|宽带账号|拨号账号|mac地址|ip地址`)
	captureParaPairRe      = regexp.MustCompile(`(?is)(<ParaName>\s*([^<]{1,128}?)\s*</ParaName>\s*<ParaValue>)([^<]*)(</ParaValue>)`)
	captureXMLTagRe        = regexp.MustCompile(`(?is)<([A-Za-z_][A-Za-z0-9_.:-]{0,127})>([^<]*)</([A-Za-z_][A-Za-z0-9_.:-]{0,127})>`)
	captureTransferRe      = regexp.MustCompile(`(?is)(Transfer_meaning\(\s*['"]([^'"]{1,128})['"]\s*,\s*['"])([^'"]*)(['"]\s*\))`)
	captureInputRe         = regexp.MustCompile(`(?is)(<input\b[^>]*\b(?:id|name)\s*=\s*["']([^"']{1,128})["'][^>]*\bvalue\s*=\s*["'])([^"']*)(["'])`)
	captureInputRevRe      = regexp.MustCompile(`(?is)(<input\b[^>]*\bvalue\s*=\s*["'])([^"']*)(["'][^>]*\b(?:id|name)\s*=\s*["']([^"']{1,128})["'])`)
	captureJSONKVRe        = regexp.MustCompile(`(?i)("([^"]{1,128})"\s*:\s*")((?:\\.|[^"\\])*)(")`)
	captureJSGetElemValRe  = regexp.MustCompile(`(?i)((?:getElementById|getObj)\(\s*['"]([^'"]{1,128})['"]\s*\)\s*\.value\s*=\s*['"])([^'"]*)(['"])`)
	captureJSGetElemHTMLRe = regexp.MustCompile(`(?i)((?:getElementById|getObj)\(\s*['"]([^'"]{1,128})['"]\s*\)\s*\.(?:innerHTML|innerText)\s*=\s*['"])([^'"]*)(['"])`)
	captureJSVarStrRe      = regexp.MustCompile(`(?i)(\b(?:var|let|const)\s+([A-Za-z_$][A-Za-z0-9_$]{0,127})\s*=\s*['"])([^'"]*)(['"])`)
	captureJSVarNumRe      = regexp.MustCompile(`(?i)(\b(?:var|let|const)\s+([A-Za-z_$][A-Za-z0-9_$]{0,127})\s*=\s*)(\d{4,})\b`)
	captureHTMLTableCellRe = regexp.MustCompile(`(?is)(<(?:td|th)[^>]*>\s*([^<]{1,64}?)\s*</(?:td|th)>\s*<td[^>]*>\s*)((?:[^<]|<(?:br|font|/font|span|/span|b|/b)\b[^>]*>)+?)(\s*</td>)`)
	captureHTMLElemIDRe    = regexp.MustCompile(`(?is)(<(?:td|span|div|font)\b[^>]*\bid\s*=\s*["']([^"']{1,128})["'][^>]*>\s*)((?:[^<]|<(?:br|font|/font|span|/span|b|/b)\b[^>]*>)+?)(\s*</(?:td|span|div|font)>)`)
	captureMACLiteralRe    = regexp.MustCompile(`(?i)\b(?:[0-9a-f]{2}[:-]){5}[0-9a-f]{2}\b`)
	captureZTESNLiteralRe  = regexp.MustCompile(`\bZTEG[0-9A-Za-z]{6,16}\b`)
	captureOUISNLiteralRe  = regexp.MustCompile(`(?i)\b[0-9a-f]{6}-[0-9a-f]{12,40}\b`)
	captureIPv4LiteralRe   = regexp.MustCompile(`\b\d{1,3}(?:\.\d{1,3}){3}\b`)
	captureIPv6LiteralRe   = regexp.MustCompile(`(?i)(?:[0-9a-f]{0,4}:){2,7}[0-9a-f]{0,4}(?:/\d{1,3})?`)

	// qa.md A5：匹配 /unicom.html 中指向 template.gch 的主内容 iframe（不带 query）。
	gchTemplateFrameRe = regexp.MustCompile(`(?is)<iframe\b[^>]*\bsrc\s*=\s*["']/?template\.gch["']`)

	// 经典 .gch（含运营商定制 JS 动态表单）解析正则（review-ont-1 #3）。
	gchJSElemAssignRe = regexp.MustCompile(`(?i)(?:getElementById|getObj)\(\s*['"]([A-Za-z_][A-Za-z0-9_]{0,63})['"]\s*\)\s*\.value\s*=\s*['"]([^'"]{0,256})['"]`)
	gchJSAttrNameRe   = regexp.MustCompile(`(?i)\bname\s*:\s*['"]([A-Za-z_][A-Za-z0-9_]{0,63})['"]`)
	gchHTMLInputNmRe  = regexp.MustCompile(`(?i)<input\b[^>]*\bname\s*=\s*['"]([A-Za-z_][A-Za-z0-9_]{0,63})['"]`)
	gchLockCondRe     = regexp.MustCompile(`(?is)if\s*\(\s*(\d+)\s*(==|>=)\s*(\d+)(?:\s*\|\|\s*(\d+)\s*(==|>=)\s*(\d+))?\s*\)\s*\{\s*SetDisable\s*\(`)

	// 抓包头只读诊断正则（仅输出布尔值，绝不记录任何值）。
	captureErrElemTextRe = regexp.MustCompile(`(?is)\bid\s*=\s*["'](?:account-errinfomsg|login_err|err_msg|errmsg|frm_err)["'][^>]*>\s*([^<\s][^<]*)<`)
	captureErrJSVarRe    = regexp.MustCompile(`(?i)\b(?:var|let|const)\s+(?:errMsg|loginErrMsg|ErrInfo)\s*=\s*["']([^"'\s][^"']*)["']`)
)

// captureBodySignals 保存脱敏抓包文件头的纯布尔诊断摘要（不含任何 Cookie 名/值或页面原文）。
type captureBodySignals struct {
	HasFramesetOrIframe bool
	HasFrmPassword      bool
	HasFrmLogintoken    bool
	HasErrInfoText      bool
}

func inspectCaptureBody(rawBody []byte) captureBodySignals {
	if len(rawBody) == 0 {
		return captureBodySignals{}
	}
	s := string(rawBody)
	lower := strings.ToLower(s)
	return captureBodySignals{
		HasFramesetOrIframe: strings.Contains(lower, "<frameset") || strings.Contains(lower, "<iframe"),
		HasFrmPassword:      strings.Contains(lower, "frm_password"),
		HasFrmLogintoken:    strings.Contains(lower, "frm_logintoken"),
		HasErrInfoText:      captureErrElemTextRe.MatchString(s) || captureErrJSVarRe.MatchString(s),
	}
}

// hasGCHTemplateFrame 检查 /unicom.html 是否包含指向 template.gch（无 query）的 iframe（qa.md A5）。
func hasGCHTemplateFrame(body []byte) bool {
	if len(body) == 0 {
		return false
	}
	return gchTemplateFrameRe.Match(body)
}

// ScrubCaptureBytes 在将光猫抓取的原始响应写入 .local/ 之前，
// 按 qa.md A1 #3、review-ont-1 #5、qa.md A4 #5 与 A5 将名称匹配敏感规则的 XML、HTML、JSON 与 JS 赋值替换为 `[scrubbed]`。
// 对非 UTF-8 的 GB2312/GB18030 页面先解码为 UTF-8，确保中文敏感表头（序列号/设备标识/逻辑标识等）可靠脱敏。
func ScrubCaptureBytes(raw []byte) []byte {
	if len(raw) == 0 {
		return nil
	}
	decoded := raw
	if !utf8.Valid(raw) {
		if out, err := simplifiedchinese.GB18030.NewDecoder().Bytes(raw); err == nil && len(out) > 0 {
			decoded = out
		}
	}
	s := string(decoded)

	s = captureParaPairRe.ReplaceAllStringFunc(s, func(match string) string {
		sub := captureParaPairRe.FindStringSubmatch(match)
		if len(sub) != 5 || !captureSensitiveKeyRe.MatchString(strings.TrimSpace(sub[2])) {
			return match
		}
		return sub[1] + "[scrubbed]" + sub[4]
	})

	s = captureXMLTagRe.ReplaceAllStringFunc(s, func(match string) string {
		sub := captureXMLTagRe.FindStringSubmatch(match)
		if len(sub) != 4 || !strings.EqualFold(sub[1], sub[3]) {
			return match
		}
		if strings.EqualFold(sub[1], "ParaName") || strings.EqualFold(sub[1], "ParaValue") {
			return match
		}
		if !captureSensitiveKeyRe.MatchString(strings.TrimSpace(sub[1])) {
			return match
		}
		return "<" + sub[1] + ">[scrubbed]</" + sub[3] + ">"
	})

	s = captureTransferRe.ReplaceAllStringFunc(s, func(match string) string {
		sub := captureTransferRe.FindStringSubmatch(match)
		if len(sub) != 5 || !captureSensitiveKeyRe.MatchString(strings.TrimSpace(sub[2])) {
			return match
		}
		return sub[1] + "[scrubbed]" + sub[4]
	})

	s = captureInputRe.ReplaceAllStringFunc(s, func(match string) string {
		sub := captureInputRe.FindStringSubmatch(match)
		if len(sub) != 5 || !captureSensitiveKeyRe.MatchString(strings.TrimSpace(sub[2])) {
			return match
		}
		return sub[1] + "[scrubbed]" + sub[4]
	})

	s = captureInputRevRe.ReplaceAllStringFunc(s, func(match string) string {
		sub := captureInputRevRe.FindStringSubmatch(match)
		if len(sub) != 5 || !captureSensitiveKeyRe.MatchString(strings.TrimSpace(sub[4])) {
			return match
		}
		return sub[1] + "[scrubbed]" + sub[3]
	})

	s = captureJSONKVRe.ReplaceAllStringFunc(s, func(match string) string {
		sub := captureJSONKVRe.FindStringSubmatch(match)
		if len(sub) != 5 || !captureSensitiveKeyRe.MatchString(strings.TrimSpace(sub[2])) {
			return match
		}
		return sub[1] + "[scrubbed]" + sub[4]
	})

	s = captureJSGetElemValRe.ReplaceAllStringFunc(s, func(match string) string {
		sub := captureJSGetElemValRe.FindStringSubmatch(match)
		if len(sub) != 5 || !captureSensitiveKeyRe.MatchString(strings.TrimSpace(sub[2])) {
			return match
		}
		return sub[1] + "[scrubbed]" + sub[4]
	})

	s = captureJSGetElemHTMLRe.ReplaceAllStringFunc(s, func(match string) string {
		sub := captureJSGetElemHTMLRe.FindStringSubmatch(match)
		if len(sub) != 5 || !captureSensitiveKeyRe.MatchString(strings.TrimSpace(sub[2])) {
			return match
		}
		return sub[1] + "[scrubbed]" + sub[4]
	})

	s = captureJSVarStrRe.ReplaceAllStringFunc(s, func(match string) string {
		sub := captureJSVarStrRe.FindStringSubmatch(match)
		if len(sub) != 5 || !captureSensitiveKeyRe.MatchString(strings.TrimSpace(sub[2])) {
			return match
		}
		return sub[1] + "[scrubbed]" + sub[4]
	})

	s = captureJSVarNumRe.ReplaceAllStringFunc(s, func(match string) string {
		sub := captureJSVarNumRe.FindStringSubmatch(match)
		if len(sub) != 4 || !captureSensitiveKeyRe.MatchString(strings.TrimSpace(sub[2])) {
			return match
		}
		return sub[1] + `"[scrubbed]"`
	})

	s = captureHTMLTableCellRe.ReplaceAllStringFunc(s, func(match string) string {
		sub := captureHTMLTableCellRe.FindStringSubmatch(match)
		if len(sub) != 5 {
			return match
		}
		label := strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(sub[2]), ":"))
		label = strings.TrimSuffix(label, "：")
		if !captureSensitiveKeyRe.MatchString(label) {
			return match
		}
		return sub[1] + "[scrubbed]" + sub[4]
	})

	s = captureHTMLElemIDRe.ReplaceAllStringFunc(s, func(match string) string {
		sub := captureHTMLElemIDRe.FindStringSubmatch(match)
		if len(sub) != 5 {
			return match
		}
		if !captureSensitiveKeyRe.MatchString(strings.TrimSpace(sub[2])) {
			return match
		}
		return sub[1] + "[scrubbed]" + sub[4]
	})

	// qa.md A4 #5 & A5：正文任意位置出现的 MAC、ZTE/OUI 序列号、非回环 IPv4 与 IPv6 字面量一律落盘前脱敏。
	s = captureMACLiteralRe.ReplaceAllString(s, "[scrubbed-mac]")
	s = captureZTESNLiteralRe.ReplaceAllString(s, "[scrubbed-sn]")
	s = captureOUISNLiteralRe.ReplaceAllString(s, "[scrubbed-sn]")
	s = captureIPv4LiteralRe.ReplaceAllStringFunc(s, func(match string) string {
		addr, err := netip.ParseAddr(match)
		if err != nil || !addr.Is4() {
			return match
		}
		if addr.IsUnspecified() || addr.IsLoopback() || addr.As4()[0] == 255 {
			return match
		}
		return "[scrubbed-ipv4]"
	})
	s = captureIPv6LiteralRe.ReplaceAllStringFunc(s, func(match string) string {
		addrPart := match
		if slash := strings.IndexByte(match, '/'); slash >= 0 {
			addrPart = match[:slash]
		}
		addr, err := netip.ParseAddr(addrPart)
		if err != nil || !addr.Is6() {
			return match
		}
		if addr.IsUnspecified() || addr.IsLoopback() {
			return match
		}
		return "[scrubbed-ipv6]"
	})

	return []byte(s)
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

// ParseLuaXMLInstances 解析中兴 Lua/XML 响应中的多个 `<Instance>` 块（用于 M10 多 WAN 实例筛选）。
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

// gchLoginFormSpec 描述从经典 .gch（含运营商定制 JS 动态表单）登录页解析出的字段与签名模式（review-ont-1 #3）。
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

// ParseOpticalFromParams 从通用 ZTE 键值表提取光模块与 PON 状态，执行 M4 单位换算、M7 字符串清洗截断与 §4.3 #3 物理范围校验。
func ParseOpticalFromParams(params map[string]string) (*adapter.OpticalStatus, []string) {
	if len(params) == 0 {
		return nil, nil
	}
	st := &adapter.OpticalStatus{}
	foundAny := false
	var warnings []string

	if raw := firstParam(params, "RegStatus", "PonStatus", "PONStatus", "OnuState", "PonRegStatus", "LOIDStatus", "PON状态", "注册状态"); raw != "" {
		clean := redact.SanitizeDisplayString(raw, maxPageStringLen)
		if clean != "" {
			st.PONStatus = clean
			if reg, known := interpretPONRegistered(clean); known {
				st.PONRegistered = &reg
			}
			foundAny = true
		}
	}

	if raw := firstParam(params, "RxPower", "RxOpticalPower", "RXPower", "ReceivePower", "接收光功率"); raw != "" {
		v, ok, warn := parseOpticalPowerDBm(raw)
		if warn != "" {
			warnings = append(warnings, "rx_power_dbm: "+warn)
		}
		if ok {
			st.RxPowerDBm = &v
			foundAny = true
		}
	}
	if raw := firstParam(params, "TxPower", "TxOpticalPower", "TXPower", "TransmitPower", "发送光功率"); raw != "" {
		v, ok, warn := parseOpticalPowerDBm(raw)
		if warn != "" {
			warnings = append(warnings, "tx_power_dbm: "+warn)
		}
		if ok {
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
		return nil, warnings
	}
	warnings = append(warnings, adapter.ValidateOpticalRanges(st)...)
	return st, warnings
}

// ParseDeviceInfoAndUptimeFromParams 从设备信息页键值表提取型号、固件版本与在线时长（所有字符串经 M7 截断清洗）。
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

// ParseWANStatusFromParams 从单个 WAN 实例的键值表提取白名单只读字段（IPv4、IPv6、连接状态）。
// M7：不再回退到通用键 "Status"；所有字符串截断至 64 字符并去除控制字符。
// qa.md A1 #3：严禁提取 PPPoE 账号、密码、序列号、LOID 或 MAC。
func ParseWANStatusFromParams(params map[string]string) *adapter.WANStatus {
	if len(params) == 0 {
		return nil
	}
	st := &adapter.WANStatus{}
	found := false

	if raw := firstParam(params, "ExternalIPAddress", "WanIPAddress", "WANIPv4", "IPv4Address", "IPAddress", "IP地址"); raw != "" {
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
	if raw := firstParam(params, "ConnStatus", "ConnectionStatus", "WanConnStatus", "ConnectionState", "连接状态"); raw != "" {
		if clean := redact.SanitizeDisplayString(raw, maxPageStringLen); clean != "" {
			st.ConnectionState = clean
			found = true
		}
	}
	if !found {
		return nil
	}
	return st
}

// ParseWANStatusFromLuaXML 按 M10 规则从 Lua/XML WAN 状态页解析多实例并优先挑选 INTERNET 实例。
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

// ParseWANStatusFromGCH 按 M10 规则从经典 .gch WAN 状态页解析并筛选 INTERNET 实例。
func ParseWANStatusFromGCH(data []byte) (*adapter.WANStatus, []string) {
	params := ParseGCHParams(data)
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
		// 跳过 IPv4 / IPv6 / Gua1 这类天然以数字结尾的非索引字段名
		if strings.EqualFold(k, "IPv4") || strings.EqualFold(k, "IPv6") || strings.EqualFold(k, "Gua1") ||
			strings.EqualFold(k, "WANIPv4") || strings.EqualFold(k, "WANIPv6") {
			continue
		}
		if _, ok := grouped[idx]; !ok {
			grouped[idx] = make(map[string]string)
			idxOrder = append(idxOrder, idx)
		}
		grouped[idx][base] = v
	}

	var instances []map[string]string
	if len(grouped) >= 2 {
		// 按数字升序排列实例，保证确定性
		for i := 0; i < len(idxOrder); i++ {
			for j := i + 1; j < len(idxOrder); j++ {
				ai, _ := strconv.Atoi(idxOrder[i])
				aj, _ := strconv.Atoi(idxOrder[j])
				if aj < ai {
					idxOrder[i], idxOrder[j] = idxOrder[j], idxOrder[i]
				}
			}
		}
		for _, idx := range idxOrder {
			instances = append(instances, grouped[idx])
		}
	} else {
		instances = []map[string]string{params}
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
		// 优先选择已连接且具备有效 WAN IP 的 INTERNET 实例；其次选具备有效 WAN IP 的 INTERNET 实例。
		for _, inst := range internetCands {
			ws := ParseWANStatusFromParams(inst)
			if ws != nil && isWANConnected(ws.ConnectionState) && (ws.IPv4 != "" || ws.IPv6 != "") {
				return inst, ""
			}
		}
		for _, inst := range internetCands {
			ws := ParseWANStatusFromParams(inst)
			if ws != nil && (ws.IPv4 != "" || ws.IPv6 != "") {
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
	for _, k := range []string{"ServList", "ServiceList", "WANCName", "WanName", "ConnName", "Name", "ServiceType", "Mode", "ConnType"} {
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
	return s == "connected" || s == "up" || strings.Contains(s, "已连接")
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

// parseOpticalPowerDBm 按 M4 规则显式区分 dBm、mW、uW 单位换算：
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
	// 若明确为 mV（如 3300 mV）或原始 mV 整数（如 3300）则换算为 V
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
	if strings.Contains(lower, "ua") || strings.Contains(lower, "µa") || strings.Contains(lower, "μa") {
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

func safeParseErr(msg string) error {
	return &adapter.AdapterError{Category: adapter.ErrCategoryParseFailed, Message: fmt.Sprintf("ONT parse error: %s", msg)}
}
