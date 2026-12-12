package zteont

import (
	"bytes"
	"encoding/xml"
	"fmt"
	"html"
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

	// qa.md A1 #3、review-ont-1 #5、qa.md A4 #5、A5 & A6 #3：落盘前强制脱敏的敏感字段名与值形态规则（含 PPPoE 用户名、序列号、LOID、MAC、IP/前缀/网关/DNS）。
	captureSensitiveKeyRe    = regexp.MustCompile(`(?i)pass|pwd|psk|key|secret|token|checktoken|randomnum|username|user_name|pppoe_?user|ppp_?user|pppoe_?name|ppp_?name|dial_?user|broadband_?user|account_?name|login_?user|auth_?user|user_?id|userid|acct|loid|serial|gpon_?sn|pon_?sn|dev_?sn|product_?sn|dev_?id|device_?id|equip_?id|sn$|macaddr|mac_addr|_mac$|^mac$|^ip$|^gua$|wan_?ip|ip_?addr|ipv4|ipv6|gateway|dns|prefix|序列号|设备标识|逻辑标识|宽带账号|宽带用户名|上网账号|接入账号|认证账号|拨号账号|拨号用户名|pppoe账号|pppoe用户名|用户名|mac地址|ip地址|网关|默认网关|前缀`)
	captureParaPairRe        = regexp.MustCompile(`(?is)(<ParaName>\s*([^<]{1,128}?)\s*</ParaName>\s*<ParaValue>)([^<]*)(</ParaValue>)`)
	captureXMLTagRe          = regexp.MustCompile(`(?is)<([A-Za-z_][A-Za-z0-9_.:-]{0,127})>([^<]*)</([A-Za-z_][A-Za-z0-9_.:-]{0,127})>`)
	captureTransferRe        = regexp.MustCompile(`(?is)(Transfer_meaning\(\s*['"]([^'"]{1,128})['"]\s*,\s*['"])([^'"]*)(['"]\s*\))`)
	captureInputRe           = regexp.MustCompile(`(?is)(<input\b[^>]*\b(?:id|name)\s*=\s*["']([^"']{1,128})["'][^>]*\bvalue\s*=\s*["'])([^"']*)(["'])`)
	captureInputRevRe        = regexp.MustCompile(`(?is)(<input\b[^>]*\bvalue\s*=\s*["'])([^"']*)(["'][^>]*\b(?:id|name)\s*=\s*["']([^"']{1,128})["'])`)
	captureJSONKVRe          = regexp.MustCompile(`(?i)("([^"]{1,128})"\s*:\s*")((?:\\.|[^"\\])*)(")`)
	captureJSGetElemValRe    = regexp.MustCompile(`(?i)((?:getElementById|getObj)\(\s*['"]([^'"]{1,128})['"]\s*\)\s*\.value\s*=\s*['"])([^'"]*)(['"])`)
	captureJSGetElemHTMLRe   = regexp.MustCompile(`(?i)((?:getElementById|getObj)\(\s*['"]([^'"]{1,128})['"]\s*\)\s*\.(?:innerHTML|innerText)\s*=\s*['"])([^'"]*)(['"])`)
	captureJSVarStrRe        = regexp.MustCompile(`(?i)(\b(?:var|let|const)\s+([A-Za-z_$][A-Za-z0-9_$]{0,127})\s*=\s*['"])([^'"]*)(['"])`)
	captureJSVarNumRe        = regexp.MustCompile(`(?i)(\b(?:var|let|const)\s+([A-Za-z_$][A-Za-z0-9_$]{0,127})\s*=\s*)(\d{4,})\b`)
	captureHTMLTableCellRe   = regexp.MustCompile(`(?is)(<(?:td|th)[^>]*>\s*([^<]{1,64}?)\s*</(?:td|th)>\s*<td[^>]*>\s*)((?:[^<]|<(?:br|font|/font|span|/span|b|/b)\b[^>]*>)+?)(\s*</td>)`)
	captureHTMLElemIDRe      = regexp.MustCompile(`(?is)(<(?:td|span|div|font)\b[^>]*\bid\s*=\s*["']([^"']{1,128})["'][^>]*>\s*)((?:[^<]|<(?:br|font|/font|span|/span|b|/b)\b[^>]*>)+?)(\s*</(?:td|span|div|font)>)`)
	captureMACLiteralRe      = regexp.MustCompile(`(?i)\b(?:[0-9a-f]{2}[:-]){5}[0-9a-f]{2}\b`)
	captureZTESNLiteralRe    = regexp.MustCompile(`\bZTEG[0-9A-Za-z]{6,16}\b`)
	captureOUISNLiteralRe    = regexp.MustCompile(`(?i)\b[0-9a-f]{6}-[0-9a-f]{12,40}\b`)
	capturePPPRealmLiteralRe = regexp.MustCompile(`\b[A-Za-z0-9._-]{3,64}@[A-Za-z0-9.-]{2,64}\b`)
	captureIPv4LiteralRe     = regexp.MustCompile(`\b\d{1,3}(?:\.\d{1,3}){3}\b`)
	captureIPv6LiteralRe     = regexp.MustCompile(`(?i)(?:[0-9a-f]{0,4}:){2,7}[0-9a-f]{0,4}(?:/\d{1,3})?`)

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
	s = strings.ReplaceAll(s, " ", " ")
	return strings.TrimSpace(s)
}

// containsSensitiveLiteral 检测经 HTML 实体解码后的字符串是否包含 MAC、序列号、PPPoE realm 或非回环 IPv4/IPv6，
// 用于兜底脱敏以 HTML 数值实体编码（&#...;）存储的敏感单元格或表单值。
func containsSensitiveLiteral(raw string) bool {
	if raw == "" {
		return false
	}
	dec := cleanHTMLCellText(raw)
	if captureMACLiteralRe.MatchString(dec) || captureZTESNLiteralRe.MatchString(dec) ||
		captureOUISNLiteralRe.MatchString(dec) || capturePPPRealmLiteralRe.MatchString(dec) {
		return true
	}
	for _, m := range captureIPv4LiteralRe.FindAllString(dec, 4) {
		if addr, err := netip.ParseAddr(m); err == nil && addr.Is4() && !addr.IsUnspecified() && !addr.IsLoopback() && addr.As4()[0] != 255 {
			return true
		}
	}
	for _, m := range captureIPv6LiteralRe.FindAllString(dec, 4) {
		addrPart := m
		if slash := strings.IndexByte(m, '/'); slash >= 0 {
			addrPart = m[:slash]
		}
		if addr, err := netip.ParseAddr(addrPart); err == nil && addr.Is6() && !addr.IsUnspecified() && !addr.IsLoopback() {
			return true
		}
	}
	return false
}

// ScrubCaptureBytes 在将光猫抓取的原始响应写入 .local/ 之前，
// 按 qa.md A1 #3、review-ont-1 #5、qa.md A4 #5、A5 与 A6 #3 将名称匹配敏感规则的 XML、HTML、JSON 与 JS 赋值替换为 `[scrubbed]`。
// 对非 UTF-8 的 GB2312/GB18030 页面先解码为 UTF-8，确保中文敏感表头（序列号/设备标识/逻辑标识/PPPoE 用户名等）可靠脱敏。
func ScrubCaptureBytes(raw []byte) []byte {
	if len(raw) == 0 {
		return nil
	}
	s := decodeONTHTMLToUTF8(raw)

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
		if len(sub) != 5 {
			return match
		}
		if !captureSensitiveKeyRe.MatchString(strings.TrimSpace(sub[2])) && !(strings.Contains(sub[3], "&#") && containsSensitiveLiteral(sub[3])) {
			return match
		}
		return sub[1] + "[scrubbed]" + sub[4]
	})

	s = captureInputRevRe.ReplaceAllStringFunc(s, func(match string) string {
		sub := captureInputRevRe.FindStringSubmatch(match)
		if len(sub) != 5 {
			return match
		}
		if !captureSensitiveKeyRe.MatchString(strings.TrimSpace(sub[4])) && !(strings.Contains(sub[2], "&#") && containsSensitiveLiteral(sub[2])) {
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
		if !captureSensitiveKeyRe.MatchString(label) && !(strings.Contains(sub[3], "&#") && containsSensitiveLiteral(sub[3])) {
			return match
		}
		return sub[1] + "[scrubbed]" + sub[4]
	})

	s = captureHTMLElemIDRe.ReplaceAllStringFunc(s, func(match string) string {
		sub := captureHTMLElemIDRe.FindStringSubmatch(match)
		if len(sub) != 5 {
			return match
		}
		if !captureSensitiveKeyRe.MatchString(strings.TrimSpace(sub[2])) && !(strings.Contains(sub[3], "&#") && containsSensitiveLiteral(sub[3])) {
			return match
		}
		return sub[1] + "[scrubbed]" + sub[4]
	})

	// qa.md A4 #5、A5 & A6 #3：正文任意位置出现的 MAC、ZTE/OUI 序列号、PPPoE realm 账号、非回环 IPv4 与 IPv6 字面量一律落盘前脱敏。
	s = captureMACLiteralRe.ReplaceAllString(s, "[scrubbed-mac]")
	s = captureZTESNLiteralRe.ReplaceAllString(s, "[scrubbed-sn]")
	s = captureOUISNLiteralRe.ReplaceAllString(s, "[scrubbed-sn]")
	s = capturePPPRealmLiteralRe.ReplaceAllString(s, "[scrubbed-user]")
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

// ParseDeviceInfoFromTemplateGCH 按 qa.md A6 #2 从 /template.gch 内嵌 TABLE_DEV 提取白名单设备只读信息：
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

// ParseOpticalAndUptimeFromGCH 解析经典/运营商定制 ZTE .gch 上行光模块页（pon_status_link_info_t.gch）：
//   - 显式依据页面脚本中的 /10000 换算公式解析 RxPower/TxPower（绝不对无公式整数做猜测，遵循 M4）；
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
	// 对本次补充解析出的 RxPower/TxPower 再次执行物理范围校验（§4.3 #3）。
	warnings = append(warnings, adapter.ValidateOpticalRanges(opt)...)
	return opt, uptime, warnings
}

// ParseOpticalFromParams 从通用 ZTE 键值表提取光模块与 PON 状态，执行 M4 单位换算、M7 字符串清洗截断与 §4.3 #3 物理范围校验。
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

// ParseWANStatusFromParams 从单个 WAN 实例的键值表严格按白名单提取只读字段（qa.md A6 #3）：
// 仅提取连接状态、IPv4/IPv6 地址与前缀、网关、连接类型。
// M7：不再回退到通用键 "Status"；所有字符串截断至 64 字符并去除控制字符。
// qa.md A1 #3 & A6 #3：严禁提取或存储 PPPoE 用户名、密码、序列号、LOID、MAC 或 DNS。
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

// ParseWANStatusFromGCH 按 M10 与 A6 #3 规则从经典 .gch WAN 状态页解析并筛选 INTERNET 实例。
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
	// IPv6 网关常为运营商 BRAS 的 link-local 地址（fe80::...），允许合法单播 IPv6（禁止 zone/unspecified/loopback/multicast）。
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
