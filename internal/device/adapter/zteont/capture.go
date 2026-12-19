package zteont

import (
	"bytes"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

var (
	// 落盘前强制脱敏的敏感字段名与值形态规则（含 PPPoE 用户名、序列号、LOID、MAC、IP/前缀/网关/DNS）。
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

// ScrubCaptureBytes 在将光猫抓取的原始响应写入本地临时目录之前，
// 将名称匹配敏感规则的 XML、HTML、JSON 与 JS 赋值替换为 `[scrubbed]`。
// 对非 UTF-8 的 GB2312/GB18030 页面先解码为 UTF-8，确保中文敏感表头（序列号/设备标识/逻辑标识/PPPoE 用户名等）可靠脱敏。
func ScrubCaptureBytes(raw []byte) []byte {
	if len(raw) == 0 {
		return nil
	}
	s := decodeONTHTMLToUTF8(raw)
	s = scrubXMLAndTransferFields(s)
	s = scrubHTMLInputAndJSONFields(s)
	s = scrubJSAssignmentFields(s)
	s = scrubHTMLDisplayFields(s)
	s = scrubNetworkAndIdentityLiterals(s)
	return []byte(s)
}

func scrubXMLAndTransferFields(s string) string {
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

	return captureTransferRe.ReplaceAllStringFunc(s, func(match string) string {
		sub := captureTransferRe.FindStringSubmatch(match)
		if len(sub) != 5 || !captureSensitiveKeyRe.MatchString(strings.TrimSpace(sub[2])) {
			return match
		}
		return sub[1] + "[scrubbed]" + sub[4]
	})
}

func scrubHTMLInputAndJSONFields(s string) string {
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

	return captureJSONKVRe.ReplaceAllStringFunc(s, func(match string) string {
		sub := captureJSONKVRe.FindStringSubmatch(match)
		if len(sub) != 5 || !captureSensitiveKeyRe.MatchString(strings.TrimSpace(sub[2])) {
			return match
		}
		return sub[1] + "[scrubbed]" + sub[4]
	})
}

func scrubJSAssignmentFields(s string) string {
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

	return captureJSVarNumRe.ReplaceAllStringFunc(s, func(match string) string {
		sub := captureJSVarNumRe.FindStringSubmatch(match)
		if len(sub) != 4 || !captureSensitiveKeyRe.MatchString(strings.TrimSpace(sub[2])) {
			return match
		}
		return sub[1] + `"[scrubbed]"`
	})
}

func scrubHTMLDisplayFields(s string) string {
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

	return captureHTMLElemIDRe.ReplaceAllStringFunc(s, func(match string) string {
		sub := captureHTMLElemIDRe.FindStringSubmatch(match)
		if len(sub) != 5 {
			return match
		}
		if !captureSensitiveKeyRe.MatchString(strings.TrimSpace(sub[2])) && !(strings.Contains(sub[3], "&#") && containsSensitiveLiteral(sub[3])) {
			return match
		}
		return sub[1] + "[scrubbed]" + sub[4]
	})
}

func scrubNetworkAndIdentityLiterals(s string) string {
	// 正文任意位置出现的 MAC、ZTE/OUI 序列号、PPPoE realm 账号、非回环 IPv4 与 IPv6 字面量一律落盘前脱敏。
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
	return captureIPv6LiteralRe.ReplaceAllStringFunc(s, func(match string) string {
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
}

func buildSafeCaptureName(target string) string {
	var safeName strings.Builder
	for _, r := range target {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			safeName.WriteRune(r)
		} else {
			safeName.WriteByte('_')
		}
	}
	namePart := strings.Trim(safeName.String(), "_")
	if namePart == "" {
		namePart = "root"
	}
	if len(namePart) > 64 {
		namePart = namePart[:64]
	}
	return namePart
}

func (c *whitelistedClient) nextCaptureFile(method, target, suffix string) (string, bool) {
	dir := strings.TrimSpace(c.captureDir)
	if dir == "" {
		return "", false
	}
	c.mu.Lock()
	c.captureSeq++
	seq := c.captureSeq
	c.mu.Unlock()

	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", false
	}
	_ = os.Chmod(dir, 0o700)

	ts := time.Now().UTC().Format("20060102T150405Z")
	namePart := buildSafeCaptureName(target)
	return filepath.Join(dir, fmt.Sprintf("%s_%02d_%s_%s%s", ts, seq, strings.ToUpper(method), namePart, suffix)), true
}

// writeBlockedRedirectCapture 在重定向被中止时（跨主机、非白名单同源、预算用尽或登出 3xx 不跟进），
// 仅在本地 captureDir 开启时记录 0600 无值诊断头（状态码、Set-Cookie 计数、是否同源、重定向路径与参数名，绝不记录外域主机、Cookie 或 query 值）。
func (c *whitelistedClient) writeBlockedRedirectCapture(method, target string, resp *http.Response, stopReason string) {
	if resp == nil {
		return
	}
	filePath, ok := c.nextCaptureFile(method, target, "_redirect_blocked.txt")
	if !ok {
		return
	}

	rawLoc := strings.TrimSpace(resp.Header.Get("Location"))
	sameOrig := false
	redirPath := ""
	var queryKeys []string
	if rawLoc != "" && c.baseURL != nil {
		if locURL, err := url.Parse(rawLoc); err == nil {
			resolved := c.baseURL.ResolveReference(locURL)
			if sameOrigin(c.baseURL, resolved) {
				sameOrig = true
				redirPath = resolved.EscapedPath()
				if redirPath == "" {
					redirPath = "/"
				}
				if q, qErr := url.ParseQuery(resolved.RawQuery); qErr == nil && len(q) > 0 {
					for k := range q {
						queryKeys = append(queryKeys, k)
					}
					sort.Strings(queryKeys)
				}
			}
		}
	}

	var buf bytes.Buffer
	fmt.Fprintf(&buf, "status: %d\nmethod: %s\ntarget: %s\nredirect_blocked: true\nstop_reason: %s\nresponse_set_cookie_count: %d\nhas_location_header: %v\nblocked_redirect_same_origin: %v\nblocked_redirect_path: %s\nblocked_redirect_query_keys: %s\n---\n",
		resp.StatusCode,
		strings.ToUpper(method),
		target,
		stopReason,
		len(resp.Cookies()),
		rawLoc != "",
		sameOrig,
		redirPath,
		strings.Join(queryKeys, ","),
	)
	if err := os.WriteFile(filePath, buf.Bytes(), 0o600); err == nil {
		_ = os.Chmod(filePath, 0o600)
	}
}

// writeScrubbedCapture 将光猫响应体先在内存中脱敏再以 0600 写入本地临时目录（0700）。
// 仅记录布尔与计数诊断元信息，绝不记录请求体、凭据、Cookie 名/值、Location URL 或 Set-Cookie 头。
func (c *whitelistedClient) writeScrubbedCapture(method, target string, statusCode int, contentType string, redirected, hasSessionCookie bool, setCookieCount int, hasLocationHeader bool, rawBody []byte) {
	filePath, ok := c.nextCaptureFile(method, target, ".txt")
	if !ok {
		return
	}

	signals := inspectCaptureBody(rawBody)
	var buf bytes.Buffer
	fmt.Fprintf(&buf, "status: %d\nmethod: %s\ntarget: %s\ncontent-type: %s\nredirected: %v\nhas_session_cookie: %v\nresponse_set_cookie_count: %d\nhas_location_header: %v\nhas_frameset_or_iframe: %v\nhas_frm_password: %v\nhas_frm_logintoken: %v\nhas_err_info_text: %v\n---\n",
		statusCode,
		strings.ToUpper(method),
		target,
		strings.TrimSpace(contentType),
		redirected,
		hasSessionCookie,
		setCookieCount,
		hasLocationHeader,
		signals.HasFramesetOrIframe,
		signals.HasFrmPassword,
		signals.HasFrmLogintoken,
		signals.HasErrInfoText,
	)
	buf.Write(ScrubCaptureBytes(rawBody))

	if err := os.WriteFile(filePath, buf.Bytes(), 0o600); err == nil {
		_ = os.Chmod(filePath, 0o600)
	}
}
