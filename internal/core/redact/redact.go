// Package redact 提供全仓统一的凭据、URL 与控制器上游错误脱敏工具（纯标准库叶子包，无内部包依赖）。
//
// 所有模块（proxy、mihomo、mihomo/managed、mihomo/runtime 等）共用此实现，避免各自维护正则副本导致脱敏不一致。
// HMAC 密钥由调用方从安装级 MasterKey 派生后注入；若未提供则自动回退到进程级 32 字节随机密钥，绝不使用无盐明文哈希。
package redact

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/url"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// DomainProxyPreview 为安装级脱敏标签 HMAC 密钥的默认派生域（与 M4a 预览脱敏标签保持一致）。
const DomainProxyPreview = "ohmynet:proxy:preview-redact:v1"

const (
	defaultMaxRawErrorBytes = 8192
	defaultMaxErrorRunes    = 256
)

// defaultHMACKey 为进程级随机密钥，仅用于未注入安装级主密钥的纯工具调用或测试；
// 运行期服务应始终通过 DeriveHMACKey 从 MasterKey 派生安装级密钥注入。
var defaultHMACKey = func() []byte {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		panic("redact: crypto/rand.Read failed: " + err.Error())
	}
	return key
}()

// DefaultHMACKey 返回进程级默认随机 HMAC 密钥的只读副本。
func DefaultHMACKey() []byte {
	return append([]byte(nil), defaultHMACKey...)
}

// DeriveHMACKey 从安装级主密钥原始字节派生指定域的 HMAC-SHA256 脱敏密钥。
// 同一实例重启后派生结果保持一致，既避免跨实例彩虹表/弱密码猜测，又能稳定关联同一凭据指纹。
func DeriveHMACKey(masterKeyBytes []byte, domain string) []byte {
	if len(masterKeyBytes) == 0 {
		return defaultHMACKey
	}
	if strings.TrimSpace(domain) == "" {
		domain = DomainProxyPreview
	}
	mac := hmac.New(sha256.New, masterKeyBytes)
	_, _ = mac.Write([]byte(domain))
	return mac.Sum(nil)
}

// TokenWithKey 使用指定 HMAC 密钥生成脱敏占位符 `«redacted:<hmac前8位>»`。
func TokenWithKey(key []byte, plain string) string {
	k := key
	if len(k) == 0 {
		k = defaultHMACKey
	}
	mac := hmac.New(sha256.New, k)
	_, _ = mac.Write([]byte(plain))
	return fmt.Sprintf("«redacted:%s»", hex.EncodeToString(mac.Sum(nil))[:8])
}

// IsPublicURL 判断 raw 是否为不含 userinfo、query、fragment 的公开 http/https 地址。
func IsPublicURL(raw string) bool {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" || !utf8.ValidString(u.Host) {
		return false
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return false
	}
	return u.User == nil && u.RawQuery == "" && u.Fragment == ""
}

// safeURLHost 仅在 url.Parse 解码后的 Host 为合法 UTF-8 时采用解码值；
// 当 host 中含非 UTF-8 百分号序列（如 %Basic 中的 %Ba 被解码为 0xBA）时，回退保留原始未解码的合法 UTF-8 host 片段，
// 若原始片段本身仍非合法 UTF-8 则返回 false 交由调用方整体脱敏。
func safeURLHost(raw, parsedHost string) (string, bool) {
	if utf8.ValidString(parsedHost) {
		return parsedHost, true
	}
	trimmed := strings.TrimSpace(raw)
	schemeIdx := strings.Index(trimmed, "://")
	if schemeIdx < 0 {
		return "", false
	}
	rest := trimmed[schemeIdx+3:]
	if end := strings.IndexAny(rest, "/?#"); end >= 0 {
		rest = rest[:end]
	}
	if at := strings.LastIndexByte(rest, '@'); at >= 0 {
		rest = rest[at+1:]
	}
	if rest == "" || !utf8.ValidString(rest) {
		return "", false
	}
	return rest, true
}

// URLQueryAndUserInfoWithKey 脱敏 URL 中的 userinfo 与 host 之后的全部内容（path、query、fragment）。
// 仅保留 scheme 与 host，防止 DoH 路径 token、订阅路径 token 或 query/userinfo 凭据泄露。
func URLQueryAndUserInfoWithKey(key []byte, raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Scheme == "" || u.Host == "" {
		return TokenWithKey(key, raw)
	}
	host, ok := safeURLHost(raw, u.Host)
	if !ok {
		return TokenWithKey(key, raw)
	}
	var b strings.Builder
	b.WriteString(u.Scheme)
	b.WriteString("://")
	if u.User != nil {
		b.WriteString(TokenWithKey(key, u.User.String()))
		b.WriteByte('@')
	}
	b.WriteString(host)

	escapedPath := u.EscapedPath()
	hasNonRootPath := escapedPath != "" && escapedPath != "/"
	if hasNonRootPath || u.RawQuery != "" || u.Fragment != "" {
		var suffix strings.Builder
		suffix.WriteString(escapedPath)
		if u.RawQuery != "" {
			suffix.WriteByte('?')
			suffix.WriteString(u.RawQuery)
		}
		if u.Fragment != "" {
			suffix.WriteByte('#')
			suffix.WriteString(u.Fragment)
		}
		b.WriteByte('/')
		b.WriteString(TokenWithKey(key, suffix.String()))
	} else if escapedPath == "/" {
		b.WriteByte('/')
	}
	return b.String()
}

// PublicOrURLWithKey 若 raw 为公开的、不含 userinfo/query/fragment 的 http(s) 地址则原样返回，
// 否则按 URLQueryAndUserInfoWithKey 脱敏。
func PublicOrURLWithKey(key []byte, raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	if IsPublicURL(trimmed) {
		return trimmed
	}
	return URLQueryAndUserInfoWithKey(key, trimmed)
}

var (
	// inlineURLWithSpacedUserinfoPattern 匹配 userinfo 中含空格的 URL（如 https://user:pa ss@host/path?token=x）。
	inlineURLWithSpacedUserinfoPattern = regexp.MustCompile(`[A-Za-z][A-Za-z0-9+.-]*://[^'"<>@\r\n]{1,128}@[^\s'"<>]+`)
	// inlineURLPattern 匹配任意合法 scheme 的 URL（不要求词边界以覆盖 url_https:// 等前缀粘连，覆盖 socks5/ss 等协议）。
	inlineURLPattern = regexp.MustCompile(`[A-Za-z][A-Za-z0-9+.-]*://[^\s'"<>]+`)
	// inlineSensitiveParamPattern 兜底匹配不带 scheme 的 query/键值中的敏感参数。
	inlineSensitiveParamPattern = regexp.MustCompile(`(?i)\b((?:api_|access_|refresh_|auth_|client_|private_|master_|license_|session_|sub_)?(?:token|ticket|key|secret|password|passwd|pass|auth|sig|signature|uuid))=([^\s&"'<>]+)`)
	// inlineBareUserinfoPattern 兜底匹配不带 scheme 或残余的 user:pass@ 凭据片段。
	inlineBareUserinfoPattern = regexp.MustCompile(`([^\s'"<>/:@]+):([^\s'"<>@]+)@`)
	// pemBlockPattern 匹配任意 PEM 块（私钥、证书等）。
	pemBlockPattern = regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]+-----.*?-----END [A-Z0-9 ]+-----`)
	// ohmynetTokenPattern 匹配 ohmynet 自有明文令牌（MCP 与设备订阅令牌）。
	ohmynetTokenPattern = regexp.MustCompile(`omn_(?:mcp|sub)_[A-Za-z0-9_-]{8,}`)
	// authHeaderPattern 按 RFC 6750 b64token（[A-Za-z0-9\-._~+/]+=*）并兼容 URL 百分号编码片段（%XX）匹配内联 Bearer / Basic 凭据值：
	//   - scheme 与凭据间的分隔符覆盖全部空白（\s、\p{Z}）与格式/控制字符（\p{Cf}、\p{Cc}）；
	//   - 凭据主体与尾部 "=" 填充段允许夹杂 \p{Cf} 与非空白 \p{Cc}（剔除 \t\n\v\f\r 与 U+0085 NEL），避免中段不可见字符截断匹配导致后半段明文漏出；
	//   - 长度下限（8）在回调中按剔除 Cf/Cc 后的可见字符计算，避免误伤 "Basic Auth"、"Bearer token" 等短文本。
	//
	// 脱敏防护边界：面向自然出现在上游错误文本、URL 与请求头中的凭据，覆盖 ASCII/Unicode 空白、Cf 与控制字符在
	// scheme 前后、scheme 与 token 之间以及 token 中段出现的情形；全角字母（如 Ｂｅａｒｅｒ）、形近字母与 Unicode 组合字符等
	// 刻意构造的混淆，以及在 TextWithKey 中将走私字符直接夹在 scheme 名称内部（如 Bea​rer）的情形，均不在本正则防护范围内
	// （面向错误展示文本的 SanitizeAndRedactDisplayString 会在先清除全部 Cf/Cc 后处理 scheme 内部夹杂情形）。
	authHeaderPattern = regexp.MustCompile(`(?i)\b(Bearer|Basic)[\s\p{Z}\p{Cf}\p{Cc}]+(?:[A-Za-z0-9\-._~+/]|%[0-9A-Fa-f]{2})(?:[A-Za-z0-9\-._~+/]|%[0-9A-Fa-f]{2}|[\p{Cf}\x00-\x08\x0e-\x1f\x7f-\x{84}\x{86}-\x{9f}])*(?:[\p{Cf}\x00-\x08\x0e-\x1f\x7f-\x{84}\x{86}-\x{9f}]*=)*`)
	// trailingAuthSchemePattern 识别凭据匹配尾部经 Cf/Cc 粘连的下一个 Bearer/Basic 方案名，
	// 供 redactAuthHeadersWithKey 截停在前一凭据末尾，防止吞掉紧随其后的第二段认证头。
	trailingAuthSchemePattern = regexp.MustCompile(`(?i)[\p{Cf}\p{Cc}]+(Bearer|Basic)$`)
	// authHeaderCfPrePattern / authHeaderCfSepPattern 分别匹配认证方案名（Bearer/Basic）前、后紧邻的格式或控制字符（\p{Cf}/\p{Cc}），
	// 供 SanitizeAndRedactDisplayString 在全量删除 Cf/Cc 前将其规整为 ASCII 空格，防止 scheme 与相邻词元粘连导致 \b 失效。
	authHeaderCfPrePattern = regexp.MustCompile(`(?i)[\p{Cf}\p{Cc}]+(Bearer|Basic)`)
	authHeaderCfSepPattern = regexp.MustCompile(`(?i)(Bearer|Basic)[\p{Cf}\p{Cc}]+`)
)

func isAuthHeaderSep(r rune) bool {
	return unicode.IsSpace(r) || unicode.Is(unicode.Z, r) || unicode.Is(unicode.Cf, r) || unicode.Is(unicode.Cc, r)
}

func stripInvisibleFormatAndCtrl(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if unicode.Is(unicode.Cf, r) || unicode.Is(unicode.Cc, r) {
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

// isDisallowedFormatRune 判断字符是否为应剔除的 Unicode 格式控制字符（Cf）：
// 显式保留 U+200C（ZWNJ）与 U+200D（ZWJ），避免拆散组合 emoji（如 👨‍👩‍👧）或篡改波斯文/阿拉伯文等正常连字，
// 其余 Cf 字符（如 Bidi 控制符、ZWSP U+200B、BOM U+FEFF、软连字符 U+00AD、Word Joiner U+2060 等）一律过滤。
func isDisallowedFormatRune(r rune) bool {
	if r == 0x200C || r == 0x200D {
		return false
	}
	return unicode.Is(unicode.Cf, r)
}

// StringURLsWithKey 扫描任意字符串中嵌入的 URL 与敏感凭据，脱敏其 userinfo、path/query/fragment 及敏感参数：
//  1. 先还原 JSON 转义斜杠 `\/` -> `/`；
//  2. 匹配任意 scheme（含带空格 userinfo、前缀粘连如 url_https://、socks5/ss 等全部协议）的 URL 并脱敏；
//  3. 兜底打码无 scheme 的敏感 query 参数（token/key/secret/password/pass/auth/sig/uuid=...）与裸 user:pass@。
func StringURLsWithKey(key []byte, s string) string {
	if s == "" {
		return s
	}
	out := s
	if strings.Contains(out, `\/`) {
		out = strings.ReplaceAll(out, `\/`, `/`)
	}

	if strings.Contains(out, "://") {
		if strings.Contains(out, "@") {
			out = inlineURLWithSpacedUserinfoPattern.ReplaceAllStringFunc(out, func(match string) string {
				if strings.Contains(match, "«redacted:") {
					return match
				}
				return redactRawURLFragment(key, match)
			})
		}
		out = inlineURLPattern.ReplaceAllStringFunc(out, func(match string) string {
			if strings.Contains(match, "«redacted:") {
				return match
			}
			return redactRawURLFragment(key, match)
		})
	}

	out = inlineSensitiveParamPattern.ReplaceAllStringFunc(out, func(match string) string {
		eq := strings.IndexByte(match, '=')
		if eq <= 0 {
			return match
		}
		val := match[eq+1:]
		if strings.HasPrefix(val, "«redacted:") {
			return match
		}
		return match[:eq+1] + TokenWithKey(key, val)
	})

	if strings.Contains(out, "@") {
		out = inlineBareUserinfoPattern.ReplaceAllStringFunc(out, func(match string) string {
			if strings.Contains(match, "«redacted:") {
				return match
			}
			return TokenWithKey(key, strings.TrimSuffix(match, "@")) + "@"
		})
	}
	return out
}

// StringURLs 使用进程级默认 HMAC 密钥脱敏字符串中嵌入的 URL 与敏感参数。
func StringURLs(s string) string {
	return StringURLsWithKey(defaultHMACKey, s)
}

// TextWithKey 使用指定 HMAC 密钥对任意文本统一执行 PEM 块、URL 凭据与查询参数、ohmynet 令牌以及 Bearer/Basic 认证头的脱敏。
func TextWithKey(key []byte, s string) string {
	if s == "" {
		return ""
	}
	out := s
	// 先整体替换 PEM 块，避免 key=-----BEGIN ... 被键值正则截断首行而暴露正文。
	if strings.Contains(out, "-----BEGIN ") {
		out = pemBlockPattern.ReplaceAllStringFunc(out, func(m string) string {
			return TokenWithKey(key, m)
		})
	}
	// 再整体替换 Bearer / Basic 认证头，避免 auth=Bearer <token> 被键值正则先替换 "Bearer" 而暴露后续凭据明文。
	out = redactAuthHeadersWithKey(key, out)
	out = StringURLsWithKey(key, out)
	if strings.Contains(out, "omn_") {
		out = ohmynetTokenPattern.ReplaceAllStringFunc(out, func(m string) string {
			return TokenWithKey(key, m)
		})
	}
	return out
}

func redactAuthHeadersWithKey(key []byte, s string) string {
	var b strings.Builder
	pos := 0
	for pos < len(s) {
		loc := authHeaderPattern.FindStringIndex(s[pos:])
		if loc == nil {
			if pos == 0 {
				return s
			}
			b.WriteString(s[pos:])
			return b.String()
		}
		start := pos + loc[0]
		end := pos + loc[1]
		m := s[start:end]

		idx := strings.IndexFunc(m, isAuthHeaderSep)
		if idx <= 0 {
			b.WriteString(s[pos:start])
			b.WriteString(TokenWithKey(key, m))
			pos = end
			continue
		}
		scheme := m[:idx]
		afterSep := strings.TrimLeftFunc(m[idx:], isAuthHeaderSep)
		valStartInM := len(m) - len(afterSep)
		val := afterSep

		// 若匹配尾部以 Cf/Cc + 下一个 Bearer/Basic 结束，将本次匹配截停在该 Cf/Cc 之前，
		// 使下一轮从第二个 scheme 重新匹配，既不吞掉后续凭据也不改写非敏感文本。
		if tloc := trailingAuthSchemePattern.FindStringIndex(val); tloc != nil && tloc[0] > 0 {
			val = val[:tloc[0]]
			end = start + valStartInM + tloc[0]
		}

		visible := stripInvisibleFormatAndCtrl(val)
		b.WriteString(s[pos:start])
		// 长度下限按剔除 Cf/Cc 后的可见字符计算，保留 "Basic Auth"、"Bearer token" 等短文本，仅脱敏实际凭据。
		// 当短值原样保留时，仅输出 scheme 与分隔符并从值起点继续扫描，避免 "Basic​Bearer <tok>" 等情形跳过后续 scheme。
		if len(visible) < 8 || strings.HasPrefix(visible, "«redacted:") {
			b.WriteString(s[start : start+valStartInM])
			pos = start + valStartInM
			continue
		}
		b.WriteString(scheme)
		b.WriteByte(' ')
		b.WriteString(TokenWithKey(key, visible))
		pos = end
	}
	return b.String()
}

// NormalizeJSONValue 将任意 Go 值（含嵌套结构体、带类型切片与映射）通过 JSON 编解码归一为通用 JSON 值树，
// 保留数字原始字面量（json.Number），供递归脱敏与裁剪统一遍历。
func NormalizeJSONValue(v any) (any, bool) {
	if v == nil {
		return nil, true
	}
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, false
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var normalized any
	if err := dec.Decode(&normalized); err != nil {
		return nil, false
	}
	return normalized, true
}

var auditSensitiveValueKeys = map[string]struct{}{
	"password":        {},
	"passwd":          {},
	"secret":          {},
	"token":           {},
	"api_key":         {},
	"access_token":    {},
	"refresh_token":   {},
	"auth_token":      {},
	"plaintext_token": {},
	"private_key":     {},
	"tls_client_key":  {},
	"authorization":   {},
	"cookie":          {},
	"credential":      {},
	"credentials":     {},
	"basic_auth":      {},
	"ciphertext":      {},
	"master_key":      {},
	"license_key":     {},
}

func isAuditSensitiveValueKey(k string) bool {
	_, ok := auditSensitiveValueKeys[strings.ToLower(strings.TrimSpace(k))]
	return ok
}

const maxAuditRedactDepth = 32

const unserializableAuditPlaceholder = "[unserializable]"

type auditVisitKey struct {
	ptr uintptr
	typ reflect.Type
}

var (
	jsonMarshalerType = reflect.TypeOf((*json.Marshaler)(nil)).Elem()
	textMarshalerType = reflect.TypeOf((*encoding.TextMarshaler)(nil)).Elem()
	rawMessageType    = reflect.TypeOf(json.RawMessage(nil))
	lockMethodType    = reflect.TypeOf((*interface{ Lock() })(nil)).Elem()
)

// typeContainsNoCopyOrLocker 递归检查类型按值复制时是否会复制 sync.Locker（含 sync.Mutex / sync.RWMutex）
// 或遵循 noCopy 约定的字段（含未导出字段），避免为调用指针接收者 Marshaler 复制已加锁的互斥锁导致永久死锁。
func typeContainsNoCopyOrLocker(t reflect.Type) bool {
	return typeContainsNoCopyOrLockerSeen(t, make(map[reflect.Type]bool))
}

func typeContainsNoCopyOrLockerSeen(t reflect.Type, seen map[reflect.Type]bool) bool {
	if t == nil || seen[t] {
		return false
	}
	seen[t] = true
	if t.Implements(lockMethodType) {
		return true
	}
	if t.Kind() != reflect.Pointer && reflect.PointerTo(t).Implements(lockMethodType) {
		return true
	}
	switch t.Kind() {
	case reflect.Struct:
		for i := 0; i < t.NumField(); i++ {
			if typeContainsNoCopyOrLockerSeen(t.Field(i).Type, seen) {
				return true
			}
		}
	case reflect.Array:
		return typeContainsNoCopyOrLockerSeen(t.Elem(), seen)
	}
	return false
}

// AuditDetailWithKey 先在顶层做一次 JSON 归一（覆盖嵌套 map/slice 与任意结构体），
// 再递归对字符串值执行统一脱敏（URL 凭据与查询参数、PEM、token 等）并对敏感键下的标量值遮蔽。
// 当部分字段无法 JSON 序列化（如 NaN/Inf、chan、func、循环引用）或包含不可取址的指针接收者 Marshaler 时，
// 改为单趟逐键反射遍历，按 encoding/json 优先级遵守 json.Marshaler / json.RawMessage / encoding.TextMarshaler
// （对不可取址但指针类型实现了 Marshaler 的值复制一份可取址副本调用；若类型含 sync.Locker 或 noCopy 字段则不复制并直接输出占位符），
// 按当前递归路径检测循环引用；
// 若自定义 Marshaler 内部发生 panic，统一 recover 并返回占位符与 audit_detail_unserializable 标记，避免击穿后台协程。
func AuditDetailWithKey(key []byte, detail map[string]any) (res map[string]any) {
	if len(detail) == 0 {
		return map[string]any{}
	}
	defer func() {
		if recover() != nil {
			res = map[string]any{
				"audit_detail_unserializable": true,
				"detail":                      unserializableAuditPlaceholder,
			}
		}
	}()
	if !hasNonAddressablePtrMarshaler(detail) {
		if norm, ok := NormalizeJSONValue(detail); ok {
			sanitized := redactAuditValue(key, norm, false)
			if m, ok := sanitized.(map[string]any); ok && m != nil {
				return m
			}
			return map[string]any{}
		}
	}
	visiting := make(map[auditVisitKey]struct{})
	if rv := reflect.ValueOf(detail); rv.Kind() == reflect.Map && !rv.IsNil() {
		vk := auditVisitKey{ptr: rv.Pointer(), typ: rv.Type()}
		visiting[vk] = struct{}{}
		defer delete(visiting, vk)
	}
	out := make(map[string]any, len(detail))
	for k, v := range detail {
		out[k] = normalizeAndRedactAuditValue(key, reflect.ValueOf(v), isAuditSensitiveValueKey(k), 1, visiting)
	}
	return out
}

func hasNonAddressablePtrMarshaler(detail map[string]any) bool {
	visiting := make(map[auditVisitKey]struct{})
	clean := make(map[auditVisitKey]struct{})
	if rv := reflect.ValueOf(detail); rv.Kind() == reflect.Map && !rv.IsNil() {
		vk := auditVisitKey{ptr: rv.Pointer(), typ: rv.Type()}
		visiting[vk] = struct{}{}
		defer delete(visiting, vk)
	}
	for _, v := range detail {
		if scanNonAddressablePtrMarshaler(reflect.ValueOf(v), 1, visiting, clean) {
			return true
		}
	}
	return false
}

func scanNonAddressablePtrMarshaler(rv reflect.Value, depth int, visiting, clean map[auditVisitKey]struct{}) bool {
	if !rv.IsValid() {
		return false
	}
	if depth >= maxAuditRedactDepth {
		return true
	}
	for rv.Kind() == reflect.Interface {
		if rv.IsNil() {
			return false
		}
		rv = rv.Elem()
	}
	t := rv.Type()
	if t == rawMessageType || t.Implements(jsonMarshalerType) || t.Implements(textMarshalerType) {
		return false
	}
	if !rv.CanAddr() && (reflect.PointerTo(t).Implements(jsonMarshalerType) || reflect.PointerTo(t).Implements(textMarshalerType)) {
		return true
	}
	switch rv.Kind() {
	case reflect.Pointer:
		if rv.IsNil() {
			return false
		}
		vk := auditVisitKey{ptr: rv.Pointer(), typ: t}
		if _, ok := clean[vk]; ok {
			return false
		}
		if _, seen := visiting[vk]; seen {
			return true
		}
		visiting[vk] = struct{}{}
		defer delete(visiting, vk)
		if scanNonAddressablePtrMarshaler(rv.Elem(), depth+1, visiting, clean) {
			return true
		}
		clean[vk] = struct{}{}
	case reflect.Map:
		if rv.IsNil() {
			return false
		}
		vk := auditVisitKey{ptr: rv.Pointer(), typ: t}
		if _, ok := clean[vk]; ok {
			return false
		}
		if _, seen := visiting[vk]; seen {
			return true
		}
		visiting[vk] = struct{}{}
		defer delete(visiting, vk)
		iter := rv.MapRange()
		for iter.Next() {
			if scanNonAddressablePtrMarshaler(iter.Value(), depth+1, visiting, clean) {
				return true
			}
		}
		clean[vk] = struct{}{}
	case reflect.Slice:
		if rv.IsNil() || rv.Len() == 0 || t.Elem().Kind() == reflect.Uint8 {
			return false
		}
		vk := auditVisitKey{ptr: rv.Pointer(), typ: t}
		if _, ok := clean[vk]; ok {
			return false
		}
		if _, seen := visiting[vk]; seen {
			return true
		}
		visiting[vk] = struct{}{}
		defer delete(visiting, vk)
		for i := 0; i < rv.Len(); i++ {
			if scanNonAddressablePtrMarshaler(rv.Index(i), depth+1, visiting, clean) {
				return true
			}
		}
		clean[vk] = struct{}{}
	case reflect.Array:
		for i := 0; i < rv.Len(); i++ {
			if scanNonAddressablePtrMarshaler(rv.Index(i), depth+1, visiting, clean) {
				return true
			}
		}
	case reflect.Struct:
		for i := 0; i < t.NumField(); i++ {
			sf := t.Field(i)
			if !sf.IsExported() {
				continue
			}
			if _, skip := auditStructFieldName(sf); skip {
				continue
			}
			if scanNonAddressablePtrMarshaler(rv.Field(i), depth+1, visiting, clean) {
				return true
			}
		}
	}
	return false
}

func decodeAndRedactJSONBytes(key []byte, raw []byte, forceRedact bool) any {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var decoded any
	if err := dec.Decode(&decoded); err != nil {
		return unserializableAuditPlaceholder
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return unserializableAuditPlaceholder
	}
	return redactAuditValue(key, decoded, forceRedact)
}

func tryAuditCustomMarshaler(key []byte, rv reflect.Value, forceRedact bool) (any, bool) {
	// 显式处理 json.RawMessage：按 JSON 解码后再脱敏，非法 JSON 一律输出占位符，绝不做 base64。
	if rv.Type() == rawMessageType {
		if rv.IsNil() {
			return nil, true
		}
		return decodeAndRedactJSONBytes(key, rv.Bytes(), forceRedact), true
	}

	// 按 encoding/json 优先级并更严格脱敏：先 json.Marshaler，再 encoding.TextMarshaler；
	// 即使值不可取址，只要其指针类型实现了 Marshaler，也复制一份可取址副本调用，防止字段明文泄漏。
	if rv.CanInterface() {
		if rv.Type().Implements(jsonMarshalerType) {
			jm := rv.Interface().(json.Marshaler)
			b, err := jm.MarshalJSON()
			if err != nil {
				return unserializableAuditPlaceholder, true
			}
			return decodeAndRedactJSONBytes(key, b, forceRedact), true
		}
		if reflect.PointerTo(rv.Type()).Implements(jsonMarshalerType) {
			var ptr reflect.Value
			if rv.CanAddr() {
				ptr = rv.Addr()
			} else {
				if typeContainsNoCopyOrLocker(rv.Type()) {
					return unserializableAuditPlaceholder, true
				}
				ptr = reflect.New(rv.Type())
				ptr.Elem().Set(rv)
			}
			jm := ptr.Interface().(json.Marshaler)
			b, err := jm.MarshalJSON()
			if err != nil {
				return unserializableAuditPlaceholder, true
			}
			return decodeAndRedactJSONBytes(key, b, forceRedact), true
		}
		if rv.Type().Implements(textMarshalerType) {
			tm := rv.Interface().(encoding.TextMarshaler)
			b, err := tm.MarshalText()
			if err != nil {
				return unserializableAuditPlaceholder, true
			}
			return redactAuditValue(key, string(b), forceRedact), true
		}
		if reflect.PointerTo(rv.Type()).Implements(textMarshalerType) {
			var ptr reflect.Value
			if rv.CanAddr() {
				ptr = rv.Addr()
			} else {
				if typeContainsNoCopyOrLocker(rv.Type()) {
					return unserializableAuditPlaceholder, true
				}
				ptr = reflect.New(rv.Type())
				ptr.Elem().Set(rv)
			}
			tm := ptr.Interface().(encoding.TextMarshaler)
			b, err := tm.MarshalText()
			if err != nil {
				return unserializableAuditPlaceholder, true
			}
			return redactAuditValue(key, string(b), forceRedact), true
		}
	}
	return nil, false
}

func normalizeAndRedactAuditValue(key []byte, rv reflect.Value, forceRedact bool, depth int, visiting map[auditVisitKey]struct{}) any {
	if !rv.IsValid() {
		return nil
	}
	if depth >= maxAuditRedactDepth {
		return unserializableAuditPlaceholder
	}
	for rv.Kind() == reflect.Interface {
		if rv.IsNil() {
			return nil
		}
		rv = rv.Elem()
	}

	switch rv.Kind() {
	case reflect.Pointer:
		if rv.IsNil() {
			return nil
		}
		vk := auditVisitKey{ptr: rv.Pointer(), typ: rv.Type()}
		if _, seen := visiting[vk]; seen {
			return unserializableAuditPlaceholder
		}
		visiting[vk] = struct{}{}
		defer delete(visiting, vk)
		if res, handled := tryAuditCustomMarshaler(key, rv, forceRedact); handled {
			return res
		}
		return normalizeAndRedactAuditValue(key, rv.Elem(), forceRedact, depth+1, visiting)

	case reflect.Map:
		if !rv.IsNil() {
			vk := auditVisitKey{ptr: rv.Pointer(), typ: rv.Type()}
			if _, seen := visiting[vk]; seen {
				return unserializableAuditPlaceholder
			}
			visiting[vk] = struct{}{}
			defer delete(visiting, vk)
		}
		if res, handled := tryAuditCustomMarshaler(key, rv, forceRedact); handled {
			return res
		}
		if rv.IsNil() {
			return nil
		}

		out := make(map[string]any, rv.Len())
		iter := rv.MapRange()
		for iter.Next() {
			kStr, ok := auditMapKeyString(iter.Key())
			if !ok {
				return unserializableAuditPlaceholder
			}
			childForce := forceRedact || isAuditSensitiveValueKey(kStr)
			out[kStr] = normalizeAndRedactAuditValue(key, iter.Value(), childForce, depth+1, visiting)
		}
		return out

	case reflect.Slice:
		if !rv.IsNil() && rv.Len() > 0 && rv.Type().Elem().Kind() != reflect.Uint8 {
			vk := auditVisitKey{ptr: rv.Pointer(), typ: rv.Type()}
			if _, seen := visiting[vk]; seen {
				return unserializableAuditPlaceholder
			}
			visiting[vk] = struct{}{}
			defer delete(visiting, vk)
		}
		if res, handled := tryAuditCustomMarshaler(key, rv, forceRedact); handled {
			return res
		}
		if rv.IsNil() {
			return nil
		}
		if rv.Type().Elem().Kind() == reflect.Uint8 {
			return redactAuditValue(key, base64.StdEncoding.EncodeToString(rv.Bytes()), forceRedact)
		}
		out := make([]any, rv.Len())
		for i := 0; i < rv.Len(); i++ {
			out[i] = normalizeAndRedactAuditValue(key, rv.Index(i), forceRedact, depth+1, visiting)
		}
		return out
	}

	if res, handled := tryAuditCustomMarshaler(key, rv, forceRedact); handled {
		return res
	}

	switch rv.Kind() {
	case reflect.Array:
		out := make([]any, rv.Len())
		for i := 0; i < rv.Len(); i++ {
			out[i] = normalizeAndRedactAuditValue(key, rv.Index(i), forceRedact, depth+1, visiting)
		}
		return out

	case reflect.String:
		return redactAuditValue(key, rv.String(), forceRedact)

	case reflect.Bool:
		return redactAuditValue(key, rv.Bool(), forceRedact)

	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		return redactAuditValue(key, rv.Int(), forceRedact)

	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64, reflect.Uintptr:
		return redactAuditValue(key, rv.Uint(), forceRedact)

	case reflect.Float32, reflect.Float64:
		f := rv.Float()
		if math.IsNaN(f) || math.IsInf(f, 0) {
			return unserializableAuditPlaceholder
		}
		return redactAuditValue(key, f, forceRedact)

	case reflect.Struct:
		rt := rv.Type()
		out := make(map[string]any, rt.NumField())
		for i := 0; i < rt.NumField(); i++ {
			sf := rt.Field(i)
			if !sf.IsExported() {
				continue
			}
			name, skip := auditStructFieldName(sf)
			if skip {
				continue
			}
			childForce := forceRedact || isAuditSensitiveValueKey(name)
			out[name] = normalizeAndRedactAuditValue(key, rv.Field(i), childForce, depth+1, visiting)
		}
		return out

	default:
		return unserializableAuditPlaceholder
	}
}

func auditMapKeyString(kv reflect.Value) (string, bool) {
	switch kv.Kind() {
	case reflect.String:
		return kv.String(), true
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		return strconv.FormatInt(kv.Int(), 10), true
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64, reflect.Uintptr:
		return strconv.FormatUint(kv.Uint(), 10), true
	default:
		if tm, ok := kv.Interface().(encoding.TextMarshaler); ok {
			b, err := tm.MarshalText()
			if err != nil {
				return "", false
			}
			return string(b), true
		}
		return "", false
	}
}

func auditStructFieldName(sf reflect.StructField) (string, bool) {
	tag := sf.Tag.Get("json")
	if tag == "-" {
		return "", true
	}
	if tag != "" {
		if idx := strings.IndexByte(tag, ','); idx >= 0 {
			tag = tag[:idx]
		}
		if tag != "" {
			return tag, false
		}
	}
	return sf.Name, false
}

func redactAuditValue(key []byte, v any, forceRedact bool) any {
	switch x := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, val := range x {
			childForce := forceRedact || isAuditSensitiveValueKey(k)
			out[k] = redactAuditValue(key, val, childForce)
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i, item := range x {
			out[i] = redactAuditValue(key, item, forceRedact)
		}
		return out
	case string:
		if x == "" {
			return ""
		}
		if forceRedact {
			if strings.HasPrefix(x, "«redacted:") && strings.HasSuffix(x, "»") {
				return x
			}
			return TokenWithKey(key, x)
		}
		return TextWithKey(key, x)
	default:
		if forceRedact && v != nil {
			return TokenWithKey(key, fmt.Sprint(v))
		}
		return v
	}
}

func redactRawURLFragment(key []byte, match string) string {
	// 去除 URL 末尾常见标点、括弧与 JSON 转义反斜杠（如 \"），避免把包围符号吞进 URL。
	trimmed := strings.TrimRight(match, `,;)]}\`)
	trail := match[len(trimmed):]
	// 若 userinfo 含空格导致 url.Parse 失败，手工按 scheme:// + @ + host/path 脱敏。
	if schemeIdx := strings.Index(trimmed, "://"); schemeIdx > 0 {
		rest := trimmed[schemeIdx+3:]
		if atIdx := strings.IndexByte(rest, '@'); atIdx >= 0 && strings.ContainsAny(rest[:atIdx], " \t") {
			hostAndRest := rest[atIdx+1:]
			host := hostAndRest
			suffix := ""
			if slash := strings.IndexAny(hostAndRest, "/?#"); slash >= 0 {
				host = hostAndRest[:slash]
				suffix = hostAndRest[slash:]
			}
			var b strings.Builder
			b.WriteString(trimmed[:schemeIdx+3])
			b.WriteString(TokenWithKey(key, rest[:atIdx]))
			b.WriteByte('@')
			b.WriteString(host)
			if suffix != "" && suffix != "/" {
				b.WriteByte('/')
				b.WriteString(TokenWithKey(key, suffix))
			} else if suffix == "/" {
				b.WriteByte('/')
			}
			b.WriteString(trail)
			return b.String()
		}
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return TokenWithKey(key, trimmed) + trail
	}
	ep := u.EscapedPath()
	if u.User == nil && (ep == "" || ep == "/") && u.RawQuery == "" && u.Fragment == "" {
		return match
	}
	return URLQueryAndUserInfoWithKey(key, trimmed) + trail
}

// UpstreamErrorMessageWithKey 从上游（如 mihomo controller）非 2xx 响应体中提取错误消息并执行脱敏（M4b review-1 B1）：
//   - 优先解析 JSON `{"message": "..."}`；若非 JSON 且 allowPlainText 为 true，则取原始正文（上限 8 KiB）；
//   - **先脱敏后截断**（StringURLsWithKey），保证 URL token 或敏感参数绝不会因截断边界泄露残片；
//   - 将换行符归一化为空格，并按 rune 上限（默认 256）安全截断。
func UpstreamErrorMessageWithKey(key []byte, raw []byte, allowPlainText bool, maxRunes int) string {
	if len(raw) == 0 {
		return ""
	}
	if maxRunes <= 0 {
		maxRunes = defaultMaxErrorRunes
	}
	bounded := raw
	if len(bounded) > defaultMaxRawErrorBytes {
		bounded = bounded[:defaultMaxRawErrorBytes]
	}

	var msg string
	var obj struct {
		Message string `json:"message"`
	}
	if err := json.Unmarshal(bounded, &obj); err == nil && strings.TrimSpace(obj.Message) != "" {
		msg = strings.TrimSpace(obj.Message)
	} else if allowPlainText {
		msg = strings.TrimSpace(string(bounded))
	}
	if msg == "" {
		return ""
	}

	msg = strings.NewReplacer("\r\n", " ", "\r", " ", "\n", " ").Replace(msg)
	redacted := StringURLsWithKey(key, msg)
	runes := []rune(redacted)
	if len(runes) > maxRunes {
		return string(runes[:maxRunes])
	}
	return redacted
}

// SanitizeDisplayString 过滤所有 C0 (0x00–0x1F)、DEL (0x7F)、C1 (0x80–0x9F) 控制字符与有害的 Unicode 格式字符（Cf，
// 保留 U+200C ZWNJ 与 U+200D ZWJ 以免破坏组合 emoji 及正常文字连字），去除首尾空白，并在 maxRunes > 0 时按 Unicode 字符数截断。
func SanitizeDisplayString(raw string, maxRunes int) string {
	if raw == "" {
		return ""
	}
	var b strings.Builder
	started := false
	count := 0
	for _, r := range raw {
		if r < 0x20 || r == 0x7F || (r >= 0x80 && r <= 0x9F) || isDisallowedFormatRune(r) {
			continue
		}
		if !started && unicode.IsSpace(r) {
			continue
		}
		started = true
		if maxRunes > 0 && count >= maxRunes {
			break
		}
		b.WriteRune(r)
		count++
	}
	return strings.TrimRightFunc(b.String(), unicode.IsSpace)
}

// SanitizeAndRedactDisplayString 面向错误与故障展示文本，按「先规整 scheme 前后的 Cf/Cc 分隔符 → 再清洗
// （空白归一为 ASCII 空格，并删除全部 C0/DEL/C1 控制字符与全部 Unicode Cf 格式字符，包括 U+200C ZWNJ 与 U+200D ZWJ）
// → 再单遍脱敏（TextWithKey）→ 最后按字符数截断」顺序处理：
//   - 规整 scheme 前后紧邻的 Cf/Cc 分隔符可防止 scheme 与相邻词元粘连（如前导词元或前一凭据吞并 scheme）或与后续 token 粘连；
//   - 先清洗再单遍脱敏可防止在 token 中段插入控制字符或 Cf 字符（含 ZWJ/ZWNJ）时仅替换前半段而泄露后半段明文；
//   - 脱敏防护边界：覆盖自然出现在上游错误文本、URL 与请求头中的凭据（含空白、Cf、控制字符位于 scheme 前后/分隔处/token 中段），
//     全角字母（如 Ｂｅａｒｅｒ）、形近字母与 Unicode 组合字符等刻意构造的混淆不在防护范围内。
//
// 若仅需清洗设备主机名/型号/厂商等普通展示字段（需保留组合 emoji 的 ZWJ 与文字连字 ZWNJ），请使用 SanitizeDisplayString。
func SanitizeAndRedactDisplayString(key []byte, raw string, maxRunes int) string {
	if raw == "" {
		return ""
	}
	// 第一步仅规整 Bearer/Basic 前后紧邻的 Cf/Cc 为普通空格，不做脱敏，既避免删除后与相邻词元粘连，也避免 token 中段走私截断匹配。
	normalizedSep := authHeaderCfPrePattern.ReplaceAllString(raw, " $1")
	normalizedSep = authHeaderCfSepPattern.ReplaceAllString(normalizedSep, "$1 ")

	// 第二步清洗错误文本：将所有 Unicode 空白/分隔符归一为 ASCII 空格，并剔除全部 C0/DEL/C1 及全部 Cf（含 ZWJ/ZWNJ）。
	var b strings.Builder
	b.Grow(len(normalizedSep))
	for _, r := range normalizedSep {
		switch {
		case unicode.IsSpace(r) || unicode.Is(unicode.Z, r):
			b.WriteByte(' ')
		case r < 0x20 || r == 0x7F || (r >= 0x80 && r <= 0x9F) || unicode.Is(unicode.Cf, r):
			continue
		default:
			b.WriteRune(r)
		}
	}
	cleaned := strings.TrimSpace(b.String())
	if cleaned == "" {
		return ""
	}
	// 第三步对清洗后的连续文本执行单遍脱敏，确保长 token 内嵌走私字符被彻底移除后整段替换。
	redacted := TextWithKey(key, cleaned)
	if maxRunes <= 0 {
		return redacted
	}
	runes := []rune(redacted)
	if len(runes) > maxRunes {
		return strings.TrimRightFunc(string(runes[:maxRunes]), unicode.IsSpace)
	}
	return redacted
}
