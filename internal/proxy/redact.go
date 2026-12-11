package proxy

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/url"
	"regexp"
	"strings"

	"github.com/Derrors/ohmynet/internal/core/secret"
	"github.com/Derrors/ohmynet/internal/core/snapshot"
	"gopkg.in/yaml.v3"
)

const redactHMACDomain = "ohmynet:proxy:preview-redact:v1"

// defaultRedactHMACKey 为进程级随机密钥，仅用于未传入主密钥的纯工具调用；
// 运行期 Service 始终使用由 MasterKey 派生的安装级 HMAC 密钥（B2 #3）。
var defaultRedactHMACKey = func() []byte {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		// 极端情况下退回到固定域哈希，绝不使用无盐明文哈希。
		s := sha256.Sum256([]byte(redactHMACDomain + ":fallback"))
		return s[:]
	}
	return key
}()

// DeriveRedactHMACKey 从安装级主密钥派生用于预览与 API 脱敏标签的 HMAC-SHA256 密钥（B2 #3）。
// 同一实例重启后派生结果保持一致，既避免跨实例彩虹表/弱密码猜测，又能稳定判断字段是否改动。
func DeriveRedactHMACKey(mk *secret.MasterKey) []byte {
	if mk == nil || len(mk.Bytes) == 0 {
		return defaultRedactHMACKey
	}
	mac := hmac.New(sha256.New, mk.Bytes)
	_, _ = mac.Write([]byte(redactHMACDomain))
	return mac.Sum(nil)
}

// RedactTokenWithKey 使用指定 HMAC 密钥生成脱敏占位符 `«redacted:<hmac前8位>»`（§7、B2 #3）。
func RedactTokenWithKey(key []byte, plain string) string {
	k := key
	if len(k) == 0 {
		k = defaultRedactHMACKey
	}
	mac := hmac.New(sha256.New, k)
	_, _ = mac.Write([]byte(plain))
	return fmt.Sprintf("«redacted:%s»", hex.EncodeToString(mac.Sum(nil))[:8])
}

// RedactToken 使用默认进程级 HMAC 密钥生成脱敏占位符 `«redacted:<hmac前8位>»`（§7、B2 #3）。
func RedactToken(plain string) string {
	return RedactTokenWithKey(defaultRedactHMACKey, plain)
}

// RedactURLQueryAndUserInfoWithKey 脱敏 URL 中的 userinfo 与 host 之后的全部内容（path、query、fragment，B2 #2）。
// 保留 scheme 与 host，防止 DoH 路径 token、订阅路径 token 或 query/userinfo 凭据泄露。
func RedactURLQueryAndUserInfoWithKey(key []byte, raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Scheme == "" || u.Host == "" {
		return RedactTokenWithKey(key, raw)
	}
	var b strings.Builder
	b.WriteString(u.Scheme)
	b.WriteString("://")
	if u.User != nil {
		b.WriteString(RedactTokenWithKey(key, u.User.String()))
		b.WriteByte('@')
	}
	b.WriteString(u.Host)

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
		b.WriteString(RedactTokenWithKey(key, suffix.String()))
	} else if escapedPath == "/" {
		b.WriteByte('/')
	}
	return b.String()
}

// RedactURLQueryAndUserInfo 使用默认 HMAC 密钥脱敏 URL 中的 userinfo 及 host 之后的 path/query/fragment（B2 #2）。
func RedactURLQueryAndUserInfo(raw string) string {
	return RedactURLQueryAndUserInfoWithKey(defaultRedactHMACKey, raw)
}

var (
	// inlineURLWithSpacedUserinfoPattern 匹配 userinfo 中含空格的 URL（如 https://user:pa ss@host/path?token=x，M4b M1）。
	inlineURLWithSpacedUserinfoPattern = regexp.MustCompile(`[A-Za-z][A-Za-z0-9+.-]*://[^'"<>@\r\n]{1,128}@[^\s'"<>]+`)
	// inlineURLPattern 匹配任意合法 scheme 的 URL（去掉 \b 以覆盖 url_https:// 等前缀粘连，覆盖 socks5/ss 等任意协议，M4b M1）。
	inlineURLPattern = regexp.MustCompile(`[A-Za-z][A-Za-z0-9+.-]*://[^\s'"<>]+`)
	// inlineSensitiveParamPattern 兜底匹配不带 scheme 的 query/键值中的敏感参数（M4b M1）。
	inlineSensitiveParamPattern = regexp.MustCompile(`(?i)\b(token|key|secret|password|passwd|pass|auth|sig|signature|uuid)=([^\s&"'<>]+)`)
	// inlineBareUserinfoPattern 兜底匹配不带 scheme 或残余的 user:pass@ 凭据片段（M4b M1）。
	inlineBareUserinfoPattern = regexp.MustCompile(`([^\s'"<>/:@]+):([^\s'"<>@]+)@`)
)

// RedactPublicOrURLWithKey 若 raw 为公开的、不含 userinfo/query/fragment 的 http(s) 地址则原样返回，
// 否则按 RedactURLQueryAndUserInfoWithKey 脱敏（M4b S1：用于控制台测速响应与 debug 日志）。
func RedactPublicOrURLWithKey(key []byte, raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	if isPublicHealthCheckURL(trimmed) {
		return trimmed
	}
	return RedactURLQueryAndUserInfoWithKey(key, trimmed)
}

// RedactStringURLsWithKey 扫描任意字符串中嵌入的 URL 与敏感凭据，脱敏其 userinfo、path/query/fragment 及敏感参数（M4a B2 #2 / M4b M1）：
//  1. 先还原 JSON 转义斜杠 `\/` -> `/`；
//  2. 匹配任意 scheme（含带空格 userinfo、前缀粘连如 url_https://、socks5/ss 等全部协议）的 URL 并脱敏；
//  3. 兜底打码无 scheme 的敏感 query 参数（token/key/secret/password/pass/auth/sig/uuid=...）与裸 user:pass@。
func RedactStringURLsWithKey(key []byte, s string) string {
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
		return match[:eq+1] + RedactTokenWithKey(key, val)
	})

	if strings.Contains(out, "@") {
		out = inlineBareUserinfoPattern.ReplaceAllStringFunc(out, func(match string) string {
			if strings.Contains(match, "«redacted:") {
				return match
			}
			return RedactTokenWithKey(key, strings.TrimSuffix(match, "@")) + "@"
		})
	}
	return out
}

func redactRawURLFragment(key []byte, match string) string {
	// 去除 URL 末尾常见标点/括号（避免把 JSON 或日志括弧吞进 URL 导致 url.Parse 失败）
	trimmed := strings.TrimRight(match, ",;)]}")
	trail := match[len(trimmed):]
	// 若 userinfo 含空格导致 url.Parse 失败，手工按 scheme:// + @ + host/path 脱敏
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
			b.WriteString(RedactTokenWithKey(key, rest[:atIdx]))
			b.WriteByte('@')
			b.WriteString(host)
			if suffix != "" && suffix != "/" {
				b.WriteByte('/')
				b.WriteString(RedactTokenWithKey(key, suffix))
			} else if suffix == "/" {
				b.WriteByte('/')
			}
			b.WriteString(trail)
			return b.String()
		}
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return RedactTokenWithKey(key, trimmed) + trail
	}
	ep := u.EscapedPath()
	if u.User == nil && (ep == "" || ep == "/") && u.RawQuery == "" && u.Fragment == "" {
		return match
	}
	return RedactURLQueryAndUserInfoWithKey(key, trimmed) + trail
}

// RedactStringURLs 使用默认 HMAC 密钥脱敏字符串中嵌入的 URL（B2 #2）。
func RedactStringURLs(s string) string {
	return RedactStringURLsWithKey(defaultRedactHMACKey, s)
}

// RedactYAMLForPreviewWithKey 在生成全文预览 diff 之前，基于 YAML AST 对全部注释、敏感键与 URL/header 做彻底脱敏（§7、B2、B3）：
//   - 移除全部 YAML 注释（HeadComment / LineComment / FootComment），防止注释中残余旧密码或订阅 URL 泄露；
//   - 键名先按 NormalizeMihomoKey 规范化（忽略大小写并将 _ 映射为 -），再匹配 SensitiveRedactKeys（含 authentication）、url、header/headers；
//   - 任意标量若呈 URL 形态（如 dns.nameserver 中的 DoH 地址），一律剥离 userinfo 及 host 之后全部 path/query/fragment；
//   - 脱敏标签使用安装级 HMAC-SHA256 截断 8 位 hex，杜绝离线弱密码猜测。
func RedactYAMLForPreviewWithKey(key []byte, raw []byte) (string, error) {
	if len(bytes.TrimSpace(raw)) == 0 {
		return "", nil
	}
	var doc yaml.Node
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		return "", fmt.Errorf("parse YAML for redaction: %w", err)
	}
	stripCommentsRecursive(&doc)
	if doc.Kind == yaml.DocumentNode && len(doc.Content) > 0 {
		redactYAMLNode(key, doc.Content[0], false, nil)
	}
	out, err := encodeYAMLNode(&doc)
	if err != nil {
		return "", fmt.Errorf("encode redacted YAML: %w", err)
	}
	return string(out), nil
}

// RedactYAMLForPreview 使用默认 HMAC 密钥执行预览 YAML 脱敏。
func RedactYAMLForPreview(raw []byte) (string, error) {
	return RedactYAMLForPreviewWithKey(defaultRedactHMACKey, raw)
}

func stripCommentsRecursive(n *yaml.Node) {
	if n == nil {
		return
	}
	n.HeadComment = ""
	n.LineComment = ""
	n.FootComment = ""
	for _, c := range n.Content {
		stripCommentsRecursive(c)
	}
}

// isPublicHealthCheckURL 判断 URL 是否是不含 userinfo/query/fragment 的公开 http/https 探测地址（M4b §4 #2）。
func isPublicHealthCheckURL(raw string) bool {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" {
		return false
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return false
	}
	return u.User == nil && u.RawQuery == "" && u.Fragment == ""
}

// isExemptPublicHealthCheckURLPath 仅对 proxy-providers.<name>.health-check.url 与 proxy-groups[].url 放行公开无凭据探测 URL（M4b §4 #2）。
func isExemptPublicHealthCheckURLPath(path []string) bool {
	if len(path) == 3 && path[0] == "proxy-providers" && path[2] == "health-check" {
		return true
	}
	if len(path) == 2 && path[0] == "proxy-groups" && path[1] == "[]" {
		return true
	}
	return false
}

func redactYAMLNode(key []byte, n *yaml.Node, redactAllScalars bool, path []string) {
	if n == nil {
		return
	}
	switch n.Kind {
	case yaml.DocumentNode:
		for _, c := range n.Content {
			redactYAMLNode(key, c, redactAllScalars, path)
		}
	case yaml.MappingNode:
		for i := 0; i+1 < len(n.Content); i += 2 {
			kNode := n.Content[i]
			vNode := n.Content[i+1]
			keyNorm := NormalizeMihomoKey(kNode.Value)
			if redactAllScalars || keyNorm == "header" || keyNorm == "headers" {
				redactYAMLNode(key, vNode, true, append(path, keyNorm))
				continue
			}
			if keyNorm == "url" {
				if vNode.Kind == yaml.ScalarNode && isExemptPublicHealthCheckURLPath(path) && isPublicHealthCheckURL(vNode.Value) {
					continue
				}
				redactSubtreeScalars(key, vNode)
				continue
			}
			if SensitiveRedactKeys[keyNorm] {
				redactSubtreeScalars(key, vNode)
				continue
			}
			redactYAMLNode(key, vNode, false, append(path, keyNorm))
		}
	case yaml.SequenceNode:
		seqPath := append(path, "[]")
		for _, item := range n.Content {
			redactYAMLNode(key, item, redactAllScalars, seqPath)
		}
	case yaml.ScalarNode:
		if redactAllScalars {
			if n.Value != "" {
				n.Tag = "!!str"
				n.Style = 0
				n.Value = RedactTokenWithKey(key, n.Value)
			}
			return
		}
		if n.Tag == "" || n.Tag == "!!str" {
			n.Value = RedactStringURLsWithKey(key, n.Value)
		}
	}
}

func redactSubtreeScalars(key []byte, n *yaml.Node) {
	if n == nil {
		return
	}
	switch n.Kind {
	case yaml.ScalarNode:
		if n.Value != "" {
			n.Tag = "!!str"
			n.Style = 0
			n.Value = RedactTokenWithKey(key, n.Value)
		}
	case yaml.SequenceNode:
		for _, c := range n.Content {
			redactSubtreeScalars(key, c)
		}
	case yaml.MappingNode:
		for i := 0; i+1 < len(n.Content); i += 2 {
			redactSubtreeScalars(key, n.Content[i+1])
		}
	}
}

// RedactedUnifiedDiffWithKey 使用指定 HMAC 密钥先分别脱敏前后 YAML，再计算行级 unified diff（§7、B2）。
func RedactedUnifiedDiffWithKey(key []byte, beforeName string, beforeRaw []byte, afterName string, afterRaw []byte) (string, error) {
	beforeRedacted, err := RedactYAMLForPreviewWithKey(key, beforeRaw)
	if err != nil {
		return "", fmt.Errorf("redact before config: %w", err)
	}
	afterRedacted, err := RedactYAMLForPreviewWithKey(key, afterRaw)
	if err != nil {
		return "", fmt.Errorf("redact after config: %w", err)
	}
	return snapshot.UnifiedDiff(beforeName, beforeRedacted, afterName, afterRedacted), nil
}

// RedactedUnifiedDiff 使用默认 HMAC 密钥计算脱敏后的行级 unified diff（§7）。
func RedactedUnifiedDiff(beforeName string, beforeRaw []byte, afterName string, afterRaw []byte) (string, error) {
	return RedactedUnifiedDiffWithKey(defaultRedactHMACKey, beforeName, beforeRaw, afterName, afterRaw)
}

// RedactProxyNodeForAPIWithKey 返回可安全通过 HTTP API 展示的节点副本（使用安装级 HMAC 密钥脱敏）。
func RedactProxyNodeForAPIWithKey(key []byte, node ProxyNode) ProxyNode {
	if node == nil {
		return nil
	}
	redacted, _ := redactAnyMap(key, map[string]any(node), false).(map[string]any)
	return ProxyNode(redacted)
}

// RedactProxyNodeForAPI 返回可安全通过 HTTP API 展示的节点副本：所有敏感字段替换为 «redacted:<hmac8>»。
func RedactProxyNodeForAPI(node ProxyNode) ProxyNode {
	return RedactProxyNodeForAPIWithKey(defaultRedactHMACKey, node)
}

func redactAnyMap(key []byte, v any, redactAll bool) any {
	switch x := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, val := range x {
			kn := NormalizeMihomoKey(k)
			if redactAll || kn == "header" || kn == "headers" {
				out[k] = redactAnyMap(key, val, true)
				continue
			}
			if kn == "url" || SensitiveRedactKeys[kn] {
				out[k] = redactAnyLeaf(key, val)
				continue
			}
			out[k] = redactAnyMap(key, val, false)
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i, item := range x {
			out[i] = redactAnyMap(key, item, redactAll)
		}
		return out
	case []string:
		out := make([]string, len(x))
		for i, s := range x {
			if redactAll {
				out[i] = RedactTokenWithKey(key, s)
			} else {
				out[i] = RedactStringURLsWithKey(key, s)
			}
		}
		return out
	case string:
		if redactAll {
			if x == "" {
				return ""
			}
			return RedactTokenWithKey(key, x)
		}
		return RedactStringURLsWithKey(key, x)
	default:
		if redactAll && x != nil {
			return RedactTokenWithKey(key, fmt.Sprint(x))
		}
		return x
	}
}

func redactAnyLeaf(key []byte, v any) any {
	switch x := v.(type) {
	case nil:
		return nil
	case map[string]any:
		return redactAnyMap(key, x, true)
	case []any:
		return redactAnyMap(key, x, true)
	case []string:
		return redactAnyMap(key, x, true)
	default:
		s := fmt.Sprint(x)
		if s == "" {
			return ""
		}
		return RedactTokenWithKey(key, s)
	}
}
