// Portions of subscription format detection and URI parsing are adapted from
// neko-cube (https://github.com/serenader2014/neko-cube, commit 1f1b2ba73446, MIT License).
package proxy

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/url"
	"sort"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

const (
	FormatClashYAML = "clash_yaml"
	FormatBase64URI = "base64_uri"
	FormatPlainURI  = "plain_uri"
)

// ParseSubscription 按 §3 #2 依次尝试解析订阅内容：
//  1. 强制检查 10 MiB 大小上限（超出立即报错，不截断继续解析）；
//  2. Clash YAML（只提取顶层 proxies，忽略其他顶层键并在 warnings 中列出；拒绝 YAML 锚点/别名）；
//  3. Base64 编码的 URI 列表；
//  4. 明文 URI 列表。
//
// URI 支持 ss、vmess、vless、trojan、hysteria2（含别名 hy2）、tuic、anytls；
// 未识别的 scheme 跳过并记录告警。
func ParseSubscription(raw []byte) (*ParseResult, error) {
	if len(raw) > MaxSubscriptionBytes {
		return nil, fmt.Errorf("%w: got %d bytes (max %d)", ErrResponseTooLarge, len(raw), MaxSubscriptionBytes)
	}
	trimmed := bytes.TrimSpace(bytes.TrimPrefix(raw, []byte{0xEF, 0xBB, 0xBF}))
	if len(trimmed) == 0 {
		return nil, fmt.Errorf("%w: empty subscription content", ErrUnsupportedFormat)
	}

	// 1. 优先尝试 Clash YAML（若包含顶层 proxies 键，或明显是无效 YAML 片段如 "proxies: ["）。
	if res, handled, err := tryParseClashYAML(trimmed); handled {
		return res, err
	}

	// 2. 尝试明文 URI 列表（若原文已经直接以已知或常见 URI scheme 开头）。
	text := string(trimmed)
	if looksLikeURIList(text) {
		return parseURIList(text, FormatPlainURI)
	}

	// 3. 尝试 Base64 解码后的 URI 列表或 Clash YAML。
	if decoded, ok := tryDecodeBase64Subscription(text); ok {
		if len(decoded) > MaxSubscriptionBytes {
			return nil, fmt.Errorf("%w: decoded content %d bytes exceeds limit", ErrResponseTooLarge, len(decoded))
		}
		decTrimmed := bytes.TrimSpace(bytes.TrimPrefix(decoded, []byte{0xEF, 0xBB, 0xBF}))
		if res, handled, err := tryParseClashYAML(decTrimmed); handled {
			return res, err
		}
		if res, err := parseURIList(string(decTrimmed), FormatBase64URI); err == nil {
			return res, nil
		}
	}

	// 4. 兜底：若原文中存在若干 URI 行（例如前有注释或空行），按明文 URI 列表尝试解析。
	if res, err := parseURIList(text, FormatPlainURI); err == nil {
		return res, nil
	}

	return nil, fmt.Errorf("%w: content is neither Clash YAML nor URI list", ErrUnsupportedFormat)
}

// ParseUserInfoHeader 解析订阅响应头 subscription-userinfo（§3 #6）。
// 示例：`upload=1234; download=5678; total=100000; expire=1799999999`。
func ParseUserInfoHeader(headerVal string) *UserInfo {
	s := strings.TrimSpace(headerVal)
	if s == "" {
		return nil
	}
	var info UserInfo
	found := false
	for _, part := range strings.Split(s, ";") {
		kv := strings.TrimSpace(part)
		if kv == "" {
			continue
		}
		k, v, ok := strings.Cut(kv, "=")
		if !ok {
			continue
		}
		key := strings.ToLower(strings.TrimSpace(k))
		valStr := strings.TrimSpace(v)
		// 容忍部分机场返回浮点字节数，向下取整。
		val, err := parseInt64Flexible(valStr)
		if err != nil || val < 0 {
			continue
		}
		switch key {
		case "upload":
			info.Upload = val
			found = true
		case "download":
			info.Download = val
			found = true
		case "total":
			info.Total = val
			found = true
		case "expire":
			info.Expire = val
			found = true
		}
	}
	if !found {
		return nil
	}
	return &info
}

func parseInt64Flexible(s string) (int64, error) {
	if n, err := strconv.ParseInt(s, 10, 64); err == nil {
		return n, nil
	}
	f, err := strconv.ParseFloat(s, 64)
	if err != nil {
		return 0, err
	}
	return int64(f), nil
}

func tryParseClashYAML(trimmed []byte) (*ParseResult, bool, error) {
	// 明显是单行或多行 URI 列表时不交由 YAML 误判（例如 "ss://..." 带冒号可能被 yaml.v3 解析成单键值映射）。
	firstLine := string(trimmed)
	if idx := strings.IndexAny(firstLine, "\r\n"); idx >= 0 {
		firstLine = firstLine[:idx]
	}
	if hasURISchemePrefix(strings.TrimSpace(firstLine)) {
		return nil, false, nil
	}

	var doc yaml.Node
	if err := yaml.Unmarshal(trimmed, &doc); err != nil {
		// 若原文包含 proxies: 开头但 YAML 语法错误，明确报解析失败（对齐 neko-cube invalid yaml 用例）。
		if bytes.Contains(trimmed, []byte("proxies:")) {
			return nil, true, fmt.Errorf("%w: invalid YAML: %v", ErrUnsupportedFormat, err)
		}
		return nil, false, nil
	}
	if doc.Kind != yaml.DocumentNode || len(doc.Content) == 0 {
		return nil, false, nil
	}
	root := doc.Content[0]
	if root.Kind != yaml.MappingNode {
		return nil, false, nil
	}

	// 检查顶层是否存在 proxies 键。
	var proxiesVal *yaml.Node
	var ignoredKeys []string
	for i := 0; i+1 < len(root.Content); i += 2 {
		k := strings.TrimSpace(root.Content[i].Value)
		if k == "proxies" {
			proxiesVal = root.Content[i+1]
		} else if k != "" {
			ignoredKeys = append(ignoredKeys, k)
		}
	}
	if proxiesVal == nil {
		return nil, false, nil
	}

	// 拒绝包含 YAML 锚点或别名的 proxies 子树，避免 billion-laughs 展开或未预期语义。
	if hasYAMLAnchorOrAlias(proxiesVal) {
		return nil, true, fmt.Errorf("%w: YAML anchors and aliases are not allowed in subscription proxies", ErrUnsupportedFormat)
	}

	var warnings []string
	if len(ignoredKeys) > 0 {
		sort.Strings(ignoredKeys)
		warnings = append(warnings, fmt.Sprintf("ignored non-proxies top-level keys: %s", strings.Join(ignoredKeys, ", ")))
	}

	if proxiesVal.Kind == yaml.ScalarNode && (proxiesVal.Tag == "!!null" || strings.TrimSpace(proxiesVal.Value) == "") {
		return &ParseResult{
			Format:   FormatClashYAML,
			Nodes:    []ProxyNode{},
			Warnings: warnings,
		}, true, nil
	}
	if proxiesVal.Kind != yaml.SequenceNode {
		return nil, true, fmt.Errorf("%w: top-level proxies must be a YAML sequence", ErrUnsupportedFormat)
	}

	nodes := make([]ProxyNode, 0, len(proxiesVal.Content))
	for idx, item := range proxiesVal.Content {
		if item.Kind != yaml.MappingNode {
			warnings = append(warnings, fmt.Sprintf("skipped non-mapping proxy entry at index %d", idx))
			continue
		}
		var m map[string]any
		if err := item.Decode(&m); err != nil {
			warnings = append(warnings, fmt.Sprintf("skipped invalid proxy entry at index %d: %v", idx, err))
			continue
		}
		nodes = append(nodes, normalizeDecodedNode(m))
	}
	return &ParseResult{
		Format:   FormatClashYAML,
		Nodes:    nodes,
		Warnings: warnings,
	}, true, nil
}

func hasYAMLAnchorOrAlias(n *yaml.Node) bool {
	if n == nil {
		return false
	}
	if n.Kind == yaml.AliasNode || n.Anchor != "" {
		return true
	}
	for _, c := range n.Content {
		if hasYAMLAnchorOrAlias(c) {
			return true
		}
	}
	return false
}

func normalizeDecodedNode(m map[string]any) ProxyNode {
	out := make(ProxyNode, len(m))
	for k, v := range m {
		out[k] = normalizeYAMLValue(v)
	}
	if p, ok := out["port"]; ok {
		if pi := anyToInt(p); pi > 0 {
			out["port"] = pi
		}
	}
	if t, ok := out["type"].(string); ok {
		out["type"] = strings.ToLower(strings.TrimSpace(t))
	}
	return out
}

func normalizeYAMLValue(v any) any {
	switch x := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, val := range x {
			out[k] = normalizeYAMLValue(val)
		}
		return out
	case map[any]any:
		out := make(map[string]any, len(x))
		for k, val := range x {
			out[fmt.Sprint(k)] = normalizeYAMLValue(val)
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i, val := range x {
			out[i] = normalizeYAMLValue(val)
		}
		return out
	default:
		return v
	}
}

func hasURISchemePrefix(line string) bool {
	idx := strings.Index(line, "://")
	if idx <= 0 || idx > 24 {
		return false
	}
	scheme := line[:idx]
	for i := 0; i < len(scheme); i++ {
		c := scheme[i]
		isAlpha := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
		isDigit := c >= '0' && c <= '9'
		if i == 0 && !isAlpha {
			return false
		}
		if !isAlpha && !isDigit && c != '+' && c != '-' && c != '.' {
			return false
		}
	}
	return true
}

func looksLikeURIList(text string) bool {
	for _, rawLine := range strings.Split(text, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		return hasURISchemePrefix(line)
	}
	return false
}

func tryDecodeBase64Subscription(text string) ([]byte, bool) {
	// 去除空白和换行后尝试标准/URL、带/不带 padding 的 Base64 解码。
	cleaned := strings.Map(func(r rune) rune {
		if r == ' ' || r == '\t' || r == '\r' || r == '\n' {
			return -1
		}
		return r
	}, text)
	if len(cleaned) < 8 {
		return nil, false
	}
	// 补齐 padding 后分别尝试 StdEncoding 与 URLEncoding。
	padded := cleaned
	if rem := len(padded) % 4; rem != 0 {
		padded += strings.Repeat("=", 4-rem)
	}
	encodings := []*base64.Encoding{
		base64.StdEncoding,
		base64.URLEncoding,
		base64.RawStdEncoding,
		base64.RawURLEncoding,
	}
	for _, enc := range encodings {
		candidate := cleaned
		if enc == base64.StdEncoding || enc == base64.URLEncoding {
			candidate = padded
		}
		dec, err := enc.DecodeString(candidate)
		if err == nil && len(bytes.TrimSpace(dec)) > 0 {
			return dec, true
		}
	}
	return nil, false
}

func parseURIList(text, format string) (*ParseResult, error) {
	var (
		nodes        []ProxyNode
		warnings     []string
		recognized   int
		unknownCount int
	)
	for lineIdx, rawLine := range strings.Split(text, "\n") {
		lineNo := lineIdx + 1
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if !hasURISchemePrefix(line) {
			continue
		}
		scheme, _, _ := strings.Cut(line, "://")
		schemeLower := strings.ToLower(scheme)
		switch schemeLower {
		case "ss", "vmess", "vless", "trojan", "hysteria2", "hy2", "tuic", "anytls":
			recognized++
			node, err := parseSingleURI(schemeLower, line)
			if err != nil {
				// B2 #1：绝不把原始 url.Parse 错误或 URI 内容拼入 parse_warnings，仅记录行号、scheme 与安全错误类别。
				warnings = append(warnings, fmt.Sprintf("line %d: skipped invalid %s URI (%s)", lineNo, schemeLower, classifyURIParseError(err)))
				continue
			}
			nodes = append(nodes, node)
		default:
			unknownCount++
			warnings = append(warnings, fmt.Sprintf("line %d: skipped unsupported URI scheme %q", lineNo, schemeLower))
		}
	}
	if recognized == 0 && unknownCount == 0 {
		return nil, fmt.Errorf("%w: no URI entries found", ErrUnsupportedFormat)
	}
	return &ParseResult{
		Format:   format,
		Nodes:    nodes,
		Warnings: warnings,
	}, nil
}

func parseSingleURI(scheme, line string) (ProxyNode, error) {
	switch scheme {
	case "ss":
		return parseSSURI(line)
	case "vmess":
		return parseVMessURI(line)
	case "vless":
		return parseVLESSURI(line)
	case "trojan":
		return parseTrojanURI(line)
	case "hysteria2", "hy2":
		return parseHysteria2URI(line)
	case "tuic":
		return parseTUICURI(line)
	case "anytls":
		return parseAnyTLSURI(line)
	default:
		return nil, fmt.Errorf("unsupported scheme %q", scheme)
	}
}

func decodeBase64Flexible(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	if dec, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(s, "=")); err == nil {
		return dec, nil
	}
	if dec, err := base64.RawStdEncoding.DecodeString(strings.TrimRight(s, "=")); err == nil {
		return dec, nil
	}
	if dec, err := base64.StdEncoding.DecodeString(s); err == nil {
		return dec, nil
	}
	return base64.URLEncoding.DecodeString(s)
}

func decodeFragmentName(rawFrag, fallback string) string {
	name := strings.TrimSpace(rawFrag)
	if unesc, err := url.QueryUnescape(name); err == nil && strings.TrimSpace(unesc) != "" {
		name = strings.TrimSpace(unesc)
	}
	if name == "" {
		return fallback
	}
	return name
}

func parsePortStrict(raw string) (int, error) {
	p, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil || p < 1 || p > 65535 {
		return 0, fmt.Errorf("invalid port")
	}
	return p, nil
}

// classifyURIParseError 将 URI 解析错误归一为不含任何原始 URI/凭据的固定类别标签（B2 #1）。
func classifyURIParseError(err error) string {
	if err == nil {
		return "unknown_error"
	}
	msg := strings.ToLower(err.Error())
	switch {
	case strings.Contains(msg, "base64"):
		return "invalid_base64"
	case strings.Contains(msg, "json"):
		return "invalid_json"
	case strings.Contains(msg, "port"):
		return "invalid_port"
	case strings.Contains(msg, "host") || strings.Contains(msg, "server"):
		return "invalid_host"
	case strings.Contains(msg, "password") || strings.Contains(msg, "uuid") || strings.Contains(msg, "userinfo") || strings.Contains(msg, "cipher") || strings.Contains(msg, "credentials"):
		return "invalid_credentials"
	case strings.Contains(msg, "unsupported"):
		return "unsupported_scheme"
	default:
		return "invalid_uri_syntax"
	}
}

func parseBoolQuery(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "1", "true", "yes", "on":
		return true
	default:
		return false
	}
}

func parseSSURI(line string) (ProxyNode, error) {
	rest := strings.TrimPrefix(line, "ss://")
	if strings.HasPrefix(strings.ToLower(line), "ss://") {
		rest = line[5:]
	}
	frag := ""
	if idx := strings.IndexByte(rest, '#'); idx >= 0 {
		frag = rest[idx+1:]
		rest = rest[:idx]
	}
	queryStr := ""
	if idx := strings.IndexByte(rest, '?'); idx >= 0 {
		queryStr = rest[idx+1:]
		rest = rest[:idx]
	}

	var cipher, password, host string
	var port int
	if atIdx := strings.LastIndexByte(rest, '@'); atIdx >= 0 {
		// SIP002: base64(method:password)@host:port 或明文 method:password@host:port
		userPart := rest[:atIdx]
		hostPort := strings.TrimSuffix(rest[atIdx+1:], "/")
		var creds string
		if strings.Contains(userPart, ":") {
			if dec, err := url.PathUnescape(userPart); err == nil {
				creds = dec
			} else {
				creds = userPart
			}
		} else {
			dec, err := decodeBase64Flexible(userPart)
			if err != nil {
				return nil, fmt.Errorf("decode ss userinfo: %w", err)
			}
			creds = string(dec)
		}
		var ok bool
		cipher, password, ok = strings.Cut(creds, ":")
		if !ok || strings.TrimSpace(cipher) == "" {
			return nil, fmt.Errorf("invalid ss credentials")
		}
		u, err := url.Parse("ss://" + hostPort)
		if err != nil {
			return nil, fmt.Errorf("parse ss host:port: %w", err)
		}
		host = u.Hostname()
		port, err = parsePortStrict(u.Port())
		if err != nil {
			return nil, err
		}
	} else {
		// Legacy: base64(method:password@host:port)
		dec, err := decodeBase64Flexible(strings.TrimSuffix(rest, "/"))
		if err != nil {
			return nil, fmt.Errorf("decode legacy ss URI: %w", err)
		}
		full := string(dec)
		at := strings.LastIndexByte(full, '@')
		if at < 0 {
			return nil, fmt.Errorf("missing @ in legacy ss URI")
		}
		var ok bool
		cipher, password, ok = strings.Cut(full[:at], ":")
		if !ok || strings.TrimSpace(cipher) == "" {
			return nil, fmt.Errorf("invalid legacy ss credentials")
		}
		u, err := url.Parse("ss://" + full[at+1:])
		if err != nil {
			return nil, fmt.Errorf("parse legacy ss host:port: %w", err)
		}
		host = u.Hostname()
		port, err = parsePortStrict(u.Port())
		if err != nil {
			return nil, err
		}
	}
	if host == "" {
		return nil, fmt.Errorf("missing ss server")
	}

	node := ProxyNode{
		"name":     decodeFragmentName(frag, fmt.Sprintf("%s:%d", host, port)),
		"type":     "ss",
		"server":   host,
		"port":     port,
		"cipher":   strings.TrimSpace(cipher),
		"password": password,
		"udp":      true,
	}
	if queryStr != "" {
		q, err := url.ParseQuery(queryStr)
		if err == nil {
			if pluginRaw := strings.TrimSpace(q.Get("plugin")); pluginRaw != "" {
				parts := strings.Split(pluginRaw, ";")
				pluginName := strings.TrimSpace(parts[0])
				if pluginName == "obfs-local" || pluginName == "simple-obfs" {
					pluginName = "obfs"
				}
				node["plugin"] = pluginName
				if len(parts) > 1 {
					opts := map[string]any{}
					for _, kv := range parts[1:] {
						k, v, ok := strings.Cut(kv, "=")
						if !ok {
							continue
						}
						k = strings.TrimSpace(k)
						v = strings.TrimSpace(v)
						if pluginName == "obfs" && k == "obfs" {
							opts["mode"] = v
						} else if pluginName == "obfs" && k == "obfs-host" {
							opts["host"] = v
						} else {
							opts[k] = v
						}
					}
					if len(opts) > 0 {
						node["plugin-opts"] = opts
					}
				}
			}
		}
	}
	return node, nil
}

func parseVMessURI(line string) (ProxyNode, error) {
	payload := line[len("vmess://"):]
	if idx := strings.IndexByte(payload, '#'); idx >= 0 {
		payload = payload[:idx]
	}
	dec, err := decodeBase64Flexible(payload)
	if err != nil {
		return nil, fmt.Errorf("decode vmess base64: %w", err)
	}
	var raw map[string]any
	if err := json.Unmarshal(dec, &raw); err != nil {
		return nil, fmt.Errorf("decode vmess JSON: %w", err)
	}

	host := strings.TrimSpace(anyToString(raw["add"]))
	port := anyToInt(raw["port"])
	uuid := strings.TrimSpace(anyToString(raw["id"]))
	if host == "" || port < 1 || port > 65535 || uuid == "" {
		return nil, fmt.Errorf("vmess missing required fields (add/port/id)")
	}
	name := strings.TrimSpace(anyToString(raw["ps"]))
	if name == "" {
		name = fmt.Sprintf("%s:%d", host, port)
	}
	cipher := strings.TrimSpace(anyToString(raw["scy"]))
	if cipher == "" {
		cipher = "auto"
	}

	node := ProxyNode{
		"name":    name,
		"type":    "vmess",
		"server":  host,
		"port":    port,
		"uuid":    uuid,
		"alterId": anyToInt(raw["aid"]),
		"cipher":  cipher,
		"udp":     true,
	}

	tlsVal := strings.ToLower(strings.TrimSpace(anyToString(raw["tls"])))
	if tlsVal == "tls" || tlsVal == "1" || tlsVal == "true" {
		node["tls"] = true
	}
	if sni := strings.TrimSpace(anyToString(raw["sni"])); sni != "" {
		node["servername"] = sni
	}
	if fp := strings.TrimSpace(anyToString(raw["fp"])); fp != "" {
		node["client-fingerprint"] = fp
	}
	if parseBoolQuery(anyToString(raw["skip-cert-verify"])) || parseBoolQuery(anyToString(raw["allowInsecure"])) {
		node["skip-cert-verify"] = true
	}

	netType := strings.ToLower(strings.TrimSpace(anyToString(raw["net"])))
	wsPath := strings.TrimSpace(anyToString(raw["path"]))
	wsHost := strings.TrimSpace(anyToString(raw["host"]))
	applyTransportOptions(node, netType, wsPath, wsHost, "")
	return node, nil
}

func parseVLESSURI(line string) (ProxyNode, error) {
	u, err := url.Parse(line)
	if err != nil {
		return nil, err
	}
	uuid := strings.TrimSpace(u.User.Username())
	host := u.Hostname()
	port, err := parsePortStrict(u.Port())
	if err != nil || uuid == "" || host == "" {
		return nil, fmt.Errorf("vless missing required fields")
	}
	q := u.Query()
	node := ProxyNode{
		"name":   decodeFragmentName(u.Fragment, fmt.Sprintf("%s:%d", host, port)),
		"type":   "vless",
		"server": host,
		"port":   port,
		"uuid":   uuid,
		"udp":    true,
	}

	if flow := strings.TrimSpace(q.Get("flow")); flow != "" {
		node["flow"] = flow
	}
	sec := strings.ToLower(strings.TrimSpace(q.Get("security")))
	if sec == "tls" || sec == "reality" {
		node["tls"] = true
	}
	if sni := strings.TrimSpace(q.Get("sni")); sni != "" {
		node["servername"] = sni
	}
	if fp := strings.TrimSpace(q.Get("fp")); fp != "" {
		node["client-fingerprint"] = fp
	}
	if parseBoolQuery(q.Get("allowInsecure")) || parseBoolQuery(q.Get("insecure")) {
		node["skip-cert-verify"] = true
	}
	if alpn := splitNonEmptyCSV(q.Get("alpn")); len(alpn) > 0 {
		node["alpn"] = alpn
	}
	if sec == "reality" {
		ro := map[string]any{}
		if pbk := strings.TrimSpace(q.Get("pbk")); pbk != "" {
			ro["public-key"] = pbk
		}
		if sid := strings.TrimSpace(q.Get("sid")); sid != "" {
			ro["short-id"] = sid
		}
		if len(ro) > 0 {
			node["reality-opts"] = ro
		}
	}

	netType := strings.ToLower(strings.TrimSpace(q.Get("type")))
	applyTransportOptions(node, netType, q.Get("path"), q.Get("host"), q.Get("serviceName"))
	return node, nil
}

func parseTrojanURI(line string) (ProxyNode, error) {
	u, err := url.Parse(line)
	if err != nil {
		return nil, err
	}
	password := u.User.Username()
	host := u.Hostname()
	port, err := parsePortStrict(u.Port())
	if err != nil || password == "" || host == "" {
		return nil, fmt.Errorf("trojan missing required fields")
	}
	q := u.Query()
	node := ProxyNode{
		"name":     decodeFragmentName(u.Fragment, fmt.Sprintf("%s:%d", host, port)),
		"type":     "trojan",
		"server":   host,
		"port":     port,
		"password": password,
		"udp":      true,
	}
	if sni := strings.TrimSpace(q.Get("sni")); sni != "" {
		node["sni"] = sni
	} else if peer := strings.TrimSpace(q.Get("peer")); peer != "" {
		node["sni"] = peer
	}
	if parseBoolQuery(q.Get("allowInsecure")) || parseBoolQuery(q.Get("insecure")) {
		node["skip-cert-verify"] = true
	}
	if fp := strings.TrimSpace(q.Get("fp")); fp != "" {
		node["client-fingerprint"] = fp
	}
	if alpn := splitNonEmptyCSV(q.Get("alpn")); len(alpn) > 0 {
		node["alpn"] = alpn
	}
	netType := strings.ToLower(strings.TrimSpace(q.Get("type")))
	applyTransportOptions(node, netType, q.Get("path"), q.Get("host"), q.Get("serviceName"))
	return node, nil
}

func parseHysteria2URI(line string) (ProxyNode, error) {
	u, err := url.Parse(line)
	if err != nil {
		return nil, err
	}
	password := u.User.Username()
	if p, hasPass := u.User.Password(); hasPass && p != "" {
		password = password + ":" + p
	}
	host := u.Hostname()
	portStr := u.Port()
	if portStr == "" {
		portStr = "443"
	}
	port, err := parsePortStrict(portStr)
	if err != nil || password == "" || host == "" {
		return nil, fmt.Errorf("hysteria2 missing required fields")
	}
	q := u.Query()
	node := ProxyNode{
		"name":     decodeFragmentName(u.Fragment, fmt.Sprintf("%s:%d", host, port)),
		"type":     "hysteria2",
		"server":   host,
		"port":     port,
		"password": password,
	}
	if sni := strings.TrimSpace(q.Get("sni")); sni != "" {
		node["sni"] = sni
	}
	if parseBoolQuery(q.Get("insecure")) || parseBoolQuery(q.Get("allowInsecure")) {
		node["skip-cert-verify"] = true
	}
	if obfs := strings.TrimSpace(q.Get("obfs")); obfs != "" && !strings.EqualFold(obfs, "none") {
		node["obfs"] = obfs
	}
	if obfsPass := strings.TrimSpace(q.Get("obfs-password")); obfsPass != "" {
		node["obfs-password"] = obfsPass
	}
	if alpn := splitNonEmptyCSV(q.Get("alpn")); len(alpn) > 0 {
		node["alpn"] = alpn
	}
	if fp := strings.TrimSpace(q.Get("pinSHA256")); fp != "" {
		node["fingerprint"] = fp
	}
	if mport := strings.TrimSpace(q.Get("mport")); mport != "" {
		node["ports"] = mport
	}
	return node, nil
}

func parseTUICURI(line string) (ProxyNode, error) {
	u, err := url.Parse(line)
	if err != nil {
		return nil, err
	}
	uuid := strings.TrimSpace(u.User.Username())
	password, _ := u.User.Password()
	host := u.Hostname()
	port, err := parsePortStrict(u.Port())
	if err != nil || uuid == "" || host == "" {
		return nil, fmt.Errorf("tuic missing required fields")
	}
	q := u.Query()
	node := ProxyNode{
		"name":   decodeFragmentName(u.Fragment, fmt.Sprintf("%s:%d", host, port)),
		"type":   "tuic",
		"server": host,
		"port":   port,
		"uuid":   uuid,
	}
	if password != "" {
		node["password"] = password
	}
	if sni := strings.TrimSpace(q.Get("sni")); sni != "" {
		node["sni"] = sni
	}
	if alpn := splitNonEmptyCSV(q.Get("alpn")); len(alpn) > 0 {
		node["alpn"] = alpn
	}
	if cc := strings.TrimSpace(q.Get("congestion_control")); cc != "" {
		node["congestion-controller"] = cc
	}
	if mode := strings.TrimSpace(q.Get("udp_relay_mode")); mode != "" {
		node["udp-relay-mode"] = mode
	}
	if parseBoolQuery(q.Get("allow_insecure")) || parseBoolQuery(q.Get("insecure")) {
		node["skip-cert-verify"] = true
	}
	if parseBoolQuery(q.Get("disable_sni")) {
		node["disable-sni"] = true
	}
	return node, nil
}

func parseAnyTLSURI(line string) (ProxyNode, error) {
	u, err := url.Parse(line)
	if err != nil {
		return nil, err
	}
	password := u.User.Username()
	host := u.Hostname()
	portStr := u.Port()
	if portStr == "" {
		portStr = "443"
	}
	port, err := parsePortStrict(portStr)
	if err != nil || password == "" || host == "" {
		return nil, fmt.Errorf("anytls missing required fields")
	}
	q := u.Query()
	node := ProxyNode{
		"name":     decodeFragmentName(u.Fragment, fmt.Sprintf("%s:%d", host, port)),
		"type":     "anytls",
		"server":   host,
		"port":     port,
		"password": password,
		"udp":      true,
	}
	if sni := strings.TrimSpace(q.Get("sni")); sni != "" {
		node["sni"] = sni
	}
	if parseBoolQuery(q.Get("insecure")) || parseBoolQuery(q.Get("allowInsecure")) {
		node["skip-cert-verify"] = true
	}
	if alpn := splitNonEmptyCSV(q.Get("alpn")); len(alpn) > 0 {
		node["alpn"] = alpn
	}
	if fp := strings.TrimSpace(q.Get("fp")); fp != "" {
		node["client-fingerprint"] = fp
	}
	return node, nil
}

func applyTransportOptions(node ProxyNode, netType, pathVal, hostVal, serviceName string) {
	switch netType {
	case "", "tcp", "raw":
		return
	case "ws":
		node["network"] = "ws"
		opts := map[string]any{}
		if p := strings.TrimSpace(pathVal); p != "" {
			opts["path"] = p
		}
		if h := strings.TrimSpace(hostVal); h != "" {
			opts["headers"] = map[string]any{"Host": h}
		}
		if len(opts) > 0 {
			node["ws-opts"] = opts
		}
	case "grpc":
		node["network"] = "grpc"
		svc := strings.TrimSpace(serviceName)
		if svc == "" {
			svc = strings.TrimSpace(pathVal)
		}
		if svc != "" {
			node["grpc-opts"] = map[string]any{"grpc-service-name": svc}
		}
	case "h2", "http":
		node["network"] = netType
		opts := map[string]any{}
		if p := strings.TrimSpace(pathVal); p != "" {
			opts["path"] = p
		}
		if h := strings.TrimSpace(hostVal); h != "" {
			opts["host"] = []string{h}
		}
		if len(opts) > 0 {
			if netType == "h2" {
				node["h2-opts"] = opts
			} else {
				node["http-opts"] = opts
			}
		}
	default:
		node["network"] = netType
	}
}

func splitNonEmptyCSV(s string) []string {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	var out []string
	for _, part := range strings.Split(s, ",") {
		p := strings.TrimSpace(part)
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

func anyToString(v any) string {
	switch x := v.(type) {
	case nil:
		return ""
	case string:
		return x
	case int:
		return strconv.Itoa(x)
	case int64:
		return strconv.FormatInt(x, 10)
	case float64:
		if x == float64(int64(x)) {
			return strconv.FormatInt(int64(x), 10)
		}
		return strconv.FormatFloat(x, 'f', -1, 64)
	case bool:
		return strconv.FormatBool(x)
	default:
		return fmt.Sprint(x)
	}
}

func anyToInt(v any) int {
	switch x := v.(type) {
	case int:
		return x
	case int64:
		return int(x)
	case float64:
		return int(x)
	case string:
		n, _ := strconv.Atoi(strings.TrimSpace(x))
		return n
	default:
		return 0
	}
}
