// Portions of proxy node fingerprinting, placeholder filtering, and deduplication
// are adapted from neko-cube (https://github.com/serenader2014/neko-cube, commit 1f1b2ba73446, MIT License).
package proxy

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"hash"
	"io"
	"math"
	"net/netip"
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"
)

// DefaultPlaceholderKeywords 是默认丢弃的订阅占位节点名称关键字表（§3 #4，支持按配置覆盖）。
var DefaultPlaceholderKeywords = []string{
	"剩余流量",
	"套餐到期",
	"到期",
	"过期",
	"流量重置",
	"重置",
	"官网",
	"网址",
	"最新地址",
	"失联",
	"客服",
	"通知",
	"公告",
	"当前clash客户端不支持",
	"不支持本机场协议",
	"subscribe",
	"expire",
	"remaining traffic",
	"traffic reset",
}

// 占位节点过滤用到的非公网/保留地址段（与 SSRF 过滤器语义相反，单独维护，见 A2）：
// 放行文档/测试地址段 RFC 5737（192.0.2.0/24、198.51.100.0/24、203.0.113.0/24）与 RFC 3849（2001:db8::/32），
// 使单测、neko-cube 移植用例与 arm 隔离端到端测试无需关闭过滤即可使用标准测试地址。
var (
	placeholderCGNAT    = netip.MustParsePrefix("100.64.0.0/10")
	placeholderFakeIP   = netip.MustParsePrefix("198.18.0.0/15")
	placeholderReserved = netip.MustParsePrefix("240.0.0.0/4")
	placeholderRFC5737A = netip.MustParsePrefix("192.0.2.0/24")
	placeholderRFC5737B = netip.MustParsePrefix("198.51.100.0/24")
	placeholderRFC5737C = netip.MustParsePrefix("203.0.113.0/24")
	placeholderRFC3849  = netip.MustParsePrefix("2001:db8::/32")
)

// IsPlaceholderServerHost 判断订阅节点 server 字段是否属于明显的占位/本地保留地址（§3 #4、A2）。
//
// 重要说明（与 SSRF 过滤器区别，A2）：
//   - 本函数只检查 IP 字面量与 localhost / *.local / *.localhost 等本地域名，绝不发起 DNS 解析；
//   - 与 M3c 探测及订阅抓取的 SSRF 过滤器语义不同：此处刻意放行 RFC 5737 与 RFC 3849 文档地址段，
//     以免过滤掉合规测试 fixture 中的节点；绝不与 SSRF 过滤共用函数。
func IsPlaceholderServerHost(server string) bool {
	s := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(server), "."))
	if s == "" {
		return true
	}
	if s == "localhost" || strings.HasSuffix(s, ".localhost") || strings.HasSuffix(s, ".local") {
		return true
	}
	// 去除 IPv6 方括号。
	raw := strings.TrimPrefix(strings.TrimSuffix(s, "]"), "[")
	// 去除可能存在的 IPv6 zone 后缀（如 %eth0）。
	if pct := strings.IndexByte(raw, '%'); pct >= 0 {
		raw = raw[:pct]
	}
	ip, err := netip.ParseAddr(raw)
	if err != nil {
		// 非 IP 字面量（普通域名）：不做 DNS 解析，直接放行（A2）。
		return false
	}
	ip = ip.Unmap()
	// 放行文档/测试保留段（RFC 5737 / RFC 3849）。
	if placeholderRFC5737A.Contains(ip) ||
		placeholderRFC5737B.Contains(ip) ||
		placeholderRFC5737C.Contains(ip) ||
		placeholderRFC3849.Contains(ip) {
		return false
	}
	if ip.IsLoopback() ||
		ip.IsUnspecified() ||
		ip.IsPrivate() ||
		ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() ||
		ip.IsMulticast() ||
		ip.IsInterfaceLocalMulticast() {
		return true
	}
	if ip.Is4() {
		if placeholderCGNAT.Contains(ip) ||
			placeholderFakeIP.Contains(ip) ||
			placeholderReserved.Contains(ip) ||
			ip == netip.MustParseAddr("255.255.255.255") {
			return true
		}
	}
	return false
}

// ProcessNodes 对解析出的节点列表执行 §3 #3-#5 完整处理流水线：
//  1. 协议类型白名单（13 种）与节点名非空/长度 <= 128 校验；
//  2. 订阅来源剥离 interface-name、routing-mark、dialer-proxy；
//  3. 订阅来源过滤占位节点（名称关键字 + 占位地址字面量）；
//  4. 按正则 filter / exclude_filter 筛选；
//  5. 按 rename_rules 依次改名并追加 name_prefix；
//  6. 按内容指纹去重，并对同名异容节点追加 ` #2`、` #3` 且记录告警。
func ProcessNodes(rawNodes []ProxyNode, opts ProcessOptions) (*ProcessResult, error) {
	var filterRe, excludeRe *regexp.Regexp
	var err error
	if strings.TrimSpace(opts.Filter) != "" {
		filterRe, err = regexp.Compile(opts.Filter)
		if err != nil {
			return nil, fmt.Errorf("%w: invalid filter regex %q: %v", ErrInvalidInput, opts.Filter, err)
		}
	}
	if strings.TrimSpace(opts.ExcludeFilter) != "" {
		excludeRe, err = regexp.Compile(opts.ExcludeFilter)
		if err != nil {
			return nil, fmt.Errorf("%w: invalid exclude_filter regex %q: %v", ErrInvalidInput, opts.ExcludeFilter, err)
		}
	}
	type compiledRename struct {
		re          *regexp.Regexp
		replacement string
	}
	renames := make([]compiledRename, 0, len(opts.RenameRules))
	for _, r := range opts.RenameRules {
		if strings.TrimSpace(r.Pattern) == "" {
			continue
		}
		re, err := regexp.Compile(r.Pattern)
		if err != nil {
			return nil, fmt.Errorf("%w: invalid rename pattern %q: %v", ErrInvalidInput, r.Pattern, err)
		}
		renames = append(renames, compiledRename{re: re, replacement: r.Replacement})
	}

	keywords := opts.PlaceholderKeywords
	if len(keywords) == 0 {
		keywords = DefaultPlaceholderKeywords
	}
	lowerKeywords := make([]string, 0, len(keywords))
	for _, kw := range keywords {
		if k := strings.ToLower(strings.TrimSpace(kw)); k != "" {
			lowerKeywords = append(lowerKeywords, k)
		}
	}

	res := &ProcessResult{
		Nodes: make([]ProxyNode, 0, len(rawNodes)),
	}

	// 阶段 A：白名单、安全剥离、占位过滤、正则过滤与改名。
	candidates := make([]ProxyNode, 0, len(rawNodes))
	for _, src := range rawNodes {
		if src == nil {
			res.DroppedCount++
			continue
		}
		node := src.Clone()
		typ := node.Type()
		if !AllowedProxyTypes[typ] {
			res.DroppedCount++
			res.Warnings = append(res.Warnings, fmt.Sprintf("dropped proxy %q with disallowed type %q", node.Name(), typ))
			continue
		}
		node["type"] = typ

		name := node.Name()
		if name == "" {
			res.DroppedCount++
			res.Warnings = append(res.Warnings, "dropped proxy with empty name")
			continue
		}
		if utf8.RuneCountInString(name) > MaxNodeNameRunes {
			res.DroppedCount++
			res.Warnings = append(res.Warnings, fmt.Sprintf("dropped proxy %q: name exceeds %d characters", truncateRunes(name, 32), MaxNodeNameRunes))
			continue
		}

		if opts.IsSubscription {
			stripped := stripForbiddenSubscriptionKeysRecursive(map[string]any(node), "")
			if len(stripped) > 0 {
				sort.Strings(stripped)
				res.Warnings = append(res.Warnings, fmt.Sprintf("stripped forbidden fields %s from subscription proxy %q", strings.Join(stripped, ","), name))
			}
			if isPlaceholderByName(name, lowerKeywords) || IsPlaceholderServerHost(node.Server()) {
				res.DroppedCount++
				continue
			}
		}

		if filterRe != nil && !filterRe.MatchString(name) {
			res.DroppedCount++
			continue
		}
		if excludeRe != nil && excludeRe.MatchString(name) {
			res.DroppedCount++
			continue
		}

		newName := name
		for _, rr := range renames {
			newName = rr.re.ReplaceAllString(newName, rr.replacement)
		}
		if opts.NamePrefix != "" {
			newName = opts.NamePrefix + newName
		}
		newName = strings.TrimSpace(newName)
		if newName == "" {
			res.DroppedCount++
			res.Warnings = append(res.Warnings, fmt.Sprintf("dropped proxy %q: empty name after rename", name))
			continue
		}
		if utf8.RuneCountInString(newName) > MaxNodeNameRunes {
			newName = truncateRunes(newName, MaxNodeNameRunes)
			res.Warnings = append(res.Warnings, fmt.Sprintf("truncated proxy name to %d chars: %q", MaxNodeNameRunes, newName))
		}
		node["name"] = newName
		candidates = append(candidates, node)
	}

	// 阶段 B：按内容指纹去重（§3 #5）。
	seenFP := make(map[string]string, len(candidates)) // fingerprint -> kept name
	usedNames := make(map[string]bool, len(candidates))
	for _, node := range candidates {
		if opts.Deduplicate {
			fp := NodeFingerprint(node)
			if _, dup := seenFP[fp]; dup {
				res.DedupedCount++
				continue
			}
			seenFP[fp] = node.Name()
		}

		name := node.Name()
		if usedNames[name] {
			uniqueName := allocateCollisionName(name, usedNames)
			res.Warnings = append(res.Warnings, fmt.Sprintf("renamed duplicate proxy %q to %q", name, uniqueName))
			node["name"] = uniqueName
			name = uniqueName
		}
		usedNames[name] = true
		res.Nodes = append(res.Nodes, node)
	}

	return res, nil
}

// nodeFingerprintKeys 定义节点语义指纹覆盖的固定字段顺序（包级只读切片，避免每次调用重复分配）。
var nodeFingerprintKeys = []string{
	"type", "server", "port",
	"cipher", "password", "uuid", "alterId", "username",
	"flow", "tls", "sni", "servername", "alpn", "client-fingerprint", "fingerprint",
	"skip-cert-verify", "udp", "network",
	"ws-opts", "grpc-opts", "h2-opts", "http-opts", "reality-opts",
	"plugin", "plugin-opts",
	"obfs", "obfs-password", "ports",
	"congestion-controller", "udp-relay-mode", "disable-sni",
	"public-key", "private-key", "pre-shared-key", "ip", "ipv6", "mtu",
	"protocol", "protocol-param", "obfs-param",
	"version", "psk",
	"dialer-proxy", // 手动节点不同 dialer-proxy 必须保留（neko-cube compile.test.ts:71）
}

// NodeFingerprint 计算节点语义指纹（借鉴 neko-cube：覆盖 type、server、port、认证与传输字段，忽略 name）。
// 直接按固定字段顺序与类型/长度分隔符流式写入 SHA-256，避免每节点构造临时 map 与 json.Marshal 分配。
func NodeFingerprint(node ProxyNode) string {
	h := sha256.New()
	var buf [9]byte
	for _, k := range nodeFingerprintKeys {
		v, ok := node[k]
		if !ok || v == nil {
			continue
		}
		buf[0] = 'K'
		binary.BigEndian.PutUint64(buf[1:9], uint64(len(k)))
		_, _ = h.Write(buf[:9])
		_, _ = io.WriteString(h, k)
		writeCanonicalHashValue(h, v, &buf)
		buf[0] = 0
		_, _ = h.Write(buf[:1])
	}
	var sum [sha256.Size]byte
	h.Sum(sum[:0])
	return hex.EncodeToString(sum[:])
}

func writeCanonicalHashValue(h hash.Hash, v any, buf *[9]byte) {
	switch x := v.(type) {
	case nil:
		buf[0] = 'N'
		_, _ = h.Write(buf[:1])
	case bool:
		buf[0] = 'B'
		if x {
			buf[1] = '1'
		} else {
			buf[1] = '0'
		}
		_, _ = h.Write(buf[:2])
	case string:
		buf[0] = 'S'
		binary.BigEndian.PutUint64(buf[1:9], uint64(len(x)))
		_, _ = h.Write(buf[:9])
		_, _ = io.WriteString(h, x)
	case int:
		writeCanonicalInt64(h, int64(x), buf)
	case int8:
		writeCanonicalInt64(h, int64(x), buf)
	case int16:
		writeCanonicalInt64(h, int64(x), buf)
	case int32:
		writeCanonicalInt64(h, int64(x), buf)
	case int64:
		writeCanonicalInt64(h, x, buf)
	case uint:
		writeCanonicalUint64(h, uint64(x), buf)
	case uint8:
		writeCanonicalUint64(h, uint64(x), buf)
	case uint16:
		writeCanonicalUint64(h, uint64(x), buf)
	case uint32:
		writeCanonicalUint64(h, uint64(x), buf)
	case uint64:
		writeCanonicalUint64(h, x, buf)
	case float32:
		writeCanonicalFloat64(h, float64(x), buf)
	case float64:
		writeCanonicalFloat64(h, x, buf)
	case json.Number:
		if iv, err := x.Int64(); err == nil {
			writeCanonicalInt64(h, iv, buf)
			return
		}
		if fv, err := x.Float64(); err == nil {
			writeCanonicalFloat64(h, fv, buf)
			return
		}
		s := x.String()
		buf[0] = 'S'
		binary.BigEndian.PutUint64(buf[1:9], uint64(len(s)))
		_, _ = h.Write(buf[:9])
		_, _ = io.WriteString(h, s)
	case []string:
		buf[0] = '['
		binary.BigEndian.PutUint64(buf[1:9], uint64(len(x)))
		_, _ = h.Write(buf[:9])
		for _, item := range x {
			buf[0] = 'S'
			binary.BigEndian.PutUint64(buf[1:9], uint64(len(item)))
			_, _ = h.Write(buf[:9])
			_, _ = io.WriteString(h, item)
		}
		buf[0] = ']'
		_, _ = h.Write(buf[:1])
	case []any:
		buf[0] = '['
		binary.BigEndian.PutUint64(buf[1:9], uint64(len(x)))
		_, _ = h.Write(buf[:9])
		for _, item := range x {
			writeCanonicalHashValue(h, item, buf)
		}
		buf[0] = ']'
		_, _ = h.Write(buf[:1])
	case map[string]any:
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		buf[0] = '{'
		binary.BigEndian.PutUint64(buf[1:9], uint64(len(keys)))
		_, _ = h.Write(buf[:9])
		for _, k := range keys {
			buf[0] = 'S'
			binary.BigEndian.PutUint64(buf[1:9], uint64(len(k)))
			_, _ = h.Write(buf[:9])
			_, _ = io.WriteString(h, k)
			writeCanonicalHashValue(h, x[k], buf)
		}
		buf[0] = '}'
		_, _ = h.Write(buf[:1])
	default:
		s := fmt.Sprint(v)
		buf[0] = '?'
		binary.BigEndian.PutUint64(buf[1:9], uint64(len(s)))
		_, _ = h.Write(buf[:9])
		_, _ = io.WriteString(h, s)
	}
}

func writeCanonicalInt64(h hash.Hash, n int64, buf *[9]byte) {
	buf[0] = 'I'
	binary.BigEndian.PutUint64(buf[1:9], uint64(n))
	_, _ = h.Write(buf[:9])
}

func writeCanonicalUint64(h hash.Hash, n uint64, buf *[9]byte) {
	if n <= math.MaxInt64 {
		writeCanonicalInt64(h, int64(n), buf)
		return
	}
	buf[0] = 'U'
	binary.BigEndian.PutUint64(buf[1:9], n)
	_, _ = h.Write(buf[:9])
}

func writeCanonicalFloat64(h hash.Hash, f float64, buf *[9]byte) {
	if !math.IsNaN(f) && !math.IsInf(f, 0) && math.Trunc(f) == f && f >= math.MinInt64 && f <= float64(1<<53) {
		writeCanonicalInt64(h, int64(f), buf)
		return
	}
	buf[0] = 'F'
	binary.BigEndian.PutUint64(buf[1:9], math.Float64bits(f))
	_, _ = h.Write(buf[:9])
}

func allocateCollisionName(base string, used map[string]bool) string {
	for n := 2; ; n++ {
		suffix := fmt.Sprintf(" #%d", n)
		maxBase := MaxNodeNameRunes - utf8.RuneCountInString(suffix)
		trimmedBase := base
		if utf8.RuneCountInString(trimmedBase) > maxBase {
			trimmedBase = truncateRunes(trimmedBase, maxBase)
		}
		candidate := trimmedBase + suffix
		if !used[candidate] {
			return candidate
		}
	}
}

func isPlaceholderByName(name string, lowerKeywords []string) bool {
	lower := strings.ToLower(name)
	for _, kw := range lowerKeywords {
		if strings.Contains(lower, kw) {
			return true
		}
	}
	return false
}

func truncateRunes(s string, max int) string {
	if max <= 0 {
		return ""
	}
	r := []rune(s)
	if len(r) <= max {
		return s
	}
	return string(r[:max])
}

// RegionPreset 定义常见地域分组的词边界匹配规则（§9 #2：避免 Russia / Australia 误匹配 US）。
type RegionPreset struct {
	Code        string
	DisplayName string
	// Regex 为可直接写入 mihomo proxy-group filter 的 RE2 兼容正则。
	Regex string
}

// RegionPresets 提供按词边界构造的内置地域匹配规则。
// ASCII 缩写（如 US、UK、HK 等）两侧使用 `(?:^|[^A-Za-z])` 与 `(?:[^A-Za-z]|$)`，
// 确保 `Russia` 和 `Australia` 绝不会误匹配 `US`。
var RegionPresets = []RegionPreset{
	{Code: "HK", DisplayName: "香港", Regex: `(?i)(?:香港|🇭🇰|(?:^|[^A-Za-z])(?:HK|Hong\s*Kong)(?:[^A-Za-z]|$))`},
	{Code: "TW", DisplayName: "台湾", Regex: `(?i)(?:台湾|台灣|台北|🇹🇼|(?:^|[^A-Za-z])(?:TW|Taiwan|Taipei)(?:[^A-Za-z]|$))`},
	{Code: "JP", DisplayName: "日本", Regex: `(?i)(?:日本|东京|大阪|🇯🇵|(?:^|[^A-Za-z])(?:JP|Japan|Tokyo|Osaka)(?:[^A-Za-z]|$))`},
	{Code: "SG", DisplayName: "新加坡", Regex: `(?i)(?:新加坡|狮城|🇸🇬|(?:^|[^A-Za-z])(?:SG|Singapore)(?:[^A-Za-z]|$))`},
	{Code: "US", DisplayName: "美国", Regex: `(?i)(?:美国|美國|洛杉矶|硅谷|西雅图|纽约|🇺🇸|(?:^|[^A-Za-z])(?:US|USA|United\s*States|America)(?:[^A-Za-z]|$))`},
	{Code: "UK", DisplayName: "英国", Regex: `(?i)(?:英国|英國|伦敦|🇬🇧|(?:^|[^A-Za-z])(?:UK|GB|Britain|United\s*Kingdom|London)(?:[^A-Za-z]|$))`},
	{Code: "DE", DisplayName: "德国", Regex: `(?i)(?:德国|德國|法兰克福|🇩🇪|(?:^|[^A-Za-z])(?:DE|Germany|Frankfurt)(?:[^A-Za-z]|$))`},
	{Code: "KR", DisplayName: "韩国", Regex: `(?i)(?:韩国|韓國|首尔|🇰🇷|(?:^|[^A-Za-z])(?:KR|Korea|Seoul)(?:[^A-Za-z]|$))`},
	{Code: "AU", DisplayName: "澳大利亚", Regex: `(?i)(?:澳大利亚|澳洲|悉尼|🇦🇺|(?:^|[^A-Za-z])(?:AU|AUS|Australia|Sydney)(?:[^A-Za-z]|$))`},
	{Code: "RU", DisplayName: "俄罗斯", Regex: `(?i)(?:俄罗斯|俄羅斯|莫斯科|🇷🇺|(?:^|[^A-Za-z])(?:RU|Russia|Moscow)(?:[^A-Za-z]|$))`},
}

var compiledRegionPresets = func() map[string]*regexp.Regexp {
	m := make(map[string]*regexp.Regexp, len(RegionPresets))
	for _, p := range RegionPresets {
		m[p.Code] = regexp.MustCompile(p.Regex)
	}
	return m
}()

// MatchRegion 判断节点名称是否匹配指定地域代码（按词边界匹配，避免 Russia/Australia 误匹配 US）。
func MatchRegion(nodeName, regionCode string) bool {
	re, ok := compiledRegionPresets[strings.ToUpper(strings.TrimSpace(regionCode))]
	if !ok {
		return false
	}
	return re.MatchString(nodeName)
}

// stripForbiddenSubscriptionKeysRecursive 按 mihomo 键名规范化（大小写不敏感、_ 等同于 -）
// 递归剥离节点顶层及嵌套 map/slice 中的 interface-name、routing-mark、dialer-proxy 字段（B3）。
func stripForbiddenSubscriptionKeysRecursive(m map[string]any, prefix string) []string {
	var stripped []string
	for k, v := range m {
		path := k
		if prefix != "" {
			path = prefix + "." + k
		}
		if IsForbiddenSubscriptionNodeKey(k) {
			delete(m, k)
			stripped = append(stripped, path)
			continue
		}
		stripped = append(stripped, stripForbiddenInValue(v, path)...)
	}
	return stripped
}

func stripForbiddenInValue(v any, prefix string) []string {
	switch x := v.(type) {
	case map[string]any:
		return stripForbiddenSubscriptionKeysRecursive(x, prefix)
	case []any:
		var out []string
		for i, item := range x {
			out = append(out, stripForbiddenInValue(item, fmt.Sprintf("%s[%d]", prefix, i))...)
		}
		return out
	default:
		return nil
	}
}
