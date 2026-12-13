// Command check-fixtures 扫描仓库内全部 testdata / fixtures 目录与 *_test.go 内联字面量，
// 强制拦截任何非保留 IPv4/IPv6 地址与非占位 MAC，纳入 make lint（M5 §4.4 / §7 #11 / review M9）。
package main

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

var (
	// M9：IPv4 前边界仅排除数字与点号（从而捕获 <td>IP10.20.30.40</td>），
	// 尾边界在代码中显式检查，仅排除紧跟数字或「点后面跟数字」（从而捕获句末 10.20.30.40.）。
	ipv4LeadPattern = regexp.MustCompile(`(?:^|[^0-9.])((?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3})`)

	// IPv6 形态（优先匹配 IPv4-mapped 如 ::ffff:192.168.1.50，再匹配常规压缩/完整 IPv6）。
	ipv6Pattern = regexp.MustCompile(`(?:^|[^0-9A-Fa-f:])((?:[0-9A-Fa-f]{0,4}:){2,6}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}|[0-9A-Fa-f]{0,4}(?::[0-9A-Fa-f]{0,4}){2,7})(?:$|[^0-9A-Fa-f:])`)

	// M9：覆盖冒号/短横线 MAC、Cisco 点分 MAC（a4b1.c2d3.e4f5）与无分隔 12 位大写十六进制 MAC（A4B1C2D3E4F5）。
	macSepPattern   = regexp.MustCompile(`(?i)(?:^|[^0-9A-Fa-f])([0-9A-Fa-f]{2}(?:[:-][0-9A-Fa-f]{2}){5}|[0-9A-Fa-f]{4}\.[0-9A-Fa-f]{4}\.[0-9A-Fa-f]{4})(?:$|[^0-9A-Fa-f])`)
	macNoSepPattern = regexp.MustCompile(`(?:^|[^0-9A-Za-z])([0-9A-F]{12})(?:$|[^0-9A-Za-z])`)
	uuidPrefixRe    = regexp.MustCompile(`(?i)[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-$`)

	// 匹配纯时间 HH:MM:SS（如 12:34:56），避免被误判为 IPv6。
	clockTimePattern = regexp.MustCompile(`^\d{1,2}:\d{2}:\d{2}$`)

	// M8 D1：拦截任何 PEM / OpenSSH / PGP 私钥头（使用 -{5} 避免源码自身触发）。
	privateKeyHeaderPattern = regexp.MustCompile(`(?i)-{5}BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-{5}`)
	// 强类型私钥头在测试文件中同样无条件拦截。
	typedPrivateKeyHeaderPattern = regexp.MustCompile(`(?i)-{5}BEGIN (?:RSA|EC|DSA|OPENSSH|ENCRYPTED|PGP) PRIVATE KEY(?: BLOCK)?-{5}`)
	// 用于识别 Go 测试字面量中跟随在通用 BEGIN PRIVATE KEY 后的真实 base64 私钥载荷。
	base64KeyPayloadPattern = regexp.MustCompile(`[A-Za-z0-9+/]{20,}={0,2}`)

	// 允许名单严格仅含 CLAUDE.md 列出的保留段、公共 DNS 以及 127.0.0.0/8 / 192.168.1.0/24 / 未指定占位。
	allowedIPv4Prefixes = []netip.Prefix{
		netip.MustParsePrefix("192.0.2.0/24"),     // RFC 5737 TEST-NET-1
		netip.MustParsePrefix("198.51.100.0/24"),  // RFC 5737 TEST-NET-2
		netip.MustParsePrefix("203.0.113.0/24"),   // RFC 5737 TEST-NET-3
		netip.MustParsePrefix("192.168.1.0/24"),   // CLAUDE.md 内网示例段
		netip.MustParsePrefix("127.0.0.0/8"),      // 回环
		netip.MustParsePrefix("0.0.0.0/32"),       // 未指定占位
		netip.MustParsePrefix("255.255.255.0/24"), // 掩码占位
		netip.MustParsePrefix("255.255.255.255/32"),
		// CLAUDE.md 允许用于公网 IP 分类测试的知名公共 DNS
		netip.MustParsePrefix("8.8.8.8/32"),
		netip.MustParsePrefix("8.8.4.4/32"),
		netip.MustParsePrefix("1.1.1.1/32"),
		netip.MustParsePrefix("9.9.9.9/32"),
		netip.MustParsePrefix("223.5.5.5/32"),
		netip.MustParsePrefix("119.29.29.29/32"),
	}
	allowedIPv6Prefixes = []netip.Prefix{
		netip.MustParsePrefix("2001:db8::/32"), // RFC 3849 文档地址段
		netip.MustParsePrefix("::1/128"),
		netip.MustParsePrefix("::/128"),
	}

	// 仅在 _test.go 的单行非 fixture 测试用例（如 SSRF/IP 分类测试）中放行的 IANA 特殊用途协议边界段，
	// 绝不放宽 testdata/、fixtures/ 或内联多行/标记型 fixture 的严格允许名单。
	testSpecialIPv4Prefixes = []netip.Prefix{
		netip.MustParsePrefix("0.0.0.0/8"),
		netip.MustParsePrefix("10.0.0.0/8"),
		netip.MustParsePrefix("100.64.0.0/10"),
		netip.MustParsePrefix("169.254.0.0/16"),
		netip.MustParsePrefix("172.16.0.0/12"),
		netip.MustParsePrefix("192.0.0.0/24"),
		netip.MustParsePrefix("198.18.0.0/15"),
		netip.MustParsePrefix("224.0.0.0/4"),
		netip.MustParsePrefix("240.0.0.0/4"),
	}
	testSpecialIPv6Prefixes = []netip.Prefix{
		netip.MustParsePrefix("::/96"),
		netip.MustParsePrefix("::ffff:0:0/96"),
		netip.MustParsePrefix("::ffff:0:0:0/96"),
		netip.MustParsePrefix("64:ff9b::/96"),
		netip.MustParsePrefix("64:ff9b:1::/48"),
		netip.MustParsePrefix("100::/64"),
		netip.MustParsePrefix("2001::/32"),
		netip.MustParsePrefix("2002::/16"),
		netip.MustParsePrefix("fc00::/7"),
		netip.MustParsePrefix("fe80::/10"),
		netip.MustParsePrefix("fec0::/10"),
		netip.MustParsePrefix("ff00::/8"),
	}
)

// Violation 表示单条 fixture 或测试字面量隐私违规项。
type Violation struct {
	Path   string
	Line   int
	Kind   string
	Value  string
	Reason string
}

func (v Violation) String() string {
	return fmt.Sprintf("%s:%d: [%s] %q (%s)", v.Path, v.Line, v.Kind, v.Value, v.Reason)
}

// IsAllowedFixtureIP 判断 IP 是否落在允许提交到公开仓库的保留/示例地址范围内。
func IsAllowedFixtureIP(ip netip.Addr) bool {
	if !ip.IsValid() {
		return true
	}
	ip = ip.Unmap()
	if ip.Is4() {
		for _, pfx := range allowedIPv4Prefixes {
			if pfx.Contains(ip) {
				return true
			}
		}
		return false
	}
	for _, pfx := range allowedIPv6Prefixes {
		if pfx.Contains(ip) {
			return true
		}
	}
	return false
}

func isAllowedSpecialTestIP(ip netip.Addr) bool {
	if IsAllowedFixtureIP(ip) {
		return true
	}
	ip = ip.Unmap()
	if ip.Is4() {
		for _, pfx := range testSpecialIPv4Prefixes {
			if pfx.Contains(ip) {
				return true
			}
		}
		return false
	}
	for _, pfx := range testSpecialIPv6Prefixes {
		if pfx.Contains(ip) {
			return true
		}
	}
	return false
}

// IsAllowedFixtureMAC 判断 MAC 是否为脱敏占位本地管理地址（02:00:00:xx:xx:xx）、全零/广播或 RFC 7042 文档 MAC（00:00:5e:00:53:xx）。
func IsAllowedFixtureMAC(raw string) bool {
	hexOnly := strings.ToLower(strings.NewReplacer(":", "", "-", "", ".", "").Replace(strings.TrimSpace(raw)))
	if len(hexOnly) != 12 {
		return false
	}
	if hexOnly == "000000000000" || hexOnly == "ffffffffffff" {
		return true
	}
	return strings.HasPrefix(hexOnly, "020000") || strings.HasPrefix(hexOnly, "00005e0053")
}

func isAllowedTestNonFixtureMAC(raw string) bool {
	if IsAllowedFixtureMAC(raw) {
		return true
	}
	hexOnly := strings.ToLower(strings.NewReplacer(":", "", "-", "", ".", "").Replace(strings.TrimSpace(raw)))
	if len(hexOnly) != 12 {
		return false
	}
	// 放行单行测试向量中的组播 MAC（01:00:5e / 33:33）或本地管理随机 MAC（首字节 bit1=1）
	b0, err := strconv.ParseUint(hexOnly[0:2], 16, 8)
	if err != nil {
		return false
	}
	if strings.HasPrefix(hexOnly, "01005e") || strings.HasPrefix(hexOnly, "3333") {
		return true
	}
	return (b0&0x02) != 0 && (b0&0x01) == 0
}

// ScanContent 按严格 fixture 允许名单扫描单份文本内容，返回全部非保留 IP 或非占位 MAC 违规记录。
func ScanContent(path, content string) []Violation {
	return scanContentWithPolicy(path, content, 1, false, nil)
}

func scanContentWithPolicy(path, content string, baseLine int, relaxedTestVector bool, ignoredLines map[int]bool) []Violation {
	var out []Violation
	sc := bufio.NewScanner(strings.NewReader(content))
	sc.Buffer(make([]byte, 0, 16*1024), 1024*1024)
	offset := 0
	for sc.Scan() {
		lineNo := baseLine + offset
		offset++
		if ignoredLines[lineNo] {
			continue
		}
		line := sc.Text()

		// 1. 先收集本行所有 MAC 形态（冒号/横杠、Cisco 点分、无分隔大写 12 位十六进制），避免被 IPv6 正则重复匹配。
		macSet := make(map[string]bool)
		checkMAC := func(val string) {
			if macSet[val] {
				return
			}
			macSet[val] = true
			ok := IsAllowedFixtureMAC(val)
			if !ok && relaxedTestVector {
				ok = isAllowedTestNonFixtureMAC(val)
			}
			if !ok {
				out = append(out, Violation{
					Path:   path,
					Line:   lineNo,
					Kind:   "mac",
					Value:  val,
					Reason: "fixture MAC must be sanitized to 02:00:00:xx:xx:xx",
				})
			}
		}

		for _, m := range macSepPattern.FindAllStringSubmatch(line, -1) {
			checkMAC(m[1])
		}
		for _, idx := range macNoSepPattern.FindAllStringSubmatchIndex(line, -1) {
			start, end := idx[2], idx[3]
			val := line[start:end]
			if !hasDigitAndHexLetter(val) {
				continue
			}
			// 排除标准 UUID（8-4-4-4-12）末尾 12 位十六进制，避免 Aliyun RequestId 等误报。
			if start >= 24 && uuidPrefixRe.MatchString(line[:start]) {
				continue
			}
			checkMAC(val)
		}

		// 2. IPv4 匹配：尾边界仅排除紧跟数字或「点后面跟数字」（M9）。
		for _, idx := range ipv4LeadPattern.FindAllStringSubmatchIndex(line, -1) {
			start, end := idx[2], idx[3]
			if end < len(line) && isASCIIDigit(line[end]) {
				continue
			}
			if end+1 < len(line) && line[end] == '.' && isASCIIDigit(line[end+1]) {
				continue
			}
			val := line[start:end]
			if ip, err := netip.ParseAddr(val); err == nil {
				ok := IsAllowedFixtureIP(ip)
				if !ok && relaxedTestVector {
					ok = isAllowedSpecialTestIP(ip)
				}
				if !ok {
					out = append(out, Violation{
						Path:   path,
						Line:   lineNo,
						Kind:   "ipv4",
						Value:  val,
						Reason: "fixture IPv4 must use RFC 5737 (192.0.2/198.51.100/203.0.113), CLAUDE.md public DNS, 127.0.0.1, or 192.168.1.0/24",
					})
				}
			}
		}

		// 3. IPv6 匹配（含 ::ffff:a.b.c.d IPv4-mapped 与大写 240E:...）。
		for _, idx := range ipv6Pattern.FindAllStringSubmatchIndex(line, -1) {
			start, end := idx[2], idx[3]
			val := line[start:end]
			if macSet[val] || clockTimePattern.MatchString(val) {
				continue
			}
			if !strings.Contains(val, "::") && strings.Count(val, ":") < 3 {
				continue
			}
			// 若紧跟 .<digit> 且当前未包含 IPv4 后缀（例如异常截断），跳过交由完整形式判定
			if !strings.Contains(val, ".") && end+1 < len(line) && line[end] == '.' && isASCIIDigit(line[end+1]) {
				continue
			}
			if ip, err := netip.ParseAddr(val); err == nil && ip.Is6() {
				ok := IsAllowedFixtureIP(ip)
				if !ok && relaxedTestVector {
					ok = isAllowedSpecialTestIP(ip)
				}
				if !ok {
					out = append(out, Violation{
						Path:   path,
						Line:   lineNo,
						Kind:   "ipv6",
						Value:  val,
						Reason: "fixture IPv6 must use RFC 3849 (2001:db8::/32)",
					})
				}
			}
		}
	}
	return out
}

func isASCIIDigit(b byte) bool {
	return b >= '0' && b <= '9'
}

func hasDigitAndHexLetter(s string) bool {
	hasDig := false
	hasHex := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= '0' && c <= '9' {
			hasDig = true
		} else if (c >= 'A' && c <= 'F') || (c >= 'a' && c <= 'f') {
			hasHex = true
		}
	}
	return hasDig && hasHex
}

// ScanGoTestFile 解析单个 *_test.go 中的字符串字面量（M9）：
//   - 原始反引号字面量、多行字面量或含 XML/HTML/JSON/HTTP 载荷的内联 fixture 使用与 testdata/ 相同的严格允许名单；
//   - 其余单行字面量扫描拦截任何公网非保留 IP 与真实厂商 MAC；
//   - 带 `// check-fixtures:ignore` 注释的行豁免（用于明确测试 Clash fake-ip-range 等固定协议段）。
func ScanGoTestFile(path string, src []byte) ([]Violation, error) {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, path, src, parser.ParseComments)
	if err != nil {
		return nil, err
	}

	ignoredLines := make(map[int]bool)
	for _, cg := range f.Comments {
		for _, c := range cg.List {
			if strings.Contains(c.Text, "check-fixtures:ignore") {
				pos := fset.Position(c.Pos())
				ignoredLines[pos.Line] = true
			}
		}
	}

	var out []Violation
	ast.Inspect(f, func(n ast.Node) bool {
		lit, ok := n.(*ast.BasicLit)
		if !ok || lit.Kind != token.STRING {
			return true
		}
		val, uErr := strconv.Unquote(lit.Value)
		if uErr != nil || val == "" {
			return true
		}
		startLine := fset.Position(lit.Pos()).Line
		endLine := fset.Position(lit.End()).Line
		if ignoredLines[startLine] && startLine == endLine {
			return true
		}
		isInlineFixture := isInlineFixtureLiteral(lit.Value, val)
		out = append(out, scanContentWithPolicy(path, val, startLine, !isInlineFixture, ignoredLines)...)
		return true
	})
	return out, nil
}

func isInlineFixtureLiteral(rawToken, unquoted string) bool {
	if strings.HasPrefix(rawToken, "`") {
		return true
	}
	if strings.Contains(unquoted, "\n") {
		return true
	}
	if (strings.Contains(unquoted, "<") && strings.Contains(unquoted, ">")) ||
		(strings.Contains(unquoted, "{") && strings.Contains(unquoted, "}")) ||
		strings.Contains(unquoted, "HTTP/1.") ||
		strings.Contains(unquoted, "Transfer_meaning(") {
		return true
	}
	return false
}

// ScanPrivateKeys 检查文件内容是否包含 PEM / OpenSSH / PGP 私钥头（M8 D1 / C1）。
// 非测试文件（含源码、脚本、配置、文档、testdata/fixtures）对任意私钥头零容忍；
// Go 测试文件对强类型私钥头（RSA/EC/DSA/OPENSSH/ENCRYPTED/PGP）零容忍，
// 对通用 BEGIN PRIVATE KEY 则拦截携带真实 base64 密钥体（≥20 base64 字符或解码 ≥16B）的字面量，
// 同时放行既有脱敏单测里的极短占位串（如 TEST、SYNTHETIC-KEY、TUlJQg==）。
func ScanPrivateKeys(path string, raw []byte, isGoTestFile bool) []Violation {
	if len(raw) == 0 || isLikelyBinary(raw) {
		return nil
	}
	content := string(raw)
	if !privateKeyHeaderPattern.MatchString(content) {
		return nil
	}

	var out []Violation
	lines := strings.Split(content, "\n")
	for i, line := range lines {
		match := privateKeyHeaderPattern.FindString(line)
		if match == "" {
			continue
		}
		if !isGoTestFile {
			out = append(out, Violation{
				Path:   path,
				Line:   i + 1,
				Kind:   "private-key",
				Value:  match,
				Reason: "PEM/OpenSSH private key header is forbidden in repository",
			})
			continue
		}
		if typedPrivateKeyHeaderPattern.MatchString(match) {
			out = append(out, Violation{
				Path:   path,
				Line:   i + 1,
				Kind:   "private-key",
				Value:  match,
				Reason: "typed PEM/OpenSSH private key header is forbidden in repository",
			})
			continue
		}
		// 通用 BEGIN PRIVATE KEY 出现在 *_test.go 中时，向后检查是否携带真实 base64 密钥体。
		snippetEnd := i + 6
		if snippetEnd > len(lines) {
			snippetEnd = len(lines)
		}
		snippet := strings.Join(lines[i:snippetEnd], "\n")
		// 展开 Go 字符串字面量中的 \n 以便按行检查载荷。
		expanded := strings.ReplaceAll(snippet, `\n`, "\n")
		if hasRealKeyPayload(expanded) {
			out = append(out, Violation{
				Path:   path,
				Line:   i + 1,
				Kind:   "private-key",
				Value:  match,
				Reason: "PEM private key payload is forbidden in repository",
			})
		}
	}
	return out
}

func hasRealKeyPayload(expanded string) bool {
	loc := privateKeyHeaderPattern.FindStringIndex(expanded)
	if loc == nil {
		return false
	}
	rest := expanded[loc[1]:]
	if endIdx := strings.Index(strings.ToUpper(rest), "-----END"); endIdx >= 0 {
		rest = rest[:endIdx]
	}
	for _, seg := range strings.Fields(rest) {
		seg = strings.Trim(seg, "\"'`\\,;)}]")
		if !base64KeyPayloadPattern.MatchString(seg) {
			continue
		}
		if decoded, err := base64.StdEncoding.DecodeString(seg); err == nil && len(decoded) >= 16 {
			return true
		}
		if decoded, err := base64.RawStdEncoding.DecodeString(seg); err == nil && len(decoded) >= 16 {
			return true
		}
		if len(seg) >= 32 {
			return true
		}
	}
	return false
}

func isLikelyBinary(raw []byte) bool {
	checkLen := len(raw)
	if checkLen > 8192 {
		checkLen = 8192
	}
	return bytes.IndexByte(raw[:checkLen], 0) >= 0
}

// ScanRoots 递归扫描给定根目录下的所有 testdata / fixtures 文件、*_test.go 内联字面量（M9）以及全仓私钥头（M8 D1）。
func ScanRoots(roots []string) ([]Violation, int, error) {
	var violations []Violation
	filesChecked := 0

	for _, root := range roots {
		if _, err := os.Stat(root); os.IsNotExist(err) {
			continue
		}
		err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() {
				switch d.Name() {
				case ".git", ".local", "node_modules", "bin", "data", "pb_data":
					return filepath.SkipDir
				}
				sl := filepath.ToSlash(path)
				if strings.HasSuffix(sl, "web/dist") || strings.HasSuffix(sl, "internal/webui/dist") {
					return filepath.SkipDir
				}
				return nil
			}

			sl := filepath.ToSlash(path)
			if isCheckFixturesSelfTest(sl) {
				return nil
			}
			info, sErr := d.Info()
			if sErr != nil {
				return sErr
			}
			// 跳过超大非文本二进制文件（如预构建产物），避免内存抖动。
			if info.Size() > 10*1024*1024 {
				return nil
			}

			raw, rErr := os.ReadFile(path)
			if rErr != nil {
				return rErr
			}
			isTestGo := strings.HasSuffix(sl, "_test.go")

			if isUnderFixtureDir(sl) {
				filesChecked++
				violations = append(violations, ScanContent(path, string(raw))...)
				violations = append(violations, ScanPrivateKeys(path, raw, false)...)
				return nil
			}
			if isTestGo {
				filesChecked++
				v, pErr := ScanGoTestFile(path, raw)
				if pErr != nil {
					return fmt.Errorf("parse %s: %w", path, pErr)
				}
				violations = append(violations, v...)
				violations = append(violations, ScanPrivateKeys(path, raw, true)...)
				return nil
			}
			// 全仓其余非测试文本文件均纳入私钥头检查。
			if !isLikelyBinary(raw) {
				filesChecked++
				violations = append(violations, ScanPrivateKeys(path, raw, false)...)
			}
			return nil
		})
		if err != nil {
			return nil, filesChecked, err
		}
	}
	return violations, filesChecked, nil
}

func isUnderFixtureDir(slashPath string) bool {
	parts := strings.Split(slashPath, "/")
	for _, p := range parts[:len(parts)-1] {
		if p == "testdata" || p == "fixtures" {
			return true
		}
	}
	return false
}

func isCheckFixturesSelfTest(slashPath string) bool {
	return strings.Contains(slashPath, "tools/check-fixtures/") && strings.HasSuffix(slashPath, "_test.go")
}

func main() {
	roots := os.Args[1:]
	if len(roots) == 0 {
		roots = []string{"."}
	}
	violations, checked, err := ScanRoots(roots)
	if err != nil {
		fmt.Fprintf(os.Stderr, "check-fixtures error: %v\n", err)
		os.Exit(1)
	}
	if len(violations) > 0 {
		for _, v := range violations {
			fmt.Fprintln(os.Stderr, v.String())
		}
		fmt.Fprintf(os.Stderr, "FAIL: %d privacy violation(s) found across %d file(s)\n", len(violations), checked)
		os.Exit(1)
	}
	fmt.Printf("Fixture privacy check OK: %d file(s) scanned, 0 violations.\n", checked)
}
