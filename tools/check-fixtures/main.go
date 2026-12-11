// Command check-fixtures 扫描指定目录下所有 testdata / fixtures 文件，
// 强制拦截任何非保留 IPv4/IPv6 地址与非本地管理占位 MAC（02:00:00:xx:xx:xx），纳入 make lint（M5 §4.4 / §7 #11）。
package main

import (
	"bufio"
	"fmt"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

var (
	// 匹配四段点分十进制 IPv4 形态（排除前后为字母/数字/点号的版本号如 1.0.0.1 中的前段）
	ipv4Pattern = regexp.MustCompile(`(?:^|[^0-9A-Za-z.])((?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3})(?:$|[^0-9A-Za-z.])`)
	// 匹配完整或压缩 IPv6 形态（至少含两个冒号，排除时间戳 HH:MM:SS）
	ipv6Pattern = regexp.MustCompile(`(?:^|[^0-9A-Fa-f:])([0-9A-Fa-f]{0,4}(?::[0-9A-Fa-f]{0,4}){2,7})(?:$|[^0-9A-Fa-f:])`)
	// 匹配 MAC 地址形态（aa:bb:cc:dd:ee:ff 或 aa-bb-cc-dd-ee-ff）
	macPattern = regexp.MustCompile(`(?i)(?:^|[^0-9A-Fa-f])([0-9A-Fa-f]{2}(?:[:-][0-9A-Fa-f]{2}){5})(?:$|[^0-9A-Fa-f])`)
	// 匹配纯时间 HH:MM:SS（如 12:34:56），避免被误判为 IPv6
	clockTimePattern = regexp.MustCompile(`^\d{1,2}:\d{2}:\d{2}$`)

	allowedIPv4Prefixes = []netip.Prefix{
		netip.MustParsePrefix("192.0.2.0/24"),    // RFC 5737 TEST-NET-1
		netip.MustParsePrefix("198.51.100.0/24"), // RFC 5737 TEST-NET-2
		netip.MustParsePrefix("203.0.113.0/24"),  // RFC 5737 TEST-NET-3
		netip.MustParsePrefix("192.168.1.0/24"),  // CLAUDE.md 允许的内网示例段
		netip.MustParsePrefix("127.0.0.0/8"),     // 回环
		netip.MustParsePrefix("0.0.0.0/32"),      // 未指定占位
		netip.MustParsePrefix("255.255.255.0/24"),
	}
	allowedIPv6Prefixes = []netip.Prefix{
		netip.MustParsePrefix("2001:db8::/32"), // RFC 3849 文档地址段
		netip.MustParsePrefix("::1/128"),
		netip.MustParsePrefix("::/128"),
	}
)

// Violation 表示单条 fixture 隐私违规项。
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

// IsAllowedFixtureMAC 判断 MAC 是否为脱敏占位本地管理地址（02:00:00:xx:xx:xx / 00:00:00:00:00:00）。
func IsAllowedFixtureMAC(raw string) bool {
	norm := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(raw), "-", ":"))
	if norm == "00:00:00:00:00:00" || norm == "ff:ff:ff:ff:ff:ff" {
		return true
	}
	return strings.HasPrefix(norm, "02:00:00:")
}

// ScanContent 扫描单份文本内容，返回全部非保留 IP 或非占位 MAC 违规记录。
func ScanContent(path, content string) []Violation {
	var out []Violation
	sc := bufio.NewScanner(strings.NewReader(content))
	sc.Buffer(make([]byte, 0, 16*1024), 1024*1024)
	lineNo := 0
	for sc.Scan() {
		lineNo++
		line := sc.Text()

		// 先收集本行所有 MAC 形态，避免被 IPv6 正则重复匹配
		macSpans := macPattern.FindAllStringSubmatch(line, -1)
		macSet := make(map[string]bool, len(macSpans))
		for _, m := range macSpans {
			val := m[1]
			macSet[val] = true
			if !IsAllowedFixtureMAC(val) {
				out = append(out, Violation{
					Path:   path,
					Line:   lineNo,
					Kind:   "mac",
					Value:  val,
					Reason: "fixture MAC must be sanitized to 02:00:00:xx:xx:xx",
				})
			}
		}

		for _, m := range ipv4Pattern.FindAllStringSubmatch(line, -1) {
			val := m[1]
			if ip, err := netip.ParseAddr(val); err == nil && !IsAllowedFixtureIP(ip) {
				out = append(out, Violation{
					Path:   path,
					Line:   lineNo,
					Kind:   "ipv4",
					Value:  val,
					Reason: "fixture IPv4 must use RFC 5737 (192.0.2/198.51.100/203.0.113) or 192.168.1.0/24",
				})
			}
		}

		for _, m := range ipv6Pattern.FindAllStringSubmatch(line, -1) {
			val := m[1]
			if macSet[val] || clockTimePattern.MatchString(val) {
				continue
			}
			// 至少含 :: 或 3 个以上冒号才按 IPv6 解析
			if !strings.Contains(val, "::") && strings.Count(val, ":") < 3 {
				continue
			}
			if ip, err := netip.ParseAddr(val); err == nil && ip.Is6() && !IsAllowedFixtureIP(ip) {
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
	return out
}

// ScanRoots 递归扫描给定根目录下的所有 testdata 与 fixtures 子目录。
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
				return nil
			}
			if !isUnderFixtureDir(path) {
				return nil
			}
			raw, rErr := os.ReadFile(path)
			if rErr != nil {
				return rErr
			}
			filesChecked++
			violations = append(violations, ScanContent(path, string(raw))...)
			return nil
		})
		if err != nil {
			return nil, filesChecked, err
		}
	}
	return violations, filesChecked, nil
}

func isUnderFixtureDir(path string) bool {
	parts := strings.Split(filepath.ToSlash(path), "/")
	for _, p := range parts[:len(parts)-1] {
		if p == "testdata" || p == "fixtures" {
			return true
		}
	}
	return false
}

func main() {
	roots := os.Args[1:]
	if len(roots) == 0 {
		roots = []string{"internal/device/adapter"}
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
		fmt.Fprintf(os.Stderr, "FAIL: %d privacy violation(s) found across %d fixture file(s)\n", len(violations), checked)
		os.Exit(1)
	}
	fmt.Printf("Fixture privacy check OK: %d file(s) scanned, 0 violations.\n", checked)
}
