// Command check-fixtures 扫描全仓非二进制文本文件（含 testdata/fixtures、Go/前端源码与测试、
// Markdown 文档、i18n 语言包、部署与构建配置以及依赖锁文件私钥头），按分层策略强制拦截
// 非保留 IPv4/IPv6 地址、非占位 MAC 地址、未跟随符号链接/特殊文件以及任何 PEM/OpenSSH/PGP 私钥头，
// 纳入 make lint 与 CI。
package main

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"unicode"
	"unicode/utf8"
)

const defaultMaxDiagnosticValueBytes = 128

type scanLimits struct {
	streamChunkBytes     int
	streamTailMargin     int
	maxStreamFileBytes   int64
	maxASTFileBytes      int64
	maxDiagnosticSamples int
}

var defaultScanLimits = scanLimits{
	streamChunkBytes:     64 * 1024,
	streamTailMargin:     128,
	maxStreamFileBytes:   64 * 1024 * 1024,
	maxASTFileBytes:      16 * 1024 * 1024,
	maxDiagnosticSamples: 200,
}

// ScanReport 保存有界诊断样本、精确总违规数与截断状态，防止多违规大文件导致结果集与输出无界增长。
type ScanReport struct {
	Samples         []Violation
	TotalViolations int
	Truncated       bool
	SampleLimit     int
	FilesChecked    int
}

func cloneBoundedDiagnosticValue(s string, maxBytes int) string {
	if maxBytes > 0 && len(s) > maxBytes {
		return strings.Clone(s[:maxBytes]) + "..."
	}
	return strings.Clone(s)
}

func (r *ScanReport) record(v Violation) {
	r.TotalViolations++
	if r.SampleLimit > 0 && len(r.Samples) >= r.SampleLimit {
		r.Truncated = true
		return
	}
	v.Value = cloneBoundedDiagnosticValue(v.Value, defaultMaxDiagnosticValueBytes)
	r.Samples = append(r.Samples, v)
}

type scanPolicy int

const (
	// policyStrictFixture 适用于 testdata/、fixtures/ 以及 *_test.go / *.test.ts(x) 中的多行或结构化内联 fixture：
	// 执行最严格的 IsAllowedFixtureIP + IsAllowedFixtureMAC 允许名单，绝不接受整行 check-fixtures:ignore 豁免。
	policyStrictFixture scanPolicy = iota

	// policyTestVector 适用于 *_test.go、*.test.ts、*.test.tsx 中的单行测试向量与测试注释：
	// 放行 IANA 特殊用途协议边界段（testSpecialIPv4Prefixes / testSpecialIPv6Prefixes）、
	// 本地管理/组播测试 MAC，并支持同行 `check-fixtures:ignore` 显式豁免注释。
	policyTestVector

	// policyGeneralText 适用于生产源码、Markdown 文档、i18n 语言包、部署与构建配置等非测试文本文件：
	// 除严格允许名单外，仅放行带标准 CIDR 前缀长度的保留网段基址、标准组播协议地址以及固定全局协议常量；
	// 任何落入保留网段的具体主机地址、非保留公网 IP 或非占位 MAC 一律报错拦截，不接受整行 ignore 豁免。
	policyGeneralText
)

var (
	// IPv4 前尾边界均在代码中显式检查（不消费分隔符，避免单字符分隔的相邻地址漏检），
	// 前边界排除数字与点号（从而捕获 <td>IP203.0.113.10</td> 形态），
	// 尾边界排除紧跟数字或「点后面跟数字」（从而捕获句末 203.0.113.10.）。
	ipv4Pattern = regexp.MustCompile(`((?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3})`)

	// IPv6 形态（优先匹配 IPv4-mapped 如 ::ffff:192.168.1.50，再匹配常规压缩/完整 IPv6）；
	// 前尾边界在代码中显式检查，避免相邻地址共用单个分隔符时漏检。
	ipv6Pattern = regexp.MustCompile(`((?:[0-9A-Fa-f]{0,4}:){2,6}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}|[0-9A-Fa-f]{0,4}(?::[0-9A-Fa-f]{0,4}){2,7})`)

	// 覆盖冒号/短横线 MAC、Cisco 点分 MAC（0000.5e00.5301）与无分隔 12 位大写十六进制 MAC（00005E005301）；
	// 前尾边界在代码中显式检查，避免单字符分隔的相邻 MAC 漏检。
	macSepPattern   = regexp.MustCompile(`(?i)([0-9A-Fa-f]{2}(?:[:-][0-9A-Fa-f]{2}){5}|[0-9A-Fa-f]{4}\.[0-9A-Fa-f]{4}\.[0-9A-Fa-f]{4})`)
	macNoSepPattern = regexp.MustCompile(`([0-9A-F]{12})`)

	// 匹配纯时间 HH:MM:SS（如 12:34:56），避免被误判为 IPv6。
	clockTimePattern = regexp.MustCompile(`^\d{1,2}:\d{2}:\d{2}$`)

	// 拦截任何 PEM / OpenSSH / PGP 私钥头（使用 -{5} 避免源码自身触发）。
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

	// 仅在 *_test.go / *.test.ts(x) 的单行非 fixture 测试向量（如 SSRF/IP 分类测试）中放行的 IANA 特殊用途协议边界段，
	// 绝不放宽 testdata/、fixtures/ 或内联多行/结构化 fixture 的严格允许名单。
	testSpecialIPv4Prefixes = []netip.Prefix{
		netip.MustParsePrefix("0.0.0.0/8"),
		netip.MustParsePrefix("10.0.0.0/8"),
		netip.MustParsePrefix("100.64.0.0/10"),
		netip.MustParsePrefix("169.254.0.0/16"),
		netip.MustParsePrefix("172.16.0.0/12"),
		netip.MustParsePrefix("192.0.0.0/24"),
		netip.MustParsePrefix("192.88.99.0/24"), // RFC 7526 Deprecated 6to4 Relay Anycast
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
		netip.MustParsePrefix("2001:2::/48"),
		netip.MustParsePrefix("2001:10::/28"),
		netip.MustParsePrefix("2001:20::/28"),
		netip.MustParsePrefix("2002::/16"),
		netip.MustParsePrefix("fc00::/7"),
		netip.MustParsePrefix("fe80::/10"),
		netip.MustParsePrefix("fec0::/10"),
		netip.MustParsePrefix("ff00::/8"),
	}

	// 仅在生产源码、文档与 i18n 语言包（policyGeneralText）中精确放行的标准协议 CIDR 保留网段基址
	// （必须同时携带精确网段基址与前缀长度；任何带主机位的具体 IP 或裸地址一律拒绝）。
	allowedProtocolCIDRSet = map[netip.Prefix]struct{}{
		netip.MustParsePrefix("0.0.0.0/8"):         {},
		netip.MustParsePrefix("10.0.0.0/8"):        {},
		netip.MustParsePrefix("100.64.0.0/10"):     {},
		netip.MustParsePrefix("169.254.0.0/16"):    {},
		netip.MustParsePrefix("172.16.0.0/12"):     {},
		netip.MustParsePrefix("192.0.0.0/24"):      {},
		netip.MustParsePrefix("192.88.99.0/24"):    {},
		netip.MustParsePrefix("192.168.0.0/16"):    {},
		netip.MustParsePrefix("198.18.0.0/15"):     {},
		netip.MustParsePrefix("224.0.0.0/4"):       {},
		netip.MustParsePrefix("240.0.0.0/4"):       {},
		netip.MustParsePrefix("::/96"):             {},
		netip.MustParsePrefix("::ffff:0:0/96"):     {},
		netip.MustParsePrefix("::ffff:0:0:0/96"):   {},
		netip.MustParsePrefix("64:ff9b::/96"):      {},
		netip.MustParsePrefix("64:ff9b:1::/48"):    {},
		netip.MustParsePrefix("100::/64"):          {},
		netip.MustParsePrefix("2001::/32"):         {},
		netip.MustParsePrefix("2001:2::/48"):       {},
		netip.MustParsePrefix("2001:10::/28"):      {},
		netip.MustParsePrefix("2001:20::/28"):      {},
		netip.MustParsePrefix("2002::/16"):         {},
		netip.MustParsePrefix("fc00::/7"):          {},
		netip.MustParsePrefix("fc00::/18"):         {},
		netip.MustParsePrefix("fd00:ec2::254/128"): {}, // AWS IPv6 IMDS SSRF 阻断常量
		netip.MustParsePrefix("fe80::/10"):         {},
		netip.MustParsePrefix("fe80::/64"):         {},
		netip.MustParsePrefix("fec0::/10"):         {},
		netip.MustParsePrefix("ff00::/8"):          {},
	}

	// 仅在生产源码、文档与 i18n 语言包（policyGeneralText）中精确放行的固定协议地址：
	// 标准组播协议地址（SSDP/mDNS）、云元数据 SSRF 阻断常量与默认公共 DNS IPv6 上游。
	allowedProtocolIPSet = map[netip.Addr]struct{}{
		netip.MustParseAddr("239.255.255.250"): {}, // SSDP IPv4 组播
		netip.MustParseAddr("224.0.0.251"):     {}, // mDNS IPv4 组播
		netip.MustParseAddr("ff02::c"):         {}, // SSDP IPv6 链路本地组播
		netip.MustParseAddr("ff05::c"):         {}, // SSDP IPv6 站点本地组播
		netip.MustParseAddr("ff02::fb"):        {}, // mDNS IPv6 链路本地组播
		netip.MustParseAddr("169.254.169.254"): {}, // AWS/GCP/Azure 云元数据 SSRF 阻断常量
		netip.MustParseAddr("100.100.100.200"): {}, // 阿里云元数据 SSRF 阻断常量
		netip.MustParseAddr("2400:3200::1"):    {}, // 阿里公共 DNS IPv6 上游
	}
)

// Violation 表示单条隐私、私钥头或文件安全违规记录。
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

func isAllowedProtocolCIDR(line string, start, end int) bool {
	if end >= len(line) || line[end] != '/' {
		return false
	}
	maskEnd := end + 1
	for maskEnd < len(line) && isASCIIDigit(line[maskEnd]) {
		maskEnd++
	}
	if maskEnd == end+1 {
		return false
	}
	pfx, err := netip.ParsePrefix(line[start:maskEnd])
	if err != nil {
		return false
	}
	// 必须是规范网段基址（禁止携带主机位的地址）
	if pfx.Addr() != pfx.Masked().Addr() {
		return false
	}
	_, ok := allowedProtocolCIDRSet[pfx]
	return ok
}

func isAllowedProtocolIP(ip netip.Addr) bool {
	_, ok := allowedProtocolIPSet[ip.Unmap()]
	return ok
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

// streamWindowFunc 在有界滑动窗口上回调：仅对结束偏移落入 (minEmitEnd, maxEmitEnd] 的匹配产生报告，
// 保证跨块边界的 IP/CIDR/MAC/UUID/私钥头既不漏检也不重复报告。
type streamWindowFunc func(lineNo int, window string, baseOff, minEmitEnd, maxEmitEnd int64)

// scanBoundedStream 使用固定大小的滑动窗口流式扫描任意行长的文本输入，避免单行过长导致无界内存增长；
// 当文件总字节数超过 lim.maxStreamFileBytes 时返回显式错误，绝不静默跳过。
func scanBoundedStream(r io.Reader, baseLine int, lim scanLimits, fn streamWindowFunc) error {
	chunkBytes := lim.streamChunkBytes
	if chunkBytes <= 0 {
		chunkBytes = defaultScanLimits.streamChunkBytes
	}
	tailMargin := lim.streamTailMargin
	if tailMargin <= 0 {
		tailMargin = defaultScanLimits.streamTailMargin
	}
	keep := 2 * tailMargin
	if chunkBytes <= keep {
		chunkBytes = keep + 64
	}

	backing := make([]byte, 0, chunkBytes*2)
	buf := backing[:0]
	readTmp := make([]byte, chunkBytes)
	lineNo := baseLine
	var lineBaseOff int64
	var emittedEnd int64
	var totalRead int64

	for {
		n, readErr := r.Read(readTmp)
		if n > 0 {
			totalRead += int64(n)
			if lim.maxStreamFileBytes > 0 && totalRead > lim.maxStreamFileBytes {
				return fmt.Errorf("exceeds stream scan size limit (%d bytes)", lim.maxStreamFileBytes)
			}
			buf = append(buf, readTmp[:n]...)

			for {
				if nl := bytes.IndexByte(buf, '\n'); nl >= 0 {
					lineBytes := buf[:nl]
					if len(lineBytes) > 0 && lineBytes[len(lineBytes)-1] == '\r' {
						lineBytes = lineBytes[:len(lineBytes)-1]
					}
					maxEnd := lineBaseOff + int64(len(lineBytes))
					fn(lineNo, string(lineBytes), lineBaseOff, emittedEnd, maxEnd)
					buf = buf[nl+1:]
					lineNo++
					lineBaseOff = 0
					emittedEnd = 0
					continue
				}
				if len(buf) >= chunkBytes {
					finalizeLen := len(buf) - tailMargin
					maxEnd := lineBaseOff + int64(finalizeLen)
					fn(lineNo, string(buf), lineBaseOff, emittedEnd, maxEnd)
					emittedEnd = maxEnd
					drop := len(buf) - keep
					if drop > 0 {
						nKeep := copy(backing[:cap(backing)], buf[drop:])
						buf = backing[:nKeep]
						lineBaseOff += int64(drop)
					}
				}
				break
			}

			// 将未完结行残余搬回 backing 头部，保证底层数组永不超出固定上限。
			if len(buf) == 0 {
				buf = backing[:0]
			} else if &buf[0] != &backing[:cap(backing)][0] {
				nLeft := copy(backing[:cap(backing)], buf)
				buf = backing[:nLeft]
			}
		}

		if readErr == io.EOF {
			if len(buf) > 0 {
				lineBytes := buf
				if lineBytes[len(lineBytes)-1] == '\r' {
					lineBytes = lineBytes[:len(lineBytes)-1]
				}
				maxEnd := lineBaseOff + int64(len(lineBytes))
				fn(lineNo, string(lineBytes), lineBaseOff, emittedEnd, maxEnd)
			}
			return nil
		}
		if readErr != nil {
			return readErr
		}
	}
}

// isUUIDPrefix24 检查恰好 24 字节是否匹配标准 UUID 前四段（8-4-4-4-），O(1) 避免在长行上反复扫描行首。
func isUUIDPrefix24(s string) bool {
	if len(s) != 24 {
		return false
	}
	for i := 0; i < 24; i++ {
		switch i {
		case 8, 13, 18, 23:
			if s[i] != '-' {
				return false
			}
		default:
			if !isASCIIHex(s[i]) {
				return false
			}
		}
	}
	return true
}

func emitScanContentWithLimits(path, content string, baseLine int, policy scanPolicy, ignoredLines map[int]bool, lim scanLimits, emit func(Violation), onWindow func(int)) {
	lineNo := baseLine
	for {
		nl := strings.IndexByte(content, '\n')
		var line string
		if nl >= 0 {
			line = strings.TrimRight(content[:nl], "\r")
		} else {
			line = strings.TrimRight(content, "\r")
		}
		if len(line) > 0 || nl >= 0 {
			emitScanLineBounded(path, lineNo, line, policy, ignoredLines, lim, emit, onWindow)
		}
		if nl < 0 {
			break
		}
		content = content[nl+1:]
		lineNo++
	}
}

func emitScanLineBounded(path string, lineNo int, line string, policy scanPolicy, ignoredLines map[int]bool, lim scanLimits, emit func(Violation), onWindow func(int)) {
	chunkSize := lim.streamChunkBytes
	if chunkSize <= 0 {
		chunkSize = defaultScanLimits.streamChunkBytes
	}
	tailMargin := lim.streamTailMargin
	if tailMargin <= 0 {
		tailMargin = defaultScanLimits.streamTailMargin
	}
	if tailMargin*4 > chunkSize {
		tailMargin = chunkSize / 4
	}
	if len(line) <= chunkSize {
		if onWindow != nil {
			onWindow(len(line))
		}
		emitScanLineWindowWithPolicy(path, lineNo, line, 0, -1, int64(len(line)), policy, ignoredLines, emit)
		return
	}
	keep := tailMargin * 2
	var emittedUpTo int64 = -1
	for base := 0; base < len(line); {
		end := base + chunkSize
		if end > len(line) {
			end = len(line)
		}
		window := line[base:end]
		if onWindow != nil {
			onWindow(len(window))
		}
		var maxEmitEnd int64
		if end == len(line) {
			maxEmitEnd = int64(len(line))
		} else {
			maxEmitEnd = int64(end - tailMargin)
		}
		emitScanLineWindowWithPolicy(path, lineNo, window, int64(base), emittedUpTo, maxEmitEnd, policy, ignoredLines, emit)
		if maxEmitEnd > emittedUpTo {
			emittedUpTo = maxEmitEnd
		}
		if end == len(line) {
			break
		}
		base = end - keep
	}
}

func emitScanLineWindowWithPolicy(path string, lineNo int, line string, baseOff, minEmitEnd, maxEmitEnd int64, policy scanPolicy, ignoredLines map[int]bool, emit func(Violation)) {
	// 仅单行测试向量（policyTestVector）允许同行 check-fixtures:ignore 豁免；
	// 严格 fixture（policyStrictFixture）与非测试文本（policyGeneralText）绝不接受整行豁免。
	if policy == policyTestVector && ignoredLines[lineNo] {
		return
	}

	inEmitWindow := func(end int) bool {
		absEnd := baseOff + int64(end)
		return absEnd > minEmitEnd && absEnd <= maxEmitEnd
	}

	// 1. 逐个前向扫描窗口内所有 MAC 形态（不预建 FindAll 索引切片），按窗口内逻辑起止位置去重：
	//    - macSpansInWindow 供后续 IPv6 扫描排除同一位置的冒号 MAC；
	//    - macEmittedSpans 按逻辑位置防止同一位置被重复上报，不同位置出现相同 MAC 则均按位置精确计数（不受分块边界影响）。
	type matchSpan struct {
		start int
		end   int
	}
	macSpansInWindow := make(map[matchSpan]bool)
	macEmittedSpans := make(map[matchSpan]bool)
	checkMAC := func(val string, start, end int) {
		span := matchSpan{start: start, end: end}
		macSpansInWindow[span] = true
		if !inEmitWindow(end) {
			return
		}
		if macEmittedSpans[span] {
			return
		}
		macEmittedSpans[span] = true
		ok := IsAllowedFixtureMAC(val)
		if !ok && policy == policyTestVector {
			ok = isAllowedTestNonFixtureMAC(val)
		}
		if !ok {
			emit(Violation{
				Path:   path,
				Line:   lineNo,
				Kind:   "mac",
				Value:  val,
				Reason: "MAC address must use sanitized 02:00:00:xx:xx:xx or RFC 7042 00:00:5e:00:53:xx",
			})
		}
	}

	for pos := 0; pos < len(line); {
		idx := macSepPattern.FindStringSubmatchIndex(line[pos:])
		if idx == nil {
			break
		}
		start, end := pos+idx[2], pos+idx[3]
		if idx[1] <= 0 {
			pos++
		} else {
			pos += idx[1]
		}
		if start > 0 && isASCIIHex(line[start-1]) {
			continue
		}
		if end < len(line) && isASCIIHex(line[end]) {
			continue
		}
		checkMAC(line[start:end], start, end)
	}
	for pos := 0; pos < len(line); {
		idx := macNoSepPattern.FindStringSubmatchIndex(line[pos:])
		if idx == nil {
			break
		}
		start, end := pos+idx[2], pos+idx[3]
		if idx[1] <= 0 {
			pos++
		} else {
			pos += idx[1]
		}
		if start > 0 && isASCIIAlnum(line[start-1]) {
			continue
		}
		if end < len(line) && isASCIIAlnum(line[end]) {
			continue
		}
		val := line[start:end]
		if !hasDigitAndHexLetter(val) {
			continue
		}
		// 仅检查紧邻的 24 字节固定范围（标准 UUID 8-4-4-4- 前缀），O(1) 排除 Aliyun RequestId 等误报。
		if start >= 24 && isUUIDPrefix24(line[start-24:start]) {
			continue
		}
		checkMAC(val, start, end)
	}

	// 2. IPv4 逐个前向匹配：前边界排除数字或点号，尾边界排除紧跟数字或「点后面跟数字」。
	for pos := 0; pos < len(line); {
		idx := ipv4Pattern.FindStringSubmatchIndex(line[pos:])
		if idx == nil {
			break
		}
		start, end := pos+idx[2], pos+idx[3]
		if idx[1] <= 0 {
			pos++
		} else {
			pos += idx[1]
		}
		if !inEmitWindow(end) {
			continue
		}
		if start > 0 && (isASCIIDigit(line[start-1]) || line[start-1] == '.') {
			continue
		}
		if end < len(line) && isASCIIDigit(line[end]) {
			continue
		}
		if end+1 < len(line) && line[end] == '.' && isASCIIDigit(line[end+1]) {
			continue
		}
		val := line[start:end]
		if ip, err := netip.ParseAddr(val); err == nil {
			ok := IsAllowedFixtureIP(ip)
			if !ok {
				switch policy {
				case policyTestVector:
					ok = isAllowedSpecialTestIP(ip)
				case policyGeneralText:
					ok = isAllowedProtocolCIDR(line, start, end) || isAllowedProtocolIP(ip)
				}
			}
			if !ok {
				emit(Violation{
					Path:   path,
					Line:   lineNo,
					Kind:   "ipv4",
					Value:  val,
					Reason: "IPv4 must use RFC 5737 (192.0.2/198.51.100/203.0.113), CLAUDE.md public DNS, 127.0.0.1, or 192.168.1.0/24",
				})
			}
		}
	}

	// 3. IPv6 逐个前向匹配（含 ::ffff:a.b.c.d IPv4-mapped 与大写 2001:DB8:...）。
	for pos := 0; pos < len(line); {
		idx := ipv6Pattern.FindStringSubmatchIndex(line[pos:])
		if idx == nil {
			break
		}
		start, end := pos+idx[2], pos+idx[3]
		if idx[1] <= 0 {
			pos++
		} else {
			pos += idx[1]
		}
		if !inEmitWindow(end) {
			continue
		}
		if start > 0 && (isASCIIHex(line[start-1]) || line[start-1] == ':') {
			continue
		}
		if end < len(line) && (isASCIIHex(line[end]) || line[end] == ':') {
			continue
		}
		val := line[start:end]
		if macSpansInWindow[matchSpan{start: start, end: end}] || clockTimePattern.MatchString(val) {
			continue
		}
		if !strings.Contains(val, "::") && strings.Count(val, ":") < 3 {
			continue
		}
		// 排除紧跟 ASCII 字母的编程语言双冒号标识符（如 file::memory:、navigation.tsx::child）。
		if end < len(line) && isASCIILetter(line[end]) {
			continue
		}
		// 排除紧跟 .<digit> 的截断片段，以及符号占位写法（如 ::ffff:a.b.c.d）。
		if !strings.Contains(val, ".") && end+1 < len(line) && line[end] == '.' && (isASCIIDigit(line[end+1]) || isASCIILetter(line[end+1])) {
			continue
		}
		if ip, err := netip.ParseAddr(val); err == nil && ip.Is6() {
			ok := IsAllowedFixtureIP(ip)
			if !ok {
				switch policy {
				case policyTestVector:
					ok = isAllowedSpecialTestIP(ip)
				case policyGeneralText:
					ok = isAllowedProtocolCIDR(line, start, end) || isAllowedProtocolIP(ip)
				}
			}
			if !ok {
				emit(Violation{
					Path:   path,
					Line:   lineNo,
					Kind:   "ipv6",
					Value:  val,
					Reason: "IPv6 must use RFC 3849 (2001:db8::/32)",
				})
			}
		}
	}
}

func isASCIIDigit(b byte) bool {
	return b >= '0' && b <= '9'
}

func isASCIILetter(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
}

func isASCIIHex(b byte) bool {
	return isASCIIDigit(b) || (b >= 'a' && b <= 'f') || (b >= 'A' && b <= 'F')
}

func isASCIIAlnum(b byte) bool {
	return isASCIIDigit(b) || isASCIILetter(b)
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

// emitGoTestFileWithLimits 解析单个 *_test.go 中的字符串字面量与注释，按有界窗口逐个前向匹配并直接流式回调至 emit：
//   - 原始反引号字面量、多行字面量或含 XML/HTML/JSON/HTTP 载荷的内联 fixture 使用与 testdata/ 相同的严格允许名单
//     （不接受 check-fixtures:ignore 整行豁免）；
//   - 其余单行字面量与注释采用单行测试向量策略，拦截非保留公网 IP、非 192.168.1.0/24 私网 IP 与真实厂商 MAC；
//   - 仅单行测试向量支持同行 `// check-fixtures:ignore` 显式豁免注释。
func emitGoTestFileWithLimits(path string, src []byte, lim scanLimits, emit func(Violation), onWindow func(int)) error {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, path, src, parser.ParseComments)
	if err != nil {
		return err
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

	for _, cg := range f.Comments {
		for _, c := range cg.List {
			startLine := fset.Position(c.Pos()).Line
			emitScanContentWithLimits(path, c.Text, startLine, policyTestVector, ignoredLines, lim, emit, onWindow)
		}
	}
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
		isFixture := isInlineFixtureLiteral(lit.Value, val)
		if !isFixture && ignoredLines[startLine] && startLine == endLine {
			return true
		}
		policy := policyTestVector
		var lineIgnores map[int]bool
		if isFixture {
			policy = policyStrictFixture
		} else {
			lineIgnores = ignoredLines
		}
		emitScanContentWithLimits(path, val, startLine, policy, lineIgnores, lim, emit, onWindow)
		return true
	})
	return nil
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

// emitTSTestFileWithLimits 扫描前端 *.test.ts / *.test.tsx 测试文件，按有界窗口逐个前向匹配并直接流式回调至 emit：
//   - 模板字面量、多行字符串、结构化载荷字面量、对象字面量（如 mock 响应对象）内的值以及非字符串/JSX 文本
//     执行最严格的 policyStrictFixture 策略（不接受整行 check-fixtures:ignore 豁免）；
//   - 对象字面量之外的单行字符串测试向量与注释执行 policyTestVector 策略，支持同行 `check-fixtures:ignore`。
func emitTSTestFileWithLimits(path string, src []byte, lim scanLimits, emit func(Violation), onWindow func(int)) {
	type tsSpan struct {
		text      string
		startLine int
		policy    scanPolicy
	}

	s := string(src)
	n := len(s)
	ignoredLines := make(map[int]bool)
	var spans []tsSpan

	// braceStack 记录当前所处的每一层 `{` 是否为对象字面量（true=对象字面量，false=语句块）。
	var braceStack []bool
	inObjectLiteral := func() bool {
		return len(braceStack) > 0 && braceStack[len(braceStack)-1]
	}

	// prevSig 表示上一个非空白、非注释的有意义记号类型（用于区分 `{` 是否对象字面量以及 `/` 是否正则字面量）。
	prevSig := ""
	line := 1
	var codeBuf strings.Builder
	codeStartLine := 1
	flushCodeBuf := func() {
		if codeBuf.Len() == 0 {
			return
		}
		text := codeBuf.String()
		codeBuf.Reset()
		if strings.TrimSpace(text) != "" {
			spans = append(spans, tsSpan{text: text, startLine: codeStartLine, policy: policyStrictFixture})
		}
	}

	isIdentChar := func(b byte) bool {
		return isASCIILetter(b) || isASCIIDigit(b) || b == '_' || b == '$'
	}
	canPrecedeObjectBrace := func(tok string) bool {
		switch tok {
		case "", "(", "[", "{", ",", "=", ":", "?", "return", "yield", "await", "case", "&&", "||", "??":
			return true
		}
		return false
	}
	canPrecedeRegex := func(tok string) bool {
		switch tok {
		case "", "(", "[", "{", ",", "=", ":", ";", "!", "&", "|", "?", "+", "-", "*", "%", "^", "~", "<", ">",
			"return", "case", "typeof", "void", "delete", "in", "instanceof", "of", "=>", "&&", "||", "??":
			return true
		}
		return false
	}

	for i := 0; i < n; {
		c := s[i]

		// 行注释 //...
		if c == '/' && i+1 < n && s[i+1] == '/' {
			flushCodeBuf()
			start := i
			startLine := line
			i += 2
			for i < n && s[i] != '\n' {
				i++
			}
			comment := s[start:i]
			if strings.Contains(comment, "check-fixtures:ignore") {
				ignoredLines[startLine] = true
			}
			spans = append(spans, tsSpan{text: comment, startLine: startLine, policy: policyTestVector})
			continue
		}

		// 块注释 /* ... */
		if c == '/' && i+1 < n && s[i+1] == '*' {
			flushCodeBuf()
			start := i
			startLine := line
			i += 2
			for i < n {
				if s[i] == '*' && i+1 < n && s[i+1] == '/' {
					i += 2
					break
				}
				if s[i] == '\n' {
					line++
				}
				i++
			}
			comment := s[start:i]
			if strings.Contains(comment, "check-fixtures:ignore") {
				for l := startLine; l <= line; l++ {
					ignoredLines[l] = true
				}
			}
			spans = append(spans, tsSpan{text: comment, startLine: startLine, policy: policyTestVector})
			continue
		}

		// 单引号或双引号字符串字面量
		if c == '\'' || c == '"' {
			flushCodeBuf()
			quote := c
			startLine := line
			i++
			var sb strings.Builder
			for i < n {
				ch := s[i]
				if ch == '\\' && i+1 < n {
					next := s[i+1]
					switch next {
					case 'n':
						sb.WriteByte('\n')
					case 'r':
						sb.WriteByte('\r')
					case 't':
						sb.WriteByte('\t')
					default:
						sb.WriteByte(next)
					}
					if next == '\n' {
						line++
					}
					i += 2
					continue
				}
				if ch == quote {
					i++
					break
				}
				if ch == '\n' {
					line++
				}
				sb.WriteByte(ch)
				i++
			}
			val := sb.String()
			policy := policyTestVector
			if inObjectLiteral() || isInlineFixtureLiteral(string(quote), val) {
				policy = policyStrictFixture
			}
			spans = append(spans, tsSpan{text: val, startLine: startLine, policy: policy})
			prevSig = "STR"
			continue
		}

		// 反引号模板字面量（整段按严格 fixture 策略扫描）
		if c == '`' {
			flushCodeBuf()
			startLine := line
			i++
			var sb strings.Builder
			for i < n {
				ch := s[i]
				if ch == '\\' && i+1 < n {
					next := s[i+1]
					if next == '\n' {
						line++
					}
					sb.WriteByte(next)
					i += 2
					continue
				}
				if ch == '`' {
					i++
					break
				}
				if ch == '\n' {
					line++
				}
				sb.WriteByte(ch)
				i++
			}
			spans = append(spans, tsSpan{text: sb.String(), startLine: startLine, policy: policyStrictFixture})
			prevSig = "STR"
			continue
		}

		// JS/TS 正则字面量 /.../，避免内部引号或花括号破坏词法状态
		if c == '/' && canPrecedeRegex(prevSig) {
			flushCodeBuf()
			startLine := line
			start := i
			i++
			inClass := false
			closed := false
			for i < n && s[i] != '\n' {
				ch := s[i]
				if ch == '\\' && i+1 < n && s[i+1] != '\n' {
					i += 2
					continue
				}
				if ch == '[' {
					inClass = true
				} else if ch == ']' {
					inClass = false
				} else if ch == '/' && !inClass {
					i++
					for i < n && isASCIILetter(s[i]) {
						i++
					}
					closed = true
					break
				}
				i++
			}
			if closed {
				spans = append(spans, tsSpan{text: s[start:i], startLine: startLine, policy: policyTestVector})
				prevSig = "REGEX"
				continue
			}
			i = start + 1
			prevSig = "/"
			continue
		}

		// 普通代码/JSX 文本字符
		if codeBuf.Len() == 0 {
			codeStartLine = line
		}
		codeBuf.WriteByte(c)

		if c == '\n' {
			line++
			i++
			continue
		}
		if c == ' ' || c == '\t' || c == '\r' {
			i++
			continue
		}
		if c == '{' {
			braceStack = append(braceStack, canPrecedeObjectBrace(prevSig))
			prevSig = "{"
			i++
			continue
		}
		if c == '}' {
			if len(braceStack) > 0 {
				braceStack = braceStack[:len(braceStack)-1]
			}
			prevSig = "}"
			i++
			continue
		}
		if c == '=' && i+1 < n && s[i+1] == '>' {
			codeBuf.WriteByte('>')
			prevSig = "=>"
			i += 2
			continue
		}
		if (c == '&' && i+1 < n && s[i+1] == '&') ||
			(c == '|' && i+1 < n && s[i+1] == '|') ||
			(c == '?' && i+1 < n && s[i+1] == '?') {
			codeBuf.WriteByte(s[i+1])
			prevSig = s[i : i+2]
			i += 2
			continue
		}
		if isASCIILetter(c) || c == '_' || c == '$' {
			start := i
			i++
			for i < n && isIdentChar(s[i]) {
				codeBuf.WriteByte(s[i])
				i++
			}
			prevSig = s[start:i]
			continue
		}
		prevSig = string(c)
		i++
	}
	flushCodeBuf()

	for _, sp := range spans {
		var lineIgnores map[int]bool
		if sp.policy == policyTestVector {
			lineIgnores = ignoredLines
		}
		emitScanContentWithLimits(path, sp.text, sp.startLine, sp.policy, lineIgnores, lim, emit, onWindow)
	}
}

type privateKeyScanStats struct {
	headerRegexCalls    int
	payloadBytesScanned int
}

// emitPrivateKeysWithStats 单次前向扫描文件内容中的 PEM / OpenSSH / PGP 私钥头，发现违规后直接流式回调至 emit。
// 每次仅向前预读下一个私钥头位置且直接复用（不预建 FindAll 位置切片）；
// 对 Go 测试文件中的通用 BEGIN PRIVATE KEY，仅检查当前头到下一个头（且最多跨 6 行、遇到 -----END 即停）之间的专属区间，
// 保证整文件 O(N) 前向工作量，同一批后缀字节绝不被多个头重复扫描。
func emitPrivateKeysWithStats(path string, raw []byte, isGoTestFile bool, emit func(Violation), stats *privateKeyScanStats) {
	if len(raw) == 0 || isLikelyBinary(raw) {
		return
	}
	content := string(raw)

	findNext := func(from int) []int {
		if from >= len(content) {
			return nil
		}
		if stats != nil {
			stats.headerRegexCalls++
		}
		loc := privateKeyHeaderPattern.FindStringIndex(content[from:])
		if loc == nil {
			return nil
		}
		return []int{from + loc[0], from + loc[1]}
	}

	loc := findNext(0)
	if loc == nil {
		return
	}

	lineNo := 1
	countedUpTo := 0
	for loc != nil {
		matchStart, matchEnd := loc[0], loc[1]
		lineNo += strings.Count(content[countedUpTo:matchStart], "\n")
		countedUpTo = matchStart
		match := content[matchStart:matchEnd]

		if !isGoTestFile {
			emit(Violation{
				Path:   path,
				Line:   lineNo,
				Kind:   "private-key",
				Value:  match,
				Reason: "PEM/OpenSSH private key header is forbidden in repository",
			})
			loc = findNext(matchEnd)
			continue
		}
		if typedPrivateKeyHeaderPattern.MatchString(match) {
			emit(Violation{
				Path:   path,
				Line:   lineNo,
				Kind:   "private-key",
				Value:  match,
				Reason: "typed PEM/OpenSSH private key header is forbidden in repository",
			})
			loc = findNext(matchEnd)
			continue
		}
		nextLoc := findNext(matchEnd)
		segLimit := len(content)
		if nextLoc != nil && nextLoc[0] < segLimit {
			segLimit = nextLoc[0]
		}
		seg := takeUpToLines(content[matchEnd:segLimit], 6)
		if hasRealKeyPayloadInSegment(seg, stats) {
			emit(Violation{
				Path:   path,
				Line:   lineNo,
				Kind:   "private-key",
				Value:  match,
				Reason: "PEM private key payload is forbidden in repository",
			})
		}
		loc = nextLoc
	}
}

func takeUpToLines(s string, maxLines int) string {
	if maxLines <= 0 {
		return ""
	}
	lines := 0
	for i := 0; i < len(s); i++ {
		if s[i] == '\n' {
			lines++
			if lines >= maxLines {
				return s[:i]
			}
		}
	}
	return s
}

func emitPrivateKeyWindowNonTest(path string, lineNo int, window string, baseOff, minEmitEnd, maxEmitEnd int64, emit func(Violation)) {
	for pos := 0; pos < len(window); {
		idx := privateKeyHeaderPattern.FindStringIndex(window[pos:])
		if idx == nil {
			break
		}
		start, end := pos+idx[0], pos+idx[1]
		if idx[1] <= 0 {
			pos++
		} else {
			pos = end
		}
		absEnd := baseOff + int64(end)
		if absEnd <= minEmitEnd || absEnd > maxEmitEnd {
			continue
		}
		emit(Violation{
			Path:   path,
			Line:   lineNo,
			Kind:   "private-key",
			Value:  window[start:end],
			Reason: "PEM/OpenSSH private key header is forbidden in repository",
		})
	}
}

func indexEndMarkerFold(s string) int {
	const needle = "-----END"
	for i := 0; i+len(needle) <= len(s); i++ {
		if s[i] == '-' && strings.EqualFold(s[i:i+len(needle)], needle) {
			return i
		}
	}
	return -1
}

func payloadSepLenAt(s string, i int) int {
	b := s[i]
	if b < utf8.RuneSelf {
		switch b {
		case ' ', '\t', '\r', '\n', '\v', '\f':
			return 1
		case '\\':
			if i+1 < len(s) {
				switch s[i+1] {
				case 'n', 'r', 't':
					return 2
				}
			}
		}
		return 0
	}
	r, size := utf8.DecodeRuneInString(s[i:])
	if unicode.IsSpace(r) {
		return size
	}
	return 0
}

func hasRealKeyPayloadInSegment(seg string, stats *privateKeyScanStats) bool {
	if endIdx := indexEndMarkerFold(seg); endIdx >= 0 {
		if stats != nil {
			stats.payloadBytesScanned += endIdx + len("-----END")
		}
		seg = seg[:endIdx]
	} else if stats != nil {
		stats.payloadBytesScanned += len(seg)
	}
	for i := 0; i < len(seg); {
		if sepLen := payloadSepLenAt(seg, i); sepLen > 0 {
			i += sepLen
			continue
		}
		start := i
		for i < len(seg) {
			if payloadSepLenAt(seg, i) > 0 {
				break
			}
			if seg[i] < utf8.RuneSelf {
				i++
			} else {
				_, size := utf8.DecodeRuneInString(seg[i:])
				i += size
			}
		}
		tok := strings.Trim(seg[start:i], "\"'`\\,;)}]")
		if !base64KeyPayloadPattern.MatchString(tok) {
			continue
		}
		if decoded, err := base64.StdEncoding.DecodeString(tok); err == nil && len(decoded) >= 16 {
			return true
		}
		if decoded, err := base64.RawStdEncoding.DecodeString(tok); err == nil && len(decoded) >= 16 {
			return true
		}
		if len(tok) >= 32 {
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

func openRegularNoFollow(path string) (*os.File, os.FileInfo, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, nil, err
	}
	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, nil, err
	}
	if !info.Mode().IsRegular() {
		_ = f.Close()
		return nil, nil, fmt.Errorf("non-regular file %s (%s)", path, info.Mode().String())
	}
	return f, info, nil
}

func readBoundedWholeFile(r io.Reader, knownSize, maxBytes int64, path string) ([]byte, error) {
	if maxBytes > 0 && knownSize > maxBytes {
		return nil, fmt.Errorf("file %s (%d bytes) exceeds whole-file parse size limit (%d bytes)", path, knownSize, maxBytes)
	}
	if maxBytes <= 0 {
		return io.ReadAll(r)
	}
	raw, err := io.ReadAll(io.LimitReader(r, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(raw)) > maxBytes {
		return nil, fmt.Errorf("file %s exceeds whole-file parse size limit (%d bytes)", path, maxBytes)
	}
	return raw, nil
}

// ScanRoots 递归扫描给定根目录下的全仓非二进制文本文件（按 fixture / 测试向量 / 非测试文本 / 锁文件私钥头分层策略）。
// 对符号链接不跟随（直接按路径报违规），不打开 FIFO/设备等非普通文件；通用文本采用有界滑动窗口完整流式扫描，
// AST/词法整文件解析分支在读取前与读取过程中均强制校验上限，诊断结果仅保留有限短样本并统计总数，绝不静默跳过。
func ScanRoots(roots []string) (ScanReport, error) {
	return scanRootsWithLimits(roots, defaultScanLimits)
}

func scanRootsWithLimits(roots []string, lim scanLimits) (ScanReport, error) {
	report := ScanReport{
		SampleLimit: lim.maxDiagnosticSamples,
	}

	for _, root := range roots {
		if _, err := os.Stat(root); os.IsNotExist(err) {
			continue
		}
		cleanRoot := filepath.Clean(root)
		err := filepath.WalkDir(cleanRoot, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			// 统一跳过 Git 元数据：既包含常规仓库的 .git/ 目录，也包含 detached worktree 的 .git 普通指针文件。
			if d.Name() == ".git" {
				if d.IsDir() {
					return filepath.SkipDir
				}
				return nil
			}
			if d.IsDir() {
				switch d.Name() {
				case ".local", "node_modules", "bin", "data", "pb_data":
					return filepath.SkipDir
				}
				sl := filepath.ToSlash(path)
				if strings.HasSuffix(sl, "web/dist") || strings.HasSuffix(sl, "internal/webui/dist") {
					return filepath.SkipDir
				}
				return nil
			}

			// 打开前严格按 lstat 类型判定，禁止跟随符号链接或打开 FIFO/socket/设备文件。
			mode := d.Type()
			if path != cleanRoot && mode&os.ModeSymlink != 0 {
				report.record(Violation{
					Path:   path,
					Line:   1,
					Kind:   "symlink",
					Value:  filepath.ToSlash(path),
					Reason: "symbolic links are not followed by check-fixtures",
				})
				return nil
			}
			if !mode.IsRegular() {
				report.record(Violation{
					Path:   path,
					Line:   1,
					Kind:   "special-file",
					Value:  filepath.ToSlash(path),
					Reason: fmt.Sprintf("non-regular file (%s) cannot be opened for text scanning", mode.String()),
				})
				return nil
			}

			sl := filepath.ToSlash(path)
			if isCheckFixturesSelfTest(sl) {
				return nil
			}

			f, info, oErr := openRegularNoFollow(path)
			if oErr != nil {
				return fmt.Errorf("open %s: %w", path, oErr)
			}
			defer f.Close()

			// 先嗅探前 8 KiB 判断是否为二进制文件；二进制文件跳过，文本文件按有界策略完整扫描或显式报超限错。
			head := make([]byte, 8192)
			n, rErr := io.ReadFull(f, head)
			if rErr != nil && rErr != io.EOF && rErr != io.ErrUnexpectedEOF {
				return fmt.Errorf("read %s: %w", path, rErr)
			}
			head = head[:n]
			if isLikelyBinary(head) {
				return nil
			}

			fullReader := io.MultiReader(bytes.NewReader(head), f)
			report.FilesChecked++

			switch {
			case isLockfile(sl):
				// 依赖锁文件跳过哈希引发的 IP/MAC 误报，但仍完整执行私钥头零容忍检查。
				if lim.maxStreamFileBytes > 0 && info.Size() > lim.maxStreamFileBytes {
					return fmt.Errorf("scan %s: exceeds stream scan size limit (%d bytes)", path, lim.maxStreamFileBytes)
				}
				if sErr := scanBoundedStream(fullReader, 1, lim, func(lineNo int, window string, baseOff, minEmitEnd, maxEmitEnd int64) {
					emitPrivateKeyWindowNonTest(path, lineNo, window, baseOff, minEmitEnd, maxEmitEnd, report.record)
				}); sErr != nil {
					return fmt.Errorf("scan %s: %w", path, sErr)
				}
			case isUnderFixtureDir(sl):
				if lim.maxStreamFileBytes > 0 && info.Size() > lim.maxStreamFileBytes {
					return fmt.Errorf("scan %s: exceeds stream scan size limit (%d bytes)", path, lim.maxStreamFileBytes)
				}
				if sErr := scanBoundedStream(fullReader, 1, lim, func(lineNo int, window string, baseOff, minEmitEnd, maxEmitEnd int64) {
					emitScanLineWindowWithPolicy(path, lineNo, window, baseOff, minEmitEnd, maxEmitEnd, policyStrictFixture, nil, report.record)
					emitPrivateKeyWindowNonTest(path, lineNo, window, baseOff, minEmitEnd, maxEmitEnd, report.record)
				}); sErr != nil {
					return fmt.Errorf("scan %s: %w", path, sErr)
				}
			case strings.HasSuffix(sl, "_test.go"):
				raw, readErr := readBoundedWholeFile(fullReader, info.Size(), lim.maxASTFileBytes, path)
				if readErr != nil {
					return fmt.Errorf("read %s: %w", path, readErr)
				}
				if pErr := emitGoTestFileWithLimits(path, raw, lim, report.record, nil); pErr != nil {
					return fmt.Errorf("parse %s: %w", path, pErr)
				}
				emitPrivateKeysWithStats(path, raw, true, report.record, nil)
			case isTSTestFile(sl):
				raw, readErr := readBoundedWholeFile(fullReader, info.Size(), lim.maxASTFileBytes, path)
				if readErr != nil {
					return fmt.Errorf("read %s: %w", path, readErr)
				}
				emitTSTestFileWithLimits(path, raw, lim, report.record, nil)
				emitPrivateKeysWithStats(path, raw, false, report.record, nil)
			default:
				if lim.maxStreamFileBytes > 0 && info.Size() > lim.maxStreamFileBytes {
					return fmt.Errorf("scan %s: exceeds stream scan size limit (%d bytes)", path, lim.maxStreamFileBytes)
				}
				if sErr := scanBoundedStream(fullReader, 1, lim, func(lineNo int, window string, baseOff, minEmitEnd, maxEmitEnd int64) {
					emitScanLineWindowWithPolicy(path, lineNo, window, baseOff, minEmitEnd, maxEmitEnd, policyGeneralText, nil, report.record)
					emitPrivateKeyWindowNonTest(path, lineNo, window, baseOff, minEmitEnd, maxEmitEnd, report.record)
				}); sErr != nil {
					return fmt.Errorf("scan %s: %w", path, sErr)
				}
			}
			return nil
		})
		if err != nil {
			return report, err
		}
	}
	return report, nil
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

func isTSTestFile(slashPath string) bool {
	return strings.HasSuffix(slashPath, ".test.ts") || strings.HasSuffix(slashPath, ".test.tsx")
}

func isLockfile(slashPath string) bool {
	base := filepath.Base(slashPath)
	return base == "go.sum" || base == "pnpm-lock.yaml"
}

func isCheckFixturesSelfTest(slashPath string) bool {
	return strings.Contains(slashPath, "tools/check-fixtures/") && strings.HasSuffix(slashPath, "_test.go")
}

func writeScanResult(stdout, stderr io.Writer, report ScanReport) int {
	if report.TotalViolations > 0 {
		for _, v := range report.Samples {
			fmt.Fprintln(stderr, v.String())
		}
		if report.Truncated {
			fmt.Fprintf(stderr, "... truncated: showing %d of %d total privacy violation(s) (sample limit=%d)\n",
				len(report.Samples), report.TotalViolations, report.SampleLimit)
		}
		fmt.Fprintf(stderr, "FAIL: %d privacy violation(s) found across %d file(s)\n", report.TotalViolations, report.FilesChecked)
		return 1
	}
	fmt.Fprintf(stdout, "Fixture privacy check OK: %d file(s) scanned, 0 violations.\n", report.FilesChecked)
	return 0
}

func main() {
	roots := os.Args[1:]
	if len(roots) == 0 {
		roots = []string{"."}
	}
	report, err := ScanRoots(roots)
	if err != nil {
		fmt.Fprintf(os.Stderr, "check-fixtures error: %v\n", err)
		os.Exit(1)
	}
	os.Exit(writeScanResult(os.Stdout, os.Stderr, report))
}
