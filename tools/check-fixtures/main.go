// Command check-fixtures 扫描全仓非二进制文本文件（含 testdata/fixtures、Go/前端源码与测试、
// Markdown 文档、i18n 语言包、部署与构建配置以及依赖锁文件私钥头），按分层策略强制拦截
// 非保留 IPv4/IPv6 地址、非占位 MAC 地址、未跟随符号链接/特殊文件以及任何 PEM/OpenSSH/PGP 私钥头，
// 纳入 make lint 与 CI。
package main

import (
	"bytes"
	"fmt"
	"io"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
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
