package main

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"io"
	"net/netip"
	"strings"
	"unicode"
	"unicode/utf8"
)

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

type windowMatchSpan struct {
	start int
	end   int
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

	// 1. 逐个前向扫描窗口内所有 MAC 形态，同时记录位置供 IPv6 扫描排除冒号 MAC。
	macSpansInWindow := scanLineWindowMACs(path, lineNo, line, policy, inEmitWindow, emit)
	// 2. IPv4 逐个前向匹配。
	scanLineWindowIPv4s(path, lineNo, line, policy, inEmitWindow, emit)
	// 3. IPv6 逐个前向匹配。
	scanLineWindowIPv6s(path, lineNo, line, policy, macSpansInWindow, inEmitWindow, emit)
}

func scanLineWindowMACs(
	path string,
	lineNo int,
	line string,
	policy scanPolicy,
	inEmitWindow func(end int) bool,
	emit func(Violation),
) map[windowMatchSpan]bool {
	// 不预建 FindAll 索引切片，按窗口内逻辑起止位置去重：
	//   - macSpansInWindow 供后续 IPv6 扫描排除同一位置的冒号 MAC；
	//   - macEmittedSpans 按逻辑位置防止同一位置被重复上报，不同位置出现相同 MAC 则均按位置精确计数（不受分块边界影响）。
	macSpansInWindow := make(map[windowMatchSpan]bool)
	macEmittedSpans := make(map[windowMatchSpan]bool)
	checkMAC := func(val string, start, end int) {
		span := windowMatchSpan{start: start, end: end}
		macSpansInWindow[span] = true
		if !inEmitWindow(end) || macEmittedSpans[span] {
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
	return macSpansInWindow
}

func scanLineWindowIPv4s(
	path string,
	lineNo int,
	line string,
	policy scanPolicy,
	inEmitWindow func(end int) bool,
	emit func(Violation),
) {
	// 前边界排除数字或点号，尾边界排除紧跟数字或「点后面跟数字」。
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
}

func scanLineWindowIPv6s(
	path string,
	lineNo int,
	line string,
	policy scanPolicy,
	macSpansInWindow map[windowMatchSpan]bool,
	inEmitWindow func(end int) bool,
	emit func(Violation),
) {
	// 含 ::ffff:a.b.c.d IPv4-mapped 与大写 2001:DB8:...。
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
		if macSpansInWindow[windowMatchSpan{start: start, end: end}] || clockTimePattern.MatchString(val) {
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
