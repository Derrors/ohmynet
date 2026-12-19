// Package collector 实现面向 mihomo /connections 流的连接状态跟踪、增量计算、驱逐与批量刷盘。
//
// Ported from foru17/neko-master@a45e01de4f78 (MIT License):
//   - apps/collector/src/modules/collector/connection-baseline.ts
package collector

import (
	"math"
	"strings"
	"time"
)

// PreexistingGraceMS 为网关与采集器主机时钟偏差预留的宽限时间（毫秒），与 neko-master 保持一致。
const PreexistingGraceMS int64 = 5_000

const (
	// epochSecondsUpperBound 区分秒级与毫秒级 Unix 时间戳的阈值（1e12）。
	epochSecondsUpperBoundInt64 int64   = 1_000_000_000_000
	epochSecondsUpperBoundFloat float64 = 1e12
	// maxDecimalStartLen 限制数值字符串解析扫描长度，保证最坏工作量严格有界。
	maxDecimalStartLen = 128
	// decimalSigBufSize 足以覆盖 int64 最大值（19 位）及十分位半进位判定，完全栈上分配。
	decimalSigBufSize = 24
)

// ParseConnectionStartMS 将网关上报的连接启动时间按统一规则归一化为正 Unix 毫秒时间戳。
// 所有受支持表示（RFC3339/ISO8601、整型、浮点及十进制/科学计数法字符串）均采用同一
// 「半远离零舍入（round half away from zero）至整数毫秒，结果须落于 [1, math.MaxInt64]」口径；
// 无法解析、非有限值、舍入后 <=0 或越界时返回 (0, false)。
func ParseConnectionStartMS(value any) (int64, bool) {
	switch v := value.(type) {
	case nil:
		return 0, false
	case int:
		return normalizeEpochInt64(int64(v))
	case int64:
		return normalizeEpochInt64(v)
	case float64:
		return normalizeEpochNumber(v)
	case string:
		s := strings.TrimSpace(v)
		if s == "" {
			return 0, false
		}
		// 所有 RFC3339 / ISO8601 日期时间均含 ':'，纯数值表示绝不含 ':'；分流避免数值快路径空跑日期解析。
		if strings.IndexByte(s, ':') >= 0 {
			for _, layout := range []string{
				time.RFC3339Nano,
				time.RFC3339,
				"2006-01-02T15:04:05.999999999Z0700",
				"2006-01-02T15:04:05Z0700",
				"2006-01-02 15:04:05.999999999Z07:00",
				"2006-01-02 15:04:05Z07:00",
			} {
				if t, err := time.Parse(layout, s); err == nil {
					return timeToRoundedUnixMilli(t)
				}
			}
			return 0, false
		}
		return parseDecimalEpochMS(s)
	default:
		return 0, false
	}
}

// timeToRoundedUnixMilli 按与数值表示完全一致的半远离零舍入规则将时间转为正 Unix 毫秒。
func timeToRoundedUnixMilli(t time.Time) (int64, bool) {
	sec := t.Unix()
	if sec < 0 {
		return 0, false
	}
	nsec := int64(t.Nanosecond())
	msPart := nsec / 1_000_000
	if nsec%1_000_000 >= 500_000 {
		msPart++
	}
	if sec > (math.MaxInt64-msPart)/1000 {
		return 0, false
	}
	ms := sec*1000 + msPart
	if ms <= 0 {
		return 0, false
	}
	return ms, true
}

func normalizeEpochInt64(v int64) (int64, bool) {
	if v <= 0 {
		return 0, false
	}
	if v < epochSecondsUpperBoundInt64 {
		// v < 1e12，乘以 1000 后最大 < 1e15，远小于 math.MaxInt64，绝不溢出。
		return v * 1000, true
	}
	return v, true
}

// normalizeEpochNumber 对有限正 float64 直接基于 IEEE-754 精确二进制表示 m * 2^e 完成单次
// 半远离零舍入（零堆分配、避免 v*1000 后再 math.Round 导致的半毫秒二次舍入误差）。
func normalizeEpochNumber(v float64) (int64, bool) {
	if math.IsNaN(v) || math.IsInf(v, 0) || v <= 0 {
		return 0, false
	}
	bits := math.Float64bits(v)
	rawExp := int((bits >> 52) & 0x7ff)
	frac := bits & ((1 << 52) - 1)
	var mant uint64
	var exp int
	if rawExp == 0 {
		// 非规格化正浮点数：v = frac * 2^(-1074)
		mant = frac
		exp = -1074
	} else {
		// 规格化正浮点数：v = (2^52 + frac) * 2^(rawExp - 1075)
		mant = (uint64(1) << 52) | frac
		exp = rawExp - 1075
	}

	mul := uint64(1)
	if v < epochSecondsUpperBoundFloat {
		mul = 1000
	}
	// mant < 2^53 且 mul <= 1000 < 2^10，故 prod = mant * mul < 2^63，绝无 uint64 溢出与精度损失。
	prod := mant * mul

	if exp >= 0 {
		if exp >= 63 || prod > uint64(math.MaxInt64)>>uint(exp) {
			return 0, false
		}
		ms := prod << uint(exp)
		if ms == 0 {
			return 0, false
		}
		return int64(ms), true
	}

	shift := uint(-exp)
	// prod < 2^63，当 shift >= 64 时 prod / 2^shift < 0.5，半远离零舍入恒为 0。
	if shift >= 64 {
		return 0, false
	}
	quot := prod >> shift
	// 二进制分数 rem / 2^shift >= 1/2 当且仅当 prod 的第 (shift-1) 位为 1。
	halfBit := (prod >> (shift - 1)) & 1
	val := quot + halfBit
	if val == 0 || val > math.MaxInt64 {
		return 0, false
	}
	return int64(val), true
}

// parseDecimalEpochMS 直接在十进制数字层面解析整数、小数与科学计数法表示（零堆分配、长度有界），
// 消除 2^53 以上整数在 .0/科学计数法下经 float64 中转导致的精度漂移，并与时间表示共用同一半远离零舍入规则。
func parseDecimalEpochMS(s string) (int64, bool) {
	n := len(s)
	if n == 0 || n > maxDecimalStartLen {
		return 0, false
	}
	i := 0
	if s[i] == '+' {
		i++
	} else if s[i] == '-' {
		return 0, false
	}
	if i >= n {
		return 0, false
	}

	var sig [decimalSigBufSize]byte
	sigLen := 0
	hasDigit := false
	seenDot := false
	hasNonZero := false
	// mag 为最高位非零数字对应的 10 进制阶（10^mag <= v < 10^(mag+1)）。
	var mag int64

	for i < n {
		c := s[i]
		if c >= '0' && c <= '9' {
			hasDigit = true
			if !hasNonZero {
				if c != '0' {
					hasNonZero = true
					sig[0] = c
					sigLen = 1
					if seenDot {
						mag--
					} else {
						mag = 0
					}
				} else if seenDot {
					mag--
				}
			} else {
				if sigLen < decimalSigBufSize {
					sig[sigLen] = c
					sigLen++
				}
				if !seenDot {
					mag++
				}
			}
			i++
			continue
		}
		if c == '.' && !seenDot {
			seenDot = true
			i++
			continue
		}
		break
	}

	if !hasDigit {
		return 0, false
	}

	if i < n {
		if s[i] != 'e' && s[i] != 'E' {
			return 0, false
		}
		i++
		if i >= n {
			return 0, false
		}
		expNeg := false
		if s[i] == '+' {
			i++
		} else if s[i] == '-' {
			expNeg = true
			i++
		}
		if i >= n || s[i] < '0' || s[i] > '9' {
			return 0, false
		}
		var expVal int64
		const maxExpClamp = 10_000
		for i < n {
			c := s[i]
			if c < '0' || c > '9' {
				return 0, false
			}
			if expVal < maxExpClamp {
				expVal = expVal*10 + int64(c-'0')
			}
			i++
		}
		if expNeg {
			mag -= expVal
		} else {
			mag += expVal
		}
	}

	if !hasNonZero {
		return 0, false
	}

	// 因 10^mag <= v < 10^(mag+1)，v < 1e12 当且仅当 mag < 12。
	msMag := mag
	if mag < 12 {
		msMag += 3
	}
	if msMag < -1 || msMag > 18 {
		return 0, false
	}
	if msMag == -1 {
		if sig[0] >= '5' {
			return 1, true
		}
		return 0, false
	}

	intLen := int(msMag) + 1
	var val uint64
	for idx := 0; idx < intLen; idx++ {
		var d uint64
		if idx < sigLen {
			d = uint64(sig[idx] - '0')
		}
		val = val*10 + d
		if val > math.MaxInt64 {
			return 0, false
		}
	}
	if intLen < sigLen && sig[intLen] >= '5' {
		if val == math.MaxInt64 {
			return 0, false
		}
		val++
	}
	if val == 0 {
		return 0, false
	}
	return int64(val), true
}

// IsPreexistingConnection 判断连接是否在采集器启动之前即已存在。
// 若缺少或无法解析启动时间，返回 false（保留首次快照计入行为，不丢弃流量）。
func IsPreexistingConnection(startValue any, collectorStartedAtMS int64) bool {
	startMS, ok := ParseConnectionStartMS(startValue)
	if !ok {
		return false
	}
	return startMS < collectorStartedAtMS-PreexistingGraceMS
}
