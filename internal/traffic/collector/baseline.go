// Package collector 实现面向 mihomo /connections 流的连接状态跟踪、增量计算、驱逐与批量刷盘。
//
// Ported from foru17/neko-master@a45e01de4f78 (MIT License):
//   - apps/collector/src/modules/collector/connection-baseline.ts
package collector

import (
	"math"
	"strconv"
	"strings"
	"time"
)

// PreexistingGraceMS 为网关与采集器主机时钟偏差预留的宽限时间（毫秒），与 neko-master 保持一致。
const PreexistingGraceMS int64 = 5_000

// ParseConnectionStartMS 将网关上报的连接启动时间归一化为 Unix 毫秒时间戳。
// 支持 RFC3339 / ISO8601 字符串（mihomo start）以及浮点/整型秒或毫秒。无法解析或 <=0 时返回 (0, false)。
func ParseConnectionStartMS(value any) (int64, bool) {
	switch v := value.(type) {
	case nil:
		return 0, false
	case int:
		return normalizeEpochNumber(float64(v))
	case int64:
		return normalizeEpochNumber(float64(v))
	case float64:
		return normalizeEpochNumber(v)
	case string:
		s := strings.TrimSpace(v)
		if s == "" {
			return 0, false
		}
		for _, layout := range []string{
			time.RFC3339Nano,
			time.RFC3339,
			"2006-01-02T15:04:05.999999999Z0700",
			"2006-01-02T15:04:05Z0700",
			"2006-01-02 15:04:05.999999999Z07:00",
			"2006-01-02 15:04:05Z07:00",
		} {
			if t, err := time.Parse(layout, s); err == nil {
				ms := t.UTC().UnixMilli()
				if ms > 0 {
					return ms, true
				}
				return 0, false
			}
		}
		if num, err := strconv.ParseFloat(s, 64); err == nil {
			return normalizeEpochNumber(num)
		}
		return 0, false
	default:
		return 0, false
	}
}

func normalizeEpochNumber(v float64) (int64, bool) {
	if math.IsNaN(v) || math.IsInf(v, 0) || v <= 0 {
		return 0, false
	}
	if v < 1e12 {
		return int64(math.Round(v * 1000)), true
	}
	return int64(math.Round(v)), true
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
