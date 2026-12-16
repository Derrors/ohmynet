package ingress

import (
	"net/netip"
	"strings"
	"sync"
	"time"
)

const (
	basicAuthWindow          = time.Minute
	basicAuthMaxFails        = 10
	basicAuthMaxTrackedIPs   = 4096
	basicAuthPruneInterval   = 30 * time.Second
	basicAuthPruneOpInterval = 256
)

// BasicAuthRateLimiter 按客户端 IP（IPv6 按 /64）统计最近 1 分钟内的 Basic Auth 失败次数；
// 失败达到 10 次后返回 429 Too Many Requests。
// 通过 Acquire/Release 在同一互斥锁内原子完成「限流判定 + 失败计数预占」，消除并发 TOCTOU 竞争；
// 同时通过硬上限（maxTrackedIPs = 4096）与摊销式过期清理防止分布式 IP 洪泛导致 OOM。
type BasicAuthRateLimiter struct {
	now           func() time.Time
	maxTrackedIPs int

	mu        sync.Mutex
	failures  map[string][]time.Time
	lastPrune time.Time
	opsSince  int
}

// NewBasicAuthRateLimiter 创建按 IP 的滑动窗口限流器（默认最多跟踪 4096 个 IP/前缀桶）。
func NewBasicAuthRateLimiter(nowFn func() time.Time) *BasicAuthRateLimiter {
	return NewBasicAuthRateLimiterWithLimit(nowFn, basicAuthMaxTrackedIPs)
}

// NewBasicAuthRateLimiterWithLimit 创建指定最大跟踪桶数的滑动窗口限流器（供测试自定义上限）。
func NewBasicAuthRateLimiterWithLimit(nowFn func() time.Time, maxTrackedIPs int) *BasicAuthRateLimiter {
	if nowFn == nil {
		nowFn = time.Now
	}
	if maxTrackedIPs <= 0 {
		maxTrackedIPs = basicAuthMaxTrackedIPs
	}
	return &BasicAuthRateLimiter{
		now:           nowFn,
		maxTrackedIPs: maxTrackedIPs,
		failures:      make(map[string][]time.Time),
	}
}

// rateLimitKey 将客户端 IP 规范化为限流桶键：IPv4 按单地址计数，IPv6 按 /64 前缀计数（S18）。
func rateLimitKey(clientIP string) string {
	trimmed := strings.TrimSpace(clientIP)
	if ip, err := netip.ParseAddr(trimmed); err == nil {
		ip = ip.Unmap()
		if ip.Is6() {
			return netip.PrefixFrom(ip, 64).Masked().String()
		}
		return ip.String()
	}
	return trimmed
}

// IsLimited 判断该客户端 IP（IPv6 按 /64）在最近 1 分钟内的失败次数是否已达到阈值（>= 10 次）。
func (l *BasicAuthRateLimiter) IsLimited(clientIP string) bool {
	key := rateLimitKey(clientIP)
	now := l.now()
	l.mu.Lock()
	defer l.mu.Unlock()
	kept := pruneTimestamps(l.failures[key], now.Add(-basicAuthWindow))
	if len(kept) == 0 {
		delete(l.failures, key)
		return false
	}
	l.failures[key] = kept
	return len(kept) >= basicAuthMaxFails
}

// Acquire 在单次持锁内原子执行过期裁剪、限流检查与失败槽位预占：
//   - 若窗口内失败（含在途预占）次数已 >= 10，返回 false（立即拒绝 429）；
//   - 否则记录本次时间戳并返回 true；若后续密码校验成功，调用方应调用 Release 退回该槽位。
func (l *BasicAuthRateLimiter) Acquire(clientIP string) bool {
	key := rateLimitKey(clientIP)
	now := l.now()
	cutoff := now.Add(-basicAuthWindow)

	l.mu.Lock()
	defer l.mu.Unlock()

	kept, exists := l.failures[key]
	if exists {
		kept = pruneTimestamps(kept, cutoff)
		if len(kept) >= basicAuthMaxFails {
			l.failures[key] = kept
			return false
		}
	} else if len(l.failures) >= l.maxTrackedIPs {
		l.evictForCapacityLocked(now, cutoff)
	}

	kept = append(kept, now)
	l.failures[key] = kept
	l.maybePruneLocked(now, cutoff)
	return true
}

// Release 在认证成功或非凭据错误时退回一次最近的预占槽位。
func (l *BasicAuthRateLimiter) Release(clientIP string) {
	key := rateLimitKey(clientIP)
	now := l.now()
	cutoff := now.Add(-basicAuthWindow)

	l.mu.Lock()
	defer l.mu.Unlock()

	kept := pruneTimestamps(l.failures[key], cutoff)
	if len(kept) <= 1 {
		delete(l.failures, key)
		return
	}
	l.failures[key] = kept[:len(kept)-1]
}

// RecordFailure 记录一次认证失败并返回记录后是否已超过每分钟 10 次上限。
func (l *BasicAuthRateLimiter) RecordFailure(clientIP string) bool {
	key := rateLimitKey(clientIP)
	now := l.now()
	cutoff := now.Add(-basicAuthWindow)

	l.mu.Lock()
	defer l.mu.Unlock()

	kept, exists := l.failures[key]
	if exists {
		kept = pruneTimestamps(kept, cutoff)
	} else if len(l.failures) >= l.maxTrackedIPs {
		l.evictForCapacityLocked(now, cutoff)
	}
	kept = append(kept, now)
	if len(kept) > basicAuthMaxFails+1 {
		kept = kept[len(kept)-(basicAuthMaxFails+1):]
	}
	l.failures[key] = kept
	l.maybePruneLocked(now, cutoff)
	return len(kept) > basicAuthMaxFails
}

// TrackedCount 返回当前内存中跟踪的 IP/前缀桶数量（用于监控与测试验证边界）。
func (l *BasicAuthRateLimiter) TrackedCount() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.failures)
}

func (l *BasicAuthRateLimiter) maybePruneLocked(now, cutoff time.Time) {
	l.opsSince++
	if l.opsSince < basicAuthPruneOpInterval && !l.lastPrune.IsZero() && now.Sub(l.lastPrune) < basicAuthPruneInterval {
		return
	}
	l.opsSince = 0
	l.lastPrune = now
	l.pruneExpiredAllLocked(cutoff)
}

func (l *BasicAuthRateLimiter) pruneExpiredAllLocked(cutoff time.Time) {
	for k, ts := range l.failures {
		kept := pruneTimestamps(ts, cutoff)
		if len(kept) == 0 {
			delete(l.failures, k)
		} else {
			l.failures[k] = kept
		}
	}
}

// evictForCapacityLocked 在达到 maxTrackedIPs 上限时先清理过期桶，若仍满则批量淘汰 1/8 空间，
// 优先淘汰未达到限流阈值的最久未活跃桶，防止随机 IP 洪泛挤出已被限流的攻击源。
func (l *BasicAuthRateLimiter) evictForCapacityLocked(now, cutoff time.Time) {
	l.pruneExpiredAllLocked(cutoff)
	l.lastPrune = now
	l.opsSince = 0
	if len(l.failures) < l.maxTrackedIPs {
		return
	}
	target := l.maxTrackedIPs - max(l.maxTrackedIPs/8, 1)
	for len(l.failures) > target {
		var oldestUnlockedKey string
		var oldestUnlockedAt time.Time
		var oldestAnyKey string
		var oldestAnyAt time.Time
		for k, ts := range l.failures {
			if len(ts) == 0 {
				delete(l.failures, k)
				continue
			}
			lastAt := ts[len(ts)-1]
			if oldestAnyKey == "" || lastAt.Before(oldestAnyAt) {
				oldestAnyKey = k
				oldestAnyAt = lastAt
			}
			if len(ts) < basicAuthMaxFails && (oldestUnlockedKey == "" || lastAt.Before(oldestUnlockedAt)) {
				oldestUnlockedKey = k
				oldestUnlockedAt = lastAt
			}
		}
		if oldestUnlockedKey != "" {
			delete(l.failures, oldestUnlockedKey)
		} else if oldestAnyKey != "" {
			delete(l.failures, oldestAnyKey)
		} else {
			break
		}
	}
}

func pruneTimestamps(ts []time.Time, cutoff time.Time) []time.Time {
	if len(ts) == 0 {
		return nil
	}
	out := ts[:0]
	for _, t := range ts {
		if t.After(cutoff) {
			out = append(out, t)
		}
	}
	return out
}
