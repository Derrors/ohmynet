package ingress

import (
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/Derrors/ohmynet/internal/netx"
)

var (
	rfc1918Prefixes = []netip.Prefix{
		netip.MustParsePrefix("10.0.0.0/8"),
		netip.MustParsePrefix("172.16.0.0/12"),
		netip.MustParsePrefix("192.168.0.0/16"),
	}
	ipv6ULAPrefix      = netip.MustParsePrefix("fc00::/7")
	ipv6LinkLocalPref  = netip.MustParsePrefix("fe80::/10")
	ipv4LoopbackPrefix = netip.MustParsePrefix("127.0.0.0/8")
	ipv6LoopbackAddr   = netip.MustParseAddr("::1")
)

// LANChecker 实现 M3a §4.5 的 lan_only 访问控制检查：
// - frp 监听上一律拒绝（经由 frp 均为公网访客）；
// - direct 监听上放行 RFC1918、fc00::/7、fe80::/10、回环以及本机网卡当前的全局 IPv6 前缀（自动刷新）。
type LANChecker struct {
	getPrefixes func() ([]netip.Prefix, error)
	cacheTTL    time.Duration
	now         func() time.Time

	mu        sync.Mutex
	cached    []netip.Prefix
	fetchedAt time.Time
}

// NewLANChecker 创建局域网地址校验器。
func NewLANChecker(getPrefixes func() ([]netip.Prefix, error), cacheTTL time.Duration, nowFn func() time.Time) *LANChecker {
	if nowFn == nil {
		nowFn = time.Now
	}
	return &LANChecker{
		getPrefixes: getPrefixes,
		cacheTTL:    cacheTTL,
		now:         nowFn,
	}
}

// Allow 判断来自指定 listenerType 与 clientIP 的请求是否满足 lan_only 策略。
func (c *LANChecker) Allow(listenerType string, clientIP netip.Addr) bool {
	// frp 监听上一律 403，绝不因 PROXY 头声称私网地址而放行。
	if listenerType != ListenerDirect {
		return false
	}
	if !clientIP.IsValid() {
		return false
	}
	ip := clientIP.Unmap()
	// 拒绝 mihomo fake-ip 地址（198.18.0.0/15 与 IPv6 默认段 fc00::/18），防止合成代理地址被误判为局域网客户端；
	// RFC 4193 局域网本地分配的 ULA（fd00::/8）仍正常放行。
	if netx.IsFakeIP(ip) {
		return false
	}

	if ip.Is4() {
		if ipv4LoopbackPrefix.Contains(ip) {
			return true
		}
		for _, pfx := range rfc1918Prefixes {
			if pfx.Contains(ip) {
				return true
			}
		}
		return false
	}

	// IPv6：回环、ULA (fc00::/7)、链路本地 (fe80::/10)
	if ip == ipv6LoopbackAddr || ipv6ULAPrefix.Contains(ip) || ipv6LinkLocalPref.Contains(ip) {
		return true
	}

	// 动态检查本机网卡当前的全局 IPv6 前缀
	for _, pfx := range c.currentGlobalIPv6Prefixes() {
		if pfx.Contains(ip) {
			return true
		}
	}
	return false
}

func (c *LANChecker) currentGlobalIPv6Prefixes() []netip.Prefix {
	if c.getPrefixes == nil {
		return nil
	}
	now := c.now()
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.cacheTTL > 0 && !c.fetchedAt.IsZero() && now.Sub(c.fetchedAt) < c.cacheTTL {
		return c.cached
	}
	prefixes, err := c.getPrefixes()
	if err != nil {
		return c.cached
	}
	c.cached = prefixes
	c.fetchedAt = now
	return c.cached
}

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
