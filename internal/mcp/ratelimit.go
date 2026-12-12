package mcp

import (
	"sync"
	"time"
)

const (
	rateLimitWindow      = time.Minute
	authFailDedupWindow  = time.Minute
	maxTrackedAuthFailIP = 4096
)

// tokenRateLimiter 实现每个 MCP token 滑动 1 分钟窗口的调用限流（D7：默认 60 次/分钟）。
type tokenRateLimiter struct {
	mu      sync.Mutex
	limit   int
	window  time.Duration
	entries map[string][]time.Time
}

func newTokenRateLimiter(limit int, window time.Duration) *tokenRateLimiter {
	if limit <= 0 {
		limit = DefaultRateLimitPerMinute
	}
	if window <= 0 {
		window = rateLimitWindow
	}
	return &tokenRateLimiter{
		limit:   limit,
		window:  window,
		entries: make(map[string][]time.Time),
	}
}

// Allow 判断 tokenID 在 now 时刻是否允许本次调用，超限时返回建议重试等待秒数。
func (l *tokenRateLimiter) Allow(tokenID string, now time.Time) (bool, time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()

	cutoff := now.Add(-l.window)
	history := l.entries[tokenID]
	kept := history[:0]
	for _, ts := range history {
		if ts.After(cutoff) {
			kept = append(kept, ts)
		}
	}
	if len(kept) >= l.limit {
		l.entries[tokenID] = kept
		retryAfter := kept[0].Add(l.window).Sub(now)
		if retryAfter < time.Second {
			retryAfter = time.Second
		}
		return false, retryAfter
	}
	kept = append(kept, now)
	l.entries[tokenID] = kept
	return true, 0
}

// Forget 在 token 被删除时清理其内存计数条目。
func (l *tokenRateLimiter) Forget(tokenID string) {
	l.mu.Lock()
	delete(l.entries, tokenID)
	l.mu.Unlock()
}

// authFailureDeduper 实现按来源 IP 1 分钟去重的认证失败审计抑制器（D8）。
type authFailureDeduper struct {
	mu       sync.Mutex
	window   time.Duration
	lastSeen map[string]time.Time
}

func newAuthFailureDeduper(window time.Duration) *authFailureDeduper {
	if window <= 0 {
		window = authFailDedupWindow
	}
	return &authFailureDeduper{
		window:   window,
		lastSeen: make(map[string]time.Time),
	}
}

// ShouldLog 返回该来源 IP 在当前去重窗口内是否应写入一条认证失败审计日志。
func (d *authFailureDeduper) ShouldLog(ip string, now time.Time) bool {
	if ip == "" {
		ip = "unknown"
	}
	d.mu.Lock()
	defer d.mu.Unlock()

	if prev, ok := d.lastSeen[ip]; ok && now.Sub(prev) < d.window {
		return false
	}
	if len(d.lastSeen) >= maxTrackedAuthFailIP {
		cutoff := now.Add(-d.window)
		for k, ts := range d.lastSeen {
			if ts.Before(cutoff) {
				delete(d.lastSeen, k)
			}
		}
		if len(d.lastSeen) >= maxTrackedAuthFailIP {
			d.lastSeen = make(map[string]time.Time)
		}
	}
	d.lastSeen[ip] = now
	return true
}
