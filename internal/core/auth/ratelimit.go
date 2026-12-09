// Package auth 提供 ohmynet 用户初始化、登录认证与失败限流能力。
package auth

import (
	"strings"
	"sync"
	"time"
)

const (
	// DefaultMaxAccountFailures 同一账号连续登录失败触发限流的阈值。
	DefaultMaxAccountFailures = 5
	// DefaultMaxIPFailures 同一来源 IP 连续登录失败触发限流的阈值。
	DefaultMaxIPFailures = 10
	// DefaultFailureWindow 连续失败统计的时间窗口。
	DefaultFailureWindow = 15 * time.Minute
	// DefaultLockoutDuration 触发限流后的锁定时长。
	DefaultLockoutDuration = 15 * time.Minute
)

// LimiterConfig 配置登录失败限流参数。
type LimiterConfig struct {
	MaxAccountFailures int
	MaxIPFailures      int
	FailureWindow      time.Duration
	LockoutDuration    time.Duration
	Now                func() time.Time
}

type failureState struct {
	count        int
	windowStart  time.Time
	lockedUntil  time.Time
	lastActivity time.Time
}

// LoginLimiter 按账号与来源 IP 分别统计连续登录失败并在超限时拒绝尝试。
type LoginLimiter struct {
	mu                 sync.Mutex
	maxAccountFailures int
	maxIPFailures      int
	failureWindow      time.Duration
	lockoutDuration    time.Duration
	now                func() time.Time

	accounts map[string]*failureState
	ips      map[string]*failureState
}

// NewLoginLimiter 创建登录限流器；零值配置使用默认常量。
func NewLoginLimiter(cfg LimiterConfig) *LoginLimiter {
	if cfg.MaxAccountFailures <= 0 {
		cfg.MaxAccountFailures = DefaultMaxAccountFailures
	}
	if cfg.MaxIPFailures <= 0 {
		cfg.MaxIPFailures = DefaultMaxIPFailures
	}
	if cfg.FailureWindow <= 0 {
		cfg.FailureWindow = DefaultFailureWindow
	}
	if cfg.LockoutDuration <= 0 {
		cfg.LockoutDuration = DefaultLockoutDuration
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	return &LoginLimiter{
		maxAccountFailures: cfg.MaxAccountFailures,
		maxIPFailures:      cfg.MaxIPFailures,
		failureWindow:      cfg.FailureWindow,
		lockoutDuration:    cfg.LockoutDuration,
		now:                cfg.Now,
		accounts:           make(map[string]*failureState),
		ips:                make(map[string]*failureState),
	}
}

// Allow 判断当前账号与 IP 是否允许尝试登录；若被限流返回剩余锁定时间。
func (l *LoginLimiter) Allow(account, ip string) (bool, time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()

	now := l.now()
	var maxRetry time.Duration

	if key := normalizeAccount(account); key != "" {
		if retry := l.checkLocked(l.accounts, key, now); retry > maxRetry {
			maxRetry = retry
		}
	}
	if key := strings.TrimSpace(ip); key != "" {
		if retry := l.checkLocked(l.ips, key, now); retry > maxRetry {
			maxRetry = retry
		}
	}

	if maxRetry > 0 {
		return false, maxRetry
	}
	return true, 0
}

// RecordFailure 记录一次登录失败。
func (l *LoginLimiter) RecordFailure(account, ip string) {
	l.mu.Lock()
	defer l.mu.Unlock()

	now := l.now()
	if key := normalizeAccount(account); key != "" {
		l.record(l.accounts, key, l.maxAccountFailures, now)
	}
	if key := strings.TrimSpace(ip); key != "" {
		l.record(l.ips, key, l.maxIPFailures, now)
	}
	l.pruneExpiredLocked(now)
}

// RecordSuccess 登录成功后清除该账号的失败计数。
func (l *LoginLimiter) RecordSuccess(account, _ string) {
	l.mu.Lock()
	defer l.mu.Unlock()

	if key := normalizeAccount(account); key != "" {
		delete(l.accounts, key)
	}
}

func (l *LoginLimiter) checkLocked(store map[string]*failureState, key string, now time.Time) time.Duration {
	st, ok := store[key]
	if !ok {
		return 0
	}
	if !st.lockedUntil.IsZero() {
		if now.Before(st.lockedUntil) {
			return st.lockedUntil.Sub(now)
		}
		// 锁定已过期，清理状态。
		delete(store, key)
		return 0
	}
	if now.Sub(st.windowStart) > l.failureWindow {
		delete(store, key)
	}
	return 0
}

func (l *LoginLimiter) record(store map[string]*failureState, key string, limit int, now time.Time) {
	st, ok := store[key]
	if !ok || now.Sub(st.windowStart) > l.failureWindow || (!st.lockedUntil.IsZero() && !now.Before(st.lockedUntil)) {
		st = &failureState{
			count:        0,
			windowStart:  now,
			lastActivity: now,
		}
		store[key] = st
	}
	st.count++
	st.lastActivity = now
	if st.count >= limit {
		st.lockedUntil = now.Add(l.lockoutDuration)
	}
}

func (l *LoginLimiter) pruneExpiredLocked(now time.Time) {
	// 控制内存增长：只在记录数较大时清理过期桶。
	if len(l.accounts)+len(l.ips) < 256 {
		return
	}
	maxAge := l.failureWindow + l.lockoutDuration
	for k, st := range l.accounts {
		if now.Sub(st.lastActivity) > maxAge && now.After(st.lockedUntil) {
			delete(l.accounts, k)
		}
	}
	for k, st := range l.ips {
		if now.Sub(st.lastActivity) > maxAge && now.After(st.lockedUntil) {
			delete(l.ips, k)
		}
	}
}

func normalizeAccount(account string) string {
	return strings.ToLower(strings.TrimSpace(account))
}
