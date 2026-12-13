// Package auth 提供 ohmynet 用户初始化、登录认证、角色鉴权与原子失败限流能力。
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
	// DefaultMaxTrackedKeys 单个限流维度（账号/IP）在内存中最多跟踪的键数量上限，防止分布式洪泛 OOM。
	DefaultMaxTrackedKeys = 4096
	// pruneInterval 为摊销式过期扫描的最小时间间隔，避免每次请求持锁全表扫描导致 O(N²) CPU 放大。
	pruneInterval = 30 * time.Second
	// pruneOpInterval 为在无时间推进（如高频洪泛）时每多少次写入触发一次摊销清理。
	pruneOpInterval = 256
)

// LimiterConfig 配置登录失败限流参数。
type LimiterConfig struct {
	MaxAccountFailures int
	MaxIPFailures      int
	MaxTrackedKeys     int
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

// LoginLimiter 按账号与来源 IP 分别统计连续登录尝试并在超限时拒绝。
// 通过 Acquire 在同一互斥锁内原子完成「锁定检查 + 预扣计数」，避免并发请求绕过限流；
// 同时通过硬上限（MaxTrackedKeys）与摊销式淘汰防止分布式 IP/账号洪泛造成内存无界增长或锁内 O(N²) 退化。
type LoginLimiter struct {
	mu                 sync.Mutex
	maxAccountFailures int
	maxIPFailures      int
	maxTrackedKeys     int
	failureWindow      time.Duration
	lockoutDuration    time.Duration
	now                func() time.Time

	accounts  map[string]*failureState
	ips       map[string]*failureState
	lastPrune time.Time
	opsSince  int
}

// NewLoginLimiter 创建登录限流器；零值配置使用默认常量。
func NewLoginLimiter(cfg LimiterConfig) *LoginLimiter {
	if cfg.MaxAccountFailures <= 0 {
		cfg.MaxAccountFailures = DefaultMaxAccountFailures
	}
	if cfg.MaxIPFailures <= 0 {
		cfg.MaxIPFailures = DefaultMaxIPFailures
	}
	if cfg.MaxTrackedKeys <= 0 {
		cfg.MaxTrackedKeys = DefaultMaxTrackedKeys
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
		maxTrackedKeys:     cfg.MaxTrackedKeys,
		failureWindow:      cfg.FailureWindow,
		lockoutDuration:    cfg.LockoutDuration,
		now:                cfg.Now,
		accounts:           make(map[string]*failureState),
		ips:                make(map[string]*failureState),
	}
}

// Acquire 在锁内原子地检查是否已锁定，若未锁定则立即预占一次失败尝试计数。
// 第 limit 次预占本身允许进入密码校验，同时置位锁定截止时间，
// 从而保证即使大量请求同时到达，实际进入密码校验的次数也绝不超过阈值。
func (l *LoginLimiter) Acquire(account, ip string) (bool, time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()

	now := l.now()
	accKey := normalizeAccount(account)
	ipKey := strings.TrimSpace(ip)

	var maxRetry time.Duration
	if accKey != "" {
		if retry := l.checkLocked(l.accounts, accKey, now); retry > maxRetry {
			maxRetry = retry
		}
	}
	if ipKey != "" {
		if retry := l.checkLocked(l.ips, ipKey, now); retry > maxRetry {
			maxRetry = retry
		}
	}
	if maxRetry > 0 {
		return false, maxRetry
	}

	if accKey != "" {
		l.incrementLocked(l.accounts, accKey, l.maxAccountFailures, now)
	}
	if ipKey != "" {
		l.incrementLocked(l.ips, ipKey, l.maxIPFailures, now)
	}
	l.maybePruneLocked(now)
	return true, 0
}

// RecordSuccess 登录成功后清除该账号失败计数，并退回本次预占的 IP 尝试计数。
func (l *LoginLimiter) RecordSuccess(account, ip string) {
	l.mu.Lock()
	defer l.mu.Unlock()

	if key := normalizeAccount(account); key != "" {
		delete(l.accounts, key)
	}
	if key := strings.TrimSpace(ip); key != "" {
		if st, ok := l.ips[key]; ok {
			if st.count > 0 {
				st.count--
			}
			if st.count < l.maxIPFailures {
				st.lockedUntil = time.Time{}
			}
			if st.count == 0 {
				delete(l.ips, key)
			}
		}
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
		delete(store, key)
		return 0
	}
	if now.Sub(st.windowStart) > l.failureWindow {
		delete(store, key)
	}
	return 0
}

func (l *LoginLimiter) incrementLocked(store map[string]*failureState, key string, limit int, now time.Time) {
	st, ok := store[key]
	if !ok || now.Sub(st.windowStart) > l.failureWindow || (!st.lockedUntil.IsZero() && !now.Before(st.lockedUntil)) {
		if !ok && len(store) >= l.maxTrackedKeys {
			l.evictForCapacityLocked(store, now)
		}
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

// maybePruneLocked 摊销式清理过期条目：仅在超过 pruneInterval 或每 pruneOpInterval 次写入时扫描一次，
// 避免热点路径退化为每次请求持锁全表扫描。
func (l *LoginLimiter) maybePruneLocked(now time.Time) {
	l.opsSince++
	if l.opsSince < pruneOpInterval && !l.lastPrune.IsZero() && now.Sub(l.lastPrune) < pruneInterval {
		return
	}
	l.opsSince = 0
	l.lastPrune = now
	l.pruneStoreExpiredLocked(l.accounts, now)
	l.pruneStoreExpiredLocked(l.ips, now)
}

func (l *LoginLimiter) pruneStoreExpiredLocked(store map[string]*failureState, now time.Time) {
	for k, st := range store {
		if l.isExpired(st, now) {
			delete(store, k)
		}
	}
}

func (l *LoginLimiter) isExpired(st *failureState, now time.Time) bool {
	if !st.lockedUntil.IsZero() {
		return !now.Before(st.lockedUntil)
	}
	return now.Sub(st.windowStart) > l.failureWindow
}

// evictForCapacityLocked 在达到硬容量上限时先清理过期条目，若仍满则优先淘汰最久未活跃的未锁定条目（保底淘汰全局最旧条目），
// 防止攻击者通过伪造大量随机 IP/账号耗尽内存或挤掉正在锁定中的目标。
func (l *LoginLimiter) evictForCapacityLocked(store map[string]*failureState, now time.Time) {
	l.pruneStoreExpiredLocked(store, now)
	if len(store) < l.maxTrackedKeys {
		return
	}
	// 批量腾出 1/8 空间，避免连续洪泛时每次插入都触发扫描。
	target := l.maxTrackedKeys - max(l.maxTrackedKeys/8, 1)
	for len(store) > target {
		var oldestUnlockedKey string
		var oldestUnlockedAt time.Time
		var oldestAnyKey string
		var oldestAnyAt time.Time
		for k, st := range store {
			if oldestAnyKey == "" || st.lastActivity.Before(oldestAnyAt) {
				oldestAnyKey = k
				oldestAnyAt = st.lastActivity
			}
			locked := !st.lockedUntil.IsZero() && now.Before(st.lockedUntil)
			if !locked && (oldestUnlockedKey == "" || st.lastActivity.Before(oldestUnlockedAt)) {
				oldestUnlockedKey = k
				oldestUnlockedAt = st.lastActivity
			}
		}
		if oldestUnlockedKey != "" {
			delete(store, oldestUnlockedKey)
		} else if oldestAnyKey != "" {
			delete(store, oldestAnyKey)
		} else {
			break
		}
	}
}

func normalizeAccount(account string) string {
	return strings.ToLower(strings.TrimSpace(account))
}
