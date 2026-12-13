// Package planstore 提供通用的并发安全待确认 Plan 内存缓存（支持 TTL、全局上限、单作用域上限、总字节预算及操作者校验）。
// 用于统一替代各业务模块重复实现的 pendingPlan 缓存与过期驱逐逻辑。
package planstore

import (
	"errors"
	"sort"
	"strings"
	"sync"
	"time"
)

var (
	// ErrNotFound 表示 Plan 不存在或已过期/被消费。
	ErrNotFound = errors.New("plan not found or expired")
	// ErrActorMismatch 表示消费 Plan 的操作者与生成该 Plan 的操作者不一致。
	ErrActorMismatch = errors.New("plan belongs to a different actor")
)

const (
	defaultTTL        = 15 * time.Minute
	defaultMaxEntries = 64
)

// Config 配置泛型 Plan 缓存的行为与容量边界。
type Config[T any] struct {
	// TTL 为单条 Plan 的有效时长（<=0 时使用默认 15 分钟）。
	TTL time.Duration
	// MaxEntries 为全库最多保留的条目数（<=0 时使用默认 64）。
	MaxEntries int
	// MaxPerScope 为同一作用域（如单个 instanceID 或 exposureID）最多保留的条目数（<=0 表示不按作用域单独限流）。
	MaxPerScope int
	// MaxTotalBytes 为缓存总字节估算上限（<=0 表示不限制总字节）。
	MaxTotalBytes int64
	// SizeFunc 返回单条载荷的估算字节数（仅在 MaxTotalBytes > 0 时生效）。
	SizeFunc func(T) int64
	// Now 可选时钟函数（供单元测试注入确定时间）。
	Now func() time.Time
}

// Entry 表示存储在缓存中的单条 Plan 元数据与载荷。
type Entry[T any] struct {
	ID        string
	Scope     string
	Actor     string
	CreatedAt time.Time
	ExpiresAt time.Time
	SizeBytes int64
	Value     T
}

// Store 为并发安全的待确认 Plan 缓存。
type Store[T any] struct {
	mu            sync.Mutex
	ttl           time.Duration
	maxEntries    int
	maxPerScope   int
	maxTotalBytes int64
	sizeFunc      func(T) int64
	now           func() time.Time

	entries    map[string]*Entry[T]
	totalBytes int64
}

// New 创建新的 PlanStore 实例。
func New[T any](cfg Config[T]) *Store[T] {
	ttl := cfg.TTL
	if ttl <= 0 {
		ttl = defaultTTL
	}
	maxEntries := cfg.MaxEntries
	if maxEntries <= 0 {
		maxEntries = defaultMaxEntries
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	return &Store[T]{
		ttl:           ttl,
		maxEntries:    maxEntries,
		maxPerScope:   cfg.MaxPerScope,
		maxTotalBytes: cfg.MaxTotalBytes,
		sizeFunc:      cfg.SizeFunc,
		now:           nowFn,
		entries:       make(map[string]*Entry[T]),
	}
}

// Put 写入或覆盖一条 Plan，并自动执行过期清理、作用域上限、全局条目上限与总字节预算驱逐。
func (s *Store[T]) Put(id, scope, actor string, val T) Entry[T] {
	now := s.now().UTC()
	var sz int64
	if s.sizeFunc != nil {
		sz = s.sizeFunc(val)
		if sz < 0 {
			sz = 0
		}
	}
	entry := &Entry[T]{
		ID:        strings.TrimSpace(id),
		Scope:     strings.TrimSpace(scope),
		Actor:     strings.TrimSpace(actor),
		CreatedAt: now,
		ExpiresAt: now.Add(s.ttl),
		SizeBytes: sz,
		Value:     val,
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	s.pruneExpiredLocked(now)

	if prev, ok := s.entries[entry.ID]; ok {
		s.totalBytes -= prev.SizeBytes
		delete(s.entries, entry.ID)
	}

	s.entries[entry.ID] = entry
	s.totalBytes += entry.SizeBytes

	if s.maxPerScope > 0 && entry.Scope != "" {
		s.enforceScopeCapLocked(entry.Scope, entry.ID)
	}
	s.enforceGlobalCapsLocked(entry.ID)

	return *entry
}

// Peek 读取尚未过期的 Plan（不消费）。
func (s *Store[T]) Peek(id string) (T, bool) {
	var zero T
	key := strings.TrimSpace(id)
	if key == "" {
		return zero, false
	}
	now := s.now().UTC()

	s.mu.Lock()
	defer s.mu.Unlock()

	e, ok := s.entries[key]
	if !ok {
		return zero, false
	}
	if !now.Before(e.ExpiresAt) {
		s.deleteLocked(key)
		return zero, false
	}
	return e.Value, true
}

// PeekEntry 返回完整元数据与载荷（不消费）。
func (s *Store[T]) PeekEntry(id string) (Entry[T], bool) {
	var zero Entry[T]
	key := strings.TrimSpace(id)
	if key == "" {
		return zero, false
	}
	now := s.now().UTC()

	s.mu.Lock()
	defer s.mu.Unlock()

	e, ok := s.entries[key]
	if !ok {
		return zero, false
	}
	if !now.Before(e.ExpiresAt) {
		s.deleteLocked(key)
		return zero, false
	}
	return *e, true
}

// Consume 原子读取并删除一条 Plan。
// 若 actor 非空且条目记录了非空 Actor 且两者不一致，则保留条目并返回 ErrActorMismatch。
func (s *Store[T]) Consume(id, actor string) (T, error) {
	var zero T
	key := strings.TrimSpace(id)
	if key == "" {
		return zero, ErrNotFound
	}
	now := s.now().UTC()

	s.mu.Lock()
	defer s.mu.Unlock()

	e, ok := s.entries[key]
	if !ok {
		return zero, ErrNotFound
	}
	if !now.Before(e.ExpiresAt) {
		s.deleteLocked(key)
		return zero, ErrNotFound
	}
	reqActor := strings.TrimSpace(actor)
	if reqActor != "" && e.Actor != "" && e.Actor != reqActor {
		return zero, ErrActorMismatch
	}
	val := e.Value
	s.deleteLocked(key)
	return val, nil
}

// ConsumeIf 在持有锁的前提下执行校验函数 check；仅当 check 返回 nil 时才原子删除条目，否则保留条目并返回 check 错误。
func (s *Store[T]) ConsumeIf(id, actor string, check func(T) error) (T, error) {
	var zero T
	key := strings.TrimSpace(id)
	if key == "" {
		return zero, ErrNotFound
	}
	now := s.now().UTC()

	s.mu.Lock()
	defer s.mu.Unlock()

	e, ok := s.entries[key]
	if !ok {
		return zero, ErrNotFound
	}
	if !now.Before(e.ExpiresAt) {
		s.deleteLocked(key)
		return zero, ErrNotFound
	}
	reqActor := strings.TrimSpace(actor)
	if reqActor != "" && e.Actor != "" && e.Actor != reqActor {
		return zero, ErrActorMismatch
	}
	if check != nil {
		if err := check(e.Value); err != nil {
			return zero, err
		}
	}
	val := e.Value
	s.deleteLocked(key)
	return val, nil
}

// Delete 删除指定 ID 的 Plan（幂等）。
func (s *Store[T]) Delete(id string) {
	key := strings.TrimSpace(id)
	if key == "" {
		return
	}
	s.mu.Lock()
	s.deleteLocked(key)
	s.mu.Unlock()
}

// DeleteScope 删除指定作用域下的全部 Plan。
func (s *Store[T]) DeleteScope(scope string) {
	sc := strings.TrimSpace(scope)
	if sc == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for id, e := range s.entries {
		if e.Scope == sc {
			s.deleteLocked(id)
		}
	}
}

// Clear 清空全部缓存。
func (s *Store[T]) Clear() {
	s.mu.Lock()
	clear(s.entries)
	s.totalBytes = 0
	s.mu.Unlock()
}

// Len 返回当前未过期的缓存条目数。
func (s *Store[T]) Len() int {
	now := s.now().UTC()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pruneExpiredLocked(now)
	return len(s.entries)
}

// TotalBytes 返回当前缓存的总估算字节数。
func (s *Store[T]) TotalBytes() int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.totalBytes
}

func (s *Store[T]) deleteLocked(id string) {
	if e, ok := s.entries[id]; ok {
		s.totalBytes -= e.SizeBytes
		if s.totalBytes < 0 {
			s.totalBytes = 0
		}
		delete(s.entries, id)
	}
}

func (s *Store[T]) pruneExpiredLocked(now time.Time) {
	for id, e := range s.entries {
		if !now.Before(e.ExpiresAt) {
			s.deleteLocked(id)
		}
	}
}

func (s *Store[T]) enforceScopeCapLocked(scope, keepID string) {
	var scoped []*Entry[T]
	for _, e := range s.entries {
		if e.Scope == scope {
			scoped = append(scoped, e)
		}
	}
	if len(scoped) <= s.maxPerScope {
		return
	}
	sort.Slice(scoped, func(i, j int) bool {
		if !scoped[i].CreatedAt.Equal(scoped[j].CreatedAt) {
			return scoped[i].CreatedAt.Before(scoped[j].CreatedAt)
		}
		return scoped[i].ID < scoped[j].ID
	})
	excess := len(scoped) - s.maxPerScope
	for _, e := range scoped {
		if excess <= 0 {
			break
		}
		if e.ID == keepID {
			continue
		}
		s.deleteLocked(e.ID)
		excess--
	}
}

func (s *Store[T]) enforceGlobalCapsLocked(keepID string) {
	overEntries := len(s.entries) > s.maxEntries
	overBytes := s.maxTotalBytes > 0 && s.totalBytes > s.maxTotalBytes
	if !overEntries && !overBytes {
		return
	}
	all := make([]*Entry[T], 0, len(s.entries))
	for _, e := range s.entries {
		all = append(all, e)
	}
	sort.Slice(all, func(i, j int) bool {
		if !all[i].CreatedAt.Equal(all[j].CreatedAt) {
			return all[i].CreatedAt.Before(all[j].CreatedAt)
		}
		return all[i].ID < all[j].ID
	})
	for _, e := range all {
		if len(s.entries) <= s.maxEntries && (s.maxTotalBytes <= 0 || s.totalBytes <= s.maxTotalBytes) {
			break
		}
		if e.ID == keepID {
			continue
		}
		s.deleteLocked(e.ID)
	}
}
