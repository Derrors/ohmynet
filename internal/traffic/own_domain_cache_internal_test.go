package traffic

// 自有域名缓存的「读旧值 → 失效 → 回填旧值」并发竞态与兜底 TTL 测试。

import (
	"context"
	"log/slog"
	"sync"
	"testing"
	"time"
)

type blockingOwnDomainSource struct {
	mu      sync.Mutex
	set     map[string]struct{}
	block   bool
	entered chan struct{}
	release chan struct{}
}

func (z *blockingOwnDomainSource) EnabledHostnames(context.Context) (map[string]struct{}, error) {
	z.mu.Lock()
	snap := make(map[string]struct{}, len(z.set))
	for k := range z.set {
		snap[k] = struct{}{}
	}
	blk := z.block
	z.block = false
	z.mu.Unlock()
	if blk {
		close(z.entered)
		<-z.release
	}
	return snap, nil
}

func TestOwnDomainCacheNotStaleAfterConcurrentInvalidate(t *testing.T) {
	t.Parallel()
	s := &Service{logger: slog.Default()}
	src := &blockingOwnDomainSource{set: map[string]struct{}{}, block: true, entered: make(chan struct{}), release: make(chan struct{})}
	s.SetOwnDomainSource(src)

	done := make(chan map[string]struct{})
	go func() { done <- s.getOwnDomains(context.Background()) }()
	<-src.entered // 读者已读到旧集合（空）

	// Exposure Apply 成功：DB 中启用了新域名，并调用失效
	src.mu.Lock()
	src.set["app.example.com"] = struct{}{}
	src.mu.Unlock()
	s.InvalidateOwnDomains()

	close(src.release)
	<-done

	got := s.getOwnDomains(context.Background())
	if _, ok := got["app.example.com"]; !ok {
		t.Fatalf("own-domain cache permanently stale after concurrent invalidate: %v", got)
	}
}

func TestOwnDomainCacheFallbackTTL(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)
	s := &Service{
		logger: slog.Default(),
		clock:  func() time.Time { return now },
	}
	src := &blockingOwnDomainSource{set: map[string]struct{}{"a.example.com": {}}}
	s.SetOwnDomainSource(src)

	got1 := s.getOwnDomains(context.Background())
	if _, ok := got1["a.example.com"]; !ok {
		t.Fatalf("expected a.example.com in cache, got %v", got1)
	}

	// 即使未触发显式失效，超过兜底 TTL（5 分钟）后也会自动重新加载最新集合。
	src.mu.Lock()
	src.set = map[string]struct{}{"b.example.com": {}}
	src.mu.Unlock()

	now = now.Add(ownDomainsCacheTTL + time.Second)
	got2 := s.getOwnDomains(context.Background())
	if _, ok := got2["b.example.com"]; !ok {
		t.Fatalf("expected b.example.com reloaded after TTL expiry, got %v", got2)
	}
}
