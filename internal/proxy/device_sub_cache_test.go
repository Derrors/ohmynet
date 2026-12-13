package proxy

import (
	"bytes"
	"context"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
)

func TestDeviceSubCacheLRUByteCapSingleflightAndInvalidation(t *testing.T) {
	// 1. 单飞并发合并（singleflight）：10 个并发请求共享 1 次编译，随后命中缓存。
	cache := newDeviceSubCache(4, 1024)
	var loads atomic.Int64
	gate := make(chan struct{})
	started := make(chan struct{}, 1)

	const workers = 10
	var wg sync.WaitGroup
	wg.Add(workers)
	results := make([]*DeviceSubCompileOutput, workers)
	errs := make([]error, workers)
	for i := 0; i < workers; i++ {
		i := i
		go func() {
			defer wg.Done()
			val, _, err := cache.GetOrLoad(context.Background(), "k1", "inst1", "sub1", func(context.Context) (*DeviceSubCompileOutput, error) {
				if loads.Add(1) == 1 {
					started <- struct{}{}
				}
				<-gate
				return &DeviceSubCompileOutput{YAML: []byte("proxies: []\n")}, nil
			})
			results[i] = val
			errs[i] = err
		}()
	}
	<-started
	close(gate)
	wg.Wait()

	if loads.Load() != 1 {
		t.Fatalf("expected singleflight to coalesce %d concurrent loads into 1, got %d", workers, loads.Load())
	}
	for i := 0; i < workers; i++ {
		if errs[i] != nil || results[i] == nil || string(results[i].YAML) != "proxies: []\n" {
			t.Fatalf("worker %d unexpected result: %+v err=%v", i, results[i], errs[i])
		}
	}

	// 命中缓存不再触发编译。
	val, hit, err := cache.GetOrLoad(context.Background(), "k1", "inst1", "sub1", func(context.Context) (*DeviceSubCompileOutput, error) {
		loads.Add(1)
		return &DeviceSubCompileOutput{YAML: []byte("unexpected")}, nil
	})
	if err != nil || !hit || val == nil || loads.Load() != 1 {
		t.Fatalf("expected cache hit without recompile: hit=%v loads=%d err=%v", hit, loads.Load(), err)
	}

	// 2. LRU 条目上限与总字节上限驱逐。
	small := newDeviceSubCache(2, 250)
	mkOut := func(n int) *DeviceSubCompileOutput {
		return &DeviceSubCompileOutput{YAML: bytes.Repeat([]byte("a"), n)}
	}
	_, _, _ = small.GetOrLoad(context.Background(), "a", "inst1", "s1", func(context.Context) (*DeviceSubCompileOutput, error) { return mkOut(100), nil })
	_, _, _ = small.GetOrLoad(context.Background(), "b", "inst1", "s2", func(context.Context) (*DeviceSubCompileOutput, error) { return mkOut(100), nil })
	// 访问 "a" 使其成为最近使用，随后插入 "c" 应驱逐最久未用的 "b"。
	_, hitA, _ := small.GetOrLoad(context.Background(), "a", "inst1", "s1", func(context.Context) (*DeviceSubCompileOutput, error) { return mkOut(100), nil })
	if !hitA {
		t.Fatalf("expected cache hit for a")
	}
	_, _, _ = small.GetOrLoad(context.Background(), "c", "inst1", "s3", func(context.Context) (*DeviceSubCompileOutput, error) { return mkOut(100), nil })
	entries, totalBytes, _, _ := small.Stats()
	if entries > 2 || totalBytes > 250 {
		t.Fatalf("expected bounded entries<=2 and bytes<=250, got entries=%d bytes=%d", entries, totalBytes)
	}
	// 插入 200 字节条目应触发总字节预算驱逐（200+100 > 250），仅保留新条目。
	_, _, _ = small.GetOrLoad(context.Background(), "d", "inst2", "s4", func(context.Context) (*DeviceSubCompileOutput, error) { return mkOut(200), nil })
	entries, totalBytes, _, _ = small.Stats()
	if entries != 1 || totalBytes != 200 {
		t.Fatalf("expected byte-cap eviction leaving 1 entry (200 bytes), got entries=%d bytes=%d", entries, totalBytes)
	}

	// 3. 在途编译期间触发 InvalidateInstance：不得将过时产物写入缓存。
	inflightCache := newDeviceSubCache(8, 4096)
	compileEntered := make(chan struct{})
	compileRelease := make(chan struct{})
	var wgInv sync.WaitGroup
	wgInv.Add(1)
	go func() {
		defer wgInv.Done()
		_, _, _ = inflightCache.GetOrLoad(context.Background(), "stale-k", "inst-race", "sub-race", func(context.Context) (*DeviceSubCompileOutput, error) {
			close(compileEntered)
			<-compileRelease
			return &DeviceSubCompileOutput{YAML: []byte("stale")}, nil
		})
	}()
	<-compileEntered
	inflightCache.InvalidateInstance("inst-race")
	close(compileRelease)
	wgInv.Wait()

	if ent, _, _, _ := inflightCache.Stats(); ent != 0 {
		t.Fatalf("expected stale in-flight compile NOT written after InvalidateInstance, got %d entries", ent)
	}
	_ = fmt.Sprintf("verified cache")
}
