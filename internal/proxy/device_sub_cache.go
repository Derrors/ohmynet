package proxy

import (
	"container/list"
	"context"
	"sync"
	"sync/atomic"
	"time"
)

const (
	deviceSubCacheMaxEntries  = 128
	deviceSubCacheMaxBytes    = 16 << 20 // 16 MiB
	deviceSubFlightTimeout    = 15 * time.Second
)

type deviceSubCacheEntry struct {
	key        string
	instanceID string
	subID      string
	size       int64
	val        *DeviceSubCompileOutput
}

type deviceSubFlight struct {
	instanceID string
	subID      string
	done       chan struct{}
	val        *DeviceSubCompileOutput
	err        error
}

// deviceSubCache 为 GET /sub/{token} 提供有界 LRU + 总字节预算 + 并发合并（singleflight）的编译产物缓存。
// 每次部署应用、模型变更、设备订阅修改/删除/轮换时立即按实例或订阅维度精准失效并递增代数，防止在途旧编译回写脏缓存。
type deviceSubCache struct {
	mu         sync.Mutex
	maxEntries int
	maxBytes   int64
	totalBytes int64
	lru        *list.List
	byKey      map[string]*list.Element
	inflight   map[string]*deviceSubFlight
	instGen    map[string]uint64
	subGen     map[string]uint64

	hits     atomic.Int64
	compiles atomic.Int64
}

func newDeviceSubCache(maxEntries int, maxBytes int64) *deviceSubCache {
	if maxEntries <= 0 {
		maxEntries = deviceSubCacheMaxEntries
	}
	if maxBytes <= 0 {
		maxBytes = deviceSubCacheMaxBytes
	}
	return &deviceSubCache{
		maxEntries: maxEntries,
		maxBytes:   maxBytes,
		lru:        list.New(),
		byKey:      make(map[string]*list.Element),
		inflight:   make(map[string]*deviceSubFlight),
		instGen:    make(map[string]uint64),
		subGen:     make(map[string]uint64),
	}
}

func deviceSubOutputSize(out *DeviceSubCompileOutput) int64 {
	if out == nil {
		return 0
	}
	return int64(len(out.YAML) + len(out.UserInfoHeader))
}

// GetOrLoad 先查 LRU 缓存；未命中时通过轻量 singleflight 合并同一 key 的并发编译请求。
func (c *deviceSubCache) GetOrLoad(
	ctx context.Context,
	key, instanceID, subID string,
	load func(context.Context) (*DeviceSubCompileOutput, error),
) (*DeviceSubCompileOutput, bool, error) {
	if ctx.Err() != nil {
		return nil, false, ctx.Err()
	}

	c.mu.Lock()
	if elem, ok := c.byKey[key]; ok {
		c.lru.MoveToFront(elem)
		val := elem.Value.(*deviceSubCacheEntry).val
		c.mu.Unlock()
		c.hits.Add(1)
		return val, true, nil
	}
	if flight, ok := c.inflight[key]; ok {
		c.mu.Unlock()
		select {
		case <-flight.done:
			return flight.val, false, flight.err
		case <-ctx.Done():
			return nil, false, ctx.Err()
		}
	}

	startInstGen := c.instGen[instanceID]
	startSubGen := c.subGen[subID]
	flight := &deviceSubFlight{
		instanceID: instanceID,
		subID:      subID,
		done:       make(chan struct{}),
	}
	c.inflight[key] = flight
	c.mu.Unlock()

	go func() {
		defer close(flight.done)
		// 使用脱离单请求取消的独立超时上下文执行共享编译，避免首个等待者取消连累其余合并请求。
		loadCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), deviceSubFlightTimeout)
		defer cancel()

		c.compiles.Add(1)
		val, err := load(loadCtx)

		c.mu.Lock()
		flight.val = val
		flight.err = err
		if cur, ok := c.inflight[key]; ok && cur == flight {
			delete(c.inflight, key)
		}
		if err == nil && val != nil && c.instGen[instanceID] == startInstGen && c.subGen[subID] == startSubGen {
			c.putLocked(key, instanceID, subID, val)
		}
		c.mu.Unlock()
	}()

	select {
	case <-flight.done:
		return flight.val, false, flight.err
	case <-ctx.Done():
		return nil, false, ctx.Err()
	}
}

func (c *deviceSubCache) putLocked(key, instanceID, subID string, val *DeviceSubCompileOutput) {
	sz := deviceSubOutputSize(val)
	if sz > c.maxBytes {
		return
	}
	if elem, ok := c.byKey[key]; ok {
		ent := elem.Value.(*deviceSubCacheEntry)
		c.totalBytes -= ent.size
		ent.val = val
		ent.size = sz
		c.totalBytes += sz
		c.lru.MoveToFront(elem)
	} else {
		ent := &deviceSubCacheEntry{
			key:        key,
			instanceID: instanceID,
			subID:      subID,
			size:       sz,
			val:        val,
		}
		elem := c.lru.PushFront(ent)
		c.byKey[key] = elem
		c.totalBytes += sz
	}
	for len(c.byKey) > c.maxEntries || c.totalBytes > c.maxBytes {
		tail := c.lru.Back()
		if tail == nil {
			break
		}
		c.removeElemLocked(tail)
	}
}

func (c *deviceSubCache) removeElemLocked(elem *list.Element) {
	ent := elem.Value.(*deviceSubCacheEntry)
	c.lru.Remove(elem)
	delete(c.byKey, ent.key)
	c.totalBytes -= ent.size
	if c.totalBytes < 0 {
		c.totalBytes = 0
	}
}

// InvalidateInstance 失效指定实例下的全部设备订阅缓存条目并递增实例代数。
func (c *deviceSubCache) InvalidateInstance(instanceID string) {
	if c == nil || instanceID == "" {
		return
	}
	c.mu.Lock()
	c.instGen[instanceID]++
	for elem := c.lru.Front(); elem != nil; {
		next := elem.Next()
		if elem.Value.(*deviceSubCacheEntry).instanceID == instanceID {
			c.removeElemLocked(elem)
		}
		elem = next
	}
	for k, fl := range c.inflight {
		if fl.instanceID == instanceID {
			delete(c.inflight, k)
		}
	}
	c.mu.Unlock()
}

// InvalidateSub 失效指定设备订阅 ID 的缓存条目并递增订阅代数。
func (c *deviceSubCache) InvalidateSub(subID string) {
	if c == nil || subID == "" {
		return
	}
	c.mu.Lock()
	c.subGen[subID]++
	for elem := c.lru.Front(); elem != nil; {
		next := elem.Next()
		if elem.Value.(*deviceSubCacheEntry).subID == subID {
			c.removeElemLocked(elem)
		}
		elem = next
	}
	for k, fl := range c.inflight {
		if fl.subID == subID {
			delete(c.inflight, k)
		}
	}
	c.mu.Unlock()
}

// Stats 返回缓存当前条目数、总字节数、累计命中与累计编译次数（供单测与诊断观测）。
func (c *deviceSubCache) Stats() (entries int, totalBytes int64, hits int64, compiles int64) {
	if c == nil {
		return 0, 0, 0, 0
	}
	c.mu.Lock()
	entries = len(c.byKey)
	totalBytes = c.totalBytes
	c.mu.Unlock()
	return entries, totalBytes, c.hits.Load(), c.compiles.Load()
}
