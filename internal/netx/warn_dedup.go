package netx

import (
	"sync"
	"time"
)

const (
	defaultPeerWarnWindow  = time.Minute
	defaultPeerWarnMaxKeys = 256
)

// PeerWarnDeduper 为局域网对端校验与拓扑读取失败告警提供按 key 去重的滑动窗口限频，
// 供 /sub 与 ingress lan_only 共同复用，防止异常或探测流量导致 Warn 日志刷屏。
type PeerWarnDeduper struct {
	mu       sync.Mutex
	window   time.Duration
	maxKeys  int
	lastSeen map[string]time.Time
}

// NewPeerWarnDeduper 创建对端告警去重器；window/maxKeys 非正值时采用安全默认值。
func NewPeerWarnDeduper(window time.Duration, maxKeys int) *PeerWarnDeduper {
	if window <= 0 {
		window = defaultPeerWarnWindow
	}
	if maxKeys <= 0 {
		maxKeys = defaultPeerWarnMaxKeys
	}
	return &PeerWarnDeduper{
		window:   window,
		maxKeys:  maxKeys,
		lastSeen: make(map[string]time.Time),
	}
}

// ShouldLog 返回当前时刻针对 key 是否应记录一条告警。
func (d *PeerWarnDeduper) ShouldLog(key string, now time.Time) bool {
	if d == nil {
		return true
	}
	if key == "" {
		key = "unknown"
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if prev, ok := d.lastSeen[key]; ok && now.Sub(prev) < d.window {
		return false
	}
	if len(d.lastSeen) >= d.maxKeys {
		cutoff := now.Add(-d.window)
		for k, ts := range d.lastSeen {
			if ts.Before(cutoff) {
				delete(d.lastSeen, k)
			}
		}
		if len(d.lastSeen) >= d.maxKeys {
			d.lastSeen = make(map[string]time.Time)
		}
	}
	d.lastSeen[key] = now
	return true
}
