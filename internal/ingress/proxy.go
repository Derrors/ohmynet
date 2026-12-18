package ingress

import (
	"bufio"
	"container/list"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Derrors/ohmynet/internal/core/redact"
	"github.com/Derrors/ohmynet/internal/core/streamguard"
	proxyproto "github.com/pires/go-proxyproto"
)

const (
	// ingressMaxConnections 限制单个监听器（direct 或 frp）的最大并发 TCP 连接总数，
	// 防止连接洪泛或大量慢连接耗尽文件描述符与内存。
	ingressMaxConnections = 1024
	// ingressMaxConnectionsPerSource 限制单个来源（IPv4 按单地址、IPv6 按 /64 前缀；
	// direct 按 TCP 对端计，frp 在 proxyproto 解析头后按 PROXY 源地址计）在单个监听器上的最大并发连接数，
	// 防止单一来源占满全局连接名额。
	ingressMaxConnectionsPerSource = 64
	// ingressReadHeaderTimeout 限制读取 HTTP 请求头的最长时间（10 秒），抵御慢速请求头攻击；
	// 严禁设置整体 ReadTimeout/WriteTimeout，以免切断 SSE、WebSocket 与大文件传输。
	ingressReadHeaderTimeout = 10 * time.Second
	// ingressIdleTimeout 限制 Keep-Alive 空闲连接的最长存活时间（120 秒），
	// 避免大量空闲连接长期占用并发连接上限。
	ingressIdleTimeout = 120 * time.Second
	// ingressMaxConcurrentStreams 限制单条 HTTP/2 连接的并发流上限（100），
	// 防止单连接多路复用放大后端并发压力与内存开销。
	ingressMaxConcurrentStreams = 100
	// ingressMaxHeaderBytes 限制单条请求头最大字节数（64 KiB）。
	ingressMaxHeaderBytes = 64 * 1024

	// basicAuthBypassCookieName 为 Basic Auth 验证成功后下发的签名 Cookie 名称；
	// 使用 __Host- 前缀配合 Secure/HttpOnly/SameSite=Lax 约束，转发给后端前一律剥离。
	basicAuthBypassCookieName = "__Host-ohmynet_ba"
	// basicAuthBypassCookieTTL 为免限流签名 Cookie 有效期（12 小时）。
	basicAuthBypassCookieTTL = 12 * time.Hour
)

var errPerSourceConnLimit = errors.New("ingress per-source connection limit exceeded")

// connSourceKeys 表示单条连接在并发连接限流器中的来源计数键：
// IPv4 仅使用 primary（单地址）；IPv6 同时使用 primary（/64 前缀）与 agg56（/56 聚合前缀）。
type connSourceKeys struct {
	primary string
	agg56   string
}

// connSlot 表示单条已准入连接在 connLimiter 内持有的具体名额；
// 所有字段仅在 connLimiter.mu 保护下读写，使名额归还、空闲队列移除与等待者唤醒在同一临界区内原子生效。
type connSlot struct {
	released     bool
	idleConn     net.Conn
	evictorElem  *list.Element
	evictorCount int
}

type idleConnEntry struct {
	conn net.Conn
	slot *connSlot
}

// connLimiter 管理单个监听器的全局并发连接数、按来源并发连接数（IPv4 单地址、IPv6 /64 与 /56 两级聚合）
// 以及按进入空闲时间排序的 Keep-Alive 连接队列；仅在来源未超限的前提下，全局名额用满时优先关闭最早进入空闲的连接。
type connWaiter struct {
	ch       chan struct{}
	dequeued bool
	// evicted 指向当前等待者正在等待归还的具体被驱逐名额；
	// 在 evicted != nil && !evicted.released 期间，该等待者不具备再次驱逐其他空闲连接的资格，
	// 只能等待名额释放（特别是 evicted 归还），不得吞掉给其他等待者的空闲连接唤醒。
	evicted *connSlot
}

type connLimiter struct {
	maxTotal       int
	maxPerSource   int
	maxPerSource56 int

	mu          sync.Mutex
	activeTotal int
	perSource   map[string]int
	perSource56 map[string]int
	idleList    *list.List
	idleMap     map[net.Conn]*list.Element
	waitQueue   *list.List
	closed      bool

	waiters     atomic.Int64
	waitersPeak atomic.Int64

	// beforeWaitSelect 仅用于同包确定性并发测试，在入队并释放互斥锁后、进入等待 select 前触发同步钩子。
	beforeWaitSelect func()

	done      chan struct{}
	closeOnce sync.Once
}

func newConnLimiter(maxTotal, maxPerSource int) *connLimiter {
	if maxTotal <= 0 {
		maxTotal = ingressMaxConnections
	}
	if maxPerSource <= 0 {
		maxPerSource = ingressMaxConnectionsPerSource
	}
	return &connLimiter{
		maxTotal:       maxTotal,
		maxPerSource:   maxPerSource,
		maxPerSource56: maxPerSource * 2,
		perSource:      make(map[string]int),
		perSource56:    make(map[string]int),
		idleList:       list.New(),
		idleMap:        make(map[net.Conn]*list.Element),
		waitQueue:      list.New(),
		done:           make(chan struct{}),
	}
}

func sourceKeysFromAddr(addr net.Addr) connSourceKeys {
	if addr == nil {
		return connSourceKeys{}
	}
	ip, ipStr := parseClientIP(addr.String())
	if ip.IsValid() {
		ip = ip.Unmap()
		if ip.Is6() {
			return connSourceKeys{
				primary: netip.PrefixFrom(ip, 64).Masked().String(),
				agg56:   netip.PrefixFrom(ip, 56).Masked().String(),
			}
		}
		return connSourceKeys{primary: ip.String()}
	}
	if ipStr == "" {
		return connSourceKeys{}
	}
	return connSourceKeys{primary: rateLimitKey(ipStr)}
}

func (l *connLimiter) pushWaiterLocked(waiter *connWaiter) *list.Element {
	elem := l.waitQueue.PushBack(waiter)
	if waiter.evicted != nil {
		// 仅在 0->1 时建立首节点索引：若 evictorCount > 0 且 evictorElem 为空，
		// 说明队列前部仍有更早的同槽等待者，不得把新入队的尾部元素写入索引以免颠倒同槽 FIFO 次序。
		if waiter.evicted.evictorCount == 0 {
			waiter.evicted.evictorElem = elem
		}
		waiter.evicted.evictorCount++
	}
	return elem
}

func (l *connLimiter) removeWaiterLocked(elem *list.Element) *connWaiter {
	waiter := elem.Value.(*connWaiter)
	waiter.dequeued = true
	l.waitQueue.Remove(elem)
	if waiter.evicted != nil {
		if waiter.evicted.evictorCount > 0 {
			waiter.evicted.evictorCount--
		}
		if waiter.evicted.evictorElem == elem {
			waiter.evicted.evictorElem = nil
		}
	}
	return waiter
}

// signalOneLocked 仅唤醒队头单个等待者，避免每次名额释放广播唤醒全部等待协程。
func (l *connLimiter) signalOneLocked() {
	front := l.waitQueue.Front()
	if front == nil {
		return
	}
	waiter := l.removeWaiterLocked(front)
	close(waiter.ch)
}

// signalSlotLocked 在具体名额归还时优先唤醒正在等待该名额的驱逐者；
// 对未关联驱逐等待者的普通连接释放（evictorCount == 0）直接 O(1) 回退到队头 FIFO 唤醒，
// 对单一驱逐等待者（evictorElem != nil）亦 O(1) 精准定位，不再为普通关闭扫描等待队列。
func (l *connLimiter) signalSlotLocked(releasedSlot *connSlot) {
	if releasedSlot != nil && releasedSlot.evictorCount > 0 {
		if elem := releasedSlot.evictorElem; elem != nil {
			waiter := l.removeWaiterLocked(elem)
			close(waiter.ch)
			return
		}
		for elem := l.waitQueue.Front(); elem != nil; elem = elem.Next() {
			if elem.Value.(*connWaiter).evicted == releasedSlot {
				waiter := l.removeWaiterLocked(elem)
				close(waiter.ch)
				return
			}
		}
	}
	l.signalOneLocked()
}

// signalIdleLocked 唤醒队列中第一个具备驱逐资格的等待者（跳过仍在等待自身先前驱逐名额归还的等待者），
// 防止无资格再驱逐的等待者吞掉新空闲连接事件导致后续等待者饥饿。
func (l *connLimiter) signalIdleLocked() {
	for elem := l.waitQueue.Front(); elem != nil; elem = elem.Next() {
		waiter := elem.Value.(*connWaiter)
		if waiter.evicted != nil && !waiter.evicted.released {
			continue
		}
		l.removeWaiterLocked(elem)
		close(waiter.ch)
		return
	}
}

// relayWakeupLocked 在当前等待者未能消费名额或仍存在剩余可推进资源时，按可用资源类型向队列接力唤醒。
func (l *connLimiter) relayWakeupLocked() {
	if l.activeTotal < l.maxTotal {
		l.signalOneLocked()
	} else if l.idleList.Len() > 0 {
		l.signalIdleLocked()
	}
}

func (l *connLimiter) close() {
	l.mu.Lock()
	l.closed = true
	for front := l.waitQueue.Front(); front != nil; front = l.waitQueue.Front() {
		waiter := l.removeWaiterLocked(front)
		close(waiter.ch)
	}
	l.mu.Unlock()
	l.closeOnce.Do(func() { close(l.done) })
}

func (l *connLimiter) exceedsSourceLimitLocked(keys connSourceKeys) bool {
	if keys.primary != "" && l.perSource[keys.primary] >= l.maxPerSource {
		return true
	}
	if keys.agg56 != "" && l.perSource56[keys.agg56] >= l.maxPerSource56 {
		return true
	}
	return false
}

// acquireGlobalWithSource 为新到达的连接占用全局与来源名额（direct 与 frp 共用同一判定顺序）：
//  1. 先校验两级来源上限（IPv4 单地址 / IPv6 /64，及 IPv6 /56 聚合 2 倍上限），
//     确保已超限来源绝不能驱逐其他来源的空闲连接；
//  2. 若全局名额未满则原子占位；
//  3. 若全局名额已满且存在空闲连接，优先淘汰最早进入空闲的 Keep-Alive 连接后重检；
//  4. 否则入队等待单个唤醒信号、监听器关闭、本连接关闭或等待截止时间到期；
//     若被唤醒的等待者未能消费名额（如因来源超限或同时超时取消），立即向下一等待者接力唤醒。
//
// 返回 (slot, accepted, err)：accepted=false 表示被来源上限拒绝；accepted=true 时返回与本次连接绑定的具体名额对象。
func (l *connLimiter) acquireGlobalWithSource(keys connSourceKeys, cancelCh <-chan struct{}, deadline time.Time) (*connSlot, bool, error) {
	var timer *time.Timer
	var timerCh <-chan time.Time
	if !deadline.IsZero() {
		rem := time.Until(deadline)
		if rem <= 0 {
			return nil, false, os.ErrDeadlineExceeded
		}
		timer = time.NewTimer(rem)
		defer timer.Stop()
		timerCh = timer.C
	}

	woken := false
	var evictedSlot *connSlot
	for {
		l.mu.Lock()
		if l.closed {
			l.mu.Unlock()
			return nil, false, net.ErrClosed
		}
		if l.exceedsSourceLimitLocked(keys) {
			if woken {
				l.relayWakeupLocked()
			}
			l.mu.Unlock()
			return nil, false, nil
		}
		if l.activeTotal < l.maxTotal {
			slot := &connSlot{}
			l.activeTotal++
			if keys.primary != "" {
				l.perSource[keys.primary]++
			}
			if keys.agg56 != "" {
				l.perSource56[keys.agg56]++
			}
			l.relayWakeupLocked()
			l.mu.Unlock()
			return slot, true, nil
		}
		if evictedSlot != nil && evictedSlot.released {
			evictedSlot = nil
		}
		// 全局名额已满且本来源未超限：优先关闭最早进入空闲状态的 Keep-Alive 连接以腾出名额。
		// 当被驱逐连接的 Close() 早于底层名额归还（例如并发 tls.Conn.Close 返回 net.ErrClosed）时，
		// 当前准入仅在自身驱逐的具体名额（evictedSlot）于锁内标记归还后才允许再次驱逐，
		// 避免其他无关连接归还触发重复驱逐并误伤较新的空闲连接。
		if evictedSlot == nil {
			var evicted net.Conn
			for front := l.idleList.Front(); front != nil; front = l.idleList.Front() {
				entry := front.Value.(idleConnEntry)
				l.idleList.Remove(front)
				delete(l.idleMap, entry.conn)
				if entry.slot != nil && entry.slot.idleConn == entry.conn {
					entry.slot.idleConn = nil
				}
				if entry.slot != nil && entry.slot.released {
					continue
				}
				evicted = entry.conn
				evictedSlot = entry.slot
				break
			}
			if evicted != nil {
				l.mu.Unlock()
				_ = evicted.SetDeadline(time.Now())
				_ = evicted.Close()
				woken = false
				continue
			}
		} else if woken && l.idleList.Len() > 0 {
			// 本等待者仍受限于自身未归还的 evictedSlot，若本次被唤醒且队列中仍有可用空闲连接，
			// 将空闲事件转交给后续具备驱逐资格的等待者，避免阻断其他请求。
			l.signalIdleLocked()
		}

		waiter := &connWaiter{ch: make(chan struct{}), evicted: evictedSlot}
		elem := l.pushWaiterLocked(waiter)
		curWaiters := l.waiters.Add(1)
		for {
			prev := l.waitersPeak.Load()
			if curWaiters <= prev || l.waitersPeak.CompareAndSwap(prev, curWaiters) {
				break
			}
		}
		beforeSelect := l.beforeWaitSelect
		l.mu.Unlock()

		if beforeSelect != nil {
			beforeSelect()
		}

		var waitErr error
		// 优先检查监听器关闭或本连接已取消：调用前已取消的连接直接退出而不去竞争等待唤醒，
		// 同时使「队头已被唤醒随即取消」时的接力路径在并发下可确定性触发（常规路径即使先被唤醒也会在后续退出时释放并接力）。
		select {
		case <-l.done:
			waitErr = net.ErrClosed
		case <-cancelCh:
			waitErr = net.ErrClosed
		default:
			select {
			case <-l.done:
				waitErr = net.ErrClosed
			case <-cancelCh:
				waitErr = net.ErrClosed
			case <-timerCh:
				waitErr = os.ErrDeadlineExceeded
			case <-waiter.ch:
			}
		}
		l.waiters.Add(-1)

		if waitErr != nil {
			l.mu.Lock()
			if !waiter.dequeued {
				l.removeWaiterLocked(elem)
			} else if !l.closed {
				l.relayWakeupLocked()
			}
			l.mu.Unlock()
			return nil, false, waitErr
		}
		woken = true
	}
}

func (l *connLimiter) releaseGlobal(slot *connSlot, keys connSourceKeys) {
	l.mu.Lock()
	if slot != nil {
		if slot.released {
			l.mu.Unlock()
			return
		}
		slot.released = true
		if slot.idleConn != nil {
			if elem, exists := l.idleMap[slot.idleConn]; exists {
				l.idleList.Remove(elem)
				delete(l.idleMap, slot.idleConn)
			}
			slot.idleConn = nil
		}
	}
	if l.activeTotal > 0 {
		l.activeTotal--
	}
	if keys.primary != "" {
		if n := l.perSource[keys.primary]; n <= 1 {
			delete(l.perSource, keys.primary)
		} else {
			l.perSource[keys.primary] = n - 1
		}
	}
	if keys.agg56 != "" {
		if n := l.perSource56[keys.agg56]; n <= 1 {
			delete(l.perSource56, keys.agg56)
		} else {
			l.perSource56[keys.agg56] = n - 1
		}
	}
	l.signalSlotLocked(slot)
	l.mu.Unlock()
}

func connSlotOf(c net.Conn) *connSlot {
	type netConnUnwrapper interface {
		NetConn() net.Conn
	}
	type slotOwner interface {
		connSlot() *connSlot
	}
	for cur := c; cur != nil; {
		if o, ok := cur.(slotOwner); ok {
			return o.connSlot()
		}
		u, ok := cur.(netConnUnwrapper)
		if !ok {
			return nil
		}
		next := u.NetConn()
		if next == cur {
			return nil
		}
		cur = next
	}
	return nil
}

// onConnState 接入 http.Server.ConnState，维护按进入空闲时间先后排序的空闲连接队列。
func (l *connLimiter) onConnState(c net.Conn, state http.ConnState) {
	if l == nil || c == nil {
		return
	}
	slot := connSlotOf(c)
	l.mu.Lock()
	switch state {
	case http.StateIdle:
		if slot != nil && slot.released {
			l.mu.Unlock()
			return
		}
		if slot != nil && slot.idleConn != nil && slot.idleConn != c {
			if prev, exists := l.idleMap[slot.idleConn]; exists {
				l.idleList.Remove(prev)
				delete(l.idleMap, slot.idleConn)
			}
		}
		if elem, exists := l.idleMap[c]; exists {
			elem.Value = idleConnEntry{conn: c, slot: slot}
			l.idleList.MoveToBack(elem)
		} else {
			l.idleMap[c] = l.idleList.PushBack(idleConnEntry{conn: c, slot: slot})
		}
		if slot != nil {
			slot.idleConn = c
		}
		l.signalIdleLocked()
		l.mu.Unlock()
		return
	case http.StateActive, http.StateHijacked, http.StateClosed:
		if elem, exists := l.idleMap[c]; exists {
			l.idleList.Remove(elem)
			delete(l.idleMap, c)
		}
		if slot != nil && slot.idleConn == c {
			slot.idleConn = nil
		}
	}
	l.mu.Unlock()
}

// trackedListener 包装 direct 底层 TCP 监听器，在新连接到达后先校验来源上限（IPv4 单地址、IPv6 /64 与 /56），
// 再执行全局上限控制与空闲连接腾退。
type trackedListener struct {
	net.Listener
	limiter *connLimiter
}

func newTrackedListener(ln net.Listener, limiter *connLimiter) net.Listener {
	return &trackedListener{
		Listener: ln,
		limiter:  limiter,
	}
}

func (l *trackedListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		keys := sourceKeysFromAddr(c.RemoteAddr())
		slot, accepted, err := l.limiter.acquireGlobalWithSource(keys, nil, time.Time{})
		if err != nil {
			_ = c.Close()
			return nil, err
		}
		if !accepted {
			_ = c.Close()
			continue
		}
		return &trackedConn{
			Conn:       c,
			limiter:    l.limiter,
			sourceKeys: keys,
			slot:       slot,
		}, nil
	}
}

func (l *trackedListener) Close() error {
	l.limiter.close()
	return l.Listener.Close()
}

type trackedConn struct {
	net.Conn
	limiter    *connLimiter
	sourceKeys connSourceKeys
	slot       *connSlot
	closeOnce  sync.Once
}

func (c *trackedConn) connSlot() *connSlot {
	return c.slot
}

func (c *trackedConn) Close() error {
	err := c.Conn.Close()
	c.closeOnce.Do(func() {
		c.limiter.releaseGlobal(c.slot, c.sourceKeys)
	})
	return err
}

// frpLimitListener 位于 proxyproto.Listener 之上，在每条连接完成 PROXY protocol 头解析后，
// 先按头中的客户端源地址（IPv4 单地址、IPv6 /64 与 /56 两级聚合）校验来源上限，再占用全局名额或腾退空闲连接，
// 与 direct 路径保持一致且不阻塞主 Accept 循环。
// 预准入计数（inFlightPreAdmit）覆盖「读取 PROXY 头」与「等待全局名额」全过程，
// 上限为 4×maxTotal 且带等待截止时间（admitTimeout），防止满载时未准入连接与 fd 无限堆积。
type frpLimitListener struct {
	net.Listener
	limiter          *connLimiter
	maxPreAdmit      int64
	admitTimeout     time.Duration
	inFlightPreAdmit atomic.Int64
}

func newFRPLimitListener(ln net.Listener, limiter *connLimiter, admitTimeout time.Duration) *frpLimitListener {
	maxPre := int64(limiter.maxTotal) * 4
	if maxPre < 4 {
		maxPre = 4
	}
	if admitTimeout <= 0 {
		admitTimeout = ingressReadHeaderTimeout
	}
	return &frpLimitListener{
		Listener:     ln,
		limiter:      limiter,
		maxPreAdmit:  maxPre,
		admitTimeout: admitTimeout,
	}
}

func (l *frpLimitListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		pc, ok := c.(*proxyproto.Conn)
		if !ok {
			return c, nil
		}
		if l.inFlightPreAdmit.Add(1) > l.maxPreAdmit {
			l.inFlightPreAdmit.Add(-1)
			_ = pc.Close()
			continue
		}
		return &frpLimitedConn{
			Conn:          pc,
			limiter:       l.limiter,
			parent:        l,
			admitDeadline: time.Now().Add(l.admitTimeout),
			closedCh:      make(chan struct{}),
		}, nil
	}
}

func (l *frpLimitListener) Close() error {
	l.limiter.close()
	return l.Listener.Close()
}

type frpLimitedConn struct {
	*proxyproto.Conn
	limiter       *connLimiter
	parent        *frpLimitListener
	admitDeadline time.Time

	admitMu      sync.Mutex
	mu           sync.Mutex
	checked      bool
	admitted     bool
	closed       bool
	readDeadline time.Time
	sourceKeys   connSourceKeys
	slot         *connSlot
	rejectErr    error
	closedCh     chan struct{}
	closeChOnce  sync.Once
	preAdmitOnce sync.Once
}

func (c *frpLimitedConn) connSlot() *connSlot {
	c.mu.Lock()
	slot := c.slot
	c.mu.Unlock()
	return slot
}

func (c *frpLimitedConn) SetDeadline(t time.Time) error {
	c.mu.Lock()
	c.readDeadline = t
	c.mu.Unlock()
	return c.Conn.SetDeadline(t)
}

func (c *frpLimitedConn) SetReadDeadline(t time.Time) error {
	c.mu.Lock()
	c.readDeadline = t
	c.mu.Unlock()
	return c.Conn.SetReadDeadline(t)
}

func (c *frpLimitedConn) releasePreAdmit() {
	c.preAdmitOnce.Do(func() {
		if c.parent != nil {
			c.parent.inFlightPreAdmit.Add(-1)
		}
	})
}

func (c *frpLimitedConn) ensureAdmitted() error {
	c.mu.Lock()
	if c.checked {
		err := c.rejectErr
		c.mu.Unlock()
		return err
	}
	if c.closed {
		c.mu.Unlock()
		return net.ErrClosed
	}
	c.mu.Unlock()

	c.admitMu.Lock()
	defer c.admitMu.Unlock()

	c.mu.Lock()
	if c.checked {
		err := c.rejectErr
		c.mu.Unlock()
		return err
	}
	if c.closed {
		c.checked = true
		c.mu.Unlock()
		c.releasePreAdmit()
		return net.ErrClosed
	}
	c.mu.Unlock()

	// 预准入计数贯穿「解析 PROXY 头」与「等待全局名额」全过程，直至准入完成、拒绝、超时或关闭才释放。
	defer c.releasePreAdmit()

	// 在不持锁的情况下解析 PROXY protocol 头（受 proxyproto ReadHeaderTimeout 保护）。
	hdr := c.Conn.ProxyHeader()

	// PROXY 头缺失、非法或读取超时：不占用全局名额、不驱逐任何空闲连接，交由底层 Read 返回对应错误。
	if hdr == nil {
		c.mu.Lock()
		c.checked = true
		c.mu.Unlock()
		return nil
	}

	var keys connSourceKeys
	if !hdr.Command.IsLocal() && hdr.SourceAddr != nil {
		keys = sourceKeysFromAddr(hdr.SourceAddr)
	}

	c.mu.Lock()
	deadline := c.admitDeadline
	if !c.readDeadline.IsZero() && (deadline.IsZero() || c.readDeadline.Before(deadline)) {
		deadline = c.readDeadline
	}
	c.mu.Unlock()

	slot, accepted, err := c.limiter.acquireGlobalWithSource(keys, c.closedCh, deadline)

	c.mu.Lock()
	if err != nil {
		c.checked = true
		c.rejectErr = err
		needClose := !c.closed
		c.closed = true
		c.mu.Unlock()
		if needClose {
			_ = c.Conn.Close()
		}
		return err
	}
	if !accepted {
		c.checked = true
		c.rejectErr = errPerSourceConnLimit
		needClose := !c.closed
		c.closed = true
		c.mu.Unlock()
		if needClose {
			_ = c.Conn.Close()
		}
		return errPerSourceConnLimit
	}
	if c.closed {
		c.checked = true
		c.slot = slot
		c.rejectErr = net.ErrClosed
		c.mu.Unlock()
		c.limiter.releaseGlobal(slot, keys)
		return net.ErrClosed
	}
	c.checked = true
	c.admitted = true
	c.sourceKeys = keys
	c.slot = slot
	c.mu.Unlock()
	return nil
}

func (c *frpLimitedConn) Read(b []byte) (int, error) {
	if err := c.ensureAdmitted(); err != nil {
		return 0, err
	}
	return c.Conn.Read(b)
}

func (c *frpLimitedConn) Write(b []byte) (int, error) {
	if err := c.ensureAdmitted(); err != nil {
		return 0, err
	}
	return c.Conn.Write(b)
}

func (c *frpLimitedConn) Close() error {
	c.closeChOnce.Do(func() { close(c.closedCh) })
	c.releasePreAdmit()

	c.mu.Lock()
	wasClosed := c.closed
	c.closed = true
	wasAdmitted := c.admitted
	keys := c.sourceKeys
	slot := c.slot
	c.admitted = false
	c.sourceKeys = connSourceKeys{}
	c.mu.Unlock()

	if wasAdmitted {
		c.limiter.releaseGlobal(slot, keys)
	}
	if !wasClosed {
		return c.Conn.Close()
	}
	return nil
}

type compiledRoute struct {
	id                    string
	hostname              string
	upstreamURL           *url.URL
	upstreamTLSSkipVerify bool
	access                string
	basicAuthSecretID     string
	proxy                 *httputil.ReverseProxy
	// directCounter / frpCounter 指向 InboundStatsRegistry 中按 (route_id, listener_type) 持久保存的计数器，
	// 路由重建后复用同一指针，热路径无需查 map 或加锁。
	directCounter *RouteCounter
	frpCounter    *RouteCounter
}

func (r *compiledRoute) counterFor(isFRP bool) *RouteCounter {
	if isFRP {
		return r.frpCounter
	}
	return r.directCounter
}

type routeTable struct {
	exact     map[string]*compiledRoute
	wildcards map[string]*compiledRoute // suffix without "*."
	total     int
}

func (rt *routeTable) match(host string) *compiledRoute {
	if rt == nil || host == "" {
		return nil
	}
	if r, ok := rt.exact[host]; ok {
		return r
	}
	if dot := strings.IndexByte(host, '.'); dot > 0 && dot+1 < len(host) {
		if r, ok := rt.wildcards[host[dot+1:]]; ok {
			return r
		}
	}
	return nil
}

type activeListener struct {
	listenerType string
	configAddr   string
	boundAddr    string
	server       *http.Server
	rawListener  net.Listener
	limiter      *connLimiter
	frpLimiter   *frpLimitListener
	done         chan struct{}
	errMsg       string
}

func (s *Service) buildReverseProxy(targetURL *url.URL, skipVerify bool, stripAuth bool, allowAdminUI bool) *httputil.ReverseProxy {
	var transport http.RoundTripper
	switch {
	case allowAdminUI && skipVerify:
		transport = s.transportSkipVerify
	case allowAdminUI && !skipVerify:
		transport = s.transportSecure
	case !allowAdminUI && skipVerify:
		transport = s.transportSkipVerifyNoAdmin
	default:
		transport = s.transportSecureNoAdmin
	}

	return &httputil.ReverseProxy{
		Transport:     transport,
		FlushInterval: -1, // 支持 SSE / 流式响应实时刷出
		Rewrite: func(pr *httputil.ProxyRequest) {
			// 先删除所有客户端传入的代理来源头与内部协议头，防止伪造源地址、代理链或接入协议。
			stripClientForwardedHeaders(pr.Out.Header)

			pr.SetURL(targetURL)
			pr.SetXForwarded()

			// 显式覆盖而非追加（Go SetXForwarded 会读取 pr.In.Header["X-Forwarded-For"] 并追加）
			clientIP := extractClientIPString(pr.In.RemoteAddr)
			if clientIP != "" {
				pr.Out.Header.Set("X-Forwarded-For", clientIP)
			} else {
				pr.Out.Header.Del("X-Forwarded-For")
			}
			proto := "http"
			if pr.In.TLS != nil {
				proto = "https"
			}
			pr.Out.Header.Set("X-Forwarded-Proto", proto)
			if pr.In.Host != "" {
				pr.Out.Header.Set("X-Forwarded-Host", pr.In.Host)
			}
			// 再次确保 Forwarded 与 X-Real-IP 不被透传
			pr.Out.Header.Del("Forwarded")
			pr.Out.Header.Del("X-Real-IP")

			// 管理界面专属路由：保留原始 Host 以便控制面同源校验与 CSP 匹配访问域名，
			// 仅通过上下文传递接入协议，由 Transport 在拨号确认目标确为管理监听后才注入内部令牌头。
			if allowAdminUI {
				if pr.In.Host != "" {
					pr.Out.Host = pr.In.Host
				}
				pr.Out = pr.Out.WithContext(context.WithValue(pr.Out.Context(), ingressAdminProtoCtxKey{}, proto))
			}

			// 转发给后端前一律剥离 ingress 内部 Basic Auth 免限流 Cookie，防止泄漏给上游服务。
			stripCookieByName(pr.Out.Header, basicAuthBypassCookieName)

			// basic_auth 路由在转发给上游前必须删除 Authorization 头
			if stripAuth {
				pr.Out.Header.Del("Authorization")
			}
		},
		ModifyResponse: func(resp *http.Response) error {
			// 剥离后端返回的同名 Set-Cookie，防止上游服务伪造或覆盖 ingress 内部 Basic Auth 绕过 Cookie。
			stripSetCookieByName(resp.Header, basicAuthBypassCookieName)
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			if errors.Is(err, context.Canceled) {
				return
			}
			safePath := redact.SanitizeSubRequestPathWithBase(targetURL, r)
			if errors.Is(err, ErrAdminUIProtected) {
				s.logger.Warn("ingress blocked upstream request targeting admin UI at dial time",
					"host", stripHostPortLower(r.Host),
					"path", safePath,
				)
				http.Error(w, "forbidden: upstream targets ohmynet admin UI", http.StatusForbidden)
				return
			}
			s.logger.Warn("ingress upstream proxy error",
				"host", stripHostPortLower(r.Host),
				"path", safePath,
				"error", redact.SanitizeSubErrorWithBase(targetURL, r, err),
			)
			http.Error(w, "bad gateway", http.StatusBadGateway)
		},
	}
}

func stripCookieByName(h http.Header, targetName string) {
	vals := h.Values("Cookie")
	if len(vals) == 0 {
		return
	}
	var keptParts []string
	for _, raw := range vals {
		for _, part := range strings.Split(raw, ";") {
			trimmed := strings.TrimSpace(part)
			if trimmed == "" {
				continue
			}
			name, _, _ := strings.Cut(trimmed, "=")
			if strings.TrimSpace(name) == targetName {
				continue
			}
			keptParts = append(keptParts, trimmed)
		}
	}
	if len(keptParts) == 0 {
		h.Del("Cookie")
		return
	}
	h.Set("Cookie", strings.Join(keptParts, "; "))
}

func stripSetCookieByName(h http.Header, targetName string) {
	vals := h.Values("Set-Cookie")
	if len(vals) == 0 {
		return
	}
	var kept []string
	for _, raw := range vals {
		name, _, ok := strings.Cut(strings.TrimSpace(raw), "=")
		if ok && strings.EqualFold(strings.TrimSpace(name), targetName) {
			continue
		}
		kept = append(kept, raw)
	}
	h.Del("Set-Cookie")
	for _, v := range kept {
		h.Add("Set-Cookie", v)
	}
}

func stripClientForwardedHeaders(h http.Header) {
	h.Del("Forwarded")
	h.Del("X-Real-IP")
	h.Del(streamguard.HeaderIngressProto)
	h.Del(streamguard.HeaderIngressToken)
	for k := range h {
		lk := strings.ToLower(k)
		if strings.HasPrefix(lk, "x-forwarded-") || strings.HasPrefix(lk, "x-ohmynet-ingress-") {
			h.Del(k)
		}
	}
}

func (s *Service) newIngressHandler(listenerType string) http.Handler {
	isFRP := listenerType == ListenerFRP
	var unmatchedCtr *RouteCounter
	if s.inboundStats != nil {
		unmatchedCtr = s.inboundStats.UnmatchedCounter(listenerType)
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := s.now()
		ctr := unmatchedCtr
		var matchedCtr *RouteCounter
		var matchedUpstreamURL *url.URL
		rw := newAccessLogResponseWriter(w, unmatchedCtr)
		clientAddr, clientIPStr := parseClientIP(r.RemoteAddr)
		reqHost := stripHostPortLower(r.Host)

		defer func() {
			status := int(rw.status.Load())
			written := rw.bytes.Load()
			if ctr != nil && !rw.hijacked.Load() {
				ctr.recordResponse(status, false)
			}
			// 在 recordResponse（或 Hijack 内 activeWS.Add(1)）之后才递减 inflight，
			// 确保已删除路由上的慢响应或延迟 Hijack 在途请求不会被 SwapDeltas 提前回收。
			if matchedCtr != nil {
				matchedCtr.inflight.Add(-1)
			}
			durMs := s.now().Sub(start).Milliseconds()
			// 访问日志只记录时间、监听类型、客户端 IP、Host、方法、脱敏后的路径（不含查询串与 /sub/* token）、状态码、字节数、耗时
			s.accessLogger.Info("ingress access",
				slog.String("listener", listenerType),
				slog.String("client_ip", clientIPStr),
				slog.String("host", reqHost),
				slog.String("method", r.Method),
				slog.String("path", redact.SanitizeSubRequestPathWithBase(matchedUpstreamURL, r)),
				slog.Int("status", status),
				slog.Int64("bytes", written),
				slog.Int64("duration_ms", durMs),
			)
		}()

		// 1. Host 与 SNI 必须严格一致（忽略端口、不区分大小写），否则返回 421 Misdirected Request
		if r.TLS == nil {
			http.Error(rw, "TLS required", http.StatusMisdirectedRequest)
			return
		}
		sni := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(r.TLS.ServerName), "."))
		if sni == "" || reqHost == "" || reqHost != sni {
			http.Error(rw, "misdirected request: Host does not match TLS SNI", http.StatusMisdirectedRequest)
			return
		}

		// 2. 匹配已启用路由（精确匹配优先，其次单层通配符）
		table := s.routes.Load()
		route := table.match(reqHost)
		if route == nil {
			http.Error(rw, "route not found", http.StatusNotFound)
			return
		}
		matchedUpstreamURL = route.upstreamURL
		if routeCtr := route.counterFor(isFRP); routeCtr != nil {
			routeCtr.inflight.Add(1)
			matchedCtr = routeCtr
			ctr = routeCtr
			rw.counter = routeCtr
		}

		// 3. 访问控制策略校验
		switch route.access {
		case AccessPublic:
			// 直接放行
		case AccessLANOnly:
			if !s.allowLANOnly(listenerType, clientAddr) {
				http.Error(rw, "forbidden: lan_only access denied", http.StatusForbidden)
				return
			}
		case AccessBasicAuth:
			if !s.checkBasicAuth(r.Context(), rw, r, route, clientIPStr) {
				return
			}
		default:
			http.Error(rw, "forbidden", http.StatusForbidden)
			return
		}

		// 4. 包装请求体并反向代理转发（仅在非空请求体时套入无锁计数包装器）
		if ctr != nil && r.Body != nil && r.Body != http.NoBody {
			r.Body = &countingReadCloser{ReadCloser: r.Body, bytesIn: &ctr.bytesIn}
		}
		route.proxy.ServeHTTP(rw, r)
	})
}

// allowLANOnly 执行 lan_only 访问控制：
//   - frp 监听上一律拒绝（经由 frp 均为外部访客，绝不因 PROXY 头声称私网地址而放行）；
//   - direct 监听复用 netx.Manager.CheckDirectLANPeer，与 /sub 保持完全一致的局域网直连对端判定。
func (s *Service) allowLANOnly(listenerType string, clientAddr netip.Addr) bool {
	if listenerType != ListenerDirect {
		return false
	}
	if s.netMgr == nil {
		return false
	}
	allowed, reason, err := s.netMgr.CheckDirectLANPeer(clientAddr)
	if err != nil {
		if s.lanTopoWarn == nil || s.lanTopoWarn.ShouldLog(reason, s.now()) {
			s.logger.Warn("ingress lan_only peer check failed; denying request",
				"reason", reason,
				"error", err,
			)
		}
		return false
	}
	return allowed
}

func (s *Service) computeBasicAuthCookieMAC(route *compiledRoute, credDigest [32]byte, cookieEpoch secretAuthEpoch, expUnix int64) []byte {
	h := hmac.New(sha256.New, s.basicAuthCookieKey[:])
	_, _ = h.Write([]byte("ohmynet-ba-cookie-v1\x00"))
	_, _ = h.Write([]byte(strconv.FormatUint(cookieEpoch.global, 10)))
	_, _ = h.Write([]byte{':'})
	_, _ = h.Write([]byte(strconv.FormatUint(cookieEpoch.secret, 10)))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write([]byte(route.id))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write([]byte(route.hostname))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write([]byte(route.basicAuthSecretID))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write(credDigest[:])
	_, _ = h.Write([]byte{0})
	_, _ = h.Write([]byte(strconv.FormatInt(expUnix, 10)))
	return h.Sum(nil)
}

func (s *Service) signBasicAuthBypassCookie(route *compiledRoute, credDigest [32]byte, cookieEpoch secretAuthEpoch, expUnix int64) string {
	mac := s.computeBasicAuthCookieMAC(route, credDigest, cookieEpoch, expUnix)
	return strconv.FormatInt(expUnix, 10) + "." + base64.RawURLEncoding.EncodeToString(mac)
}

func (s *Service) setBasicAuthBypassCookie(w http.ResponseWriter, route *compiledRoute, credDigest [32]byte, cookieEpoch secretAuthEpoch) {
	exp := s.now().Add(basicAuthBypassCookieTTL)
	http.SetCookie(w, &http.Cookie{
		Name:     basicAuthBypassCookieName,
		Value:    s.signBasicAuthBypassCookie(route, credDigest, cookieEpoch, exp.Unix()),
		Path:     "/",
		MaxAge:   int(basicAuthBypassCookieTTL / time.Second),
		Expires:  exp.UTC(),
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteLaxMode,
	})
}

func (s *Service) matchBasicAuthBypassCookie(r *http.Request, route *compiledRoute, credDigest [32]byte) (bool, time.Duration, secretAuthEpoch) {
	now := s.now()
	nowUnix := now.Unix()
	cookieEpoch := s.currentSecretEpoch(route.basicAuthSecretID)
	for _, c := range r.Cookies() {
		if c.Name != basicAuthBypassCookieName {
			continue
		}
		expStr, sigB64, ok := strings.Cut(c.Value, ".")
		if !ok || expStr == "" || sigB64 == "" {
			continue
		}
		expUnix, err := strconv.ParseInt(expStr, 10, 64)
		if err != nil || expUnix <= nowUnix {
			continue
		}
		gotSig, err := base64.RawURLEncoding.Strict().DecodeString(sigB64)
		if err != nil || len(gotSig) != sha256.Size {
			continue
		}
		wantSig := s.computeBasicAuthCookieMAC(route, credDigest, cookieEpoch, expUnix)
		if hmac.Equal(gotSig, wantSig) {
			return true, time.Unix(expUnix, 0).Sub(now), cookieEpoch
		}
	}
	return false, 0, secretAuthEpoch{}
}

// verifyAndCacheBasicAuth 解析并校验 Basic Auth 凭据；若校验期间该密钥（或全局）凭据代数发生变化，
// 绝不放行旧结果，也不直接误杀当前仍有效的密码，而是重新解析并复核最新密钥（最多重试 3 次）。
func (s *Service) verifyAndCacheBasicAuth(ctx context.Context, secretID, user, pass string, credDigest [32]byte) (secretAuthEpoch, bool, error) {
	const maxVerifyAttempts = 3
	for attempt := 0; attempt < maxVerifyAttempts; attempt++ {
		stored, cacheGen, resolvedEpoch, err := s.resolveBasicAuthSecret(ctx, secretID)
		if err != nil {
			return secretAuthEpoch{}, false, err
		}
		if !s.verifyBasicAuthFn(stored, user, pass) {
			// 若校验失败期间刚好发生了凭据轮换，用户提交的可能是刚生效的新密码，重读最新密钥复核一次。
			if s.currentSecretEpoch(secretID) != resolvedEpoch {
				continue
			}
			return secretAuthEpoch{}, false, nil
		}
		if s.cacheBasicAuthVerifiedIfCurrent(credDigest, secretID, cacheGen, resolvedEpoch) {
			return resolvedEpoch, true, nil
		}
		// 校验期间凭据代数已变更：重读最新密钥并重新校验（旧密码会在下一轮失败并返回 401，仍有效密码返回 200）。
	}
	return secretAuthEpoch{}, false, errors.New("basic_auth secret rotated concurrently during verification")
}

func (s *Service) checkBasicAuth(ctx context.Context, w http.ResponseWriter, r *http.Request, route *compiledRoute, clientIP string) bool {
	user, pass, hasBasic := r.BasicAuth()

	// 只有同时携带有效签名 Cookie 且 Authorization 与 Cookie 绑定凭据一致的请求，才跳过失败限流；
	// 放行前仍通过验证缓存或密钥库核验当前凭据有效（防止密码轮换后旧 Cookie 继续放行）。
	if hasBasic {
		credDigest := s.basicAuthCacheKey(route.basicAuthSecretID, user, pass)
		if validCookie, remTTL, cookieEpoch := s.matchBasicAuthBypassCookie(r, route, credDigest); validCookie {
			if verified, verifiedEpoch := s.isBasicAuthVerifiedCached(credDigest, route.basicAuthSecretID); verified && verifiedEpoch == cookieEpoch {
				if remTTL < basicAuthBypassCookieTTL/2 {
					s.setBasicAuthBypassCookie(w, route, credDigest, verifiedEpoch)
				}
				return true
			}
			resolvedEpoch, verified, err := s.verifyAndCacheBasicAuth(ctx, route.basicAuthSecretID, user, pass, credDigest)
			if err != nil {
				s.logger.Warn("failed to resolve basic_auth secret for ingress route", "route_id", route.id, "error", err)
				w.Header().Set("WWW-Authenticate", `Basic realm="ohmynet"`)
				http.Error(w, "authentication unavailable", http.StatusUnauthorized)
				return false
			}
			if !verified {
				w.Header().Set("WWW-Authenticate", `Basic realm="ohmynet"`)
				http.Error(w, "invalid credentials", http.StatusUnauthorized)
				return false
			}
			if resolvedEpoch != cookieEpoch || remTTL < basicAuthBypassCookieTTL/2 {
				s.setBasicAuthBypassCookie(w, route, credDigest, resolvedEpoch)
			}
			return true
		}
	}

	// 所有其余请求先过失败限流，再校验凭据；绝不得在限流前探测验证缓存。
	if s.rateLimiter.IsLimited(clientIP) {
		w.Header().Set("Retry-After", "60")
		http.Error(w, "too many authentication failures", http.StatusTooManyRequests)
		return false
	}

	if !hasBasic {
		w.Header().Set("WWW-Authenticate", `Basic realm="ohmynet"`)
		http.Error(w, "authentication required", http.StatusUnauthorized)
		return false
	}

	// 原子检查并预占失败配额，防止并发暴力破解在 bcrypt 校验完成前绕过限流阈值（TOCTOU）。
	if !s.rateLimiter.Acquire(clientIP) {
		w.Header().Set("Retry-After", "60")
		http.Error(w, "too many authentication failures", http.StatusTooManyRequests)
		return false
	}

	credDigest := s.basicAuthCacheKey(route.basicAuthSecretID, user, pass)
	if verified, cookieEpoch := s.isBasicAuthVerifiedCached(credDigest, route.basicAuthSecretID); verified {
		s.rateLimiter.Release(clientIP)
		s.setBasicAuthBypassCookie(w, route, credDigest, cookieEpoch)
		return true
	}

	cookieEpoch, verified, err := s.verifyAndCacheBasicAuth(ctx, route.basicAuthSecretID, user, pass, credDigest)
	if err != nil {
		s.rateLimiter.Release(clientIP)
		s.logger.Warn("failed to resolve basic_auth secret for ingress route", "route_id", route.id, "error", err)
		w.Header().Set("WWW-Authenticate", `Basic realm="ohmynet"`)
		http.Error(w, "authentication unavailable", http.StatusUnauthorized)
		return false
	}
	if !verified {
		w.Header().Set("WWW-Authenticate", `Basic realm="ohmynet"`)
		http.Error(w, "invalid credentials", http.StatusUnauthorized)
		return false
	}
	s.rateLimiter.Release(clientIP)
	s.setBasicAuthBypassCookie(w, route, credDigest, cookieEpoch)
	return true
}

func (s *Service) effectiveMaxConnections() int {
	if s.maxConnectionsOverride > 0 {
		return s.maxConnectionsOverride
	}
	return ingressMaxConnections
}

func (s *Service) effectiveMaxConnectionsPerSource() int {
	if s.maxConnsPerSourceOverride > 0 {
		return s.maxConnsPerSourceOverride
	}
	return ingressMaxConnectionsPerSource
}

func (s *Service) effectiveReadHeaderTimeout() time.Duration {
	if s.readHeaderTimeoutOverride > 0 {
		return s.readHeaderTimeoutOverride
	}
	return ingressReadHeaderTimeout
}

func (s *Service) startListener(listenerType, addr string) (*activeListener, error) {
	tcpLn, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}

	readHeaderTimeout := s.effectiveReadHeaderTimeout()
	limiter := newConnLimiter(s.effectiveMaxConnections(), s.effectiveMaxConnectionsPerSource())
	var (
		baseLn     net.Listener
		frpLimiter *frpLimitListener
	)
	if listenerType == ListenerFRP {
		// frp 监听必须要求每个连接先发 PROXY protocol v1 或 v2 头，否则关闭连接；
		// 仅信任 PROXY 头中的源地址，且在解析头后先校验两级来源上限（IPv4 单地址、IPv6 /64 与 /56），
		// 再占用全局名额或腾退空闲连接，与 direct 路径顺序完全一致。
		ppLn := &proxyproto.Listener{
			Listener: tcpLn,
			ConnPolicy: func(proxyproto.ConnPolicyOptions) (proxyproto.Policy, error) {
				return proxyproto.REQUIRE, nil
			},
			ReadHeaderTimeout: readHeaderTimeout,
		}
		frpLimiter = newFRPLimitListener(ppLn, limiter, readHeaderTimeout)
		baseLn = frpLimiter
	} else {
		// direct 监听严禁挂载 proxyproto.Listener，绝不解析客户端发来的 PROXY 头。
		baseLn = newTrackedListener(tcpLn, limiter)
	}

	tlsLn := tls.NewListener(baseLn, s.certStore.BuildTLSConfig())

	// 两类监听统一设置并发连接上限（全局 1024 / 单来源 64，满时优先关闭最早空闲连接）、
	// ReadHeaderTimeout（10s）、IdleTimeout（120s）、HTTP/2 MaxConcurrentStreams（100）与 MaxHeaderBytes（64 KiB）；
	// 不设整体 ReadTimeout / WriteTimeout 以完整支持流式响应、WebSocket 与大文件传输。
	srv := &http.Server{
		Handler:           s.newIngressHandler(listenerType),
		ConnState:         limiter.onConnState,
		ReadHeaderTimeout: readHeaderTimeout,
		IdleTimeout:       ingressIdleTimeout,
		MaxHeaderBytes:    ingressMaxHeaderBytes,
		HTTP2: &http.HTTP2Config{
			MaxConcurrentStreams: ingressMaxConcurrentStreams,
		},
		ErrorLog: slog.NewLogLogger(s.logger.Handler(), slog.LevelDebug),
	}

	al := &activeListener{
		listenerType: listenerType,
		configAddr:   addr,
		boundAddr:    tcpLn.Addr().String(),
		server:       srv,
		rawListener:  tlsLn,
		limiter:      limiter,
		frpLimiter:   frpLimiter,
		done:         make(chan struct{}),
	}

	go func() {
		defer close(al.done)
		if serveErr := srv.Serve(tlsLn); serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) && !errors.Is(serveErr, net.ErrClosed) {
			s.logger.Warn("ingress listener stopped with error", "type", listenerType, "addr", addr, "error", serveErr)
		}
	}()

	return al, nil
}

func (al *activeListener) stop(ctx context.Context) {
	if al == nil {
		return
	}
	if al.server != nil {
		_ = al.server.Shutdown(ctx)
	}
	if al.rawListener != nil {
		_ = al.rawListener.Close()
	}
	if al.done != nil {
		select {
		case <-al.done:
		case <-ctx.Done():
			if al.server != nil {
				_ = al.server.Close()
			}
		}
	}
}

func parseClientIP(remoteAddr string) (netip.Addr, string) {
	host := strings.TrimSpace(remoteAddr)
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.TrimSuffix(strings.TrimPrefix(host, "["), "]")
	// 保留 IPv6 zone 供 netx.CheckDirectLANPeer 做链路本地物理网卡 zone 校验；
	// 返回给 X-Forwarded-For / 访问日志 / 限流器的字符串则剥离 zone。
	if ip, err := netip.ParseAddr(host); err == nil {
		ip = ip.Unmap()
		return ip, ip.WithZone("").String()
	}
	if idx := strings.IndexByte(host, '%'); idx >= 0 {
		host = host[:idx]
	}
	return netip.Addr{}, host
}

func extractClientIPString(remoteAddr string) string {
	_, s := parseClientIP(remoteAddr)
	return s
}

// accessLogResponseWriter 以无锁原子方式记录状态码与响应体字节数，
// 同时完整透传 Flusher、Hijacker 与 Unwrap，保证 SSE 流式响应与 WebSocket 升级不受影响，
// 并在 Hijack() 成功后即时记入 ws_upgrades 并用 wsCountingConn 边传边计双向载荷。
type accessLogResponseWriter struct {
	http.ResponseWriter
	counter     *RouteCounter
	status      atomic.Int32
	bytes       atomic.Int64
	wroteHeader atomic.Bool
	hijacked    atomic.Bool
}

func newAccessLogResponseWriter(w http.ResponseWriter, ctr *RouteCounter) *accessLogResponseWriter {
	rw := &accessLogResponseWriter{
		ResponseWriter: w,
		counter:        ctr,
	}
	rw.status.Store(http.StatusOK)
	return rw
}

func (w *accessLogResponseWriter) WriteHeader(code int) {
	// 1xx 临时信息响应（100 Continue / 102 Processing / 103 Early Hints 等，不含 101 Switching Protocols）
	// 并非最终 HTTP 响应头，不得锁存 wroteHeader 或覆盖最终状态码。
	isInterim1xx := code >= 100 && code <= 199 && code != http.StatusSwitchingProtocols
	if !isInterim1xx && w.wroteHeader.CompareAndSwap(false, true) {
		w.status.Store(int32(code))
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *accessLogResponseWriter) Write(p []byte) (int, error) {
	w.wroteHeader.Store(true)
	n, err := w.ResponseWriter.Write(p)
	if n > 0 {
		w.bytes.Add(int64(n))
		if w.counter != nil {
			w.counter.bytesOut.Add(int64(n))
		}
	}
	return n, err
}

func (w *accessLogResponseWriter) Flush() {
	if f, ok := w.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (w *accessLogResponseWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	h, ok := w.ResponseWriter.(http.Hijacker)
	if !ok {
		return nil, nil, fmt.Errorf("underlying ResponseWriter does not support Hijack")
	}
	conn, brw, err := h.Hijack()
	if err != nil {
		return nil, nil, err
	}
	if w.hijacked.CompareAndSwap(false, true) {
		w.wroteHeader.Store(true)
		w.status.Store(http.StatusSwitchingProtocols)
		if w.counter != nil {
			// 在升级发生的当分钟即刻记入 requests + ws_upgrades（不计入 status_*），无需等待长连接关闭。
			w.counter.recordResponse(http.StatusSwitchingProtocols, true)
			w.counter.activeWS.Add(1)
			conn = &wsCountingConn{Conn: conn, ctr: w.counter}
		}
	}
	return conn, brw, nil
}

func (w *accessLogResponseWriter) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}
