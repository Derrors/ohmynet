package ingress

import (
	"container/list"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"time"

	proxyproto "github.com/pires/go-proxyproto"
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
