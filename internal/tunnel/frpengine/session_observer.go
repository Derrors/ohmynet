package frpengine

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/fatedier/frp/client"
	"github.com/fatedier/frp/pkg/msg"
	"github.com/fatedier/frp/pkg/proto/wire"
)

const (
	// 与 fatedier/golib/msg/json.defaultMaxMsgLength (10240) 对齐，避免超限报文在 frp 拒收后窥探器继续挂起等待。
	maxLoginV1SniffBytes = 10240
	// 与 frp wire.DefaultMaxFramePayloadSize (64 KiB) 对齐。
	maxLoginV2SniffBytes = wire.DefaultMaxFramePayloadSize
)

// loginRejectedError 表示远端 frps 在协议层（LoginResp / ServerHello）明确拒绝登录（如 token 不匹配）。
// 此类错误并非底层网络/节点不可达，不应计入多 IP 故障切换计数。
type loginRejectedError struct {
	err error
}

func (e *loginRejectedError) Error() string { return e.err.Error() }
func (e *loginRejectedError) Unwrap() error { return e.err }

// Timer 抽象定时器接口，便于测试注入可控假时钟。
type Timer interface {
	C() <-chan time.Time
	Stop() bool
}

// Clock 抽象当前时间与定时器来源，默认使用标准库 time 实现。
type Clock interface {
	Now() time.Time
	NewTimer(d time.Duration) Timer
}

type realTimer struct {
	t *time.Timer
}

func (r realTimer) C() <-chan time.Time { return r.t.C }
func (r realTimer) Stop() bool          { return r.t.Stop() }

type realClock struct{}

func (realClock) Now() time.Time                 { return time.Now() }
func (realClock) NewTimer(d time.Duration) Timer { return realTimer{t: time.NewTimer(d)} }

// observedConnector 包装 frp client.Connector：
//  1. 监听控制面 ctx 取消并立即关闭所有活跃控制连接与底层 connector，打断 frp exchangeLogin 的 10s 阻塞读；
//  2. 仅在真实控制会话登录握手（LoginResp 无错）成功后才上报 ServerStateRunning，
//     在拨号、连接或登录被拒（如 token 不匹配）时保留真实脱敏错误并维持 ServerStateError。
type observedConnector struct {
	ctx          context.Context
	wireProtocol string
	inner        client.Connector
	engine       *Engine
	serverID     string
	boundLocalIP string

	mu          sync.Mutex
	activeConns map[net.Conn]struct{}
	opened      bool
	closed      bool
	stopWatch   func() bool

	innerCloseOnce sync.Once
	innerCloseErr  error

	controlWrapped       atomic.Bool
	loggedIn             atomic.Bool
	reportedLoginOutcome atomic.Bool
}

func newObservedConnector(ctx context.Context, wireProtocol string, inner client.Connector, engine *Engine, serverID, boundLocalIP string) *observedConnector {
	return &observedConnector{
		ctx:          ctx,
		wireProtocol: wireProtocol,
		inner:        inner,
		engine:       engine,
		serverID:     serverID,
		boundLocalIP: boundLocalIP,
		activeConns:  make(map[net.Conn]struct{}),
	}
}

func (c *observedConnector) closeInnerOnce() error {
	c.innerCloseOnce.Do(func() {
		c.innerCloseErr = c.inner.Close()
	})
	return c.innerCloseErr
}

func (c *observedConnector) Open() error {
	if c.ctx != nil && c.ctx.Err() != nil {
		return c.ctx.Err()
	}

	if err := c.inner.Open(); err != nil {
		if (c.ctx == nil || c.ctx.Err() == nil) && c.reportedLoginOutcome.CompareAndSwap(false, true) && c.engine.isSessionLive(c.serverID) {
			c.engine.reportSessionFailure(c.serverID, c.boundLocalIP, err, true)
		}
		return err
	}

	// c.inner.Open() 返回后底层 muxSession/quicConn 字段已初始化完毕且不再修改；
	// 在此之后才登记 ctx 取消监听并允许关闭 c.inner，既避免与 defaultConnectorImpl.Open() 并发读写竞态，
	// 也避免提前触发其 closeOnce 导致 muxSession 泄漏。
	c.mu.Lock()
	c.opened = true
	if c.closed || (c.ctx != nil && c.ctx.Err() != nil) {
		c.closed = true
		c.mu.Unlock()
		_ = c.closeInnerOnce()
		if c.ctx != nil && c.ctx.Err() != nil {
			return c.ctx.Err()
		}
		return net.ErrClosed
	}
	if c.ctx != nil && c.stopWatch == nil {
		c.stopWatch = context.AfterFunc(c.ctx, c.abortOnCancel)
	}
	c.mu.Unlock()

	// TCP/TLS 建连成功但尚未完成 frp 登录交换，保持 starting/error 状态，待 LoginResp 成功后才上报 running。
	return nil
}

func (c *observedConnector) Connect() (net.Conn, error) {
	if c.ctx != nil && c.ctx.Err() != nil {
		return nil, c.ctx.Err()
	}
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil, net.ErrClosed
	}
	c.mu.Unlock()

	raw, err := c.inner.Connect()
	if err != nil {
		if !c.loggedIn.Load() && (c.ctx == nil || c.ctx.Err() == nil) && c.reportedLoginOutcome.CompareAndSwap(false, true) && c.engine.isSessionLive(c.serverID) {
			c.engine.reportSessionFailure(c.serverID, c.boundLocalIP, err, true)
		}
		return nil, err
	}

	c.mu.Lock()
	if c.closed || (c.ctx != nil && c.ctx.Err() != nil) {
		c.mu.Unlock()
		_ = raw.Close()
		return nil, net.ErrClosed
	}
	c.activeConns[raw] = struct{}{}
	c.mu.Unlock()

	tracked := &trackedConn{
		Conn: raw,
		onClose: func() {
			c.mu.Lock()
			delete(c.activeConns, raw)
			c.mu.Unlock()
		},
	}

	// 每个 Connector 的首次 Connect() 即为控制会话登录连接，包装无侵入登录响应窥探器以准确识别登录成败与真实错误。
	if c.controlWrapped.CompareAndSwap(false, true) {
		return &loginSniffConn{
			Conn:         tracked,
			wireProtocol: c.wireProtocol,
			onOutcome:    c.handleLoginOutcome,
		}, nil
	}
	return tracked, nil
}

func (c *observedConnector) handleLoginOutcome(err error) {
	if !c.reportedLoginOutcome.CompareAndSwap(false, true) {
		return
	}
	ctxActive := c.ctx == nil || c.ctx.Err() == nil
	if err != nil {
		if ctxActive && c.engine.isSessionLive(c.serverID) {
			var rejected *loginRejectedError
			countForFailover := !errors.As(err, &rejected)
			c.engine.reportSessionFailure(c.serverID, c.boundLocalIP, err, countForFailover)
		}
		return
	}
	c.loggedIn.Store(true)
	if ctxActive && c.engine.isSessionLive(c.serverID) {
		c.engine.reportSessionEstablished(c.serverID, c.boundLocalIP)
	}
}

func (c *observedConnector) abortOnCancel() {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return
	}
	c.closed = true
	opened := c.opened
	conns := make([]net.Conn, 0, len(c.activeConns))
	for conn := range c.activeConns {
		conns = append(conns, conn)
	}
	clear(c.activeConns)
	c.mu.Unlock()

	for _, conn := range conns {
		_ = conn.Close()
	}
	if opened {
		_ = c.closeInnerOnce()
	}
}

func (c *observedConnector) Close() error {
	c.mu.Lock()
	stopWatch := c.stopWatch
	c.stopWatch = nil
	c.closed = true
	opened := c.opened
	conns := make([]net.Conn, 0, len(c.activeConns))
	for conn := range c.activeConns {
		conns = append(conns, conn)
	}
	clear(c.activeConns)
	c.mu.Unlock()

	if stopWatch != nil {
		stopWatch()
	}
	for _, conn := range conns {
		_ = conn.Close()
	}
	var err error
	if opened {
		err = c.closeInnerOnce()
	}

	// 仅当控制会话曾真正登录成功且非主动停机/重启时，才将关闭视为断线重连。
	ctxActive := c.ctx == nil || c.ctx.Err() == nil
	if c.loggedIn.Swap(false) && ctxActive && c.engine.isSessionLive(c.serverID) {
		c.engine.invokeObserver(c.serverID, func(obs Observer) {
			obs.OnServerState(c.serverID, ServerStateError, c.boundLocalIP, "disconnected from server; reconnecting")
		})
		c.engine.markMonitoredProxiesClosed(c.serverID)
	} else if !c.reportedLoginOutcome.Load() && ctxActive && c.engine.isSessionLive(c.serverID) {
		c.reportedLoginOutcome.Store(true)
		c.engine.reportSessionFailure(c.serverID, c.boundLocalIP, errors.New("login to server failed"), true)
	}
	return err
}

type trackedConn struct {
	net.Conn
	closeOnce sync.Once
	onClose   func()
}

func (t *trackedConn) Close() error {
	t.closeOnce.Do(func() {
		if t.onClose != nil {
			t.onClose()
		}
	})
	return t.Conn.Close()
}

// loginSniffConn 在控制连接首次登录握手阶段只读窥探明文 LoginResp 报文（支持 frp v1 与 v2），
// 一旦完成握手（成功或失败）即置 done=true 退化为零额外分配的直通 net.Conn。
type loginSniffConn struct {
	net.Conn
	wireProtocol string
	onOutcome    func(error)

	done              atomic.Bool
	buf               []byte
	offset            int
	v2ServerHelloSeen bool
}

func (s *loginSniffConn) finish(err error) {
	if !s.done.CompareAndSwap(false, true) {
		return
	}
	if s.onOutcome != nil {
		s.onOutcome(err)
	}
}

func (s *loginSniffConn) Write(p []byte) (int, error) {
	n, err := s.Conn.Write(p)
	if err != nil && !s.done.Load() {
		s.finish(err)
	}
	return n, err
}

func (s *loginSniffConn) Read(p []byte) (int, error) {
	if s.done.Load() {
		return s.Conn.Read(p)
	}
	n, err := s.Conn.Read(p)
	// 先解析已读到的字节，避免对端写完 LoginResp{Error} 后立即关闭连接时被 io.EOF 掩盖真实错误原因。
	if n > 0 {
		s.consume(p[:n])
	}
	if err != nil && !s.done.Load() {
		s.finish(err)
	}
	if s.done.Load() {
		s.buf = nil
		s.offset = 0
	}
	return n, err
}

func (s *loginSniffConn) consume(chunk []byte) {
	if s.done.Load() {
		return
	}
	s.buf = append(s.buf, chunk...)
	maxBuf := maxLoginV1SniffBytes * 2
	if s.wireProtocol == wire.ProtocolV2 {
		maxBuf = maxLoginV2SniffBytes * 2
	}
	if len(s.buf)-s.offset > maxBuf {
		s.finish(errors.New("frp login response exceeded maximum frame size"))
		return
	}
	if s.wireProtocol == wire.ProtocolV2 {
		s.consumeV2()
		return
	}
	s.consumeV1()
}

func (s *loginSniffConn) consumeV1() {
	if len(s.buf) < 1 {
		return
	}
	if s.buf[0] != msg.TypeLoginResp {
		s.finish(fmt.Errorf("unexpected frp login response type %q", s.buf[0]))
		return
	}
	if len(s.buf) < 9 {
		return
	}
	length := int64(binary.BigEndian.Uint64(s.buf[1:9]))
	if length < 0 || length > maxLoginV1SniffBytes {
		s.finish(fmt.Errorf("invalid frp login response length %d", length))
		return
	}
	if int64(len(s.buf)) < 9+length {
		return
	}
	var resp msg.LoginResp
	if err := json.Unmarshal(s.buf[9:9+length], &resp); err != nil {
		s.finish(fmt.Errorf("decode frp login response: %w", err))
		return
	}
	if resp.Error != "" {
		s.finish(&loginRejectedError{err: errors.New(resp.Error)})
		return
	}
	s.finish(nil)
}

func (s *loginSniffConn) consumeV2() {
	for len(s.buf)-s.offset >= 8 {
		hdr := s.buf[s.offset : s.offset+8]
		frameType := binary.BigEndian.Uint16(hdr[0:2])
		flags := binary.BigEndian.Uint16(hdr[2:4])
		length := int(binary.BigEndian.Uint32(hdr[4:8]))
		if flags != 0 || length < 0 || length > maxLoginV2SniffBytes {
			s.finish(fmt.Errorf("invalid frp v2 login frame header (flags=%d len=%d)", flags, length))
			return
		}
		if len(s.buf)-s.offset < 8+length {
			return
		}
		payload := s.buf[s.offset+8 : s.offset+8+length]
		s.offset += 8 + length

		if !s.v2ServerHelloSeen {
			if frameType != wire.FrameTypeServerHello {
				s.finish(fmt.Errorf("unexpected frp v2 frame type %d before server hello", frameType))
				return
			}
			var hello wire.ServerHello
			if err := json.Unmarshal(payload, &hello); err != nil {
				s.finish(fmt.Errorf("decode frp v2 server hello: %w", err))
				return
			}
			if hello.Error != "" {
				s.finish(&loginRejectedError{err: errors.New(hello.Error)})
				return
			}
			s.v2ServerHelloSeen = true
			continue
		}

		if frameType != wire.FrameTypeMessage || len(payload) < 2 {
			s.finish(fmt.Errorf("unexpected frp v2 login response frame type %d", frameType))
			return
		}
		msgType := binary.BigEndian.Uint16(payload[0:2])
		if msgType != msg.V2TypeLoginResp {
			s.finish(fmt.Errorf("unexpected frp v2 message type %d during login", msgType))
			return
		}
		var resp msg.LoginResp
		if err := json.Unmarshal(payload[2:], &resp); err != nil {
			s.finish(fmt.Errorf("decode frp v2 login response: %w", err))
			return
		}
		if resp.Error != "" {
			s.finish(&loginRejectedError{err: errors.New(resp.Error)})
			return
		}
		s.finish(nil)
		return
	}
}
