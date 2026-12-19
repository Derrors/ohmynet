package streamguard

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/coder/websocket"
)

// DefaultWSCloseTimeout 为优雅发送 WebSocket Close 帧的最长等待时间，超时后强制 CloseNow。
const DefaultWSCloseTimeout = 500 * time.Millisecond

// DefaultSSEWriteTimeout 为单次 SSE 帧写入或刷出的最长等待时间，避免对端接收窗口写满时写协程无限阻塞。
const DefaultSSEWriteTimeout = 10 * time.Second

// StartWSKeepalive 启动服务端定期 Ping/Pong 保活协程：
// 每隔 interval 向客户端发送一次 WebSocket Ping 帧，若在 timeout 内未收到 Pong 或写入失败，
// 立即触发 onTimeout 回调（断开半开连接并释放连接槽与上游订阅）。
// 调用方必须有并发 conn.Read 协程运行，以确保 coder/websocket 能接收并处理对端 Pong 帧。
func StartWSKeepalive(
	ctx context.Context,
	conn *websocket.Conn,
	onTimeout func(),
	interval, timeout time.Duration,
) (stop func()) {
	if interval <= 0 {
		interval = DefaultWSPingInterval
	}
	if timeout <= 0 {
		timeout = DefaultWSPongTimeout
	}
	stopCh := make(chan struct{})
	doneCh := make(chan struct{})
	var stopOnce sync.Once

	go func() {
		defer close(doneCh)
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-stopCh:
				return
			case <-ticker.C:
				pingCtx, cancel := context.WithTimeout(ctx, timeout)
				err := conn.Ping(pingCtx)
				cancel()
				if err != nil {
					if onTimeout != nil {
						onTimeout()
					}
					return
				}
			}
		}
	}()

	return func() {
		stopOnce.Do(func() {
			close(stopCh)
			<-doneCh
		})
	}
}

// CloseWSBounded 在限定时间内优雅发送 WebSocket Close 帧；若对端无响应超时，则直接关闭底层连接
// 以立刻打断 coder/websocket 内部长达 5 秒的关闭握手等待，避免拖慢停机或会话吊销流程。
func CloseWSBounded(conn *websocket.Conn, rawConn net.Conn, code websocket.StatusCode, reason string, timeout time.Duration) {
	if conn == nil {
		return
	}
	if timeout <= 0 {
		timeout = DefaultWSCloseTimeout
	}
	done := make(chan struct{})
	go func() {
		_ = conn.Close(code, reason)
		close(done)
	}()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-done:
	case <-timer.C:
		if rawConn != nil {
			_ = rawConn.Close()
		}
		_ = conn.CloseNow()
		<-done
	}
}

type hijackCaptureWriter struct {
	w       http.ResponseWriter
	rawConn net.Conn
}

func (h *hijackCaptureWriter) Header() http.Header         { return h.w.Header() }
func (h *hijackCaptureWriter) Write(p []byte) (int, error) { return h.w.Write(p) }
func (h *hijackCaptureWriter) WriteHeader(code int)        { h.w.WriteHeader(code) }
func (h *hijackCaptureWriter) Unwrap() http.ResponseWriter { return h.w }
func (h *hijackCaptureWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	conn, brw, err := http.NewResponseController(h.w).Hijack()
	if err == nil {
		h.rawConn = conn
	}
	return conn, brw, err
}

// AcceptWS 升级 WebSocket 连接并同时捕获底层 net.Conn，供 CloseWSBounded 在对端无响应时
// 强制打断阻塞的关闭握手。
func AcceptWS(w http.ResponseWriter, r *http.Request, opts *websocket.AcceptOptions) (*websocket.Conn, net.Conn, error) {
	hw := &hijackCaptureWriter{w: w}
	conn, err := websocket.Accept(hw, r, opts)
	if err != nil {
		return nil, nil, err
	}
	return conn, hw.rawConn, nil
}

// DeadlineSSEWriter 为长连接 SSE 流清除服务端整体 WriteTimeout，并在每次 Write / Flush 时施加短的单次写截止时间，
// 同时支持在会话吊销或停机时立即通过 Interrupt 唤醒阻塞在满写缓冲上的底层连接。
type DeadlineSSEWriter struct {
	w            http.ResponseWriter
	flusher      http.Flusher
	rc           *http.ResponseController
	writeTimeout time.Duration

	mu     sync.Mutex
	closed bool
}

// Header 委托到底层 http.ResponseWriter。
func (d *DeadlineSSEWriter) Header() http.Header { return d.w.Header() }

// WriteHeader 委托到底层 http.ResponseWriter。
func (d *DeadlineSSEWriter) WriteHeader(code int) { d.w.WriteHeader(code) }

// Unwrap 允许标准库 http.ResponseController 访问底层 ResponseWriter。
func (d *DeadlineSSEWriter) Unwrap() http.ResponseWriter { return d.w }

// NewDeadlineSSEWriter 创建带单次写截止时间保护的 SSE 写入包装器，并立即清除 HTTP 服务端级 WriteTimeout。
func NewDeadlineSSEWriter(w http.ResponseWriter, flusher http.Flusher, writeTimeout time.Duration) *DeadlineSSEWriter {
	if writeTimeout <= 0 {
		writeTimeout = DefaultSSEWriteTimeout
	}
	rc := http.NewResponseController(w)
	_ = rc.SetWriteDeadline(time.Time{})
	return &DeadlineSSEWriter{
		w:            w,
		flusher:      flusher,
		rc:           rc,
		writeTimeout: writeTimeout,
	}
}

func (d *DeadlineSSEWriter) setDeadline(t time.Time) {
	d.mu.Lock()
	closed := d.closed
	d.mu.Unlock()
	if !closed {
		_ = d.rc.SetWriteDeadline(t)
	}
}

// Interrupt 立即将底层连接写截止时间设为当前时刻，打断卡在 TCP 发送缓冲上的阻塞写入。
func (d *DeadlineSSEWriter) Interrupt() {
	d.mu.Lock()
	if !d.closed {
		_ = d.rc.SetWriteDeadline(time.Now())
	}
	d.mu.Unlock()
}

// Close 标记 SSE 处理器已退出，阻止后续并发 Interrupt 触碰已回收的 ResponseWriter。
func (d *DeadlineSSEWriter) Close() {
	d.mu.Lock()
	d.closed = true
	d.mu.Unlock()
}

// Write 在短的单次写截止时间内写入数据，成功后清除截止时间使空闲长连接不被误切。
func (d *DeadlineSSEWriter) Write(p []byte) (int, error) {
	d.setDeadline(time.Now().Add(d.writeTimeout))
	n, err := d.w.Write(p)
	if err == nil {
		d.setDeadline(time.Time{})
	}
	return n, err
}

// Flush 实现 http.Flusher 接口。
func (d *DeadlineSSEWriter) Flush() {
	_ = d.FlushError()
}

// FlushError 在短的单次写截止时间内刷出缓冲数据并返回底层网络写错误。
func (d *DeadlineSSEWriter) FlushError() error {
	d.setDeadline(time.Now().Add(d.writeTimeout))
	err := d.rc.Flush()
	if errors.Is(err, http.ErrNotSupported) {
		if d.flusher != nil {
			d.flusher.Flush()
		}
		d.setDeadline(time.Time{})
		return nil
	}
	if err == nil {
		d.setDeadline(time.Time{})
	}
	return err
}

// FlushSSE 刷出 SSE 响应缓冲并在底层支持时返回真实写错误（例如对端不读导致的写超时或断连）。
func FlushSSE(w io.Writer, flusher http.Flusher) error {
	if fe, ok := w.(interface{ FlushError() error }); ok {
		return fe.FlushError()
	}
	if flusher != nil {
		flusher.Flush()
	}
	return nil
}

// WriteSSEHeartbeat 向 SSE 响应流写入一条标准注释心跳并立刻 Flush。
func WriteSSEHeartbeat(w io.Writer, flusher http.Flusher) error {
	if _, err := io.WriteString(w, ": keepalive\n\n"); err != nil {
		return err
	}
	return FlushSSE(w, flusher)
}
