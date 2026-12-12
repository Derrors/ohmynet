// Package inboundbench 提供 M6d E4 入站维度（ingress 与内嵌 frpc/frps）的原型验证与性能基准测试。
// 本包位于 tools/ 下，不修改 internal/ 下的任何生产代码。
package inboundbench

import (
	"bufio"
	"errors"
	"io"
	"net"
	"net/http"
	"sync/atomic"
)

// RouteStats 使用无锁原子计数器记录单条路由（Exposure × listener）的入站聚合指标。
// 生产落地时可把 *RouteStats 直接挂在 compiledRoute 结构体上，热路径零 map 查找、零锁竞争。
type RouteStats struct {
	Requests      atomic.Int64
	BytesIn       atomic.Int64 // 请求体字节数（含 WebSocket 上行）
	BytesOut      atomic.Int64 // 响应体字节数（含 WebSocket 下行）
	Status2xx     atomic.Int64
	Status3xx     atomic.Int64
	Status4xx     atomic.Int64
	Status5xx     atomic.Int64
	ActiveWSConns atomic.Int64
	WSBytesIn     atomic.Int64
	WSBytesOut    atomic.Int64
}

// Snapshot 返回原子计数器的只读快照。
type RouteStatsSnapshot struct {
	Requests      int64
	BytesIn       int64
	BytesOut      int64
	Status2xx     int64
	Status3xx     int64
	Status4xx     int64
	Status5xx     int64
	ActiveWSConns int64
	WSBytesIn     int64
	WSBytesOut    int64
}

func (s *RouteStats) Snapshot() RouteStatsSnapshot {
	return RouteStatsSnapshot{
		Requests:      s.Requests.Load(),
		BytesIn:       s.BytesIn.Load(),
		BytesOut:      s.BytesOut.Load(),
		Status2xx:     s.Status2xx.Load(),
		Status3xx:     s.Status3xx.Load(),
		Status4xx:     s.Status4xx.Load(),
		Status5xx:     s.Status5xx.Load(),
		ActiveWSConns: s.ActiveWSConns.Load(),
		WSBytesIn:     s.WSBytesIn.Load(),
		WSBytesOut:    s.WSBytesOut.Load(),
	}
}

func (s *RouteStats) recordStatus(code int) {
	switch {
	case code >= 200 && code < 300:
		s.Status2xx.Add(1)
	case code >= 300 && code < 400:
		s.Status3xx.Add(1)
	case code >= 400 && code < 500:
		s.Status4xx.Add(1)
	case code >= 500:
		s.Status5xx.Add(1)
	}
}

type countingReadCloser struct {
	io.ReadCloser
	n int64
}

func (c *countingReadCloser) Read(p []byte) (int, error) {
	n, err := c.ReadCloser.Read(p)
	if n > 0 {
		c.n += int64(n)
	}
	return n, err
}

// countingConn 包装任意 net.Conn，在 Read/Write 上原子累加双向字节（供 WebSocket Hijack 与 frpc workConn 复用）。
type countingConn struct {
	net.Conn
	bytesIn  *atomic.Int64
	bytesOut *atomic.Int64
	extraIn  *atomic.Int64
	extraOut *atomic.Int64
	active   *atomic.Int64
	closed   atomic.Bool
}

func (c *countingConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		if c.bytesIn != nil {
			c.bytesIn.Add(int64(n))
		}
		if c.extraIn != nil {
			c.extraIn.Add(int64(n))
		}
	}
	return n, err
}

func (c *countingConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	if n > 0 {
		if c.bytesOut != nil {
			c.bytesOut.Add(int64(n))
		}
		if c.extraOut != nil {
			c.extraOut.Add(int64(n))
		}
	}
	return n, err
}

func (c *countingConn) Close() error {
	if c.closed.CompareAndSwap(false, true) && c.active != nil {
		c.active.Add(-1)
	}
	return c.Conn.Close()
}

type countingResponseWriter struct {
	http.ResponseWriter
	stats       *RouteStats
	status      int
	wroteHeader bool
	bytesOut    int64
	hijacked    bool
}

func (w *countingResponseWriter) WriteHeader(code int) {
	if !w.wroteHeader {
		w.status = code
		w.wroteHeader = true
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *countingResponseWriter) Write(p []byte) (int, error) {
	if !w.wroteHeader {
		w.status = http.StatusOK
		w.wroteHeader = true
	}
	n, err := w.ResponseWriter.Write(p)
	if n > 0 {
		w.bytesOut += int64(n)
	}
	return n, err
}

func (w *countingResponseWriter) Flush() {
	if f, ok := w.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (w *countingResponseWriter) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}

func (w *countingResponseWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	h, ok := w.ResponseWriter.(http.Hijacker)
	if !ok {
		return nil, nil, errors.New("underlying ResponseWriter does not support Hijack")
	}
	conn, brw, err := h.Hijack()
	if err != nil {
		return nil, nil, err
	}
	w.hijacked = true
	w.stats.ActiveWSConns.Add(1)
	wrapped := &countingConn{
		Conn:     conn,
		bytesIn:  &w.stats.BytesIn,
		bytesOut: &w.stats.BytesOut,
		extraIn:  &w.stats.WSBytesIn,
		extraOut: &w.stats.WSBytesOut,
		active:   &w.stats.ActiveWSConns,
	}
	return wrapped, brw, nil
}

// WrapIngressHandler 在单条路由的 ReverseProxy 外层包装入站计数器，统计请求数、上下行字节、状态码分布与 WebSocket 字节。
func WrapIngressHandler(stats *RouteStats, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var rc *countingReadCloser
		if r.Body != nil && r.Body != http.NoBody {
			rc = &countingReadCloser{ReadCloser: r.Body}
			r.Body = rc
		}
		rw := &countingResponseWriter{
			ResponseWriter: w,
			stats:          stats,
			status:         http.StatusOK,
		}
		next.ServeHTTP(rw, r)

		stats.Requests.Add(1)
		if rc != nil && rc.n > 0 {
			stats.BytesIn.Add(rc.n)
		}
		if rw.bytesOut > 0 {
			stats.BytesOut.Add(rw.bytesOut)
		}
		stats.recordStatus(rw.status)
	})
}
