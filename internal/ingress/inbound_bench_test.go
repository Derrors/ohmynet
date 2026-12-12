package ingress

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"testing"
)

func setupReverseProxyBenchmark(b *testing.B, withCounting bool, payloadSize int) (*httptest.Server, []byte) {
	b.Helper()
	payload := bytes.Repeat([]byte("x"), payloadSize)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(payload)
	}))
	b.Cleanup(upstream.Close)

	target, err := url.Parse(upstream.URL)
	if err != nil {
		b.Fatal(err)
	}
	rp := &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(target)
		},
	}

	var ctr *RouteCounter
	if withCounting {
		reg := NewInboundStatsRegistry()
		ctr = reg.GetOrCreate("bench-route", ListenerDirect, "exp-bench")
	}

	proxySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rw := newAccessLogResponseWriter(w, ctr)
		if ctr != nil && r.Body != nil && r.Body != http.NoBody {
			r.Body = &countingReadCloser{ReadCloser: r.Body, bytesIn: &ctr.bytesIn}
		}
		rp.ServeHTTP(rw, r)
		if ctr != nil && !rw.hijacked.Load() {
			ctr.recordResponse(int(rw.status.Load()), false)
		}
	}))
	b.Cleanup(proxySrv.Close)

	return proxySrv, payload
}

// BenchmarkIngressCountingBaseline_1KiB 为关闭入站计数时的 1 KiB 串行反代基线（M7 D2 / C5）。
func BenchmarkIngressCountingBaseline_1KiB(b *testing.B) {
	srv, payload := setupReverseProxyBenchmark(b, false, 1024)
	client := srv.Client()
	b.SetBytes(int64(len(payload)))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		resp, err := client.Post(srv.URL, "application/octet-stream", bytes.NewReader(payload))
		if err != nil {
			b.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
	}
}

// BenchmarkIngressCountingEnabled_1KiB 为开启入站原子计数时的 1 KiB 串行反代基准（目标开销 ≤ 5%）。
func BenchmarkIngressCountingEnabled_1KiB(b *testing.B) {
	srv, payload := setupReverseProxyBenchmark(b, true, 1024)
	client := srv.Client()
	b.SetBytes(int64(len(payload)))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		resp, err := client.Post(srv.URL, "application/octet-stream", bytes.NewReader(payload))
		if err != nil {
			b.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
	}
}

// BenchmarkIngressCountingParallelBaseline_1KiB 为关闭入站计数时的 16 并发反代基线。
func BenchmarkIngressCountingParallelBaseline_1KiB(b *testing.B) {
	srv, payload := setupReverseProxyBenchmark(b, false, 1024)
	tr := srv.Client().Transport.(*http.Transport).Clone()
	tr.MaxIdleConns = 64
	tr.MaxIdleConnsPerHost = 64
	client := &http.Client{Transport: tr}
	b.SetBytes(int64(len(payload)))
	b.ReportAllocs()
	b.SetParallelism(16)
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			resp, err := client.Post(srv.URL, "application/octet-stream", bytes.NewReader(payload))
			if err != nil {
				b.Error(err)
				return
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
		}
	})
}

// BenchmarkIngressCountingParallelEnabled_1KiB 为开启入站原子计数时的 16 并发反代基准（目标开销 ≤ 5%）。
func BenchmarkIngressCountingParallelEnabled_1KiB(b *testing.B) {
	srv, payload := setupReverseProxyBenchmark(b, true, 1024)
	tr := srv.Client().Transport.(*http.Transport).Clone()
	tr.MaxIdleConns = 64
	tr.MaxIdleConnsPerHost = 64
	client := &http.Client{Transport: tr}
	b.SetBytes(int64(len(payload)))
	b.ReportAllocs()
	b.SetParallelism(16)
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			resp, err := client.Post(srv.URL, "application/octet-stream", bytes.NewReader(payload))
			if err != nil {
				b.Error(err)
				return
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
		}
	})
}
