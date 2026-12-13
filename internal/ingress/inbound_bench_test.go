package ingress

import (
	"bytes"
	"crypto/tls"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"runtime"
	"sync"
	"testing"
	"time"
)

// setupProductionIngressBenchmark 构造直接驱动生产 newIngressHandler(ListenerDirect) 的反代基准环境（M7 R1 S2）：
//   - withCounting=false 时 inboundStats=nil 且 compiledRoute 计数器为空（关闭入站计数基线）；
//   - withCounting=true  时装配真实 InboundStatsRegistry 与持久 *RouteCounter（开启无锁原子计数）；
//   - 复用完整生产热路径：SNI/Host 校验、routeTable 匹配、inflight 追踪、访问控制、countingReadCloser、
//     accessLogResponseWriter、ReverseProxy 转发与 accessLogger。
func setupProductionIngressBenchmark(b *testing.B, withCounting bool, payloadSize int) (*httptest.Server, *http.Client, []byte) {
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
	upstreamTr := &http.Transport{
		MaxIdleConns:        64,
		MaxIdleConnsPerHost: 32,
	}
	b.Cleanup(upstreamTr.CloseIdleConnections)
	rp := &httputil.ReverseProxy{
		Transport: upstreamTr,
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(target)
		},
	}

	svc := &Service{
		logger:       slog.New(slog.NewTextHandler(io.Discard, nil)),
		accessLogger: slog.New(slog.NewTextHandler(io.Discard, nil)),
		now:          time.Now,
	}

	cr := &compiledRoute{
		id:       "bench-route",
		hostname: "bench.example.com",
		access:   AccessPublic,
		proxy:    rp,
	}
	if withCounting {
		reg := NewInboundStatsRegistry()
		cr.directCounter = reg.GetOrCreate("bench-route", ListenerDirect, "exp-bench")
		cr.frpCounter = reg.GetOrCreate("bench-route", ListenerFRP, "exp-bench")
		svc.inboundStats = reg
	}
	svc.routes.Store(&routeTable{
		exact: map[string]*compiledRoute{
			"bench.example.com": cr,
		},
	})

	prodHandler := svc.newIngressHandler(ListenerDirect)
	syntheticTLS := &tls.ConnectionState{ServerName: "bench.example.com"}

	proxySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Host = "bench.example.com"
		r.TLS = syntheticTLS
		prodHandler.ServeHTTP(w, r)
	}))
	b.Cleanup(proxySrv.Close)

	tr := proxySrv.Client().Transport.(*http.Transport).Clone()
	tr.MaxIdleConns = 128
	tr.MaxIdleConnsPerHost = 128
	client := &http.Client{Transport: tr}
	b.Cleanup(tr.CloseIdleConnections)

	// 预热连接池与上游协程，消除首次建连与执行顺序造成的系统性偏差（M7 R1 S2）。
	for i := 0; i < 32; i++ {
		resp, err := client.Post(proxySrv.URL, "application/octet-stream", bytes.NewReader(payload))
		if err != nil {
			b.Fatalf("warmup request failed: %v", err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
	}

	return proxySrv, client, payload
}

func runSerialBench(b *testing.B, withCounting bool) {
	srv, client, payload := setupProductionIngressBenchmark(b, withCounting, 1024)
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

func runParallelBench(b *testing.B, withCounting bool, targetConcurrency int) {
	srv, client, payload := setupProductionIngressBenchmark(b, withCounting, 1024)
	// 先用相同并发度预热连接池与调度器（并预热 CPU 频率），避免不同子基准因热机顺序产生偏差（M7 R1 S2）。
	var wg sync.WaitGroup
	for i := 0; i < targetConcurrency; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 64; j++ {
				resp, err := client.Post(srv.URL, "application/octet-stream", bytes.NewReader(payload))
				if err != nil {
					return
				}
				_, _ = io.Copy(io.Discard, resp.Body)
				_ = resp.Body.Close()
			}
		}()
	}
	wg.Wait()

	procs := runtime.GOMAXPROCS(0)
	p := targetConcurrency / procs
	if p < 1 {
		p = 1
	}
	b.SetParallelism(p)
	b.SetBytes(int64(len(payload)))
	b.ReportAllocs()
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

// BenchmarkIngressCounting_1KiB 直接驱动生产 newIngressHandler 对比关闭/开启入站计数的 1 KiB 串行与 16 并发开销（M7 D2 / C5 / R1 S2）。
// 并发组采用交替顺序（Enabled/Baseline）且各子基准独立并发预热，消除连接池与调频冷启动偏差。
func BenchmarkIngressCounting_1KiB(b *testing.B) {
	b.Run("Serial/Baseline", func(b *testing.B) {
		runSerialBench(b, false)
	})
	b.Run("Serial/Enabled", func(b *testing.B) {
		runSerialBench(b, true)
	})
	b.Run("Parallel16/Enabled", func(b *testing.B) {
		runParallelBench(b, true, 16)
	})
	b.Run("Parallel16/Baseline", func(b *testing.B) {
		runParallelBench(b, false, 16)
	})
}
