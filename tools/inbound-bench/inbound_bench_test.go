package inboundbench

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"
	frpclient "github.com/fatedier/frp/client"
	frpcsource "github.com/fatedier/frp/pkg/config/source"
	v1 "github.com/fatedier/frp/pkg/config/v1"
	modelmetrics "github.com/fatedier/frp/pkg/metrics"
	"github.com/fatedier/frp/pkg/metrics/mem"
	frpserver "github.com/fatedier/frp/server"
)

var enableFRPSMemOnce sync.Once

// TestIngressCounterHTTPAndWebSocketAccuracy 验证 E4 ingress 原型对普通 HTTP、状态码分布与 WebSocket Hijack 的精确字节计数。
func TestIngressCounterHTTPAndWebSocketAccuracy(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/echo":
			body, _ := io.ReadAll(r.Body)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(body)
		case "/missing":
			http.Error(w, "not found", http.StatusNotFound)
		case "/fail":
			http.Error(w, "boom", http.StatusBadGateway)
		case "/ws":
			c, err := websocket.Accept(w, r, nil)
			if err != nil {
				return
			}
			defer func() { _ = c.Close(websocket.StatusNormalClosure, "") }()
			typ, msg, err := c.Read(r.Context())
			if err != nil {
				return
			}
			_ = c.Write(r.Context(), typ, msg)
		}
	}))
	defer upstream.Close()

	targetURL, _ := url.Parse(upstream.URL)
	rp := &httputil.ReverseProxy{
		Rewrite:       func(pr *httputil.ProxyRequest) { pr.SetURL(targetURL) },
		FlushInterval: -1,
	}
	stats := &RouteStats{}
	proxySrv := httptest.NewServer(WrapIngressHandler(stats, rp))
	defer proxySrv.Close()
	cli := proxySrv.Client()

	// 1. POST 200 echo (4096 B in, 4096 B out)
	payload := bytes.Repeat([]byte("A"), 4096)
	resp, err := cli.Post(proxySrv.URL+"/echo", "application/octet-stream", bytes.NewReader(payload))
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("POST /echo failed: err=%v resp=%v", err, resp)
	}
	got, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if len(got) != 4096 {
		t.Fatalf("echo len = %d, want 4096", len(got))
	}

	// 2. 404 & 502 status classification
	r404, err := cli.Get(proxySrv.URL + "/missing")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.ReadAll(r404.Body)
	_ = r404.Body.Close()

	r502, err := cli.Get(proxySrv.URL + "/fail")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.ReadAll(r502.Body)
	_ = r502.Body.Close()

	snap := stats.Snapshot()
	for deadline := time.Now().Add(500 * time.Millisecond); snap.Requests < 3 && time.Now().Before(deadline); snap = stats.Snapshot() {
		time.Sleep(2 * time.Millisecond)
	}
	if snap.Requests != 3 || snap.Status2xx != 1 || snap.Status4xx != 1 || snap.Status5xx != 1 {
		t.Fatalf("unexpected HTTP counts: %+v", snap)
	}
	if snap.BytesIn != 4096 || snap.BytesOut < 4096 {
		t.Fatalf("unexpected HTTP bytes: in=%d out=%d", snap.BytesIn, snap.BytesOut)
	}

	// 3. WebSocket upgrade via Hijack: bidirectional bytes counted
	wsURL := "ws" + proxySrv.URL[len("http"):] + "/ws"
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	wsConn, _, err := websocket.Dial(ctx, wsURL, &websocket.DialOptions{HTTPClient: cli})
	if err != nil {
		t.Fatalf("ws dial: %v", err)
	}
	wsPayload := bytes.Repeat([]byte("W"), 2048)
	if err := wsConn.Write(ctx, websocket.MessageBinary, wsPayload); err != nil {
		t.Fatalf("ws write: %v", err)
	}
	_, echoed, err := wsConn.Read(ctx)
	if err != nil || len(echoed) != 2048 {
		t.Fatalf("ws read: err=%v len=%d", err, len(echoed))
	}
	_ = wsConn.Close(websocket.StatusNormalClosure, "done")

	// Wait briefly for reverse proxy goroutine to finish closing hijacked conn
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if stats.Snapshot().WSBytesOut >= 2048 && stats.Snapshot().ActiveWSConns == 0 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	afterWS := stats.Snapshot()
	if afterWS.WSBytesIn < 2048 || afterWS.WSBytesOut < 2048 {
		t.Fatalf("expected hijacked WS bytes >= 2048 in/out, got in=%d out=%d", afterWS.WSBytesIn, afterWS.WSBytesOut)
	}
}

func freeTCPPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port
}

// TestFRPCAndFRPSInboundAccountingPrototype 验证 E4 frpc 与 frps 双侧字节统计可行性：
// 在进程内启动真实内嵌 frps（开启 pkg/metrics/mem）与内嵌 frpc（挂载 RegisterProxyFactory 钩子），
// 经 TCP 隧道传输 5 条短/长连接（含 100ms 以下短连接），验证 frpc 侧与 frps 侧的精确字节统计。
func TestFRPCAndFRPSInboundAccountingPrototype(t *testing.T) {
	enableFRPSMemOnce.Do(func() {
		modelmetrics.EnableMem()
	})

	reg := NewFRPCStatsRegistry()
	InstallFRPCCountingHook(reg)

	// 1. 启动本地模拟后端（接收固定长度数据并回传双倍响应）
	backendLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = backendLn.Close() }()
	backendPort := backendLn.Addr().(*net.TCPAddr).Port

	const (
		numConns      = 5
		reqBytesEach  = 8 * 1024  // 8 KiB 入站（访客 -> NAS）
		respBytesEach = 24 * 1024 // 24 KiB 出站（NAS -> 访客）
		benchMagic    = "OHMYNET-BENCH:"
	)
	respBuf := bytes.Repeat([]byte("R"), respBytesEach)
	magicBytes := []byte(benchMagic)
	go func() {
		for {
			c, aErr := backendLn.Accept()
			if aErr != nil {
				return
			}
			go func(conn net.Conn) {
				defer func() { _ = conn.Close() }()
				_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
				buf := make([]byte, reqBytesEach)
				if _, rErr := io.ReadFull(conn, buf); rErr != nil {
					return
				}
				if !bytes.HasPrefix(buf, magicBytes) {
					return
				}
				_, _ = conn.Write(respBuf)
			}(c)
		}
	}()

	// 2. 启动内嵌 frps（127.0.0.1 临时端口，通过 NewUserConn 插件仅放行 127.0.0.2 测试客户端）
	hookSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var payload struct {
			Content struct {
				RemoteAddr string `json:"remote_addr"`
			} `json:"content"`
		}
		_ = json.NewDecoder(r.Body).Decode(&payload)
		host, _, _ := net.SplitHostPort(payload.Content.RemoteAddr)
		w.Header().Set("Content-Type", "application/json")
		if host != "127.0.0.2" {
			_, _ = w.Write([]byte(`{"reject":true,"reject_reason":"unexpected test peer"}`))
			return
		}
		_, _ = w.Write([]byte(`{"reject":false,"unchange":true}`))
	}))
	defer hookSrv.Close()

	bindPort := freeTCPPort(t)
	remotePort := freeTCPPort(t)
	srvCfg := &v1.ServerConfig{}
	srvCfg.BindAddr = "127.0.0.1"
	srvCfg.BindPort = bindPort
	srvCfg.Auth.Method = v1.AuthMethodToken
	srvCfg.Auth.Token = "m6d-proto-test-token"
	srvCfg.Transport.TLS.Force = false
	srvCfg.HTTPPlugins = []v1.HTTPPluginOptions{
		{
			Name: "allow-expected-peer",
			Addr: strings.TrimPrefix(hookSrv.URL, "http://"),
			Path: "/hook",
			Ops:  []string{"NewUserConn"},
		},
	}
	srvCfg.Complete()

	frpsSvc, err := frpserver.NewService(srvCfg)
	if err != nil {
		t.Fatalf("frpserver.NewService: %v", err)
	}
	srvCtx, cancelSrv := context.WithCancel(context.Background())
	go frpsSvc.Run(srvCtx)
	defer func() {
		cancelSrv()
		_ = frpsSvc.Close()
	}()

	// 等待 frps 监听就绪
	for i := 0; i < 40; i++ {
		if c, dErr := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", bindPort), 100*time.Millisecond); dErr == nil {
			_ = c.Close()
			break
		}
		time.Sleep(50 * time.Millisecond)
	}

	// 清除代理环境变量并清空 frpc ProxyURL，避免 frp ClientCommonConfig.Complete() 读取宿主机代理配置。
	for _, envKey := range []string{"http_proxy", "HTTP_PROXY", "https_proxy", "HTTPS_PROXY", "all_proxy", "ALL_PROXY"} {
		t.Setenv(envKey, "")
	}

	// 3. 启动内嵌 frpc 并配置带 Annotations["ohmynet.server_id"] 的 TCP 代理
	const (
		serverID  = "srv-proto-1"
		proxyName = "m6d-tcp-echo"
	)
	cliCfg := &v1.ClientCommonConfig{}
	cliCfg.ServerAddr = "127.0.0.1"
	cliCfg.ServerPort = bindPort
	cliCfg.Auth.Method = v1.AuthMethodToken
	cliCfg.Auth.Token = "m6d-proto-test-token"
	cliCfg.Transport.TLS.Enable = new(bool) // false，简化本地环回原型
	cliCfg.Complete()
	cliCfg.Transport.ProxyURL = ""

	pxyCfg := &v1.TCPProxyConfig{}
	pxyCfg.Name = proxyName
	pxyCfg.Type = string(v1.ProxyTypeTCP)
	pxyCfg.LocalIP = "127.0.0.1"
	pxyCfg.LocalPort = backendPort
	pxyCfg.RemotePort = remotePort
	pxyCfg.Annotations = map[string]string{AnnotationServerID: serverID}
	pxyCfg.Complete()

	configSrc := frpcsource.NewConfigSource()
	if err := configSrc.ReplaceAll([]v1.ProxyConfigurer{pxyCfg}, nil); err != nil {
		t.Fatalf("configSrc.ReplaceAll: %v", err)
	}
	frpcSvc, err := frpclient.NewService(frpclient.ServiceOptions{
		Common:                 cliCfg,
		ConfigSourceAggregator: frpcsource.NewAggregator(configSrc),
	})
	if err != nil {
		t.Fatalf("frpclient.NewService: %v", err)
	}
	cliCtx, cancelCli := context.WithCancel(context.Background())
	go func() { _ = frpcSvc.Run(cliCtx) }()
	defer func() {
		cancelCli()
		frpcSvc.Close()
	}()

	// 等待 frps 绑定 remotePort（代理上线）
	benchDialer := &net.Dialer{
		Timeout:   2 * time.Second,
		LocalAddr: &net.TCPAddr{IP: net.ParseIP("127.0.0.2")},
	}
	ready := false
	for i := 0; i < 80; i++ {
		if c, dErr := (&net.Dialer{
			Timeout:   100 * time.Millisecond,
			LocalAddr: &net.TCPAddr{IP: net.ParseIP("127.0.0.2")},
		}).Dial("tcp4", fmt.Sprintf("127.0.0.1:%d", remotePort)); dErr == nil {
			_ = c.Close()
			// 等待这条探测连接结束且重置统计前留少许缓冲
			ready = true
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !ready {
		t.Fatalf("frp remotePort %d did not become ready in time", remotePort)
	}
	// 等待就绪探测连接完整进入并关闭，避免异步计数落入正式测试窗口
	for i := 0; i < 60; i++ {
		snap := reg.Snapshot(serverID, proxyName)
		if snap.Conns >= 1 && snap.ActiveConns == 0 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}

	beforeFRPC := reg.Snapshot(serverID, proxyName)
	var beforeFRPSIn, beforeFRPSOut int64
	for _, ps := range mem.StatsCollector.GetProxiesByType(string(v1.ProxyTypeTCP)) {
		if ps.Name == proxyName {
			beforeFRPSIn = ps.TodayTrafficIn
			beforeFRPSOut = ps.TodayTrafficOut
		}
	}

	// 4. 依次发起 5 条真实短连接，精确发送 reqBytesEach、接收 respBytesEach
	reqPayload := bytes.Repeat([]byte("Q"), reqBytesEach)
	copy(reqPayload, magicBytes)
	for i := 0; i < numConns; i++ {
		conn, dErr := benchDialer.Dial("tcp4", fmt.Sprintf("127.0.0.1:%d", remotePort))
		if dErr != nil {
			t.Fatalf("dial remotePort conn %d: %v", i, dErr)
		}
		if _, wErr := conn.Write(reqPayload); wErr != nil {
			_ = conn.Close()
			t.Fatalf("write conn %d: %v", i, wErr)
		}
		got := make([]byte, respBytesEach)
		if _, rErr := io.ReadFull(conn, got); rErr != nil {
			_ = conn.Close()
			t.Fatalf("read conn %d: %v", i, rErr)
		}
		_ = conn.Close()
	}

	expectedIn := int64(numConns * reqBytesEach)
	expectedOut := int64(numConns * respBytesEach)

	// 等待 frpc/frps 连接清理与计数刷入
	deadline := time.Now().Add(3 * time.Second)
	var frpcIn, frpcOut, frpcConns int64
	var frpsIn, frpsOut int64
	for time.Now().Before(deadline) {
		afterFRPC := reg.Snapshot(serverID, proxyName)
		frpcIn = afterFRPC.BytesIn - beforeFRPC.BytesIn
		frpcOut = afterFRPC.BytesOut - beforeFRPC.BytesOut
		frpcConns = afterFRPC.Conns - beforeFRPC.Conns
		for _, ps := range mem.StatsCollector.GetProxiesByType(string(v1.ProxyTypeTCP)) {
			if ps.Name == proxyName {
				frpsIn = ps.TodayTrafficIn - beforeFRPSIn
				frpsOut = ps.TodayTrafficOut - beforeFRPSOut
			}
		}
		if frpcIn == expectedIn && frpcOut == expectedOut && frpsIn == expectedIn && frpsOut == expectedOut {
			break
		}
		time.Sleep(30 * time.Millisecond)
	}

	t.Logf("E4 frp prototype (expected in=%d out=%d): frpc(in=%d out=%d conns=%d) frps_mem(in=%d out=%d)",
		expectedIn, expectedOut, frpcIn, frpcOut, frpcConns, frpsIn, frpsOut)

	if frpcIn != expectedIn || frpcOut != expectedOut || frpcConns != numConns {
		t.Fatalf("frpc countingConn mismatch: got in=%d out=%d conns=%d, want in=%d out=%d conns=%d",
			frpcIn, frpcOut, frpcConns, expectedIn, expectedOut, numConns)
	}
	if frpsIn != expectedIn || frpsOut != expectedOut {
		t.Fatalf("frps mem.StatsCollector mismatch: got in=%d out=%d, want in=%d out=%d",
			frpsIn, frpsOut, expectedIn, expectedOut)
	}
}

// -----------------------------------------------------------------------------
// Benchmarks: 测量 ingress 计数包装与 frpc countingConn 的吞吐、延迟与分配开销（E4）
// -----------------------------------------------------------------------------

func runIngressReverseProxyBenchmark(b *testing.B, payloadSize int, counted bool, parallel bool) {
	body := bytes.Repeat([]byte("X"), payloadSize)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(body)
	}))
	defer upstream.Close()

	targetURL, _ := url.Parse(upstream.URL)
	tr := &http.Transport{
		MaxIdleConns:        128,
		MaxIdleConnsPerHost: 128,
		DisableCompression:  true,
	}
	defer tr.CloseIdleConnections()

	var handler http.Handler = &httputil.ReverseProxy{
		Transport:     tr,
		Rewrite:       func(pr *httputil.ProxyRequest) { pr.SetURL(targetURL) },
		FlushInterval: -1,
	}
	if counted {
		handler = WrapIngressHandler(&RouteStats{}, handler)
	}
	proxySrv := httptest.NewServer(handler)
	defer proxySrv.Close()

	cli := &http.Client{
		Transport: &http.Transport{
			MaxIdleConns:        128,
			MaxIdleConnsPerHost: 128,
			DisableCompression:  true,
		},
	}
	defer cli.CloseIdleConnections()

	reqBody := bytes.Repeat([]byte("Y"), 256)
	b.SetBytes(int64(payloadSize + len(reqBody)))
	b.ReportAllocs()
	b.ResetTimer()

	doReq := func() {
		resp, err := cli.Post(proxySrv.URL+"/bench", "application/octet-stream", bytes.NewReader(reqBody))
		if err != nil {
			b.Fatalf("bench request failed: %v", err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
	}

	if parallel {
		b.RunParallel(func(pb *testing.PB) {
			for pb.Next() {
				doReq()
			}
		})
	} else {
		for i := 0; i < b.N; i++ {
			doReq()
		}
	}
}

func BenchmarkIngressReverseProxyBaseline_1KiB(b *testing.B) {
	runIngressReverseProxyBenchmark(b, 1024, false, false)
}

func BenchmarkIngressReverseProxyCounted_1KiB(b *testing.B) {
	runIngressReverseProxyBenchmark(b, 1024, true, false)
}

func BenchmarkIngressReverseProxyBaseline_1MiB(b *testing.B) {
	runIngressReverseProxyBenchmark(b, 1024*1024, false, false)
}

func BenchmarkIngressReverseProxyCounted_1MiB(b *testing.B) {
	runIngressReverseProxyBenchmark(b, 1024*1024, true, false)
}

func BenchmarkIngressReverseProxyParallelBaseline_1KiB(b *testing.B) {
	runIngressReverseProxyBenchmark(b, 1024, false, true)
}

func BenchmarkIngressReverseProxyParallelCounted_1KiB(b *testing.B) {
	runIngressReverseProxyBenchmark(b, 1024, true, true)
}

// BenchmarkCountingConnBaseline_32KiB / Wrapped_32KiB 测量 frpc workConn 字节计数包装的纯 I/O 开销。
func runCountingConnBench(b *testing.B, wrapped bool) {
	const chunkSize = 32 * 1024
	chunk := bytes.Repeat([]byte("Z"), chunkSize)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		b.Fatal(err)
	}
	defer func() { _ = ln.Close() }()

	done := make(chan struct{})
	var acceptWG sync.WaitGroup
	go func() {
		defer close(done)
		for {
			c, aErr := ln.Accept()
			if aErr != nil {
				acceptWG.Wait()
				return
			}
			acceptWG.Add(1)
			go func(conn net.Conn) {
				defer acceptWG.Done()
				defer func() { _ = conn.Close() }()
				_, _ = io.Copy(io.Discard, conn)
			}(c)
		}
	}()

	rawConn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		b.Fatal(err)
	}
	var conn net.Conn = rawConn
	if wrapped {
		var inCnt, outCnt, active atomic.Int64
		active.Store(1)
		conn = &countingConn{Conn: rawConn, bytesIn: &inCnt, bytesOut: &outCnt, active: &active}
	}

	b.SetBytes(chunkSize)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, wErr := conn.Write(chunk); wErr != nil {
			if !errors.Is(wErr, io.EOF) {
				b.Fatalf("write: %v", wErr)
			}
			break
		}
	}
	b.StopTimer()
	_ = conn.Close()
	<-done
}

func BenchmarkFRPCWorkConnBaseline_32KiB(b *testing.B) {
	runCountingConnBench(b, false)
}

func BenchmarkFRPCWorkConnCounted_32KiB(b *testing.B) {
	runCountingConnBench(b, true)
}
