package frpengine

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	frpproxy "github.com/fatedier/frp/client/proxy"
	v1 "github.com/fatedier/frp/pkg/config/v1"
	frpserver "github.com/fatedier/frp/server"
)

const testEchoMagic = "OHMYNET-ECHO-Q:"

func allocFreeLoopbackPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("alloc free port: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port
}

func startInProcessFRPS(t *testing.T, token string) (bindPort int) {
	t.Helper()
	// 仅允许来自 127.0.0.2 的预期测试客户端进入代理统计路径，拒绝无关本机回环探测连接。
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
	t.Cleanup(hookSrv.Close)

	bindPort = allocFreeLoopbackPort(t)
	cfg := &v1.ServerConfig{}
	cfg.BindAddr = "127.0.0.1"
	cfg.BindPort = bindPort
	cfg.Auth.Method = v1.AuthMethodToken
	cfg.Auth.Token = token
	cfg.Transport.TLS.Force = false
	cfg.Log.Level = "error"
	cfg.HTTPPlugins = []v1.HTTPPluginOptions{
		{
			Name: "allow-expected-peer",
			Addr: strings.TrimPrefix(hookSrv.URL, "http://"),
			Path: "/hook",
			Ops:  []string{"NewUserConn"},
		},
	}
	cfg.Complete()

	svr, err := frpserver.NewService(cfg)
	if err != nil {
		t.Fatalf("new in-process frps: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	go svr.Run(ctx)
	t.Cleanup(func() {
		cancel()
		_ = svr.Close()
	})

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		c, err := (&net.Dialer{Timeout: 100 * time.Millisecond}).DialContext(context.Background(), "tcp4", net.JoinHostPort("127.0.0.1", formatPort(bindPort)))
		if err == nil {
			_ = c.Close()
			return bindPort
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("in-process frps on 127.0.0.1:%d did not start", bindPort)
	return 0
}

func formatPort(p int) string {
	return net.JoinHostPort("", string([]byte{}))[1:] + itoa(p)
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var buf [20]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	return string(buf[i:])
}

func startEchoReplyServer(t *testing.T, expectReqSize, replySize int) (port int) {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen echo backend: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	reply := bytes.Repeat([]byte("R"), replySize)
	magic := []byte(testEchoMagic)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
				reqBuf := make([]byte, expectReqSize)
				if _, err := io.ReadFull(conn, reqBuf); err != nil {
					return
				}
				if !bytes.HasPrefix(reqBuf, magic) {
					return
				}
				_, _ = conn.Write(reply)
			}(c)
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port
}

func sendShortTCP(t *testing.T, port, sendSize, wantReplySize int) {
	t.Helper()
	addr := net.JoinHostPort("127.0.0.1", itoa(port))
	var conn net.Conn
	var err error
	dialer := &net.Dialer{
		Timeout:   200 * time.Millisecond,
		LocalAddr: &net.TCPAddr{IP: net.ParseIP("127.0.0.2")},
	}
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		conn, err = dialer.DialContext(context.Background(), "tcp4", addr)
		if err == nil {
			break
		}
		time.Sleep(30 * time.Millisecond)
	}
	if err != nil {
		t.Fatalf("dial remote frps port %d: %v", port, err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

	payload := bytes.Repeat([]byte("Q"), sendSize)
	copy(payload, []byte(testEchoMagic))
	if _, err := conn.Write(payload); err != nil {
		t.Fatalf("write payload: %v", err)
	}
	got := make([]byte, wantReplySize)
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatalf("read reply: %v", err)
	}
}

func waitUntilProxyOnline(t *testing.T, mu *sync.Mutex, onlineMap map[string]bool, key string) {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		ok := onlineMap[key]
		mu.Unlock()
		if ok {
			return
		}
		time.Sleep(30 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for proxy %s to come online", key)
}

type testInboundObserver struct {
	mu     *sync.Mutex
	online map[string]bool
}

func (o *testInboundObserver) OnServerState(string, ServerState, string, string) {}
func (o *testInboundObserver) OnUnexpectedExit(string, error)                    {}
func (o *testInboundObserver) OnStopped(string)                                  {}
func (o *testInboundObserver) OnProxiesObserved(serverID string, states []ProxyRuntimeState) {
	o.mu.Lock()
	defer o.mu.Unlock()
	for _, st := range states {
		o.online[serverID+"/"+st.Name] = st.Online
	}
}

// TestFRPCInboundAccountingMultiServerSameProxyNameAndRestart 验证 M7 D3 & C2：
//  1. 进程级 RegisterProxyFactory 仅注册一次（InboundFactoryInstallCount == 1）；
//  2. 两个独立 frp_server（srvAlpha / srvBeta）使用完全相同的代理名 "shared-web"，字节与连接数严格分离且逐字节一致；
//  3. frpc 重启后计数继续累加，不清零、不重复；
//  4. MarkServerDeleted 后，残留计数在下一次 SwapDeltas 取出并随后回收桶；
//  5. 缺少 server_id 注解的代理归入 "unknown" 桶，不丢弃、不 panic。
func TestFRPCInboundAccountingMultiServerSameProxyNameAndRestart(t *testing.T) {
	frpsPortA := startInProcessFRPS(t, "tok-alpha-m7")
	frpsPortB := startInProcessFRPS(t, "tok-beta-m7")
	remotePortA := allocFreeLoopbackPort(t)
	remotePortB := allocFreeLoopbackPort(t)
	backendPortA := startEchoReplyServer(t, 4096, 8192)
	backendPortB := startEchoReplyServer(t, 1024, 3072)

	var obsMu sync.Mutex
	onlineMap := make(map[string]bool)

	mkBundle := func(serverID string, frpsPort, remotePort, backendPort int, token string) (*RuntimeBundle, error) {
		tlsFalse := false
		common, err := BuildClientCommonConfig(ServerSpec{
			OriginalAddr:   "127.0.0.1",
			ResolvedIP:     "127.0.0.1",
			ConnectLocalIP: "127.0.0.1",
			ServerPort:     frpsPort,
			Auth: AuthSpec{
				Method: "token",
				Token:  token,
			},
			Transport: TransportSpec{
				Protocol: "tcp",
				TLS:      TLSTransport{Enable: &tlsFalse},
			},
		})
		if err != nil {
			return nil, err
		}
		pxy := &v1.TCPProxyConfig{
			ProxyBaseConfig: v1.ProxyBaseConfig{
				Name: "shared-web",
				Type: "tcp",
				ProxyBackend: v1.ProxyBackend{
					LocalIP:   "127.0.0.1",
					LocalPort: backendPort,
				},
			},
			RemotePort: remotePort,
		}
		pxy.Complete()
		return &RuntimeBundle{
			ServerID:       serverID,
			ServerName:     serverID,
			Common:         common,
			BoundLocalIP:   "127.0.0.1",
			Proxies:        []ProxyItem{{ID: "p-" + serverID, Name: "shared-web", Config: pxy}},
			MonitoredProxy: []ProxyIdentity{{ID: "p-" + serverID, Name: "shared-web", Enabled: true}},
		}, nil
	}

	eng, err := New(Options{
		DataDir:             t.TempDir(),
		Observer:            &testInboundObserver{mu: &obsMu, online: onlineMap},
		StartupStableWindow: 50 * time.Millisecond,
		ProxyCheckInterval:  50 * time.Millisecond,
		StopTimeout:         5 * time.Second,
		Loader: func(_ context.Context, serverID string) (*RuntimeBundle, error) {
			switch serverID {
			case "srvalpha0000001":
				return mkBundle(serverID, frpsPortA, remotePortA, backendPortA, "tok-alpha-m7")
			case "srvbeta00000002":
				return mkBundle(serverID, frpsPortB, remotePortB, backendPortB, "tok-beta-m7")
			default:
				return nil, ErrInvalidConfig
			}
		},
	})
	if err != nil {
		t.Fatalf("new engine: %v", err)
	}
	defer eng.StopAll()

	// 再建第二个空 Engine 验证 RegisterProxyFactory 仍严格只安装一次
	eng2, err := New(Options{
		DataDir: t.TempDir(),
		Loader:  func(context.Context, string) (*RuntimeBundle, error) { return nil, ErrInvalidConfig },
	})
	if err != nil {
		t.Fatalf("new engine2: %v", err)
	}
	defer eng2.StopAll()
	if got := InboundFactoryInstallCount(); got != 1 {
		t.Fatalf("InboundFactoryInstallCount = %d, want 1", got)
	}

	if err := eng.Start("srvalpha0000001"); err != nil {
		t.Fatalf("start alpha: %v", err)
	}
	if err := eng.Start("srvbeta00000002"); err != nil {
		t.Fatalf("start beta: %v", err)
	}
	waitUntilProxyOnline(t, &obsMu, onlineMap, "srvalpha0000001/shared-web")
	waitUntilProxyOnline(t, &obsMu, onlineMap, "srvbeta00000002/shared-web")

	// Alpha 发 3 条连接（每条 4096B 入 / 8192B 出），Beta 发 2 条连接（每条 1024B 入 / 3072B 出）
	for i := 0; i < 3; i++ {
		sendShortTCP(t, remotePortA, 4096, 8192)
	}
	for i := 0; i < 2; i++ {
		sendShortTCP(t, remotePortB, 1024, 3072)
	}

	keyA := TunnelCounterKey{ServerID: "srvalpha0000001", ProxyName: "shared-web", ProxyType: "tcp"}
	keyB := TunnelCounterKey{ServerID: "srvbeta00000002", ProxyName: "shared-web", ProxyType: "tcp"}
	drainUntil := func(target map[TunnelCounterKey]InboundTunnelDelta) map[TunnelCounterKey]InboundTunnelDelta {
		t.Helper()
		acc := make(map[TunnelCounterKey]InboundTunnelDelta)
		deadline := time.Now().Add(5 * time.Second)
		for {
			for _, d := range eng.DrainInboundStats() {
				k := TunnelCounterKey{ServerID: d.ServerID, ProxyName: d.ProxyName, ProxyType: d.ProxyType}
				cur := acc[k]
				cur.ServerID = d.ServerID
				cur.ProxyName = d.ProxyName
				cur.ProxyType = d.ProxyType
				cur.Conns += d.Conns
				cur.BytesIn += d.BytesIn
				cur.BytesOut += d.BytesOut
				acc[k] = cur
			}
			ready := true
			for k, want := range target {
				got := acc[k]
				if got.Conns < want.Conns || got.BytesIn < want.BytesIn || got.BytesOut < want.BytesOut {
					ready = false
					break
				}
			}
			if ready || !time.Now().Before(deadline) {
				return acc
			}
			time.Sleep(10 * time.Millisecond)
		}
	}

	byKey := drainUntil(map[TunnelCounterKey]InboundTunnelDelta{
		keyA: {Conns: 3, BytesIn: 3 * 4096, BytesOut: 3 * 8192},
		keyB: {Conns: 2, BytesIn: 2 * 1024, BytesOut: 2 * 3072},
	})

	// 验证另一隔离 Engine2 没有任何串扰数据
	if got := eng2.DrainInboundStats(); len(got) != 0 {
		t.Fatalf("isolated engine2 leaked stats: %+v", got)
	}

	dA := byKey[keyA]
	if dA.Conns != 3 || dA.BytesIn != 3*4096 || dA.BytesOut != 3*8192 {
		t.Fatalf("alpha delta = %+v, want conns=3 in=%d out=%d", dA, 3*4096, 3*8192)
	}
	dB := byKey[keyB]
	if dB.Conns != 2 || dB.BytesIn != 2*1024 || dB.BytesOut != 2*3072 {
		t.Fatalf("beta delta = %+v, want conns=2 in=%d out=%d", dB, 2*1024, 2*3072)
	}

	// 验证 frpc 重启后不清零、不重复、继续累加
	if err := eng.Stop("srvalpha0000001"); err != nil {
		t.Fatalf("stop alpha: %v", err)
	}
	// frps 异步注销旧代理并关闭远端端口；先轮询拨号直到连接被拒，避免立即 Start 撞上 "proxy already exists"。
	waitUntilTCPPortClosed(t, remotePortA)
	obsMu.Lock()
	onlineMap["srvalpha0000001/shared-web"] = false
	obsMu.Unlock()
	if err := eng.Start("srvalpha0000001"); err != nil {
		t.Fatalf("restart alpha: %v", err)
	}
	waitUntilProxyOnline(t, &obsMu, onlineMap, "srvalpha0000001/shared-web")

	sendShortTCP(t, remotePortA, 4096, 8192)
	byKey2 := drainUntil(map[TunnelCounterKey]InboundTunnelDelta{
		keyA: {Conns: 1, BytesIn: 4096, BytesOut: 8192},
	})
	dA2 := byKey2[keyA]
	if len(byKey2) != 1 || dA2.Conns != 1 || dA2.BytesIn != 4096 || dA2.BytesOut != 8192 {
		t.Fatalf("post-restart delta = %+v, want 1 conn 4096/8192", byKey2)
	}

	// 验证删除服务器后：最后一次残留增量正常取出，随后桶被清理
	sendShortTCP(t, remotePortB, 1024, 3072)
	// 等待计数落桶后再停机与标记删除，确保本次连接字节已全部计入注册表后再验收删除清理逻辑。
	deadlineB := time.Now().Add(5 * time.Second)
	for {
		eng.InboundRegistry().mu.Lock()
		ctrB := eng.InboundRegistry().counters[keyB]
		readyB := ctrB != nil && ctrB.conns.Load() >= 1 && ctrB.bytesIn.Load() >= 1024 && ctrB.bytesOut.Load() >= 3072 && ctrB.activeConns.Load() == 0
		eng.InboundRegistry().mu.Unlock()
		if readyB {
			break
		}
		if !time.Now().Before(deadlineB) {
			t.Fatalf("timed out waiting for beta counter before delete")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if err := eng.Stop("srvbeta00000002"); err != nil {
		t.Fatalf("stop beta: %v", err)
	}
	eng.MarkServerDeleted("srvbeta00000002")

	finalB := eng.DrainInboundStats()
	if len(finalB) != 1 || finalB[0].ServerID != "srvbeta00000002" || finalB[0].Conns != 1 || finalB[0].BytesIn != 1024 || finalB[0].BytesOut != 3072 {
		t.Fatalf("residual beta delta after delete = %+v, want 1 conn 1024/3072", finalB)
	}
	// 再次 Drain 应为空，且已删除服务器桶已从注册表清理
	if afterDel := eng.DrainInboundStats(); len(afterDel) != 0 {
		t.Fatalf("expected empty drain after deleted server flushed, got %+v", afterDel)
	}
	eng.InboundRegistry().mu.Lock()
	_, betaStillPresent := eng.InboundRegistry().counters[TunnelCounterKey{ServerID: "srvbeta00000002", ProxyName: "shared-web", ProxyType: "tcp"}]
	eng.InboundRegistry().mu.Unlock()
	if betaStillPresent {
		t.Fatalf("deleted server counter bucket should have been reclaimed after flush")
	}

	// 验证缺少 server_id 注解的代理归入 unknown 桶，不丢弃不 panic
	DefaultFallbackInboundRegistry().Reset()
	unannotated := &v1.TCPProxyConfig{
		ProxyBaseConfig: v1.ProxyBaseConfig{Name: "mystery-tcp", Type: "tcp"},
	}
	ctr := resolveInboundCounter(unannotated, "tcp")
	ctr.conns.Add(1)
	ctr.bytesIn.Add(77)
	ctr.bytesOut.Add(88)
	unk := DefaultFallbackInboundRegistry().SwapDeltas()
	if len(unk) != 1 || unk[0].ServerID != InboundUnknownServerID || unk[0].ProxyName != "mystery-tcp" || unk[0].BytesIn != 77 || unk[0].BytesOut != 88 {
		t.Fatalf("unknown bucket mismatch: %+v", unk)
	}

	// 验证通过 frpproxy.NewProxy 确实对非 XTCP 返回包装器且对 XTCP 不包装（安全留白）
	xtcpCfg := &v1.XTCPProxyConfig{ProxyBaseConfig: v1.ProxyBaseConfig{Name: "p2p-demo", Type: "xtcp"}}
	xtcpPxy := frpproxy.NewProxy(context.Background(), xtcpCfg, &v1.ClientCommonConfig{}, nil, nil, nil, "")
	if _, wrapped := xtcpPxy.(*inboundCountingProxy); wrapped {
		t.Fatalf("XTCP proxy must NOT be wrapped by inboundCountingProxy")
	}
}

type noopDiscardConn struct{ net.Conn }

func (noopDiscardConn) Read(b []byte) (int, error)  { return len(b), nil }
func (noopDiscardConn) Write(b []byte) (int, error) { return len(b), nil }
func (noopDiscardConn) Close() error                { return nil }

// BenchmarkFRPCTunnelCountingConn_32KiB 验证 M7 C5：frpc workConn 热路径读写严格 0 allocs/op。
func BenchmarkFRPCTunnelCountingConn_32KiB(b *testing.B) {
	reg := NewInboundTunnelRegistry()
	ctr := reg.GetOrCreate("srv-bench", "web", "tcp")
	conn := &tunnelCountingConn{Conn: noopDiscardConn{}, ctr: ctr}
	buf := make([]byte, 32*1024)
	b.SetBytes(int64(len(buf)))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := conn.Write(buf); err != nil {
			b.Fatal(err)
		}
	}
}

func waitUntilTCPPortClosed(t *testing.T, port int) {
	t.Helper()
	addr := fmt.Sprintf("127.0.0.1:%d", port)
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		conn, err := (&net.Dialer{Timeout: 100 * time.Millisecond}).DialContext(context.Background(), "tcp", addr)
		if err != nil {
			return
		}
		_ = conn.Close()
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for frps remote port %d to close after Stop", port)
}
