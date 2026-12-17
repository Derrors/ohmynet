package server_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"database/sql"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Derrors/ohmynet/internal/core/auth"
	"github.com/Derrors/ohmynet/internal/core/collections"
	"github.com/Derrors/ohmynet/internal/core/secret"
	"github.com/Derrors/ohmynet/internal/core/server"
	"github.com/Derrors/ohmynet/internal/ingress"
	"github.com/Derrors/ohmynet/internal/testutil/pbtest"
	"github.com/Derrors/ohmynet/internal/traffic"
	"github.com/Derrors/ohmynet/internal/tunnel"
	"github.com/Derrors/ohmynet/internal/tunnel/frpengine"

	"ganigeorgiev.com/pocketbase/pocketbase/apis"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
	"github.com/coder/websocket"
	v1 "github.com/fatedier/frp/pkg/config/v1"
	frpserver "github.com/fatedier/frp/server"
	proxyproto "github.com/pires/go-proxyproto"
)

type m7HeldLoopbackPort struct {
	Port int
	ln   net.Listener
	once sync.Once
}

func (h *m7HeldLoopbackPort) Release() {
	if h == nil {
		return
	}
	h.once.Do(func() {
		if h.ln != nil {
			_ = h.ln.Close()
		}
	})
}

// m7ReserveHeldLoopbackPorts 在内核临时端口段之外分配 n 个互异空闲回环端口并持续持有监听，
// 直到调用方在真正启动服务绑定端口前显式 Release()，最大限度压缩端口分配到绑定之间的竞争窗口。
func m7ReserveHeldLoopbackPorts(t *testing.T, n int) []*m7HeldLoopbackPort {
	t.Helper()
	ephemeralLo := 32768
	if raw, err := os.ReadFile("/proc/sys/net/ipv4/ip_local_port_range"); err == nil {
		fields := strings.Fields(string(raw))
		if len(fields) >= 1 {
			if v, pErr := strconv.Atoi(fields[0]); pErr == nil && v >= 20500 {
				ephemeralLo = v
			}
		}
	}
	// 将非临时端口段 [20000, ephemeralLo-1] 的后半段分配给 internal/core/server，
	// 与 internal/agent 测试使用的前半段严格不相交，消除跨包并发测试的端口碰撞窗口。
	fullHi := ephemeralLo - 1
	if fullHi <= 20000+200 {
		fullHi = 32000
	}
	lo := 20000 + (fullHi-20000)/2 + 1
	hi := fullHi
	span := hi - lo + 1
	var b [2]byte
	_, _ = rand.Read(b[:])
	cursor := lo + int(uint16(b[0])<<8|uint16(b[1]))%span

	held := make([]*m7HeldLoopbackPort, 0, n)
	for tried := 0; tried < span && len(held) < n; tried++ {
		cand := cursor
		cursor++
		if cursor > hi {
			cursor = lo
		}
		ln, err := net.Listen("tcp4", fmt.Sprintf("127.0.0.1:%d", cand))
		if err != nil {
			continue
		}
		hp := &m7HeldLoopbackPort{Port: cand, ln: ln}
		t.Cleanup(hp.Release)
		held = append(held, hp)
	}
	if len(held) < n {
		for _, hp := range held {
			hp.Release()
		}
		t.Fatalf("failed to allocate %d non-ephemeral loopback ports in [%d,%d]", n, lo, hi)
	}
	return held
}

func m7SelfSignedCert(t *testing.T, domains []string) (certPEM, keyPEM []byte, pool *x509.CertPool) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(7701),
		Subject:               pkix.Name{CommonName: domains[0]},
		DNSNames:              domains,
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(48 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	pool = x509.NewCertPool()
	pool.AppendCertsFromPEM(certPEM)
	return certPEM, keyPEM, pool
}

func m7EncodeProxyProtoV2(t *testing.T, srcIP string, srcPort uint16) []byte {
	t.Helper()
	ip := netip.MustParseAddr(srcIP)
	proto := proxyproto.TCPv4
	dstIP := net.IPv4(127, 0, 0, 1)
	if ip.Is6() {
		proto = proxyproto.TCPv6
		dstIP = net.IPv6loopback
	}
	var buf bytes.Buffer
	hdr := &proxyproto.Header{
		Version:           2,
		Command:           proxyproto.PROXY,
		TransportProtocol: proto,
		SourceAddr:        &net.TCPAddr{IP: ip.AsSlice(), Port: int(srcPort)},
		DestinationAddr:   &net.TCPAddr{IP: dstIP, Port: 443},
	}
	if _, err := hdr.WriteTo(&buf); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// TestInboundTrafficFullIsolatedE2EAndPrivacy 验证入站流量统计全链路隔离端到端与访客 IP 零落盘隐私约束：
//  1. 进程内启动真实 frps + 完整 server.Services（含内嵌 frpc + ingress direct/frp 监听 + traffic.db v2）；
//  2. 访客使用 192.0.2.10 与 2001:db8::10 发起：
//     - direct 监听上的 HTTP POST（4096B）+ WebSocket 回显（1536B）；
//     - frp 监听上的 HTTPS 请求（2048B，带 PROXY protocol v2 访客 IP 192.0.2.10 与 2001:db8::10）；
//     - 经真实 frps → 内嵌 frpc 转发的 3 条 TCP 短连接（每条 1024B 入 / 2048B 出）；
//  3. 刷盘后核对：路由分钟/小时表、隧道分钟/小时表与实际传输载荷逐字节一致；API 返回正确且 XTCP 代理带 p2p_not_counted=true；
//  4. 隐私全库扫描：遍历 traffic.db 每一张表的每一行、所有 /api/traffic/inbound/* 响应以及服务日志，断言 192.0.2.10 与 2001:db8::10 零出现。
func TestInboundTrafficFullIsolatedE2EAndPrivacy(t *testing.T) {
	t.Parallel()
	tmpDir := t.TempDir()
	app := pbtest.NewAppAt(t, filepath.Join(tmpDir, "pb_data"))

	var svcLogBuf bytes.Buffer
	svcLogger := slog.New(slog.NewJSONHandler(&svcLogBuf, &slog.HandlerOptions{Level: slog.LevelInfo}))
	mk, err := secret.LoadMasterKeyForApp(app, secret.KeyConfig{DataRootDir: tmpDir, Logger: svcLogger})
	if err != nil {
		t.Fatal(err)
	}
	svcs, err := server.NewServicesWithOptions(app, mk, svcLogger, server.ServiceOptions{
		DataRootDir: tmpDir,
		SysNet:      staticMCPTestSysNet{},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(svcs.Stop)

	router, err := apis.NewRouter(app)
	if err != nil {
		t.Fatal(err)
	}
	se := &core.ServeEvent{App: app, Router: router}
	server.RegisterRoutesWithOptions(se, svcs, nil, server.RouteOptions{})
	mux, err := router.BuildMux()
	if err != nil {
		t.Fatal(err)
	}
	apiSrv := httptest.NewServer(mux)
	defer apiSrv.Close()

	// 创建 admin 与 viewer 用户
	ctx := context.Background()
	setupTok, _, err := svcs.Auth.EnsureSetupToken(ctx, tmpDir, apiSrv.Listener.Addr().String(), svcLogger)
	if err != nil {
		t.Fatal(err)
	}
	adminRes, _, err := svcs.Auth.Setup(ctx, "127.0.0.1", auth.SetupInput{
		Token:    setupTok,
		Email:    "admin-m7@example.com",
		Password: "StrongPassword123!",
		Name:     "AdminM7",
	})
	if err != nil {
		t.Fatal(err)
	}
	adminTok := adminRes.Token

	// 启动上游 HTTP + WS 后端
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/echo":
			body, _ := io.ReadAll(r.Body)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(body)
		case "/ws":
			c, err := websocket.Accept(w, r, nil)
			if err != nil {
				return
			}
			defer c.CloseNow()
			typ, data, err := c.Read(r.Context())
			if err != nil {
				return
			}
			_ = c.Write(r.Context(), typ, data)
		default:
			w.WriteHeader(http.StatusOK)
		}
	}))
	defer upstream.Close()

	// 启动本地 TCP 后端（供 frps -> frpc 转发 3 条短连接，校验魔法前缀忽略无关连接）
	const m7TCPMagic = "OHMYNET-M7-TCP:"
	tcpBackendLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tcpBackendLn.Close()
	tcpBackendPort := tcpBackendLn.Addr().(*net.TCPAddr).Port
	go func() {
		reply := bytes.Repeat([]byte("T"), 2048)
		magic := []byte(m7TCPMagic)
		for {
			c, err := tcpBackendLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
				req := make([]byte, 1024)
				if _, err := io.ReadFull(conn, req); err != nil {
					return
				}
				if !bytes.HasPrefix(req, magic) {
					return
				}
				_, _ = conn.Write(reply)
			}(c)
		}
	}()

	// 启动真实进程内 frps（127.0.0.1），通过 NewUserConn 插件仅放行 127.0.0.2 测试客户端，防止无关探测污染精确计数。
	// 使用 HTTPS 插件地址触发 frp 使用独立 &http.Transport{Proxy: nil}，避免宿主机 HTTP_PROXY 劫持本地回环回调。
	frpsHookSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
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
	defer frpsHookSrv.Close()

	frpPortHolders := m7ReserveHeldLoopbackPorts(t, 2)
	frpsPortHolder, frpsRemotePortHolder := frpPortHolders[0], frpPortHolders[1]
	frpsPort, frpsRemoteTCPPort := frpsPortHolder.Port, frpsRemotePortHolder.Port
	frpsCfg := &v1.ServerConfig{}
	frpsCfg.BindAddr = "127.0.0.1"
	frpsCfg.BindPort = frpsPort
	frpsCfg.Auth.Method = v1.AuthMethodToken
	frpsCfg.Auth.Token = "m7-e2e-frps-token"
	frpsCfg.Transport.TLS.Force = false
	frpsCfg.Log.Level = "error"
	frpsCfg.HTTPPlugins = []v1.HTTPPluginOptions{
		{
			Name:      "allow-expected-peer",
			Addr:      frpsHookSrv.URL,
			Path:      "/hook",
			Ops:       []string{"NewUserConn"},
			TLSVerify: false,
		},
	}
	frpsCfg.Complete()
	// 直到真正启动 frps 绑定 BindPort 前才释放占位监听，消除提前释放造成的端口抢占窗口。
	frpsPortHolder.Release()
	frpsSvr, err := frpserver.NewService(frpsCfg)
	if err != nil {
		t.Fatal(err)
	}
	frpsCtx, frpsCancel := context.WithCancel(ctx)
	go frpsSvr.Run(frpsCtx)
	t.Cleanup(func() {
		frpsCancel()
		_ = frpsSvr.Close()
	})
	// 等待 frps 就绪
	for i := 0; i < 60; i++ {
		if c, err := net.DialTimeout("tcp4", fmt.Sprintf("127.0.0.1:%d", frpsPort), 50*time.Millisecond); err == nil {
			_ = c.Close()
			break
		}
		time.Sleep(25 * time.Millisecond)
	}

	// 启动 ingress（direct + frp 监听）并写入证书与路由
	certPEM, keyPEM, certPool := m7SelfSignedCert(t, []string{"m7.example.com"})
	tlsKeySec, err := svcs.Secret.Create(ctx, adminRes.User.ID, "127.0.0.1", secret.CreateInput{
		Name:  "m7-tls-key",
		Kind:  secret.KindTLSKey,
		Value: string(keyPEM),
	})
	if err != nil {
		t.Fatal(err)
	}
	certCol, err := app.FindCollectionByNameOrId(collections.CollectionCertificates)
	if err != nil {
		t.Fatal(err)
	}
	certRec := core.NewRecord(certCol)
	certRec.Set("domains", `["m7.example.com"]`)
	certRec.Set("account", "acc-m7")
	certRec.Set("dns_provider", "prov-m7")
	certRec.Set("key_type", "ec256")
	certRec.Set("status", "valid")
	certRec.Set("cert_pem", string(certPEM))
	certRec.Set("key", tlsKeySec.ID)
	certRec.Set("not_before", time.Now().Add(-time.Hour).UTC().Format(time.RFC3339))
	certRec.Set("not_after", time.Now().Add(48*time.Hour).UTC().Format(time.RFC3339))
	certRec.Set("deploy_ingress", true)
	if err := app.Save(certRec); err != nil {
		t.Fatal(err)
	}

	if err := svcs.Ingress.Start(ctx); err != nil {
		t.Fatal(err)
	}
	st, err := svcs.Ingress.UpdateSettings(ctx, adminRes.User.ID, "127.0.0.1", ingress.Settings{
		DirectListen: []string{"127.0.0.1:0"},
		FRPListen:    "127.0.0.1:0",
	})
	if err != nil {
		t.Fatal(err)
	}
	var directAddr, frpAddr string
	for _, ln := range st.Listeners {
		if ln.Type == ingress.ListenerDirect {
			directAddr = ln.BoundAddr
		} else if ln.Type == ingress.ListenerFRP {
			frpAddr = ln.BoundAddr
		}
	}
	en := true
	rtDTO, err := svcs.Ingress.CreateRoute(ctx, adminRes.User.ID, "127.0.0.1", ingress.RouteInput{
		Hostname: "m7.example.com",
		Upstream: upstream.URL,
		Access:   ingress.AccessPublic,
		Enabled:  &en,
	})
	if err != nil {
		t.Fatal(err)
	}

	// 配置 frp_server + TCP 代理（运行）+ XTCP 代理（用于验证 p2p_not_counted=true 标注）
	frpTokSec, err := svcs.Secret.Create(ctx, adminRes.User.ID, "127.0.0.1", secret.CreateInput{
		Name:  "m7-frp-tok",
		Kind:  secret.KindFRP,
		Value: "m7-e2e-frps-token",
	})
	if err != nil {
		t.Fatal(err)
	}
	tlsFalse := false
	srvDTO, err := svcs.Tunnel.CreateServer(ctx, adminRes.User.ID, "127.0.0.1", tunnel.ServerInput{
		Name:       "M7-E2E-VPS",
		ServerAddr: "127.0.0.1",
		ServerPort: frpsPort,
		AuthMethod: "token",
		AuthSecret: frpTokSec.ID,
		Transport: frpengine.TransportSpec{
			Protocol: "tcp",
			TLS:      frpengine.TLSTransport{Enable: &tlsFalse},
		},
		Enabled:   &en,
		AutoStart: &tlsFalse,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svcs.Tunnel.CreateProxy(ctx, adminRes.User.ID, "127.0.0.1", srvDTO.ID, tunnel.ProxyInput{
		Name:       "m7-tcp-echo",
		ProxyType:  "tcp",
		LocalIP:    "127.0.0.1",
		LocalPort:  tcpBackendPort,
		RemotePort: frpsRemoteTCPPort,
		Enabled:    &en,
	}); err != nil {
		t.Fatal(err)
	}
	// 同时写入一条已停用 XTCP 代理记录以验证 API 对 XTCP 代理标注 p2p_not_counted=true
	if _, err := svcs.Tunnel.CreateProxy(ctx, adminRes.User.ID, "127.0.0.1", srvDTO.ID, tunnel.ProxyInput{
		Name:      "m7-p2p-xtcp",
		ProxyType: "xtcp",
		LocalIP:   "127.0.0.1",
		LocalPort: tcpBackendPort,
		Enabled:   &tlsFalse,
	}); err != nil {
		t.Fatal(err)
	}
	// 经 Reconciler 预览并应用后启动 frpc。
	tunPreview, err := svcs.Tunnel.PreviewPendingChanges(ctx, adminRes.User.ID, srvDTO.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svcs.Tunnel.ApplyPendingPlan(ctx, adminRes.User.ID, "127.0.0.1", tunPreview.PlanID); err != nil {
		t.Fatal(err)
	}
	// 直到即将启动 frpc 触发 frps 打开 remotePort 前才释放占位监听。
	frpsRemotePortHolder.Release()
	if _, err := svcs.Tunnel.StartServer(ctx, adminRes.User.ID, "127.0.0.1", srvDTO.ID); err != nil {
		t.Fatal(err)
	}

	// 等待 frpc 侧代理真正进入 running 状态（即 frpc 已处理完 NewProxyResp 且 ProxyWrapper.Phase==running，
	// 避免 frps 先打开 remotePort 后 frpc 尚未就绪导致 InWorkConn 直接关闭连接引发 EOF）。
	readyDeadline := time.Now().Add(10 * time.Second)
	proxyReady := false
	for time.Now().Before(readyDeadline) {
		if st := svcs.Tunnel.ProxyRuntimeStatuses(srvDTO.ID); st["m7-tcp-echo"].Online {
			proxyReady = true
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !proxyReady {
		t.Fatalf("frpc proxy m7-tcp-echo did not reach running state: %+v", svcs.Tunnel.ProxyRuntimeStatuses(srvDTO.ID))
	}

	// 1) 通过 frps -> frpc 发 3 条 TCP 短连接（每条 1024B 入 / 2048B 出）
	tcpDialer := &net.Dialer{
		Timeout:   2 * time.Second,
		LocalAddr: &net.TCPAddr{IP: net.ParseIP("127.0.0.2")},
	}
	tcpReqPayload := bytes.Repeat([]byte("A"), 1024)
	copy(tcpReqPayload, []byte(m7TCPMagic))
	for i := 0; i < 3; i++ {
		conn, err := tcpDialer.DialContext(ctx, "tcp4", fmt.Sprintf("127.0.0.1:%d", frpsRemoteTCPPort))
		if err != nil {
			t.Fatalf("dial frps remote port (conn #%d): %v", i+1, err)
		}
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		if _, err := conn.Write(tcpReqPayload); err != nil {
			conn.Close()
			t.Fatal(err)
		}
		got := make([]byte, 2048)
		if _, err := io.ReadFull(conn, got); err != nil {
			conn.Close()
			t.Fatalf("read frps remote port echo (conn #%d): %v", i+1, err)
		}
		_ = conn.Close()
	}

	// 2) direct 监听上发 HTTP POST（4096B）+ WebSocket（1536B）
	tlsCfg := &tls.Config{ServerName: "m7.example.com", RootCAs: certPool, MinVersion: tls.VersionTLS12}
	makeClient := func(targetAddr string, ppHdr []byte) *http.Client {
		return &http.Client{
			Timeout: 5 * time.Second,
			Transport: &http.Transport{
				DialTLSContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
					var d net.Dialer
					raw, err := d.DialContext(ctx, "tcp4", targetAddr)
					if err != nil {
						return nil, err
					}
					if len(ppHdr) > 0 {
						if _, err := raw.Write(ppHdr); err != nil {
							_ = raw.Close()
							return nil, err
						}
					}
					tc := tls.Client(raw, tlsCfg.Clone())
					if err := tc.HandshakeContext(ctx); err != nil {
						_ = raw.Close()
						return nil, err
					}
					return tc, nil
				},
			},
		}
	}

	directCli := makeClient(directAddr, nil)
	respDirect, err := directCli.Post("https://m7.example.com/echo", "application/octet-stream", bytes.NewReader(bytes.Repeat([]byte("D"), 4096)))
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.ReadAll(respDirect.Body)
	respDirect.Body.Close()

	wsCtx, wsCancel := context.WithTimeout(ctx, 5*time.Second)
	wsConn, _, err := websocket.Dial(wsCtx, "wss://m7.example.com/ws", &websocket.DialOptions{HTTPClient: directCli})
	if err != nil {
		wsCancel()
		t.Fatal(err)
	}
	wsPayload := bytes.Repeat([]byte("W"), 1536)
	if err := wsConn.Write(wsCtx, websocket.MessageBinary, wsPayload); err != nil {
		wsCancel()
		t.Fatal(err)
	}
	if _, got, err := wsConn.Read(wsCtx); err != nil || !bytes.Equal(got, wsPayload) {
		wsCancel()
		t.Fatalf("ws echo mismatch: len=%d err=%v", len(got), err)
	}
	// CloseNow 直接断开连接而不追加额外 close 帧，使双向 RFC 6455 原始帧字节数完全确定。
	_ = wsConn.CloseNow()
	wsCancel()

	// 3) frp 监听上用 D8 测试访客 IPv4 (192.0.2.10) 与 IPv6 (2001:db8::10) 各发一条 2048B POST
	const visitorV4 = "192.0.2.10"
	const visitorV6 = "2001:db8::10"
	for _, vip := range []string{visitorV4, visitorV6} {
		frpCli := makeClient(frpAddr, m7EncodeProxyProtoV2(t, vip, 54321))
		rFRP, err := frpCli.Post("https://m7.example.com/echo", "application/octet-stream", bytes.NewReader(bytes.Repeat([]byte("F"), 2048)))
		if err != nil {
			t.Fatalf("POST frp from %s: %v", vip, err)
		}
		_, _ = io.ReadAll(rFRP.Body)
		rFRP.Body.Close()
	}

	// 4) 通过 HTTP API 查询所有 5 个入站端点，校验数值精确一致且响应零访客 IP
	fetchJSON := func(path string) []byte {
		t.Helper()
		req, _ := http.NewRequest(http.MethodGet, apiSrv.URL+path, nil)
		req.Header.Set("Authorization", adminTok)
		resp, err := apiSrv.Client().Do(req)
		if err != nil {
			t.Fatalf("GET %s: %v", path, err)
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("GET %s status=%d body=%s", path, resp.StatusCode, string(body))
		}
		// D8：所有入站 API 响应绝不含测试访客 IP
		if strings.Contains(string(body), visitorV4) || strings.Contains(string(body), visitorV6) {
			t.Fatalf("D8 PRIVACY VIOLATION: visitor IP leaked in %s response: %s", path, string(body))
		}
		return body
	}

	// 轮询刷盘直至 3 条 frp TCP 工作连接与 4 条 HTTP/WS 请求的异步关闭记账全部落库（替代固定 sleep）。
	var sum traffic.InboundSummaryResponse
	flushDeadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(flushDeadline) {
		if err := svcs.Traffic.FlushInboundNow(ctx); err != nil {
			t.Fatalf("FlushInboundNow: %v", err)
		}
		if err := json.Unmarshal(fetchJSON("/api/traffic/inbound/summary?window=24h"), &sum); err != nil {
			t.Fatal(err)
		}
		if sum.Tunnels.Conns >= 3 && sum.Tunnels.BytesOut >= 3*2048 &&
			sum.Routes.ByListener["direct"].Requests >= 2 &&
			sum.Routes.ByListener["frp"].Requests >= 2 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err := svcs.Traffic.FlushInboundNow(ctx); err != nil {
		t.Fatalf("final FlushInboundNow: %v", err)
	}
	if err := json.Unmarshal(fetchJSON("/api/traffic/inbound/summary?window=24h"), &sum); err != nil {
		t.Fatal(err)
	}
	// M7 R1 M1：逐字节校验 Hijack 后原始 RFC 6455 WS 帧字节（不含 HTTP Upgrade 请求头与 101 响应头）：
	//   - 客户端→服务端：1536B 掩码二进制帧 = 2B 基础头 + 2B 扩展长度 + 4B 掩码 + 1536B = 1544B；
	//   - 服务端→客户端：1536B 无掩码二进制帧 = 2B 基础头 + 2B 扩展长度 + 1536B = 1540B。
	const (
		wantE2EWSIn  int64 = 1536 + 8 // 1544
		wantE2EWSOut int64 = 1536 + 4 // 1540
	)
	if sum.Routes.ByListener["direct"].Requests != 2 || sum.Routes.ByListener["direct"].Status2xx != 1 || sum.Routes.ByListener["direct"].WSUpgrades != 1 ||
		sum.Routes.ByListener["direct"].BytesIn != 4096 || sum.Routes.ByListener["direct"].BytesOut != 4096 ||
		sum.Routes.ByListener["direct"].WSBytesIn != wantE2EWSIn || sum.Routes.ByListener["direct"].WSBytesOut != wantE2EWSOut {
		t.Fatalf("direct route summary mismatch: got %+v (want exact WSIn=%d WSOut=%d)", sum.Routes.ByListener["direct"], wantE2EWSIn, wantE2EWSOut)
	}
	if sum.Routes.ByListener["frp"].Requests != 2 || sum.Routes.ByListener["frp"].Status2xx != 2 ||
		sum.Routes.ByListener["frp"].BytesIn != 4096 || sum.Routes.ByListener["frp"].BytesOut != 4096 {
		t.Fatalf("frp route summary mismatch: %+v", sum.Routes.ByListener["frp"])
	}
	if sum.Tunnels.Conns != 3 || sum.Tunnels.BytesIn != 3*1024 || sum.Tunnels.BytesOut != 3*2048 {
		t.Fatalf("tunnel summary mismatch: %+v (want conns=3 in=3072 out=6144)", sum.Tunnels)
	}

	var routesResp traffic.InboundRoutesResponse
	if err := json.Unmarshal(fetchJSON("/api/traffic/inbound/routes?window=24h"), &routesResp); err != nil {
		t.Fatal(err)
	}
	if len(routesResp.Items) != 2 || routesResp.Items[0].RouteID != rtDTO.ID || routesResp.Items[0].RouteLabel != "m7.example.com" {
		t.Fatalf("routes response mismatch: %+v", routesResp)
	}

	var tunResp traffic.InboundTunnelsResponse
	if err := json.Unmarshal(fetchJSON("/api/traffic/inbound/tunnels?window=24h"), &tunResp); err != nil {
		t.Fatal(err)
	}
	var seenTCP, seenXTCP bool
	for _, it := range tunResp.Items {
		if it.ProxyName == "m7-tcp-echo" {
			seenTCP = true
			if it.Conns != 3 || it.BytesIn != 3072 || it.BytesOut != 6144 || it.ServerName != "M7-E2E-VPS" {
				t.Fatalf("tcp tunnel item mismatch: %+v", it)
			}
		}
		if it.ProxyName == "m7-p2p-xtcp" {
			seenXTCP = true
			if !it.P2PNotCounted {
				t.Fatalf("xtcp tunnel item missing p2p_not_counted=true: %+v", it)
			}
		}
	}
	if !seenTCP || !seenXTCP {
		t.Fatalf("missing tunnel items: seenTCP=%v seenXTCP=%v", seenTCP, seenXTCP)
	}

	_ = fetchJSON("/api/traffic/inbound/trend?window=24h")
	_ = fetchJSON("/api/traffic/inbound/exposures?window=24h")

	// 5) D8 全库扫描 traffic.db 的每一张表与每一行，断言 192.0.2.10 与 2001:db8::10 零出现！
	scanDBForSentinels(t, svcs.Traffic.DB().ReadDB(), []string{visitorV4, visitorV6})

	// 6) D8 日志扫描：除既有 ingress access 日志保持原样（§9）外，其余新增/业务日志绝不含访客 IP
	for _, line := range strings.Split(svcLogBuf.String(), "\n") {
		if strings.Contains(line, `"msg":"ingress access"`) {
			continue
		}
		if strings.Contains(line, visitorV4) || strings.Contains(line, visitorV6) {
			t.Fatalf("D8 PRIVACY VIOLATION: visitor IP leaked in non-access service log: %s", line)
		}
	}
}

func scanDBForSentinels(t *testing.T, db *sql.DB, sentinels []string) {
	t.Helper()
	tRows, err := db.Query(`SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'`)
	if err != nil {
		t.Fatalf("list sqlite tables: %v", err)
	}
	var tables []string
	for tRows.Next() {
		var name string
		if err := tRows.Scan(&name); err != nil {
			tRows.Close()
			t.Fatal(err)
		}
		tables = append(tables, name)
	}
	tRows.Close()

	for _, tbl := range tables {
		rows, err := db.Query(`SELECT * FROM ` + tbl)
		if err != nil {
			t.Fatalf("select * from %s: %v", tbl, err)
		}
		cols, err := rows.Columns()
		if err != nil {
			rows.Close()
			t.Fatal(err)
		}
		vals := make([]any, len(cols))
		ptrs := make([]any, len(cols))
		for i := range vals {
			ptrs[i] = &vals[i]
		}
		for rows.Next() {
			if err := rows.Scan(ptrs...); err != nil {
				rows.Close()
				t.Fatal(err)
			}
			for i, v := range vals {
				var s string
				switch x := v.(type) {
				case []byte:
					s = string(x)
				case string:
					s = x
				default:
					s = fmt.Sprint(x)
				}
				for _, sen := range sentinels {
					if strings.Contains(s, sen) {
						rows.Close()
						t.Fatalf("D8 PRIVACY VIOLATION: sentinel %q found in traffic.db table %s column %s (value=%q)", sen, tbl, cols[i], s)
					}
				}
			}
		}
		rows.Close()
	}
}
