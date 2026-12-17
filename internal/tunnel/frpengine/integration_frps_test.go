package frpengine_test

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Derrors/ohmynet/internal/core/audit"
	"github.com/Derrors/ohmynet/internal/core/collections"
	"github.com/Derrors/ohmynet/internal/core/secret"
	"github.com/Derrors/ohmynet/internal/ingress"
	"github.com/Derrors/ohmynet/internal/netx"
	"github.com/Derrors/ohmynet/internal/tunnel/frpengine"
	_ "github.com/Derrors/ohmynet/migrations"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
	_ "ganigeorgiev.com/pocketbase/pocketbase/migrations"
	v1 "github.com/fatedier/frp/pkg/config/v1"
	frpserver "github.com/fatedier/frp/server"
)

type staticFRPEngineTestSysNet struct{}

func (staticFRPEngineTestSysNet) Links() ([]netx.LinkInfo, error) {
	return []netx.LinkInfo{{Index: 2, Name: "eth0", Type: "device", IsUp: true}}, nil
}
func (staticFRPEngineTestSysNet) Addrs(string) ([]netx.IPAddrInfo, error) {
	return []netx.IPAddrInfo{
		{LinkIndex: 2, LinkName: "eth0", IP: netip.MustParseAddr("192.168.1.10"), PrefixLen: 24, Scope: netx.ScopeGlobal},
		{LinkIndex: 2, LinkName: "eth0", IP: netip.MustParseAddr("2001:db8::10"), PrefixLen: 64, Scope: netx.ScopeGlobal, Permanent: true},
	}, nil
}
func (staticFRPEngineTestSysNet) Routes(table, family int) ([]netx.RouteInfo, error) {
	if table != 0 && table != netx.RouteTableMain {
		return nil, nil
	}
	if family == netx.FamilyV6 {
		return nil, nil
	}
	return []netx.RouteInfo{
		{Table: netx.RouteTableMain, Family: netx.FamilyV4, Dst: netip.MustParsePrefix("0.0.0.0/0"), IsDefault: true, Gw: netip.MustParseAddr("192.168.1.1"), Src: netip.MustParseAddr("192.168.1.10"), LinkIndex: 2, LinkName: "eth0", Metric: 100},
	}, nil
}
func (staticFRPEngineTestSysNet) Rules(int) ([]netx.RuleInfo, error) { return nil, nil }
func (staticFRPEngineTestSysNet) RouteGet(netip.Addr, netip.Addr) (netx.RouteLookupResult, error) {
	return netx.RouteLookupResult{LinkIndex: 2, LinkName: "eth0", Gw: netip.MustParseAddr("192.168.1.1"), Src: netip.MustParseAddr("192.168.1.10"), Table: netx.RouteTableMain}, nil
}
func (staticFRPEngineTestSysNet) Neighbors(string, int) ([]netx.NeighInfo, error) { return nil, nil }

func boolPtr(v bool) *bool { return &v }

func freeTCPPort(t *testing.T, addr string) int {
	t.Helper()
	l, err := net.Listen("tcp", net.JoinHostPort(addr, "0"))
	if err != nil {
		t.Fatalf("allocate free port on %s: %v", addr, err)
	}
	port := l.Addr().(*net.TCPAddr).Port
	_ = l.Close()
	return port
}

func generateTestCAAndLeaf(t *testing.T, dnsNames []string, ips []net.IP) (caPEM, certPEM, keyPEM string) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "ohmynet-test-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: dnsNames[0]},
		DNSNames:     dnsNames,
		IPAddresses:  ips,
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	leafKeyDER, err := x509.MarshalECPrivateKey(leafKey)
	if err != nil {
		t.Fatal(err)
	}

	caPEM = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}))
	certPEM = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER}))
	keyPEM = string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: leafKeyDER}))
	return caPEM, certPEM, keyPEM
}

type inProcessFRPS struct {
	svc            *frpserver.Service
	bindAddr       string
	bindPort       int
	vhostHTTPSPort int
	loginAddrsMu   sync.Mutex
	loginAddrs     []string
	cancel         context.CancelFunc
}

func (f *inProcessFRPS) observedLoginIPs() []string {
	f.loginAddrsMu.Lock()
	defer f.loginAddrsMu.Unlock()
	out := make([]string, 0, len(f.loginAddrs))
	for _, a := range f.loginAddrs {
		host, _, err := net.SplitHostPort(a)
		if err == nil {
			out = append(out, host)
		} else {
			out = append(out, a)
		}
	}
	return out
}

func startInProcessFRPS(t *testing.T, bindAddr, token, certPEM, keyPEM string, withVhostHTTPS bool) *inProcessFRPS {
	t.Helper()
	bindPort := freeTCPPort(t, bindAddr)
	vhostHTTPSPort := 0
	if withVhostHTTPS {
		vhostHTTPSPort = freeTCPPort(t, bindAddr)
	}

	f := &inProcessFRPS{
		bindAddr:       bindAddr,
		bindPort:       bindPort,
		vhostHTTPSPort: vhostHTTPSPort,
	}

	// 启动本地 HTTPPlugin 接收 frps Login 回调，直接捕获 frps 看到的真实 conn.RemoteAddr（零中间代理）
	hookSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var payload struct {
			Content struct {
				ClientAddress string `json:"client_address"`
			} `json:"content"`
		}
		if err := json.NewDecoder(r.Body).Decode(&payload); err == nil && payload.Content.ClientAddress != "" {
			f.loginAddrsMu.Lock()
			f.loginAddrs = append(f.loginAddrs, payload.Content.ClientAddress)
			f.loginAddrsMu.Unlock()
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"reject":false,"unchange":true}`))
	}))
	t.Cleanup(hookSrv.Close)

	cfg := &v1.ServerConfig{
		BindAddr:       bindAddr,
		BindPort:       bindPort,
		ProxyBindAddr:  bindAddr,
		VhostHTTPSPort: vhostHTTPSPort,
		Auth: v1.AuthServerConfig{
			Method: v1.AuthMethodToken,
			Token:  token,
		},
		HTTPPlugins: []v1.HTTPPluginOptions{
			{
				Name: "capture-login",
				Addr: strings.TrimPrefix(hookSrv.URL, "http://"),
				Path: "/hook",
				Ops:  []string{"Login"},
			},
		},
	}

	if certPEM != "" && keyPEM != "" {
		dir := t.TempDir()
		certPath := filepath.Join(dir, "server.crt")
		keyPath := filepath.Join(dir, "server.key")
		if err := os.WriteFile(certPath, []byte(certPEM), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(keyPath, []byte(keyPEM), 0o600); err != nil {
			t.Fatal(err)
		}
		cfg.Transport.TLS.CertFile = certPath
		cfg.Transport.TLS.KeyFile = keyPath
	}

	if err := cfg.Complete(); err != nil {
		t.Fatalf("frps ServerConfig.Complete: %v", err)
	}
	svr, err := frpserver.NewService(cfg)
	if err != nil {
		t.Fatalf("frpserver.NewService: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	f.svc = svr
	f.cancel = cancel
	go svr.Run(ctx)
	t.Cleanup(func() {
		cancel()
		_ = svr.Close()
	})

	// 等待 frps 端口监听就绪
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		c, err := (&net.Dialer{Timeout: 100 * time.Millisecond}).DialContext(context.Background(), "tcp", net.JoinHostPort(bindAddr, fmt.Sprintf("%d", bindPort)))
		if err == nil {
			_ = c.Close()
			return f
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("in-process frps did not listen on %s:%d", bindAddr, bindPort)
	return nil
}

type replayConn struct {
	net.Conn
	r io.Reader
}

func (c *replayConn) Read(p []byte) (int, error) {
	return c.r.Read(p)
}

// validateForwarderHandshake 按预期传输协议校验首包握手，过滤无关的本机回环探测连接。
func validateForwarderHandshake(br *bufio.Reader, protocol string, tlsOn, terminateOuterTLS bool) ([]byte, bool) {
	switch {
	case protocol == "websocket" || protocol == "wss" || terminateOuterTLS:
		var head bytes.Buffer
		firstLine, err := br.ReadString('\n')
		if err != nil {
			return nil, false
		}
		head.WriteString(firstLine)
		if !strings.HasPrefix(firstLine, "GET /~!frp") {
			return nil, false
		}
		hasWSUpgrade := false
		for head.Len() < 8192 {
			line, err := br.ReadString('\n')
			if err != nil {
				return nil, false
			}
			head.WriteString(line)
			if strings.Contains(strings.ToLower(line), "upgrade:") && strings.Contains(strings.ToLower(line), "websocket") {
				hasWSUpgrade = true
			}
			if line == "\r\n" || line == "\n" {
				break
			}
		}
		return head.Bytes(), hasWSUpgrade
	case tlsOn:
		head := make([]byte, 2)
		if _, err := io.ReadFull(br, head); err != nil {
			return nil, false
		}
		// frp 自定义 TLS 首字节 (0x17 + 0x16) 或标准 TLS ClientHello (0x16 + 0x03)
		ok := (head[0] == 0x17 && head[1] == 0x16) || (head[0] == 0x16 && head[1] == 0x03)
		return head, ok
	default:
		head := make([]byte, 2)
		if _, err := io.ReadFull(br, head); err != nil {
			return nil, false
		}
		// yamux v0 帧头 (version=0x00, type<=0x03) 或原始 frp Login 消息首字节 'o'
		ok := (head[0] == 0x00 && head[1] <= 0x03) || head[0] == 'o'
		return head, ok
	}
}

// startObservedForwarder 在真实 frps 前挂一层最小 TCP/TLS 透明转发器：
// 记录内核级真实 TCP 源 IP（避免 websocket.Conn.RemoteAddr 返回 Origin URL），
// 且仅对通过协议首包握手校验的预期 frpc 连接记账并转发，忽略无关连接；
// 当 terminateOuterTLS=true 时用外层标准 TLS 终结 wss（模拟 nginx/caddy 反向代理）并记录客户端 SNI。
func startObservedForwarder(t *testing.T, targetAddr, protocol string, tlsOn, terminateOuterTLS bool, certPEM, keyPEM string) (port int, observed func() (srcIPs []string, snis []string)) {
	t.Helper()
	// 监听 127.0.0.4 而非 127.0.0.1，并配合首包握手校验隔离无关探测连接。
	ln, err := net.Listen("tcp", "127.0.0.4:0")
	if err != nil {
		t.Fatalf("listen forwarder: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	var tlsCfg *tls.Config
	if terminateOuterTLS {
		pair, err := tls.X509KeyPair([]byte(certPEM), []byte(keyPEM))
		if err != nil {
			t.Fatalf("load forwarder tls keypair: %v", err)
		}
		tlsCfg = &tls.Config{
			MinVersion:   tls.VersionTLS12,
			Certificates: []tls.Certificate{pair},
		}
	}

	var mu sync.Mutex
	var ips []string
	var snis []string

	go func() {
		for {
			rawConn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				host, _, _ := net.SplitHostPort(c.RemoteAddr().String())
				var clientConn net.Conn = c
				sni := ""
				if tlsCfg != nil {
					_ = c.SetDeadline(time.Now().Add(2 * time.Second))
					tc := tls.Server(c, tlsCfg)
					if err := tc.Handshake(); err != nil {
						return
					}
					_ = c.SetDeadline(time.Time{})
					sni = tc.ConnectionState().ServerName
					clientConn = tc
				}
				_ = clientConn.SetReadDeadline(time.Now().Add(2 * time.Second))
				br := bufio.NewReader(clientConn)
				head, ok := validateForwarderHandshake(br, protocol, tlsOn, terminateOuterTLS)
				if !ok {
					return
				}
				_ = clientConn.SetReadDeadline(time.Time{})

				mu.Lock()
				ips = append(ips, host)
				if sni != "" {
					snis = append(snis, sni)
				}
				mu.Unlock()

				up, err := (&net.Dialer{Timeout: 2 * time.Second}).DialContext(context.Background(), "tcp", targetAddr)
				if err != nil {
					return
				}
				defer up.Close()
				replayed := &replayConn{
					Conn: clientConn,
					r:    io.MultiReader(bytes.NewReader(head), br),
				}
				done := make(chan struct{}, 2)
				go func() { _, _ = io.Copy(up, replayed); done <- struct{}{} }()
				go func() { _, _ = io.Copy(clientConn, up); done <- struct{}{} }()
				<-done
			}(rawConn)
		}
	}()

	return ln.Addr().(*net.TCPAddr).Port, func() ([]string, []string) {
		mu.Lock()
		defer mu.Unlock()
		return append([]string(nil), ips...), append([]string(nil), snis...)
	}
}

// TestOutboundBindingProtocolsAgainstInProcessFRPS 验证 M3b §8 #2 与 §3 #1-#3、Q1 #1：
// 对全部白名单协议（tcp、tcp+tls、websocket、wss）使用 ConnectLocalIP=127.0.0.2 连向 127.0.0.1 的进程内 frps，
// 断言真实 TCP 源地址就是 127.0.0.2，且 TLS 校验使用原始域名 frps.example.test（而非 IP 字面量）；
// 同时验证设置 http_proxy 环境变量也不会劫持出站，以及 IPv6 ::1 绑定有效。
func TestOutboundBindingProtocolsAgainstInProcessFRPS(t *testing.T) {
	caPEM, certPEM, keyPEM := generateTestCAAndLeaf(t, []string{"frps.example.test"}, nil)
	frps := startInProcessFRPS(t, "127.0.0.1", "bind-test-tok", certPEM, keyPEM, false)
	frpsTarget := fmt.Sprintf("127.0.0.1:%d", frps.bindPort)

	// 防御性测试：即便进程环境存在无效 http_proxy，frpc 也必须忽略它直连 127.0.0.1
	t.Setenv("http_proxy", "http://198.51.100.250:3128")

	cases := []struct {
		name              string
		protocol          string
		tlsOn             bool
		caPEM             string
		terminateOuterTLS bool
	}{
		{"tcp-plain", "tcp", false, "", false},
		{"tcp-tls-orig-servername", "tcp", true, caPEM, false},
		{"websocket", "websocket", false, "", false},
		{"wss-tls-orig-servername", "wss", true, caPEM, true},
	}

	for i, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			prevCount := len(frps.observedLoginIPs())
			fwdPort, observed := startObservedForwarder(t, frpsTarget, tc.protocol, tc.tlsOn, tc.terminateOuterTLS, certPEM, keyPEM)
			srvID := fmt.Sprintf("bindsrv%08d", i+1)

			eng, err := frpengine.New(frpengine.Options{
				DataDir:             t.TempDir(),
				StartupStableWindow: 200 * time.Millisecond,
				ProxyCheckInterval:  100 * time.Millisecond,
				Loader: func(_ context.Context, id string) (*frpengine.RuntimeBundle, error) {
					common, err := frpengine.BuildClientCommonConfig(frpengine.ServerSpec{
						OriginalAddr:   "frps.example.test",
						ResolvedIP:     "127.0.0.4",
						ConnectLocalIP: "127.0.0.2",
						ServerPort:     fwdPort,
						Auth:           frpengine.AuthSpec{Method: "token", Token: "bind-test-tok"},
						Transport: frpengine.TransportSpec{
							Protocol: tc.protocol,
							TLS: frpengine.TLSTransport{
								Enable: boolPtr(tc.tlsOn),
							},
						},
						TLSTrustedCA: tc.caPEM,
					})
					if err != nil {
						return nil, err
					}
					return &frpengine.RuntimeBundle{
						ServerID:     id,
						Common:       common,
						CommonHash:   frpengine.CommonConfigHash(common),
						BoundLocalIP: "127.0.0.2",
					}, nil
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			defer eng.StopAll()

			if err := eng.Start(srvID); err != nil {
				t.Fatalf("Start(%s) failed: %v", tc.name, err)
			}

			deadline := time.Now().Add(5 * time.Second)
			loggedIn := false
			for time.Now().Before(deadline) {
				if len(frps.observedLoginIPs()) > prevCount {
					loggedIn = true
					break
				}
				time.Sleep(30 * time.Millisecond)
			}
			if !loggedIn {
				t.Fatalf("protocol %s: frpc never completed frps Login", tc.protocol)
			}

			srcIPs, snis := observed()
			if len(srcIPs) == 0 {
				t.Fatalf("protocol %s: forwarder observed zero TCP connections", tc.protocol)
			}
			for _, ip := range srcIPs {
				if ip != "127.0.0.2" {
					t.Fatalf("protocol %s: expected kernel TCP source IP 127.0.0.2, got %q (all=%v)", tc.protocol, ip, srcIPs)
				}
			}
			if tc.terminateOuterTLS {
				if len(snis) == 0 || snis[0] != "frps.example.test" {
					t.Fatalf("protocol %s: expected outer TLS SNI frps.example.test, got %v", tc.protocol, snis)
				}
			}
		})
	}

	// IPv6 回环绑定测试（验证 FormatConnectServerLocalIP 对 ::1 补方括号后 golib 正确绑定而非静默失败）
	t.Run("ipv6-loopback-binding", func(t *testing.T) {
		l, err := net.Listen("tcp6", "[::1]:0")
		if err != nil {
			t.Skipf("IPv6 loopback unavailable in test host: %v", err)
		}
		_ = l.Close()

		frps6 := startInProcessFRPS(t, "::1", "bind6-tok", "", "", false)
		eng6, err := frpengine.New(frpengine.Options{
			DataDir:             t.TempDir(),
			StartupStableWindow: 200 * time.Millisecond,
			Loader: func(_ context.Context, id string) (*frpengine.RuntimeBundle, error) {
				common, err := frpengine.BuildClientCommonConfig(frpengine.ServerSpec{
					OriginalAddr:   "frps6.example.test",
					ResolvedIP:     "::1",
					ConnectLocalIP: "::1",
					ServerPort:     frps6.bindPort,
					Auth:           frpengine.AuthSpec{Method: "token", Token: "bind6-tok"},
					Transport:      frpengine.TransportSpec{Protocol: "tcp", TLS: frpengine.TLSTransport{Enable: boolPtr(false)}},
				})
				if err != nil {
					return nil, err
				}
				return &frpengine.RuntimeBundle{
					ServerID:     id,
					Common:       common,
					CommonHash:   frpengine.CommonConfigHash(common),
					BoundLocalIP: "::1",
				}, nil
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		defer eng6.StopAll()

		if err := eng6.Start("bindsrvipv60001"); err != nil {
			t.Fatalf("IPv6 Start failed: %v", err)
		}
		deadline := time.Now().Add(5 * time.Second)
		var gotIP string
		for time.Now().Before(deadline) {
			if ips := frps6.observedLoginIPs(); len(ips) > 0 {
				gotIP = ips[len(ips)-1]
				break
			}
			time.Sleep(30 * time.Millisecond)
		}
		if gotIP != "::1" {
			t.Fatalf("expected IPv6 frps login IP ::1, got %q", gotIP)
		}
	})
}

type captureObserver struct {
	mu       sync.Mutex
	states   []string
	exitErrs []string
}

func (c *captureObserver) OnServerState(serverID string, state frpengine.ServerState, _ string, lastErr string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.states = append(c.states, fmt.Sprintf("%s:%s:%s", serverID, state, lastErr))
}
func (c *captureObserver) OnProxiesObserved(_ string, _ []frpengine.ProxyRuntimeState) {}
func (c *captureObserver) OnUnexpectedExit(_ string, err error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err != nil {
		c.exitErrs = append(c.exitErrs, err.Error())
	}
}
func (c *captureObserver) OnStopped(_ string) {}

// TestAuthFailureSentinelNeverLeaksAndTwoInstancesLogIsolated 验证 §8 #5 与 §4 #3 / C3：
// 1. 携带哨兵 token 的连接故意触发 frps 认证失败，日志、SSE 输出和错误回调中绝不出现哨兵；
// 2. 同时启动两个 frpc 实例，各自日志流互不串行。
func TestAuthFailureSentinelNeverLeaksAndTwoInstancesLogIsolated(t *testing.T) {
	const sentinelToken = "SENTINEL-FRP-SECRET-TOKEN-99417"
	frps := startInProcessFRPS(t, "127.0.0.1", "correct-frps-token", "", "", false)
	dataDir := t.TempDir()
	obs := &captureObserver{}

	eng, err := frpengine.New(frpengine.Options{
		DataDir:             dataDir,
		Observer:            obs,
		StartupStableWindow: 200 * time.Millisecond,
		Loader: func(_ context.Context, id string) (*frpengine.RuntimeBundle, error) {
			tok := "correct-frps-token"
			var sentinels []string
			if id == "srvbadauth00001" {
				tok = sentinelToken
				sentinels = []string{sentinelToken}
			}
			common, err := frpengine.BuildClientCommonConfig(frpengine.ServerSpec{
				OriginalAddr:   "127.0.0.1",
				ResolvedIP:     "127.0.0.1",
				ConnectLocalIP: "127.0.0.1",
				ServerPort:     frps.bindPort,
				Auth:           frpengine.AuthSpec{Method: "token", Token: tok},
				Transport:      frpengine.TransportSpec{Protocol: "tcp", TLS: frpengine.TLSTransport{Enable: boolPtr(false)}},
				Log:            frpengine.LogSpec{Level: "debug", MaxDays: 1},
			})
			if err != nil {
				return nil, err
			}
			return &frpengine.RuntimeBundle{
				ServerID:        id,
				Common:          common,
				CommonHash:      frpengine.CommonConfigHash(common),
				BoundLocalIP:    "127.0.0.1",
				SecretSentinels: sentinels,
			}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer eng.StopAll()

	if err := eng.Start("srvgoodauth0001"); err != nil {
		t.Fatalf("start good server: %v", err)
	}
	if err := eng.Start("srvbadauth00001"); err != nil {
		t.Fatalf("start bad-auth server: %v", err)
	}

	// 等待认证失败退出与好实例登录日志落盘
	deadline := time.Now().Add(6 * time.Second)
	for time.Now().Before(deadline) {
		goodLogs, _ := eng.TailLogs("srvgoodauth0001", "debug", nil, 50)
		badLogs, _ := eng.TailLogs("srvbadauth00001", "debug", nil, 50)
		if len(goodLogs) > 0 && len(badLogs) > 0 {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}

	rawLog, err := os.ReadFile(frpengine.SharedLogPath(dataDir))
	if err != nil {
		t.Fatalf("read shared frpc.log: %v", err)
	}
	if strings.Contains(string(rawLog), sentinelToken) {
		t.Fatalf("SECURITY FAILURE: sentinel token leaked into frpc.log:\n%s", string(rawLog))
	}

	// 检查 SSE 输出不含哨兵且两实例互不串
	sseCtx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	recBad := httptest.NewRecorder()
	if err := eng.StreamLog("srvbadauth00001", "debug", nil, sseCtx, recBad, recBad); err != nil {
		t.Fatalf("StreamLog bad: %v", err)
	}
	if strings.Contains(recBad.Body.String(), sentinelToken) {
		t.Fatalf("SECURITY FAILURE: sentinel token leaked into SSE:\n%s", recBad.Body.String())
	}
	if strings.Contains(recBad.Body.String(), "login to server success") {
		t.Fatalf("log isolation broken: good server login appeared in bad server SSE:\n%s", recBad.Body.String())
	}

	recGood := httptest.NewRecorder()
	sseCtx2, cancel2 := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel2()
	if err := eng.StreamLog("srvgoodauth0001", "debug", nil, sseCtx2, recGood, recGood); err != nil {
		t.Fatalf("StreamLog good: %v", err)
	}
	if strings.Contains(recGood.Body.String(), "token in login doesn't match") {
		t.Fatalf("log isolation broken: bad server auth error appeared in good server SSE:\n%s", recGood.Body.String())
	}

	obs.mu.Lock()
	allObs := strings.Join(append(obs.states, obs.exitErrs...), "\n")
	obs.mu.Unlock()
	if strings.Contains(allObs, sentinelToken) {
		t.Fatalf("SECURITY FAILURE: sentinel token leaked into observer errors:\n%s", allObs)
	}
}

// TestInProcessFRPSE2EAndHotReloadPreservesExistingConnections 验证 §8 #6：
// 进程内 frps + frpc + tcp 代理 + https 代理数据全通；
// 热加载新增 tcp-2 并移除 https 代理时，tcp-1 上已建立的长连接不断开且持续通信。
func TestInProcessFRPSE2EAndHotReloadPreservesExistingConnections(t *testing.T) {
	frps := startInProcessFRPS(t, "127.0.0.1", "e2e-tok", "", "", true)

	// 1. 启动本地 TCP 回显后端（支持长连接逐行回显）
	tcpBackend, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tcpBackend.Close() }()
	go func() {
		for {
			c, err := tcpBackend.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer func() { _ = conn.Close() }()
				sc := bufio.NewScanner(conn)
				for sc.Scan() {
					_, _ = fmt.Fprintf(conn, "echo:%s\n", sc.Text())
				}
			}(c)
		}
	}()
	tcpBackendPort := tcpBackend.Addr().(*net.TCPAddr).Port

	// 2. 启动本地 HTTPS 后端
	caPEM, leafCertPEM, leafKeyPEM := generateTestCAAndLeaf(t, []string{"demo.example.test"}, nil)
	tlsPair, err := tls.X509KeyPair([]byte(leafCertPEM), []byte(leafKeyPEM))
	if err != nil {
		t.Fatal(err)
	}
	httpsBackend := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("https-ok:" + r.Host))
	}))
	httpsBackend.TLS = &tls.Config{Certificates: []tls.Certificate{tlsPair}}
	httpsBackend.StartTLS()
	defer httpsBackend.Close()
	httpsBackendPort := httpsBackend.Listener.Addr().(*net.TCPAddr).Port

	remotePort1 := freeTCPPort(t, "127.0.0.1")
	remotePort2 := freeTCPPort(t, "127.0.0.1")

	var phase atomic.Int32
	phase.Store(1)

	eng, err := frpengine.New(frpengine.Options{
		DataDir:             t.TempDir(),
		StartupStableWindow: 150 * time.Millisecond,
		ProxyCheckInterval:  100 * time.Millisecond,
		Loader: func(_ context.Context, id string) (*frpengine.RuntimeBundle, error) {
			common, err := frpengine.BuildClientCommonConfig(frpengine.ServerSpec{
				OriginalAddr:   "127.0.0.1",
				ResolvedIP:     "127.0.0.1",
				ConnectLocalIP: "127.0.0.2",
				ServerPort:     frps.bindPort,
				Auth:           frpengine.AuthSpec{Method: "token", Token: "e2e-tok"},
				Transport:      frpengine.TransportSpec{Protocol: "tcp", TLS: frpengine.TLSTransport{Enable: boolPtr(false)}},
			})
			if err != nil {
				return nil, err
			}

			tcp1, err := frpengine.BuildProxyConfig(frpengine.ProxySpec{
				ID: "p1", Name: "tcp-1", ProxyType: "tcp", LocalIP: "127.0.0.1", LocalPort: tcpBackendPort, RemotePort: remotePort1,
			})
			if err != nil {
				return nil, err
			}
			items := []frpengine.ProxyItem{{ID: "p1", Name: "tcp-1", Config: tcp1}}
			monitored := []frpengine.ProxyIdentity{{ID: "p1", Name: "tcp-1", Enabled: true}}

			if phase.Load() == 1 {
				https1, err := frpengine.BuildProxyConfig(frpengine.ProxySpec{
					ID: "p2", Name: "https-1", ProxyType: "https", LocalIP: "127.0.0.1", LocalPort: httpsBackendPort,
					CustomDomains: []string{"demo.example.test"},
				})
				if err != nil {
					return nil, err
				}
				items = append(items, frpengine.ProxyItem{ID: "p2", Name: "https-1", Config: https1})
				monitored = append(monitored, frpengine.ProxyIdentity{ID: "p2", Name: "https-1", Enabled: true})
			} else {
				tcp2, err := frpengine.BuildProxyConfig(frpengine.ProxySpec{
					ID: "p3", Name: "tcp-2", ProxyType: "tcp", LocalIP: "127.0.0.1", LocalPort: tcpBackendPort, RemotePort: remotePort2,
				})
				if err != nil {
					return nil, err
				}
				items = append(items, frpengine.ProxyItem{ID: "p3", Name: "tcp-2", Config: tcp2})
				monitored = append(monitored, frpengine.ProxyIdentity{ID: "p3", Name: "tcp-2", Enabled: true})
			}

			return &frpengine.RuntimeBundle{
				ServerID:       id,
				Common:         common,
				CommonHash:     frpengine.CommonConfigHash(common),
				BoundLocalIP:   "127.0.0.2",
				Proxies:        items,
				MonitoredProxy: monitored,
			}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer eng.StopAll()

	if err := eng.Start("e2esrv000000001"); err != nil {
		t.Fatal(err)
	}

	// 等待 tcp-1 和 https-1 上线
	deadline := time.Now().Add(6 * time.Second)
	for time.Now().Before(deadline) {
		st := eng.ProxyStatuses("e2esrv000000001")
		if st["tcp-1"].Online && st["https-1"].Online {
			break
		}
		time.Sleep(40 * time.Millisecond)
	}
	if st := eng.ProxyStatuses("e2esrv000000001"); !st["tcp-1"].Online || !st["https-1"].Online {
		t.Fatalf("proxies did not become online: %+v", st)
	}

	// 建立 tcp-1 长连接并先发一帧
	longConn, err := (&net.Dialer{Timeout: 2 * time.Second}).DialContext(context.Background(), "tcp", fmt.Sprintf("127.0.0.1:%d", remotePort1))
	if err != nil {
		t.Fatalf("dial tcp-1 remote port: %v", err)
	}
	defer func() { _ = longConn.Close() }()
	longReader := bufio.NewReader(longConn)
	_, _ = fmt.Fprintln(longConn, "before-reload")
	line1, err := longReader.ReadString('\n')
	if err != nil || strings.TrimSpace(line1) != "echo:before-reload" {
		t.Fatalf("tcp-1 before reload failed: line=%q err=%v", line1, err)
	}

	// 验证 https-1 通过 frps vhostHTTPSPort 连通
	caPool := x509.NewCertPool()
	caPool.AppendCertsFromPEM([]byte(caPEM))
	httpsClient := &http.Client{
		Timeout: 3 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{RootCAs: caPool, ServerName: "demo.example.test"},
			DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, network, fmt.Sprintf("127.0.0.1:%d", frps.vhostHTTPSPort))
			},
		},
	}
	resp, err := httpsClient.Get("https://demo.example.test/")
	if err != nil {
		t.Fatalf("https-1 via frps failed: %v", err)
	}
	bodyBytes, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if string(bodyBytes) != "https-ok:demo.example.test" {
		t.Fatalf("unexpected https-1 response: %q", string(bodyBytes))
	}

	// 热加载：新增 tcp-2、移除 https-1
	phase.Store(2)
	if err := eng.Reconcile("e2esrv000000001"); err != nil {
		t.Fatalf("hot reload Reconcile failed: %v", err)
	}

	deadline = time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if eng.ProxyStatuses("e2esrv000000001")["tcp-2"].Online {
			break
		}
		time.Sleep(40 * time.Millisecond)
	}
	if !eng.ProxyStatuses("e2esrv000000001")["tcp-2"].Online {
		t.Fatalf("tcp-2 did not come online after hot reload: %+v", eng.ProxyStatuses("e2esrv000000001"))
	}

	// 验证 tcp-2 通
	c2, err := (&net.Dialer{Timeout: 2 * time.Second}).DialContext(context.Background(), "tcp", fmt.Sprintf("127.0.0.1:%d", remotePort2))
	if err != nil {
		t.Fatalf("dial tcp-2 failed: %v", err)
	}
	defer func() { _ = c2.Close() }()
	_, _ = fmt.Fprintln(c2, "hello-tcp2")
	line2, err := bufio.NewReader(c2).ReadString('\n')
	if err != nil || strings.TrimSpace(line2) != "echo:hello-tcp2" {
		t.Fatalf("tcp-2 echo failed: %q err=%v", line2, err)
	}

	// 关键断言：tcp-1 的原有长连接在热加载增删其他代理后仍完好无损！
	_, _ = fmt.Fprintln(longConn, "after-reload")
	line3, err := longReader.ReadString('\n')
	if err != nil || strings.TrimSpace(line3) != "echo:after-reload" {
		t.Fatalf("existing tcp-1 connection broke during hot reload: line=%q err=%v", line3, err)
	}
}

// TestFRPSHTTPSProxyWithIngressPROXYProtocolV2XFF 验证 §8 #7：
// frpc https 代理（transport.proxyProtocolVersion=v2）指向 M3a ingress 的 frp 监听，
// 外部客户端以 127.0.0.3 访问 frps vhostHTTPSPort -> frpc -> ingress -> 上游看到 X-Forwarded-For 为 127.0.0.3。
func TestFRPSHTTPSProxyWithIngressPROXYProtocolV2XFF(t *testing.T) {
	// 1. 启动上游回显服务（返回 X-Forwarded-For）
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{
			"host": r.Host,
			"xff":  r.Header.Get("X-Forwarded-For"),
		})
	}))
	defer upstream.Close()

	// 2. 启动 M3a ingress.Service（仅开 frp 回环监听 + PROXY protocol）并写入证书与路由
	app := core.NewBaseApp(core.BaseAppConfig{DataDir: t.TempDir()})
	if err := app.Bootstrap(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = app.ClearBootstrap() })
	if err := app.RunAllMigrations(); err != nil {
		t.Fatal(err)
	}

	auditSvc := audit.NewService(app, nil)
	mk, err := secret.LoadOrGenerateMasterKey(secret.KeyConfig{DataRootDir: app.DataDir()})
	if err != nil {
		t.Fatal(err)
	}
	secSvc, err := secret.NewService(app, mk, auditSvc)
	if err != nil {
		t.Fatal(err)
	}
	netMgr := netx.NewManager(netx.Config{Sys: staticFRPEngineTestSysNet{}})

	ctx := context.Background()
	caPEM, certPEM, keyPEM := generateTestCAAndLeaf(t, []string{"app.example.test"}, nil)
	keySec, err := secSvc.Create(ctx, "system:test", "127.0.0.1", secret.CreateInput{
		Name:  "ingress-app-tls-key",
		Kind:  secret.KindTLSKey,
		Value: keyPEM,
	})
	if err != nil {
		t.Fatal(err)
	}
	certCol, err := app.FindCollectionByNameOrId(collections.CollectionCertificates)
	if err != nil {
		t.Fatal(err)
	}
	certRec := core.NewRecord(certCol)
	certRec.Set("domains", `["app.example.test"]`)
	certRec.Set("account", "acc1")
	certRec.Set("dns_provider", "prov1")
	certRec.Set("key_type", "ec256")
	certRec.Set("status", "valid")
	certRec.Set("cert_pem", certPEM)
	certRec.Set("key", keySec.ID)
	certRec.Set("not_before", time.Now().Add(-time.Hour).UTC().Format(time.RFC3339))
	certRec.Set("not_after", time.Now().Add(24*time.Hour).UTC().Format(time.RFC3339))
	certRec.Set("deploy_ingress", true)
	if err := app.Save(certRec); err != nil {
		t.Fatal(err)
	}

	ingSvc, err := ingress.NewService(ingress.ServiceConfig{
		App:     app,
		NetMgr:  netMgr,
		Secrets: secSvc,
		CertProvider: staticIngressCertProvider{
			items: []ingress.CertificateMaterial{{
				ID:          certRec.Id,
				CertPEM:     certPEM,
				KeySecretID: keySec.ID,
			}},
		},
		Audit: auditSvc,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(ingSvc.Stop)

	if _, err := ingSvc.CreateRoute(ctx, "admin", "127.0.0.1", ingress.RouteInput{
		Hostname: "app.example.test",
		Upstream: upstream.URL,
		Access:   ingress.AccessPublic,
	}); err != nil {
		t.Fatal(err)
	}

	if err := ingSvc.Start(ctx); err != nil {
		t.Fatalf("start ingress service: %v", err)
	}
	ingressFRPPort := freeTCPPort(t, "127.0.0.1")
	if _, err := ingSvc.UpdateSettings(ctx, "admin", "127.0.0.1", ingress.Settings{
		DirectListen: []string{},
		FRPListen:    fmt.Sprintf("127.0.0.1:%d", ingressFRPPort),
	}); err != nil {
		t.Fatalf("start ingress frp listener: %v", err)
	}

	// 3. 启动进程内 frps + frpc（https 代理带 proxyProtocolVersion=v2 指向 ingress frp 监听）
	frps := startInProcessFRPS(t, "127.0.0.1", "ppv2-tok", "", "", true)
	eng, err := frpengine.New(frpengine.Options{
		DataDir:             t.TempDir(),
		StartupStableWindow: 150 * time.Millisecond,
		ProxyCheckInterval:  100 * time.Millisecond,
		Loader: func(_ context.Context, id string) (*frpengine.RuntimeBundle, error) {
			common, err := frpengine.BuildClientCommonConfig(frpengine.ServerSpec{
				OriginalAddr:   "127.0.0.1",
				ResolvedIP:     "127.0.0.1",
				ConnectLocalIP: "127.0.0.2",
				ServerPort:     frps.bindPort,
				Auth:           frpengine.AuthSpec{Method: "token", Token: "ppv2-tok"},
				Transport:      frpengine.TransportSpec{Protocol: "tcp", TLS: frpengine.TLSTransport{Enable: boolPtr(false)}},
			})
			if err != nil {
				return nil, err
			}
			httpsProxy, err := frpengine.BuildProxyConfig(frpengine.ProxySpec{
				ID:            "p-ing",
				Name:          "app-https",
				ProxyType:     "https",
				LocalIP:       "127.0.0.1",
				LocalPort:     ingressFRPPort,
				CustomDomains: []string{"app.example.test"},
				Transport:     map[string]any{"proxyProtocolVersion": "v2"},
			})
			if err != nil {
				return nil, err
			}
			return &frpengine.RuntimeBundle{
				ServerID:       id,
				Common:         common,
				CommonHash:     frpengine.CommonConfigHash(common),
				BoundLocalIP:   "127.0.0.2",
				Proxies:        []frpengine.ProxyItem{{ID: "p-ing", Name: "app-https", Config: httpsProxy}},
				MonitoredProxy: []frpengine.ProxyIdentity{{ID: "p-ing", Name: "app-https", Enabled: true}},
			}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer eng.StopAll()

	if err := eng.Start("ppv2srv00000001"); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(6 * time.Second)
	for time.Now().Before(deadline) {
		if eng.ProxyStatuses("ppv2srv00000001")["app-https"].Online {
			break
		}
		time.Sleep(40 * time.Millisecond)
	}
	if !eng.ProxyStatuses("ppv2srv00000001")["app-https"].Online {
		t.Fatalf("app-https proxy did not come online: %+v", eng.ProxyStatuses("ppv2srv00000001"))
	}

	// 4. 外部客户端使用 127.0.0.3 源地址访问 frps vhostHTTPSPort（即使伪造 XFF，ingress 也会覆写为真实访客 127.0.0.3）
	caPool := x509.NewCertPool()
	caPool.AppendCertsFromPEM([]byte(caPEM))
	client := &http.Client{
		Timeout: 4 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{RootCAs: caPool, ServerName: "app.example.test"},
			DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				d := &net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP("127.0.0.3")}}
				return d.DialContext(ctx, network, fmt.Sprintf("127.0.0.1:%d", frps.vhostHTTPSPort))
			},
		},
	}
	req, _ := http.NewRequest(http.MethodGet, "https://app.example.test/ping", nil)
	req.Header.Set("X-Forwarded-For", "203.0.113.99")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("HTTPS request through frps -> frpc -> ingress failed: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("expected 200 OK, got %d: %s", resp.StatusCode, string(body))
	}
	var got map[string]string
	if err := json.NewDecoder(resp.Body).Decode(&got); err != nil {
		t.Fatal(err)
	}
	if got["xff"] != "127.0.0.3" {
		t.Fatalf("expected upstream X-Forwarded-For restored via PROXY protocol v2 to be 127.0.0.3, got %+v", got)
	}
}

type staticIngressCertProvider struct {
	items []ingress.CertificateMaterial
}

func (p staticIngressCertProvider) ListIngressCertificates(_ context.Context) ([]ingress.CertificateMaterial, error) {
	return append([]ingress.CertificateMaterial(nil), p.items...), nil
}

// TestQ5TLSCAAndInsecureSkipVerifyAgainstInProcessFRPS 验证 Q5 #6（review-1 B1）：
// 进程内 frps 使用自签 CA 签发的证书：
//  1. 无 CA 且 tls_insecure_skip_verify=false -> 拒绝启动（ErrTLSCAUnverified）；
//  2. 提供匹配 CA -> TLS 校验通过并成功连接；
//  3. 提供不匹配 CA -> 握手失败，无法进入 running；
//  4. 无 CA 且显式 tls_insecure_skip_verify=true -> 允许连接成功；
//  5. 同时提供不匹配 CA 与 tls_insecure_skip_verify=true -> 以 CA 校验为准（Q5 #3），连接失败。
func TestQ5TLSCAAndInsecureSkipVerifyAgainstInProcessFRPS(t *testing.T) {
	goodCA, leafCert, leafKey := generateTestCAAndLeaf(t, []string{"frps-q5.example.test"}, []net.IP{net.ParseIP("127.0.0.1")})
	wrongCA, _, _ := generateTestCAAndLeaf(t, []string{"other-ca.example.test"}, []net.IP{net.ParseIP("127.0.0.1")})

	const tok = "q5-tls-test-token"
	frps := startInProcessFRPS(t, "127.0.0.1", tok, leafCert, leafKey, false)

	runCase := func(t *testing.T, serverID, caPEM string, insecure bool, wantBuildErr bool, wantOnline bool) {
		t.Helper()
		loginsBefore := len(frps.observedLoginIPs())
		var stateMu sync.Mutex
		curState := frpengine.ServerStateStopped
		lastErr := ""
		obs := &q5TestObserver{
			onState: func(state frpengine.ServerState, errMsg string) {
				stateMu.Lock()
				curState = state
				if errMsg != "" {
					lastErr = errMsg
				}
				stateMu.Unlock()
			},
		}
		eng, err := frpengine.New(frpengine.Options{
			DataDir:             t.TempDir(),
			Observer:            obs,
			StartupStableWindow: 250 * time.Millisecond,
			ProxyCheckInterval:  100 * time.Millisecond,
			Loader: func(_ context.Context, id string) (*frpengine.RuntimeBundle, error) {
				common, err := frpengine.BuildClientCommonConfig(frpengine.ServerSpec{
					OriginalAddr:          "frps-q5.example.test",
					ResolvedIP:            "127.0.0.1",
					ConnectLocalIP:        "127.0.0.2",
					ServerPort:            frps.bindPort,
					Auth:                  frpengine.AuthSpec{Method: "token", Token: tok},
					Transport:             frpengine.TransportSpec{Protocol: "tcp", TLS: frpengine.TLSTransport{Enable: boolPtr(true)}},
					TLSTrustedCA:          caPEM,
					TLSInsecureSkipVerify: insecure,
				})
				if err != nil {
					return nil, err
				}
				return &frpengine.RuntimeBundle{
					ServerID:     id,
					Common:       common,
					CommonHash:   frpengine.CommonConfigHash(common),
					BoundLocalIP: "127.0.0.2",
				}, nil
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		defer eng.StopAll()

		startErr := eng.Start(serverID)
		if wantBuildErr {
			if startErr == nil || !strings.Contains(startErr.Error(), "未提供 frps CA") {
				t.Fatalf("expected ErrTLSCAUnverified on start, got %v", startErr)
			}
			return
		}
		if startErr != nil {
			if !wantOnline {
				return
			}
			t.Fatalf("unexpected start error: %v", startErr)
		}

		deadline := time.Now().Add(2500 * time.Millisecond)
		for time.Now().Before(deadline) {
			if wantOnline && len(frps.observedLoginIPs()) > loginsBefore {
				break
			}
			stateMu.Lock()
			st, em := curState, lastErr
			stateMu.Unlock()
			if !wantOnline && st == frpengine.ServerStateError && em != "" {
				break
			}
			time.Sleep(40 * time.Millisecond)
		}
		stateMu.Lock()
		finalState, finalErr := curState, lastErr
		stateMu.Unlock()
		loginsAfter := len(frps.observedLoginIPs())

		if wantOnline {
			if loginsAfter <= loginsBefore || !eng.IsRunning(serverID) {
				t.Fatalf("expected server %s to login over TLS (logins %d->%d, running=%v, state=%s, err=%s)",
					serverID, loginsBefore, loginsAfter, eng.IsRunning(serverID), finalState, finalErr)
			}
		} else {
			if loginsAfter > loginsBefore {
				t.Fatalf("expected server %s NOT to pass TLS handshake, but frps recorded login", serverID)
			}
			if !eng.IsRunning(serverID) || finalState != frpengine.ServerStateError || finalErr == "" {
				t.Fatalf("expected server %s to stay alive in error state retrying on TLS mismatch, got running=%v state=%s err=%s",
					serverID, eng.IsRunning(serverID), finalState, finalErr)
			}
		}
	}

	t.Run("no CA and insecure=false rejected", func(t *testing.T) {
		runCase(t, "q5srv0000000001", "", false, true, false)
	})
	t.Run("matching CA connects", func(t *testing.T) {
		runCase(t, "q5srv0000000002", goodCA, false, false, true)
	})
	t.Run("mismatched CA fails handshake", func(t *testing.T) {
		runCase(t, "q5srv0000000003", wrongCA, false, false, false)
	})
	t.Run("no CA and insecure=true connects", func(t *testing.T) {
		runCase(t, "q5srv0000000004", "", true, false, true)
	})
	t.Run("mismatched CA takes precedence over insecure=true", func(t *testing.T) {
		runCase(t, "q5srv0000000005", wrongCA, true, false, false)
	})
}

func TestFRPCWrongTokenNeverReportsRunningAndPreservesRealError(t *testing.T) {
	const goodToken = "correct-secret-token-xyz"
	frps := startInProcessFRPS(t, "127.0.0.1", goodToken, "", "", false)

	var mu sync.Mutex
	var states []frpengine.ServerState
	var errs []string
	obs := &q5TestObserver{
		onState: func(state frpengine.ServerState, lastErr string) {
			mu.Lock()
			states = append(states, state)
			errs = append(errs, lastErr)
			mu.Unlock()
		},
	}

	var activeToken atomic.Value
	activeToken.Store("wrong-token-abc")

	eng, err := frpengine.New(frpengine.Options{
		DataDir:             t.TempDir(),
		Observer:            obs,
		StartupStableWindow: 50 * time.Millisecond,
		ProxyCheckInterval:  time.Hour,
		RestartMinInterval:  20 * time.Millisecond,
		Loader: func(_ context.Context, id string) (*frpengine.RuntimeBundle, error) {
			tok, _ := activeToken.Load().(string)
			common, err := frpengine.BuildClientCommonConfig(frpengine.ServerSpec{
				OriginalAddr:   "127.0.0.1",
				ResolvedIP:     "127.0.0.1",
				ConnectLocalIP: "127.0.0.1",
				ServerPort:     frps.bindPort,
				Auth:           frpengine.AuthSpec{Method: "token", Token: tok},
				Transport:      frpengine.TransportSpec{Protocol: "tcp", TLS: frpengine.TLSTransport{Enable: boolPtr(false)}},
			})
			if err != nil {
				return nil, err
			}
			return &frpengine.RuntimeBundle{
				ServerID:     id,
				Common:       common,
				CommonHash:   frpengine.CommonConfigHash(common),
				BoundLocalIP: "127.0.0.1",
			}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer eng.StopAll()

	const srvID = "srvbadtok000001"
	if err := eng.Start(srvID); err != nil {
		t.Fatalf("Start failed: %v", err)
	}

	// 等待至少两次登录拒绝周期，验证从未误报 running 且真实 token 错误保留在 last_error 中。
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		errCount := 0
		for _, st := range states {
			if st == frpengine.ServerStateError {
				errCount++
			}
		}
		mu.Unlock()
		if errCount >= 2 {
			break
		}
		time.Sleep(40 * time.Millisecond)
	}

	mu.Lock()
	snapStates := append([]frpengine.ServerState(nil), states...)
	snapErrs := append([]string(nil), errs...)
	mu.Unlock()

	sawTokenErr := false
	for i, st := range snapStates {
		if st == frpengine.ServerStateRunning {
			t.Fatalf("wrong token must never report running state, states=%v errs=%v", snapStates, snapErrs)
		}
		if st == frpengine.ServerStateError && strings.Contains(strings.ToLower(snapErrs[i]), "token") {
			sawTokenErr = true
		}
	}
	if !sawTokenErr {
		t.Fatalf("expected real token mismatch error preserved in last_error, states=%v errs=%v", snapStates, snapErrs)
	}

	// 修复 token 并重启后，应真实登录成功并进入 running，同时清空错误。
	activeToken.Store(goodToken)
	if !eng.RequestRestart(srvID) {
		t.Fatal("RequestRestart returned false")
	}
	deadline = time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		reached := len(states) > 0 && states[len(states)-1] == frpengine.ServerStateRunning && errs[len(errs)-1] == ""
		mu.Unlock()
		if reached {
			return
		}
		time.Sleep(40 * time.Millisecond)
	}
	mu.Lock()
	defer mu.Unlock()
	t.Fatalf("expected server to reach running after fixing token, states=%v errs=%v", states, errs)
}

type q5TestObserver struct {
	onState func(state frpengine.ServerState, errMsg string)
}

func (o *q5TestObserver) OnServerState(_ string, state frpengine.ServerState, _ string, lastErr string) {
	if o.onState != nil {
		o.onState(state, lastErr)
	}
}
func (o *q5TestObserver) OnProxiesObserved(_ string, _ []frpengine.ProxyRuntimeState) {}
func (o *q5TestObserver) OnUnexpectedExit(_ string, _ error)                          {}
func (o *q5TestObserver) OnStopped(_ string)                                          {}
