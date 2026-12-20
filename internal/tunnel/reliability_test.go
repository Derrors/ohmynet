package tunnel_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Derrors/ohmynet/internal/core/collections"
	"github.com/Derrors/ohmynet/internal/core/reconcile"
	"github.com/Derrors/ohmynet/internal/core/secret"
	"github.com/Derrors/ohmynet/internal/tunnel"
	"github.com/Derrors/ohmynet/internal/tunnel/frpengine"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
	v1 "github.com/fatedier/frp/pkg/config/v1"
	frpserver "github.com/fatedier/frp/server"
)

func generateTestSelfSignedCertAndKey(t *testing.T) (certPEM, keyPEM string) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "test-frpc.example.com"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	certBlock := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyBlock := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	return string(certBlock), string(keyBlock)
}

func TestRotatingMultiADNSOrderDoesNotRestartFRPC(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	env := setupTunnelTestEnv(t)

	// 监听本地静默端口，确保 frpc 在启动期间保持运行，便于观察是否被错误重启。
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var heldMu sync.Mutex
	var heldConns []net.Conn
	t.Cleanup(func() {
		_ = ln.Close()
		heldMu.Lock()
		for _, c := range heldConns {
			_ = c.Close()
		}
		heldMu.Unlock()
	})
	go func() {
		for {
			c, aErr := ln.Accept()
			if aErr != nil {
				return
			}
			go func(conn net.Conn) {
				_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
				buf := make([]byte, 64)
				n, rErr := conn.Read(buf)
				if rErr != nil || n < 2 || !((buf[0] == 0x00 && buf[1] <= 0x03) || buf[0] == 'o') {
					_ = conn.Close()
					return
				}
				_ = conn.SetReadDeadline(time.Time{})
				heldMu.Lock()
				heldConns = append(heldConns, conn)
				heldMu.Unlock()
			}(c)
		}
	}()
	port := ln.Addr().(*net.TCPAddr).Port

	var resolveCount atomic.Int32
	ipA := netip.MustParseAddr("127.0.0.1")
	ipB := netip.MustParseAddr("127.0.0.2")

	// 重建一个带有轮询翻转多 A 记录的 tunnel.Service。
	clk := newTunnelFakeClock()
	tunSvc, err := tunnel.NewService(tunnel.ServiceConfig{
		App:                 env.app,
		DataRootDir:         env.dataRoot,
		NetMgr:              env.netMgr,
		Secrets:             env.secretSvc,
		Snapshots:           env.snapshotSvc,
		MihomoManaged:       env.managedSvc,
		Reconciler:          reconcile.NewExecutor(env.auditSvc),
		Audit:               env.auditSvc,
		UserLookup:          func(string) (string, bool, error) { return "", true, nil },
		ResolveTimeout:      2 * time.Second,
		ResolveInterval:     time.Hour,
		StartupStableWindow: 100 * time.Millisecond,
		ProxyCheckInterval:  100 * time.Millisecond,
		ReloadDelay:         30 * time.Millisecond,
		EngineClock:         clk,
		ResolveHostFunc: func(_ context.Context, host string) ([]netip.Addr, error) {
			if host != "multi-a.example.test" {
				return []netip.Addr{ipA}, nil
			}
			n := resolveCount.Add(1)
			// 每次解析交替翻转返回顺序，模拟多 A 记录 DNS 轮询
			if n%2 == 1 {
				return []netip.Addr{ipB, ipA}, nil
			}
			return []netip.Addr{ipA, ipB}, nil
		},
		SelectLocalIPFunc: func(target netip.Addr) (netip.Addr, error) {
			if target.Is4() {
				return netip.MustParseAddr("127.0.0.1"), nil
			}
			return netip.MustParseAddr("::1"), nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(tunSvc.Stop)

	tokMeta, err := env.secretSvc.Create(ctx, "admin", "127.0.0.1", secret.CreateInput{
		Name: "multi-a-tok", Kind: secret.KindFRP, Value: "test-token",
	})
	if err != nil {
		t.Fatal(err)
	}

	enabled := true
	tlsOff := false
	srv, err := tunSvc.CreateServer(ctx, "admin", "127.0.0.1", tunnel.ServerInput{
		Name:       "Multi-A VPS",
		ServerAddr: "multi-a.example.test",
		ServerPort: port,
		AuthMethod: "token",
		AuthSecret: tokMeta.ID,
		Transport:  frpengine.TransportSpec{Protocol: "tcp", TLS: frpengine.TLSTransport{Enable: &tlsOff}},
		Enabled:    &enabled,
	})
	if err != nil {
		t.Fatal(err)
	}
	publishTunnelChanges(t, tunSvc, srv.ID)
	srv, err = tunSvc.GetServer(ctx, srv.ID)
	if err != nil {
		t.Fatal(err)
	}
	wantSorted := []string{"127.0.0.1", "127.0.0.2"}
	if !slices.Equal(srv.ResolvedIPs, wantSorted) {
		t.Fatalf("expected resolved_ips sorted %v, got %v", wantSorted, srv.ResolvedIPs)
	}

	if _, err := tunSvc.StartServer(ctx, "admin", "127.0.0.1", srv.ID); err != nil {
		t.Fatalf("StartServer failed: %v", err)
	}
	if !tunSvc.Engine().IsRunning(srv.ID) {
		t.Fatal("expected frpc instance running after StartServer")
	}

	beforeResolves := resolveCount.Load()
	// 连续 4 次刷新（每次 DNS 返回的 A 记录顺序都翻转），不应触发 frpc 重启
	for i := 0; i < 4; i++ {
		tunSvc.RefreshAllServers(ctx)
		clk.Advance(time.Minute)
	}
	if got := clk.PendingTimers(); got != 0 {
		t.Fatalf("expected 0 pending restart timers on DNS order rotation, got %d", got)
	}
	afterResolves := resolveCount.Load()

	// 若未触发重启，4 次刷新只应增加 4 次解析（不会额外触发重启后的 buildService 解析）
	if delta := afterResolves - beforeResolves; delta != 4 {
		t.Fatalf("rotating multi-A DNS triggered unexpected frpc restart(s): expected 4 resolve calls, got %d", delta)
	}
	gotSrv, err := tunSvc.GetServer(ctx, srv.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(gotSrv.ResolvedIPs, wantSorted) {
		t.Fatalf("expected resolved_ips to remain canonically sorted %v, got %v", wantSorted, gotSrv.ResolvedIPs)
	}
}

func TestDeleteServerRemovesMaterializedCertFilesAndCleansOrphans(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	env := setupTunnelTestEnv(t)

	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close() // 立即关闭端口，使 frpc 连接立刻被拒绝而不是挂在 TLS 握手等待上

	certPEM, keyPEM := generateTestSelfSignedCertAndKey(t)
	tokMeta, err := env.secretSvc.Create(ctx, "admin", "127.0.0.1", secret.CreateInput{
		Name: "cert-srv-tok", Kind: secret.KindFRP, Value: "test-token",
	})
	if err != nil {
		t.Fatal(err)
	}
	clientKeyMeta, err := env.secretSvc.Create(ctx, "admin", "127.0.0.1", secret.CreateInput{
		Name: "cert-srv-tls-key", Kind: secret.KindFRP, Value: keyPEM,
	})
	if err != nil {
		t.Fatal(err)
	}
	pluginKeyMeta, err := env.secretSvc.Create(ctx, "admin", "127.0.0.1", secret.CreateInput{
		Name: "cert-proxy-plugin-key", Kind: secret.KindFRP, Value: keyPEM,
	})
	if err != nil {
		t.Fatal(err)
	}

	tunSvc, err := tunnel.NewService(tunnel.ServiceConfig{
		App:                 env.app,
		DataRootDir:         env.dataRoot,
		NetMgr:              env.netMgr,
		Secrets:             env.secretSvc,
		Snapshots:           env.snapshotSvc,
		MihomoManaged:       env.managedSvc,
		Reconciler:          reconcile.NewExecutor(env.auditSvc),
		Audit:               env.auditSvc,
		UserLookup:          func(string) (string, bool, error) { return "", true, nil },
		ResolveTimeout:      2 * time.Second,
		ResolveInterval:     time.Hour,
		StartupStableWindow: 100 * time.Millisecond,
		ProxyCheckInterval:  100 * time.Millisecond,
		ReloadDelay:         30 * time.Millisecond,
		ResolveHostFunc: func(_ context.Context, _ string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
		},
		SelectLocalIPFunc: func(target netip.Addr) (netip.Addr, error) {
			return netip.MustParseAddr("127.0.0.1"), nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(tunSvc.Stop)

	enabled := true
	tlsOn := true
	srv, err := tunSvc.CreateServer(ctx, "admin", "127.0.0.1", tunnel.ServerInput{
		Name:          "Cert Cleanup VPS",
		ServerAddr:    "127.0.0.1",
		ServerPort:    port,
		AuthMethod:    "token",
		AuthSecret:    tokMeta.ID,
		TLSClientCert: certPEM,
		TLSClientKey:  clientKeyMeta.ID,
		TLSTrustedCA:  certPEM,
		Transport:     frpengine.TransportSpec{Protocol: "tcp", TLS: frpengine.TLSTransport{Enable: &tlsOn}},
		Enabled:       &enabled,
	})
	if err != nil {
		t.Fatal(err)
	}

	if _, err := tunSvc.CreateProxy(ctx, "admin", "127.0.0.1", srv.ID, tunnel.ProxyInput{
		Name:       "https-web",
		ProxyType:  "tcp",
		LocalIP:    "127.0.0.1",
		LocalPort:  8443,
		RemotePort: 18443,
		Plugin: map[string]any{
			"type":      "https2http",
			"localAddr": "127.0.0.1:8080",
			"crtPath":   certPEM,
		},
		PluginTLSKey: pluginKeyMeta.ID,
		Enabled:      &enabled,
	}); err != nil {
		t.Fatal(err)
	}
	publishTunnelChanges(t, tunSvc, srv.ID)

	// 启动一次使 frpengine 将 TLS 私钥与插件私钥落盘到 <dataRoot>/tunnel/frpc/<srv.ID>/
	if _, err := tunSvc.StartServer(ctx, "admin", "127.0.0.1", srv.ID); err != nil {
		t.Fatalf("StartServer failed: %v", err)
	}
	srvDir := filepath.Join(env.dataRoot, "tunnel", "frpc", srv.ID)
	keyFile := filepath.Join(srvDir, "certs", "key.pem")
	if _, err := os.Stat(keyFile); err != nil {
		t.Fatalf("expected materialized TLS private key %s to exist before delete: %v", keyFile, err)
	}
	pluginMatches, _ := filepath.Glob(filepath.Join(srvDir, "plugin-certs", "*.key"))
	if len(pluginMatches) == 0 {
		t.Fatalf("expected materialized plugin private key under %s/plugin-certs before delete", srvDir)
	}

	// 删除服务器并应用后，落盘目录与所有私钥文件必须彻底清除
	if err := tunSvc.DeleteServer(ctx, "admin", "127.0.0.1", srv.ID); err != nil {
		t.Fatalf("DeleteServer failed: %v", err)
	}
	publishTunnelChanges(t, tunSvc, srv.ID)
	if _, err := os.Stat(srvDir); !os.IsNotExist(err) {
		t.Fatalf("expected server cert directory %s removed after DeleteServer, stat err=%v", srvDir, err)
	}

	// 预先制造孤儿目录，调用 Service.Start 时应被自动清理
	orphanDir := filepath.Join(env.dataRoot, "tunnel", "frpc", "orphansrv000001")
	if err := os.MkdirAll(filepath.Join(orphanDir, "certs"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(orphanDir, "certs", "key.pem"), []byte("stale-key"), 0o600); err != nil {
		t.Fatal(err)
	}
	startCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	tunSvc.RegisterServerRefChecker(func(context.Context, string) ([]string, error) { return nil, nil })
	if err := tunSvc.Start(startCtx); err != nil {
		t.Fatalf("tunSvc.Start: %v", err)
	}
	if _, err := os.Stat(orphanDir); !os.IsNotExist(err) {
		t.Fatalf("expected orphan frpc directory %s cleaned on Service.Start, stat err=%v", orphanDir, err)
	}
}

func TestStickyTargetIPAndSupervisedAutoStartDeleteNoDeadlock(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	env := setupTunnelTestEnv(t)

	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()

	ipLow := netip.MustParseAddr("127.0.0.1")
	ipHigh := netip.MustParseAddr("127.0.0.2")

	var phase atomic.Int32 // 0: only ipHigh; 1: [ipLow, ipHigh]; 2: only ipLow
	var lastSelected atomic.Value
	var selectCalls atomic.Int32
	var failingAttempts atomic.Int32

	tunSvc, err := tunnel.NewService(tunnel.ServiceConfig{
		App:                 env.app,
		DataRootDir:         env.dataRoot,
		NetMgr:              env.netMgr,
		Secrets:             env.secretSvc,
		Snapshots:           env.snapshotSvc,
		MihomoManaged:       env.managedSvc,
		Reconciler:          reconcile.NewExecutor(env.auditSvc),
		Audit:               env.auditSvc,
		UserLookup:          func(string) (string, bool, error) { return "", true, nil },
		ResolveTimeout:      2 * time.Second,
		ResolveInterval:     time.Hour,
		StartupStableWindow: 40 * time.Millisecond,
		ProxyCheckInterval:  40 * time.Millisecond,
		ReloadDelay:         20 * time.Millisecond,
		RetryInitialDelay:   20 * time.Millisecond,
		RetryMaxDelay:       40 * time.Millisecond,
		RetryJitter:         -1,
		RestartMinInterval:  20 * time.Millisecond,
		ResolveHostFunc: func(_ context.Context, host string) ([]netip.Addr, error) {
			if host == "always-fail.example.test" {
				failingAttempts.Add(1)
				return nil, context.DeadlineExceeded
			}
			switch phase.Load() {
			case 0:
				return []netip.Addr{ipHigh}, nil
			case 1:
				return []netip.Addr{ipLow, ipHigh}, nil
			default:
				return []netip.Addr{ipLow}, nil
			}
		},
		SelectLocalIPFunc: func(target netip.Addr) (netip.Addr, error) {
			lastSelected.Store(target.String())
			selectCalls.Add(1)
			return netip.MustParseAddr("127.0.0.1"), nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(tunSvc.Stop)

	tokMeta, err := env.secretSvc.Create(ctx, "admin", "127.0.0.1", secret.CreateInput{
		Name: "sticky-tok", Kind: secret.KindFRP, Value: "test-token",
	})
	if err != nil {
		t.Fatal(err)
	}

	enabled := true
	autoStart := true
	tlsOff := false

	// 1. 粘性目标 IP：初始仅返回 127.0.0.2，新增更小地址 127.0.0.1 后仍保持 127.0.0.2，直到 127.0.0.2 消失才切换。
	srv, err := tunSvc.CreateServer(ctx, "admin", "127.0.0.1", tunnel.ServerInput{
		Name:       "Sticky Target VPS",
		ServerAddr: "sticky.example.test",
		ServerPort: port,
		AuthMethod: "token",
		AuthSecret: tokMeta.ID,
		Transport:  frpengine.TransportSpec{Protocol: "tcp", TLS: frpengine.TLSTransport{Enable: &tlsOff}},
		Enabled:    &enabled,
	})
	if err != nil {
		t.Fatal(err)
	}
	publishTunnelChanges(t, tunSvc, srv.ID)
	if _, err := tunSvc.StartServer(ctx, "admin", "127.0.0.1", srv.ID); err != nil {
		t.Fatalf("StartServer phase 0 failed: %v", err)
	}
	if got, _ := lastSelected.Load().(string); got != ipHigh.String() {
		t.Fatalf("phase 0: expected target %s, got %q", ipHigh, got)
	}

	phase.Store(1)
	if _, err := tunSvc.StopServer(ctx, "admin", "127.0.0.1", srv.ID); err != nil {
		t.Fatal(err)
	}
	// StopServer 会清除旧粘性记录；这里测试热重启（RequestRestart）下保留粘性目标 IP：
	phase.Store(0)
	if _, err := tunSvc.StartServer(ctx, "admin", "127.0.0.1", srv.ID); err != nil {
		t.Fatal(err)
	}
	callsBeforePhase1 := selectCalls.Load()
	phase.Store(1)
	if _, err := tunSvc.RestartServer(ctx, "admin", "127.0.0.1", srv.ID); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && selectCalls.Load() <= callsBeforePhase1 {
		time.Sleep(15 * time.Millisecond)
	}
	if selectCalls.Load() <= callsBeforePhase1 {
		t.Fatalf("phase 1: restart did not invoke target selection (calls stayed at %d)", callsBeforePhase1)
	}
	if got, _ := lastSelected.Load().(string); got != ipHigh.String() {
		t.Fatalf("phase 1 (sticky target still in set): expected target to remain %s, got %q", ipHigh, got)
	}

	callsBeforePhase2 := selectCalls.Load()
	phase.Store(2)
	if _, err := tunSvc.RestartServer(ctx, "admin", "127.0.0.1", srv.ID); err != nil {
		t.Fatal(err)
	}
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && selectCalls.Load() <= callsBeforePhase2 {
		time.Sleep(15 * time.Millisecond)
	}
	if selectCalls.Load() <= callsBeforePhase2 {
		t.Fatalf("phase 2: restart did not invoke target selection (calls stayed at %d)", callsBeforePhase2)
	}
	if got, _ := lastSelected.Load().(string); got != ipLow.String() {
		t.Fatalf("phase 2 (previous target disappeared): expected fallback to %s, got %q", ipLow, got)
	}

	// 2. auto_start=true 且解析持续失败的服务器在 Service.Start 下受监管重试；删除时不得死锁并立刻停止重试。
	failSrv, err := tunSvc.CreateServer(ctx, "admin", "127.0.0.1", tunnel.ServerInput{
		Name:       "Supervised Fail VPS",
		ServerAddr: "always-fail.example.test",
		ServerPort: port,
		AuthMethod: "token",
		AuthSecret: tokMeta.ID,
		Transport:  frpengine.TransportSpec{Protocol: "tcp", TLS: frpengine.TLSTransport{Enable: &tlsOff}},
		Enabled:    &enabled,
		AutoStart:  &autoStart,
	})
	if err != nil {
		t.Fatal(err)
	}
	publishTunnelChanges(t, tunSvc, failSrv.ID)

	startCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	tunSvc.RegisterServerRefChecker(func(context.Context, string) ([]string, error) { return nil, nil })
	if err := tunSvc.Start(startCtx); err != nil {
		t.Fatalf("tunSvc.Start: %v", err)
	}

	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && failingAttempts.Load() < 3 {
		time.Sleep(20 * time.Millisecond)
	}
	if failingAttempts.Load() < 3 {
		t.Fatalf("expected supervised auto_start server to retry on build failure, got %d attempts", failingAttempts.Load())
	}

	delDone := make(chan error, 1)
	go func() {
		if err := tunSvc.DeleteServer(ctx, "admin", "127.0.0.1", failSrv.ID); err != nil {
			delDone <- err
			return
		}
		prev, err := tunSvc.PreviewPendingChanges(ctx, "admin", failSrv.ID)
		if err != nil {
			delDone <- err
			return
		}
		_, err = tunSvc.ApplyPendingPlan(ctx, "admin", "127.0.0.1", prev.PlanID)
		delDone <- err
	}()
	select {
	case err := <-delDone:
		if err != nil {
			t.Fatalf("DeleteServer on supervised server failed: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("DeleteServer deadlocked while cancelling supervised server")
	}

	afterDel := failingAttempts.Load()
	time.Sleep(150 * time.Millisecond)
	if got := failingAttempts.Load(); got != afterDel {
		t.Fatalf("expected zero retries after DeleteServer, attempts grew %d -> %d", afterDel, got)
	}
}

// startLocalFRPS 在指定回环地址启动进程内真实 frps，并通过 HTTPPlugin 精确统计成功登录次数。
func startLocalFRPS(t *testing.T, bindAddr, token string) (port int, logins *atomic.Int32) {
	t.Helper()
	return startLocalFRPSWithClosedPeer(t, bindAddr, "", token)
}

// startLocalFRPSWithClosedPeer 启动进程内真实 frps，并在 closedPeerAddr 非空时确保该地址同端口无监听（碰撞时最多重试 16 次，耗尽则 Fatalf）。
func startLocalFRPSWithClosedPeer(t *testing.T, bindAddr, closedPeerAddr, token string) (port int, logins *atomic.Int32) {
	t.Helper()
	var count atomic.Int32
	hookSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		count.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"reject":false,"unchange":true}`))
	}))
	t.Cleanup(hookSrv.Close)

	const maxAttempts = 16
	var svr *frpserver.Service
	for attempt := 0; attempt < maxAttempts; attempt++ {
		ln, err := net.Listen("tcp4", net.JoinHostPort(bindAddr, "0"))
		if err != nil {
			t.Fatalf("allocate port on %s failed: %v", bindAddr, err)
		}
		port = ln.Addr().(*net.TCPAddr).Port
		_ = ln.Close()

		if closedPeerAddr != "" {
			if conn, derr := (&net.Dialer{Timeout: 100 * time.Millisecond}).DialContext(context.Background(), "tcp4", net.JoinHostPort(closedPeerAddr, fmt.Sprintf("%d", port))); derr == nil {
				_ = conn.Close()
				if attempt == maxAttempts-1 {
					t.Fatalf("peer %s:%d unexpectedly accepting connections after %d attempts", closedPeerAddr, port, maxAttempts)
				}
				continue
			}
		}

		cfg := &v1.ServerConfig{
			BindAddr:      bindAddr,
			BindPort:      port,
			ProxyBindAddr: bindAddr,
			Auth: v1.AuthServerConfig{
				Method: v1.AuthMethodToken,
				Token:  token,
			},
			HTTPPlugins: []v1.HTTPPluginOptions{
				{
					Name: "count-login",
					Addr: strings.TrimPrefix(hookSrv.URL, "http://"),
					Path: "/hook",
					Ops:  []string{"Login"},
				},
			},
		}
		if err := cfg.Complete(); err != nil {
			t.Fatalf("frps ServerConfig.Complete: %v", err)
		}
		svr, err = frpserver.NewService(cfg)
		if err == nil {
			break
		}
		if attempt == maxAttempts-1 || !strings.Contains(err.Error(), "address already in use") {
			t.Fatalf("frpserver.NewService: %v", err)
		}
	}
	runCtx, cancel := context.WithCancel(context.Background())
	go svr.Run(runCtx)
	t.Cleanup(func() {
		cancel()
		_ = svr.Close()
	})

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		c, derr := (&net.Dialer{Timeout: 100 * time.Millisecond}).DialContext(context.Background(), "tcp4", net.JoinHostPort(bindAddr, fmt.Sprintf("%d", port)))
		if derr == nil {
			_ = c.Close()
			return port, &count
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("in-process frps did not start listening on %s:%d", bindAddr, port)
	return 0, nil
}

type tunnelFakeClock struct {
	mu      sync.Mutex
	now     time.Time
	timers  []*tunnelFakeTimer
	created chan time.Duration
}

type tunnelFakeTimer struct {
	clock    *tunnelFakeClock
	deadline time.Time
	ch       chan time.Time
	stopped  bool
	fired    bool
}

func newTunnelFakeClock() *tunnelFakeClock {
	return &tunnelFakeClock{
		now:     time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
		created: make(chan time.Duration, 64),
	}
}

func (c *tunnelFakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *tunnelFakeClock) NewTimer(d time.Duration) frpengine.Timer {
	c.mu.Lock()
	ft := &tunnelFakeTimer{
		clock:    c,
		deadline: c.now.Add(d),
		ch:       make(chan time.Time, 1),
	}
	if d <= 0 {
		ft.fired = true
		ft.ch <- c.now
	} else {
		c.timers = append(c.timers, ft)
	}
	c.mu.Unlock()
	select {
	case c.created <- d:
	default:
	}
	return ft
}

func (c *tunnelFakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	now := c.now
	remaining := c.timers[:0]
	var fire []*tunnelFakeTimer
	for _, ft := range c.timers {
		if ft.stopped || ft.fired {
			continue
		}
		if !ft.deadline.After(now) {
			ft.fired = true
			fire = append(fire, ft)
		} else {
			remaining = append(remaining, ft)
		}
	}
	c.timers = remaining
	c.mu.Unlock()
	for _, ft := range fire {
		select {
		case ft.ch <- now:
		default:
		}
	}
}

func (c *tunnelFakeClock) WaitTimer(t *testing.T, timeout time.Duration) time.Duration {
	t.Helper()
	select {
	case d := <-c.created:
		return d
	case <-time.After(timeout):
		t.Fatal("timed out waiting for engine clock timer")
		return 0
	}
}

func (c *tunnelFakeClock) PendingTimers() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	n := 0
	for _, ft := range c.timers {
		if !ft.stopped && !ft.fired {
			n++
		}
	}
	return n
}

func (ft *tunnelFakeTimer) C() <-chan time.Time { return ft.ch }

func (ft *tunnelFakeTimer) Stop() bool {
	ft.clock.mu.Lock()
	defer ft.clock.mu.Unlock()
	active := !ft.stopped && !ft.fired
	ft.stopped = true
	return active
}

type stubAgentProvider struct {
	mu        sync.RWMutex
	spec      *tunnel.AgentLinkedServerSpec
	err       error
	lockCalls atomic.Int32
}

func (p *stubAgentProvider) ResolveLinkedServerConfig(_ context.Context, _ string) (*tunnel.AgentLinkedServerSpec, error) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	if p.err != nil {
		return nil, p.err
	}
	cp := *p.spec
	return &cp, nil
}

func (p *stubAgentProvider) LockAgentLink(_ string) func() {
	p.lockCalls.Add(1)
	return func() {}
}

func TestMultiADNSRotatingSubsetDoesNotRestartAndFailoverRotatesDeadIP(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	t.Run("rotating DNS subset keeping active target does not restart until target disappears", func(t *testing.T) {
		env := setupTunnelTestEnv(t)
		port, _ := startLocalFRPS(t, "127.0.0.1", "test-token")

		ip1 := netip.MustParseAddr("127.0.0.1")
		ip2 := netip.MustParseAddr("127.0.0.2")
		ip3 := netip.MustParseAddr("127.0.0.3")

		var dnsPhase atomic.Int32 // 0: [ip1, ip2]; 1: [ip1, ip3] (subset keeps ip1); 2: [ip2, ip3] (ip1 gone)
		var selectCalls atomic.Int32
		var lastTarget atomic.Value
		clk := newTunnelFakeClock()

		tunSvc, err := tunnel.NewService(tunnel.ServiceConfig{
			App:                 env.app,
			DataRootDir:         env.dataRoot,
			NetMgr:              env.netMgr,
			Secrets:             env.secretSvc,
			Snapshots:           env.snapshotSvc,
			MihomoManaged:       env.managedSvc,
			Reconciler:          reconcile.NewExecutor(env.auditSvc),
			Audit:               env.auditSvc,
			UserLookup:          func(string) (string, bool, error) { return "", true, nil },
			ResolveTimeout:      2 * time.Second,
			ResolveInterval:     time.Hour,
			StartupStableWindow: 40 * time.Millisecond,
			ProxyCheckInterval:  time.Hour,
			RestartMinInterval:  20 * time.Millisecond,
			EngineClock:         clk,
			ResolveHostFunc: func(_ context.Context, _ string) ([]netip.Addr, error) {
				switch dnsPhase.Load() {
				case 0:
					return []netip.Addr{ip1, ip2}, nil
				case 1:
					return []netip.Addr{ip1, ip3}, nil
				default:
					return []netip.Addr{ip2, ip3}, nil
				}
			},
			SelectLocalIPFunc: func(target netip.Addr) (netip.Addr, error) {
				lastTarget.Store(target.String())
				selectCalls.Add(1)
				return ip1, nil
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(tunSvc.Stop)

		tokMeta, err := env.secretSvc.Create(ctx, "admin", "127.0.0.1", secret.CreateInput{
			Name: "subset-tok", Kind: secret.KindFRP, Value: "test-token",
		})
		if err != nil {
			t.Fatal(err)
		}
		enabled := true
		tlsOff := false
		srv, err := tunSvc.CreateServer(ctx, "admin", "127.0.0.1", tunnel.ServerInput{
			Name:       "Subset Multi-A VPS",
			ServerAddr: "subset.example.test",
			ServerPort: port,
			AuthMethod: "token",
			AuthSecret: tokMeta.ID,
			Transport:  frpengine.TransportSpec{Protocol: "tcp", TLS: frpengine.TLSTransport{Enable: &tlsOff}},
			Enabled:    &enabled,
		})
		if err != nil {
			t.Fatal(err)
		}
		publishTunnelChanges(t, tunSvc, srv.ID)
		if _, err := tunSvc.StartServer(ctx, "admin", "127.0.0.1", srv.ID); err != nil {
			t.Fatalf("StartServer failed: %v", err)
		}

		// 等待首次连接到 ip1 并进入 running
		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) {
			if got, gerr := tunSvc.GetServer(ctx, srv.ID); gerr == nil && got.Status == string(frpengine.ServerStateRunning) {
				break
			}
			time.Sleep(25 * time.Millisecond)
		}
		if got, _ := tunSvc.GetServer(ctx, srv.ID); got == nil || got.Status != string(frpengine.ServerStateRunning) {
			t.Fatalf("expected initial running status, got %+v", got)
		}
		callsAfterStart := selectCalls.Load()

		// DNS 轮转子集 [ip1, ip3]：当前活跃目标 ip1 仍在集合中，应更新 resolved_ips 但不重启 frpc。
		dnsPhase.Store(1)
		if _, err := tunSvc.ResolveServer(ctx, "admin", "127.0.0.1", srv.ID); err != nil {
			t.Fatalf("ResolveServer phase 1 failed: %v", err)
		}
		clk.Advance(time.Minute)
		if got := clk.PendingTimers(); got != 0 {
			t.Fatalf("expected 0 pending restart timers for DNS subset keeping active target, got %d", got)
		}
		if got := selectCalls.Load(); got != callsAfterStart {
			t.Fatalf("rotating DNS subset still containing active IP must NOT restart frpc (selectCalls %d -> %d)", callsAfterStart, got)
		}
		afterPhase1, err := tunSvc.GetServer(ctx, srv.ID)
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(afterPhase1.ResolvedIPs, []string{"127.0.0.1", "127.0.0.3"}) {
			t.Fatalf("expected resolved_ips updated to [127.0.0.1 127.0.0.3], got %v", afterPhase1.ResolvedIPs)
		}

		// DNS 改为 [ip2, ip3]：活跃目标 ip1 已从集合消失，必须触发重启并切换到 ip2。
		dnsPhase.Store(2)
		if _, err := tunSvc.ResolveServer(ctx, "admin", "127.0.0.1", srv.ID); err != nil {
			t.Fatalf("ResolveServer phase 2 failed: %v", err)
		}
		deadline = time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) && selectCalls.Load() <= callsAfterStart {
			time.Sleep(25 * time.Millisecond)
		}
		if selectCalls.Load() <= callsAfterStart {
			t.Fatalf("expected frpc restart when active target IP disappeared from DNS set")
		}
		if got, _ := lastTarget.Load().(string); got != ip2.String() {
			t.Fatalf("expected failover target %s after ip1 disappeared, got %q", ip2, got)
		}
	})

	t.Run("consecutive connect failures on sticky dead IP rotate to healthy second IP", func(t *testing.T) {
		env := setupTunnelTestEnv(t)
		// 仅在 127.0.0.2 监听健康 frps；127.0.0.1 同端口无监听（直接拒绝连接）。
		port, logins := startLocalFRPSWithClosedPeer(t, "127.0.0.2", "127.0.0.1", "test-token")

		ipDead := netip.MustParseAddr("127.0.0.1")
		ipLive := netip.MustParseAddr("127.0.0.2")
		var selectedTargets []string
		var selMu sync.Mutex

		tunSvc, err := tunnel.NewService(tunnel.ServiceConfig{
			App:                      env.app,
			DataRootDir:              env.dataRoot,
			NetMgr:                   env.netMgr,
			Secrets:                  env.secretSvc,
			Snapshots:                env.snapshotSvc,
			MihomoManaged:            env.managedSvc,
			Reconciler:               reconcile.NewExecutor(env.auditSvc),
			Audit:                    env.auditSvc,
			UserLookup:               func(string) (string, bool, error) { return "", true, nil },
			ResolveTimeout:           2 * time.Second,
			ResolveInterval:          time.Hour,
			StartupStableWindow:      40 * time.Millisecond,
			ProxyCheckInterval:       time.Hour,
			RestartMinInterval:       20 * time.Millisecond,
			ConnectFailoverThreshold: 2,
			ResolveHostFunc: func(_ context.Context, _ string) ([]netip.Addr, error) {
				return []netip.Addr{ipDead, ipLive}, nil
			},
			SelectLocalIPFunc: func(target netip.Addr) (netip.Addr, error) {
				selMu.Lock()
				selectedTargets = append(selectedTargets, target.String())
				selMu.Unlock()
				return netip.MustParseAddr("127.0.0.1"), nil
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(tunSvc.Stop)

		tokMeta, err := env.secretSvc.Create(ctx, "admin", "127.0.0.1", secret.CreateInput{
			Name: "failover-tok", Kind: secret.KindFRP, Value: "test-token",
		})
		if err != nil {
			t.Fatal(err)
		}
		enabled := true
		tlsOff := false
		srv, err := tunSvc.CreateServer(ctx, "admin", "127.0.0.1", tunnel.ServerInput{
			Name:       "Failover Multi-A VPS",
			ServerAddr: "failover.example.test",
			ServerPort: port,
			AuthMethod: "token",
			AuthSecret: tokMeta.ID,
			Transport:  frpengine.TransportSpec{Protocol: "tcp", TLS: frpengine.TLSTransport{Enable: &tlsOff}},
			Enabled:    &enabled,
		})
		if err != nil {
			t.Fatal(err)
		}
		publishTunnelChanges(t, tunSvc, srv.ID)
		if _, err := tunSvc.StartServer(ctx, "admin", "127.0.0.1", srv.ID); err != nil {
			t.Fatalf("StartServer failed: %v", err)
		}

		// 排序后先选 127.0.0.1（拒绝连接），连续失败 2 次后自动轮换至 127.0.0.2 并成功登录进入 running。
		deadline := time.Now().Add(8 * time.Second)
		for time.Now().Before(deadline) {
			if got, gerr := tunSvc.GetServer(ctx, srv.ID); gerr == nil &&
				got.Status == string(frpengine.ServerStateRunning) &&
				logins.Load() >= 1 {
				break
			}
			time.Sleep(40 * time.Millisecond)
		}
		got, err := tunSvc.GetServer(ctx, srv.ID)
		if err != nil {
			t.Fatal(err)
		}
		selMu.Lock()
		targets := append([]string(nil), selectedTargets...)
		selMu.Unlock()
		if got.Status != string(frpengine.ServerStateRunning) || logins.Load() < 1 {
			t.Fatalf("expected failover to healthy 127.0.0.2 and running state, got status=%q err=%q logins=%d targets=%v",
				got.Status, got.LastError, logins.Load(), targets)
		}
		if len(targets) < 2 || targets[0] != ipDead.String() || targets[len(targets)-1] != ipLive.String() {
			t.Fatalf("expected target rotation %s -> %s, got sequence %v", ipDead, ipLive, targets)
		}
	})

	t.Run("wrong token on multi-A server never triggers failover rotation", func(t *testing.T) {
		env := setupTunnelTestEnv(t)
		port, _ := startLocalFRPS(t, "127.0.0.1", "expected-server-token")
		clk := newTunnelFakeClock()

		ip1 := netip.MustParseAddr("127.0.0.1")
		ip2 := netip.MustParseAddr("127.0.0.2")
		var selectCalls atomic.Int32

		tunSvc, err := tunnel.NewService(tunnel.ServiceConfig{
			App:                      env.app,
			DataRootDir:              env.dataRoot,
			NetMgr:                   env.netMgr,
			Secrets:                  env.secretSvc,
			Snapshots:                env.snapshotSvc,
			MihomoManaged:            env.managedSvc,
			Reconciler:               reconcile.NewExecutor(env.auditSvc),
			Audit:                    env.auditSvc,
			UserLookup:               func(string) (string, bool, error) { return "", true, nil },
			ResolveTimeout:           2 * time.Second,
			ResolveInterval:          time.Hour,
			StartupStableWindow:      40 * time.Millisecond,
			ProxyCheckInterval:       time.Hour,
			RestartMinInterval:       20 * time.Millisecond,
			ConnectFailoverThreshold: 1, // 设为 1：若登录被拒被误计入故障切换，第 1 次失败即会立刻触发轮换并使测试失败。
			EngineClock:              clk,
			ResolveHostFunc: func(_ context.Context, _ string) ([]netip.Addr, error) {
				return []netip.Addr{ip1, ip2}, nil
			},
			SelectLocalIPFunc: func(_ netip.Addr) (netip.Addr, error) {
				selectCalls.Add(1)
				return ip1, nil
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(tunSvc.Stop)

		tokMeta, err := env.secretSvc.Create(ctx, "admin", "127.0.0.1", secret.CreateInput{
			Name: "wrong-multi-a-tok", Kind: secret.KindFRP, Value: "wrong-client-token",
		})
		if err != nil {
			t.Fatal(err)
		}
		enabled := true
		tlsOff := false
		srv, err := tunSvc.CreateServer(ctx, "admin", "127.0.0.1", tunnel.ServerInput{
			Name:       "Wrong Token Multi-A VPS",
			ServerAddr: "wrong-tok.example.test",
			ServerPort: port,
			AuthMethod: "token",
			AuthSecret: tokMeta.ID,
			Transport:  frpengine.TransportSpec{Protocol: "tcp", TLS: frpengine.TLSTransport{Enable: &tlsOff}},
			Enabled:    &enabled,
		})
		if err != nil {
			t.Fatal(err)
		}
		publishTunnelChanges(t, tunSvc, srv.ID)
		if _, err := tunSvc.StartServer(ctx, "admin", "127.0.0.1", srv.ID); err != nil {
			t.Fatalf("StartServer failed: %v", err)
		}

		// 等待真实 frps 拒绝登录并将真实 token 错误写入 last_error。
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			if got, gerr := tunSvc.GetServer(ctx, srv.ID); gerr == nil &&
				got.Status == string(frpengine.ServerStateError) &&
				strings.Contains(got.LastError, "token") {
				break
			}
			time.Sleep(25 * time.Millisecond)
		}
		clk.Advance(time.Hour)
		got, err := tunSvc.GetServer(ctx, srv.ID)
		if err != nil {
			t.Fatal(err)
		}
		if got.Status != string(frpengine.ServerStateError) || !strings.Contains(got.LastError, "token") {
			t.Fatalf("expected error status with real token mismatch message, got status=%q last_error=%q", got.Status, got.LastError)
		}
		if n := selectCalls.Load(); n != 1 {
			t.Fatalf("wrong token must NOT trigger multi-A failover rotation, expected 1 build/select call, got %d", n)
		}
	})
}

func createTestAgentRecord(t *testing.T, app core.App, name string) string {
	t.Helper()
	col, err := app.FindCollectionByNameOrId(collections.CollectionAgents)
	if err != nil {
		t.Fatal(err)
	}
	rec := core.NewRecord(col)
	rec.Set("name", name)
	rec.Set("url", "https://127.0.0.1:9443")
	rec.Set("spki_sha256", "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
	rec.Set("enabled", true)
	rec.Set("status", "online")
	if err := app.Save(rec); err != nil {
		t.Fatal(err)
	}
	return rec.Id
}

func TestSupervisionLifecycleManualStopAgentSyncDeleteAndAutoStartToggle(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	t.Run("manual Stop during backoff persists stopped and agent sync does not revive", func(t *testing.T) {
		env := setupTunnelTestEnv(t)
		clk := newTunnelFakeClock()
		port, _ := startLocalFRPS(t, "127.0.0.1", "test-token")
		caPEM, _ := generateTestSelfSignedCertAndKey(t)

		tokMeta, err := env.secretSvc.Create(ctx, "admin", "127.0.0.1", secret.CreateInput{
			Name: "agent-stop-tok", Kind: secret.KindFRP, Value: "test-token",
		})
		if err != nil {
			t.Fatal(err)
		}

		// 创建关联的 agent 记录并通过 stubAgentProvider 提供派生配置
		agentID := createTestAgentRecord(t, env.app, "Test VPS Agent")
		prov := &stubAgentProvider{
			spec: &tunnel.AgentLinkedServerSpec{
				AgentID:        agentID,
				AgentName:      "Test VPS Agent",
				ServerAddr:     "broken-agent.example.test",
				ServerPort:     port,
				AuthSecretID:   tokMeta.ID,
				FRPSCACertPEM:  caPEM,
				FRPSServerName: "broken-agent.example.test",
			},
		}

		var allowResolve atomic.Bool
		tunSvc, err := tunnel.NewService(tunnel.ServiceConfig{
			App:                 env.app,
			DataRootDir:         env.dataRoot,
			NetMgr:              env.netMgr,
			Secrets:             env.secretSvc,
			Snapshots:           env.snapshotSvc,
			MihomoManaged:       env.managedSvc,
			Reconciler:          reconcile.NewExecutor(env.auditSvc),
			AgentProvider:       prov,
			Audit:               env.auditSvc,
			UserLookup:          func(string) (string, bool, error) { return "", true, nil },
			EngineClock:         clk,
			ResolveTimeout:      time.Second,
			ResolveInterval:     time.Hour,
			StartupStableWindow: 20 * time.Millisecond,
			ProxyCheckInterval:  time.Hour,
			RetryInitialDelay:   5 * time.Minute,
			RetryMaxDelay:       5 * time.Minute,
			RetryJitter:         -1,
			ResolveHostFunc: func(_ context.Context, _ string) ([]netip.Addr, error) {
				if !allowResolve.Load() {
					return nil, context.DeadlineExceeded
				}
				return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(tunSvc.Stop)

		enabled := true
		autoStart := true
		srv, err := tunSvc.CreateServer(ctx, "admin", "127.0.0.1", tunnel.ServerInput{
			Name:      "Agent Linked Backoff VPS",
			AgentID:   agentID,
			Enabled:   &enabled,
			AutoStart: &autoStart,
		})
		if err != nil {
			t.Fatalf("CreateServer failed: %v", err)
		}

		// 同步另一台未手动停止的关联服务器，验证 agent 下发新配置会立即唤醒 5m 退避。
		srvWake, err := tunSvc.CreateServer(ctx, "admin", "127.0.0.1", tunnel.ServerInput{
			Name:      "Agent Linked Wake VPS",
			AgentID:   agentID,
			Enabled:   &enabled,
			AutoStart: &autoStart,
		})
		if err != nil {
			t.Fatalf("CreateServer wake failed: %v", err)
		}
		publishTunnelChanges(t, tunSvc, "")

		if err := tunSvc.Engine().StartSupervised(srv.ID); err != nil {
			t.Fatal(err)
		}
		if d := clk.WaitTimer(t, 2*time.Second); d != 5*time.Minute {
			t.Fatalf("expected 5m backoff timer for stopped server, got %v", d)
		}
		if err := tunSvc.Engine().StartSupervised(srvWake.ID); err != nil {
			t.Fatal(err)
		}
		if d := clk.WaitTimer(t, 2*time.Second); d != 5*time.Minute {
			t.Fatalf("expected 5m backoff timer for wake server, got %v", d)
		}

		errored, err := tunSvc.GetServer(ctx, srv.ID)
		if err != nil {
			t.Fatal(err)
		}
		if errored.Status != string(frpengine.ServerStateError) {
			t.Fatalf("expected status=error during backoff, got %q", errored.Status)
		}

		// 用户在退避期间手动停止 srv：必须写回 status=stopped 且清空 last_error，停止监管。
		stopped, err := tunSvc.StopServer(ctx, "admin", "127.0.0.1", srv.ID)
		if err != nil {
			t.Fatalf("StopServer failed: %v", err)
		}
		if stopped.Status != string(frpengine.ServerStateStopped) || stopped.LastError != "" {
			t.Fatalf("expected persisted stopped state with empty error, got status=%q err=%q", stopped.Status, stopped.LastError)
		}
		if tunSvc.Engine().IsRunning(srv.ID) || tunSvc.Engine().IsSupervised(srv.ID) {
			t.Fatalf("expected stopped server not running and not supervised")
		}

		// agent 下发更新配置后：
		//  - 手动停止的 srv 不得被复活；
		//  - 仍在退避等待中的 srvWake 必须无需推进 5m 时钟即刻唤醒并启动实例。
		allowResolve.Store(true)
		prov.mu.Lock()
		prov.spec.ServerAddr = "fixed-agent.example.test"
		prov.spec.FRPSServerName = "fixed-agent.example.test"
		prov.mu.Unlock()
		tunSvc.OnAgentFRPSConfigApplied(ctx, agentID)

		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) && !tunSvc.Engine().IsRunning(srvWake.ID) {
			time.Sleep(25 * time.Millisecond)
		}
		if !tunSvc.Engine().IsRunning(srvWake.ID) {
			t.Fatal("expected agent sync to wake supervised server from 5m backoff immediately")
		}

		afterSync, err := tunSvc.GetServer(ctx, srv.ID)
		if err != nil {
			t.Fatal(err)
		}
		if afterSync.Status != string(frpengine.ServerStateStopped) || tunSvc.Engine().IsRunning(srv.ID) || tunSvc.Engine().IsSupervised(srv.ID) {
			t.Fatalf("agent sync revived manually stopped server: status=%q running=%v supervised=%v",
				afterSync.Status, tunSvc.Engine().IsRunning(srv.ID), tunSvc.Engine().IsSupervised(srv.ID))
		}
	})

	t.Run("UpdateServer and agent sync wake long backoff immediately, addr resolve failure keeps supervision, and auto_start toggles cleanly", func(t *testing.T) {
		env := setupTunnelTestEnv(t)
		clk := newTunnelFakeClock()
		port, _ := startLocalFRPS(t, "127.0.0.1", "test-token")

		tokMeta, err := env.secretSvc.Create(ctx, "admin", "127.0.0.1", secret.CreateInput{
			Name: "supervise-tok", Kind: secret.KindFRP, Value: "test-token",
		})
		if err != nil {
			t.Fatal(err)
		}

		var failHost atomic.Value
		failHost.Store("unresolvable.example.test")

		tunSvc, err := tunnel.NewService(tunnel.ServiceConfig{
			App:                 env.app,
			DataRootDir:         env.dataRoot,
			NetMgr:              env.netMgr,
			Secrets:             env.secretSvc,
			Snapshots:           env.snapshotSvc,
			MihomoManaged:       env.managedSvc,
			Reconciler:          reconcile.NewExecutor(env.auditSvc),
			Audit:               env.auditSvc,
			UserLookup:          func(string) (string, bool, error) { return "", true, nil },
			EngineClock:         clk,
			ResolveTimeout:      time.Second,
			ResolveInterval:     time.Hour,
			StartupStableWindow: 20 * time.Millisecond,
			ProxyCheckInterval:  time.Hour,
			RetryInitialDelay:   5 * time.Minute,
			RetryMaxDelay:       5 * time.Minute,
			RetryJitter:         -1,
			RestartMinInterval:  20 * time.Millisecond,
			ResolveHostFunc: func(_ context.Context, host string) ([]netip.Addr, error) {
				bad, _ := failHost.Load().(string)
				if host == bad {
					return nil, context.DeadlineExceeded
				}
				return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(tunSvc.Stop)

		enabled := true
		autoTrue := true
		autoFalse := false
		tlsOff := false

		// 1. 处于 5m 退避中的服务器通过 UpdateServer 修改为可解析地址后，无需等待 5m 立即唤醒并进入 running。
		srv, err := tunSvc.CreateServer(ctx, "admin", "127.0.0.1", tunnel.ServerInput{
			Name:       "Wake And Toggle VPS",
			ServerAddr: "unresolvable.example.test",
			ServerPort: port,
			AuthMethod: "token",
			AuthSecret: tokMeta.ID,
			Transport:  frpengine.TransportSpec{Protocol: "tcp", TLS: frpengine.TLSTransport{Enable: &tlsOff}},
			Enabled:    &enabled,
			AutoStart:  &autoTrue,
		})
		if err != nil {
			t.Fatal(err)
		}
		publishTunnelChanges(t, tunSvc, srv.ID)
		if err := tunSvc.Engine().StartSupervised(srv.ID); err != nil {
			t.Fatal(err)
		}
		if d := clk.WaitTimer(t, 2*time.Second); d != 5*time.Minute {
			t.Fatalf("expected 5m backoff timer, got %v", d)
		}

		// 不推进时钟，UpdateServer 改为健康域名并发布：必须立刻唤醒并进入 running。
		if _, err := tunSvc.UpdateServer(ctx, "admin", "127.0.0.1", srv.ID, tunnel.ServerInput{
			Name:       "Wake And Toggle VPS",
			ServerAddr: "healthy.example.test",
			ServerPort: port,
			AuthMethod: "token",
			AuthSecret: tokMeta.ID,
			Transport:  frpengine.TransportSpec{Protocol: "tcp", TLS: frpengine.TLSTransport{Enable: &tlsOff}},
			Enabled:    &enabled,
			AutoStart:  &autoTrue,
		}); err != nil {
			t.Fatalf("UpdateServer fix addr failed: %v", err)
		}
		publishTunnelChanges(t, tunSvc, srv.ID)
		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) {
			if got, gerr := tunSvc.GetServer(ctx, srv.ID); gerr == nil && got.Status == string(frpengine.ServerStateRunning) {
				break
			}
			time.Sleep(25 * time.Millisecond)
		}
		if got, _ := tunSvc.GetServer(ctx, srv.ID); got == nil || got.Status != string(frpengine.ServerStateRunning) {
			t.Fatalf("expected immediate wake and running without advancing 5m clock, got %+v", got)
		}

		// 2. 运行中且 auto_start=true 的服务器把地址改成无法解析的域名并发布：旧实例应停止且保留后台监管（不取消）。
		if _, err := tunSvc.UpdateServer(ctx, "admin", "127.0.0.1", srv.ID, tunnel.ServerInput{
			Name:       "Wake And Toggle VPS",
			ServerAddr: "unresolvable.example.test",
			ServerPort: port,
			AuthMethod: "token",
			AuthSecret: tokMeta.ID,
			Transport:  frpengine.TransportSpec{Protocol: "tcp", TLS: frpengine.TLSTransport{Enable: &tlsOff}},
			Enabled:    &enabled,
			AutoStart:  &autoTrue,
		}); err != nil {
			t.Fatalf("UpdateServer broken addr failed: %v", err)
		}
		publishTunnelChanges(t, tunSvc, srv.ID)
		if tunSvc.Engine().IsRunning(srv.ID) {
			t.Fatal("expected old running instance stopped after addr change resolve failure")
		}
		if !tunSvc.Engine().IsSupervised(srv.ID) {
			t.Fatal("expected auto_start supervision preserved after addr change resolve failure")
		}

		// 恢复 DNS 并推进时钟，验证保留的监管协程能自动拉起。
		failHost.Store("none.invalid")
		clk.Advance(5 * time.Minute)
		deadline = time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) {
			if got, gerr := tunSvc.GetServer(ctx, srv.ID); gerr == nil && got.Status == string(frpengine.ServerStateRunning) {
				break
			}
			time.Sleep(25 * time.Millisecond)
		}
		if got, _ := tunSvc.GetServer(ctx, srv.ID); got == nil || got.Status != string(frpengine.ServerStateRunning) {
			t.Fatalf("expected preserved supervisor to recover server into running, got %+v", got)
		}

		// 3. auto_start 从 true -> false 卸载监管；再从 false -> true 同步挂载监管。
		if _, err := tunSvc.UpdateServer(ctx, "admin", "127.0.0.1", srv.ID, tunnel.ServerInput{
			Name:       "Wake And Toggle VPS",
			ServerAddr: "unresolvable.example.test",
			ServerPort: port,
			AuthMethod: "token",
			AuthSecret: tokMeta.ID,
			Transport:  frpengine.TransportSpec{Protocol: "tcp", TLS: frpengine.TLSTransport{Enable: &tlsOff}},
			Enabled:    &enabled,
			AutoStart:  &autoFalse,
		}); err != nil {
			t.Fatal(err)
		}
		publishTunnelChanges(t, tunSvc, srv.ID)
		if tunSvc.Engine().IsSupervised(srv.ID) {
			t.Fatal("expected auto_start=false to detach supervision")
		}
		if !tunSvc.Engine().IsRunning(srv.ID) {
			t.Fatal("expected running instance to stay running when toggling auto_start=false")
		}

		if _, err := tunSvc.UpdateServer(ctx, "admin", "127.0.0.1", srv.ID, tunnel.ServerInput{
			Name:       "Wake And Toggle VPS",
			ServerAddr: "unresolvable.example.test",
			ServerPort: port,
			AuthMethod: "token",
			AuthSecret: tokMeta.ID,
			Transport:  frpengine.TransportSpec{Protocol: "tcp", TLS: frpengine.TLSTransport{Enable: &tlsOff}},
			Enabled:    &enabled,
			AutoStart:  &autoTrue,
		}); err != nil {
			t.Fatal(err)
		}
		publishTunnelChanges(t, tunSvc, srv.ID)
		if !tunSvc.Engine().IsSupervised(srv.ID) {
			t.Fatal("expected auto_start=true on running server to attach supervision")
		}
	})

	t.Run("DeleteServer leaves no orphan supervisor even under concurrent StartSupervised", func(t *testing.T) {
		env := setupTunnelTestEnv(t)
		clk := newTunnelFakeClock()

		tokMeta, err := env.secretSvc.Create(ctx, "admin", "127.0.0.1", secret.CreateInput{
			Name: "del-sup-tok", Kind: secret.KindFRP, Value: "test-token",
		})
		if err != nil {
			t.Fatal(err)
		}
		tunSvc, err := tunnel.NewService(tunnel.ServiceConfig{
			App:               env.app,
			DataRootDir:       env.dataRoot,
			NetMgr:            env.netMgr,
			Secrets:           env.secretSvc,
			Snapshots:         env.snapshotSvc,
			MihomoManaged:     env.managedSvc,
			Reconciler:        reconcile.NewExecutor(env.auditSvc),
			Audit:             env.auditSvc,
			UserLookup:        func(string) (string, bool, error) { return "", true, nil },
			EngineClock:       clk,
			ResolveTimeout:    time.Second,
			ResolveInterval:   time.Hour,
			RetryInitialDelay: 5 * time.Minute,
			RetryMaxDelay:     5 * time.Minute,
			RetryJitter:       -1,
			ResolveHostFunc: func(_ context.Context, _ string) ([]netip.Addr, error) {
				return nil, context.DeadlineExceeded
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(tunSvc.Stop)

		enabled := true
		autoTrue := true
		tlsOff := false
		srv, err := tunSvc.CreateServer(ctx, "admin", "127.0.0.1", tunnel.ServerInput{
			Name:       "Delete Orphan Check VPS",
			ServerAddr: "fail-delete.example.test",
			ServerPort: 7000,
			AuthMethod: "token",
			AuthSecret: tokMeta.ID,
			Transport:  frpengine.TransportSpec{Protocol: "tcp", TLS: frpengine.TLSTransport{Enable: &tlsOff}},
			Enabled:    &enabled,
			AutoStart:  &autoTrue,
		})
		if err != nil {
			t.Fatal(err)
		}
		publishTunnelChanges(t, tunSvc, srv.ID)
		if err := tunSvc.Engine().StartSupervised(srv.ID); err != nil {
			t.Fatal(err)
		}
		_ = clk.WaitTimer(t, 2*time.Second)

		if err := tunSvc.DeleteServer(ctx, "admin", "127.0.0.1", srv.ID); err != nil {
			t.Fatalf("DeleteServer failed: %v", err)
		}
		publishTunnelChanges(t, tunSvc, srv.ID)
		if tunSvc.Engine().IsSupervised(srv.ID) || tunSvc.Engine().IsRunning(srv.ID) {
			t.Fatal("expected zero supervisor/instance right after DeleteServer")
		}

		// 即便删除之后并发残留路径再次误调 StartSupervised，loadRuntimeBundle 返回 ErrServerDeleted 后监管协程也必须立即自行退出。
		if err := tunSvc.Engine().StartSupervised(srv.ID); err != nil {
			t.Fatal(err)
		}
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) && tunSvc.Engine().IsSupervised(srv.ID) {
			time.Sleep(15 * time.Millisecond)
		}
		if tunSvc.Engine().IsSupervised(srv.ID) {
			t.Fatal("expected supervisor for deleted server to terminate immediately on ErrServerDeleted")
		}
	})
}
