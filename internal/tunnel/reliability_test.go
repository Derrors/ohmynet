package tunnel_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Derrors/ohmynet/internal/core/secret"
	"github.com/Derrors/ohmynet/internal/tunnel"
	"github.com/Derrors/ohmynet/internal/tunnel/frpengine"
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
	ctx := context.Background()
	env := setupTunnelTestEnv(t)

	// 监听本地静默端口，确保 frpc 在启动期间保持运行，便于观察是否被错误重启。
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, aErr := ln.Accept()
			if aErr != nil {
				return
			}
			go func(conn net.Conn) {
				buf := make([]byte, 64)
				_, _ = conn.Read(buf)
			}(c)
		}
	}()
	port := ln.Addr().(*net.TCPAddr).Port

	var resolveCount atomic.Int32
	ipA := netip.MustParseAddr("127.0.0.1")
	ipB := netip.MustParseAddr("127.0.0.2")

	// 重建一个带有轮询翻转多 A 记录的 tunnel.Service。
	tunSvc, err := tunnel.NewService(tunnel.ServiceConfig{
		App:                 env.app,
		DataRootDir:         env.dataRoot,
		NetMgr:              env.netMgr,
		Secrets:             env.secretSvc,
		MihomoManaged:       env.managedSvc,
		Audit:               env.auditSvc,
		ResolveTimeout:      2 * time.Second,
		ResolveInterval:     time.Hour,
		StartupStableWindow: 100 * time.Millisecond,
		ProxyCheckInterval:  100 * time.Millisecond,
		ReloadDelay:         30 * time.Millisecond,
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
	wantSorted := []string{"127.0.0.1", "127.0.0.2"}
	if !slices.Equal(srv.ResolvedIPs, wantSorted) {
		t.Fatalf("expected resolved_ips sorted %v, got %v", wantSorted, srv.ResolvedIPs)
	}

	if _, err := tunSvc.StartServer(ctx, "admin", "127.0.0.1", srv.ID); err != nil {
		t.Fatalf("StartServer failed: %v", err)
	}
	// 等待一次正常启动稳定
	time.Sleep(80 * time.Millisecond)

	beforeResolves := resolveCount.Load()
	// 连续 4 次刷新（每次 DNS 返回的 A 记录顺序都翻转），不应触发 frpc 重启
	for i := 0; i < 4; i++ {
		tunSvc.RefreshAllServers(ctx)
		time.Sleep(40 * time.Millisecond)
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
		MihomoManaged:       env.managedSvc,
		Audit:               env.auditSvc,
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

	// 删除服务器后，落盘目录与所有私钥文件必须彻底清除
	if err := tunSvc.DeleteServer(ctx, "admin", "127.0.0.1", srv.ID); err != nil {
		t.Fatalf("DeleteServer failed: %v", err)
	}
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
	tunSvc.Start(startCtx)
	if _, err := os.Stat(orphanDir); !os.IsNotExist(err) {
		t.Fatalf("expected orphan frpc directory %s cleaned on Service.Start, stat err=%v", orphanDir, err)
	}
}

func TestStickyTargetIPAndSupervisedAutoStartDeleteNoDeadlock(t *testing.T) {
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
	var failingAttempts atomic.Int32

	tunSvc, err := tunnel.NewService(tunnel.ServiceConfig{
		App:                 env.app,
		DataRootDir:         env.dataRoot,
		NetMgr:              env.netMgr,
		Secrets:             env.secretSvc,
		MihomoManaged:       env.managedSvc,
		Audit:               env.auditSvc,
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
	phase.Store(1)
	if _, err := tunSvc.RestartServer(ctx, "admin", "127.0.0.1", srv.ID); err != nil {
		t.Fatal(err)
	}
	time.Sleep(120 * time.Millisecond)
	if got, _ := lastSelected.Load().(string); got != ipHigh.String() {
		t.Fatalf("phase 1 (sticky target still in set): expected target to remain %s, got %q", ipHigh, got)
	}

	phase.Store(2)
	if _, err := tunSvc.RestartServer(ctx, "admin", "127.0.0.1", srv.ID); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if got, _ := lastSelected.Load().(string); got == ipLow.String() {
			break
		}
		time.Sleep(20 * time.Millisecond)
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

	startCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	tunSvc.Start(startCtx)

	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && failingAttempts.Load() < 3 {
		time.Sleep(20 * time.Millisecond)
	}
	if failingAttempts.Load() < 3 {
		t.Fatalf("expected supervised auto_start server to retry on build failure, got %d attempts", failingAttempts.Load())
	}

	delDone := make(chan error, 1)
	go func() {
		delDone <- tunSvc.DeleteServer(ctx, "admin", "127.0.0.1", failSrv.ID)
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
