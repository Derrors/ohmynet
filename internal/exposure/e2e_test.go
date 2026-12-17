package exposure_test

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Derrors/ohmynet/internal/acme"
	"github.com/Derrors/ohmynet/internal/agent"
	"github.com/Derrors/ohmynet/internal/agentd"
	"github.com/Derrors/ohmynet/internal/agentproto"
	"github.com/Derrors/ohmynet/internal/core/audit"
	"github.com/Derrors/ohmynet/internal/core/reconcile"
	"github.com/Derrors/ohmynet/internal/core/secret"
	"github.com/Derrors/ohmynet/internal/core/snapshot"
	"github.com/Derrors/ohmynet/internal/ddns"
	"github.com/Derrors/ohmynet/internal/ddns/ipsource"
	"github.com/Derrors/ohmynet/internal/ddns/provider"
	"github.com/Derrors/ohmynet/internal/device"
	"github.com/Derrors/ohmynet/internal/exposure"
	"github.com/Derrors/ohmynet/internal/ingress"
	"github.com/Derrors/ohmynet/internal/netx"
	"github.com/Derrors/ohmynet/internal/testutil/pbtest"
	"github.com/Derrors/ohmynet/internal/tunnel"

	proxyproto "github.com/pires/go-proxyproto"
)

type e2eTunnelAgentAdapter struct {
	svc *agent.Service
}

func (a *e2eTunnelAgentAdapter) ResolveLinkedServerConfig(ctx context.Context, agentID string) (*tunnel.AgentLinkedServerSpec, error) {
	cfg, err := a.svc.ResolveLinkedServerConfig(ctx, agentID)
	if err != nil {
		return nil, err
	}
	return &tunnel.AgentLinkedServerSpec{
		AgentID:         cfg.AgentID,
		AgentName:       cfg.AgentName,
		ServerAddr:      cfg.ServerAddr,
		ServerPort:      cfg.ServerPort,
		VhostHTTPSPort:  cfg.VhostHTTPSPort,
		VhostHTTPPort:   cfg.VhostHTTPPort,
		PublicIPv4:      cfg.PublicIPv4,
		PublicIPv6:      cfg.PublicIPv6,
		AuthSecretID:    cfg.AuthSecretID,
		FRPSCACertPEM:   cfg.FRPSCACertPEM,
		FRPSServerName:  cfg.FRPSServerName,
		FRPSCAChangedAt: cfg.FRPSCAChangedAt,
	}, nil
}

func (a *e2eTunnelAgentAdapter) LockAgentLink(agentID string) func() {
	return a.svc.LockAgentLink(agentID)
}

func reserveFreeLoopbackPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserve loopback port: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port
}

func generateTestRootCA(t *testing.T) (*x509.Certificate, *ecdsa.PrivateKey, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "ohmynet-m3d-test-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(caCert)
	return caCert, key, pool
}

func signLeafWithRootCA(t *testing.T, caCert *x509.Certificate, caKey *ecdsa.PrivateKey, domains []string) ([]byte, []byte) {
	t.Helper()
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: domains[0]},
		DNSNames:     domains,
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(7 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(leafKey)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := append(
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caCert.Raw})...,
	)
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	return certPEM, keyPEM
}

// TestInProcessE2EFRPProxyV2IPv6DirectBasicAuthLANOnlyAndDeleteCleanup 实现 M3d §9 #14 进程内端到端测试：
//   - 环境全在回环：fake DNS、进程内 CA 签发器、进程内 agentd（内嵌 frps + vhostHTTPSPort）、
//     真实 frpengine (frpc)、真实 ingress（direct 与 frp PROXY v2 监听均在 127.0.0.1）、真实上游 HTTP 服务；
//   - frp 策略：经 frps vhostHTTPSPort → frpc → ingress frp 监听（PROXY v2）→ 上游，校验 TLS 信任链与上游看到的 XFF；
//   - ipv6 策略（basic_auth）：经 ingress direct 监听（回环代替 IPv6）校验无凭据 401、带凭据 200 及 AAAA 记录；
//   - ipv6 策略（lan_only）：回环访问返回 200，伪造公网客户端源 IP（经 PROXY v2）返回 403；
//   - 删除后所有外部与受管对象清理干净，再次访问失败。
func TestInProcessE2EFRPProxyV2IPv6DirectBasicAuthLANOnlyAndDeleteCleanup(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()

	// 1. 启动真实上游 HTTP 回显服务（回环）
	type echoResp struct {
		Path            string `json:"path"`
		Host            string `json:"host"`
		XForwardedFor   string `json:"x_forwarded_for"`
		XForwardedHost  string `json:"x_forwarded_host"`
		XForwardedProto string `json:"x_forwarded_proto"`
	}
	upstreamSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(echoResp{
			Path:            r.URL.Path,
			Host:            r.Host,
			XForwardedFor:   r.Header.Get("X-Forwarded-For"),
			XForwardedHost:  r.Header.Get("X-Forwarded-Host"),
			XForwardedProto: r.Header.Get("X-Forwarded-Proto"),
		})
	}))
	defer upstreamSrv.Close()
	upHost, upPortStr, _ := net.SplitHostPort(strings.TrimPrefix(upstreamSrv.URL, "http://"))
	var upPort int
	_, _ = fmt.Sscanf(upPortStr, "%d", &upPort)

	// 2. 启动进程内 agentd（带内嵌 frps，全在 127.0.0.1 上，不碰外网）
	agentDir := filepath.Join(t.TempDir(), "agent-data")
	frpsBindPort := reserveFreeLoopbackPort(t)
	frpsVhostHTTPSPort := reserveFreeLoopbackPort(t)
	agentSrv, err := agentd.NewServer(agentd.ServerConfig{
		DataDir:             agentDir,
		ListenAddr:          "127.0.0.1:0",
		FRPSBindAddr:        "127.0.0.1",
		AllowPrivateTargets: true,
		SelfAddrs:           []netip.Addr{netip.MustParseAddr("198.51.100.20")},
		OwnIPsFn:            func() []netip.Addr { return nil },
		HasFamilyFn:         func(ipv6 bool) bool { return !ipv6 },
	})
	if err != nil {
		t.Fatalf("agentd.NewServer: %v", err)
	}
	if err := agentSrv.Start(); err != nil {
		t.Fatalf("agentd.Start: %v", err)
	}
	t.Cleanup(func() { _ = agentSrv.Close(context.Background()) })

	// 3. 初始化完整控制面（PocketBase + Reconciler + ddns/acme/ingress/tunnel/agent/exposure）
	rootDir := t.TempDir()
	app := pbtest.NewAppAt(t, filepath.Join(rootDir, "pb_data"))

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	auditSvc := audit.NewService(app, logger)
	keyBytes := make([]byte, secret.MasterKeySize)
	_, _ = rand.Read(keyBytes)
	mk := &secret.MasterKey{Bytes: keyBytes, Version: 1, Source: "e2e-test"}
	secSvc, err := secret.NewService(app, mk, auditSvc)
	if err != nil {
		t.Fatal(err)
	}
	snapSvc := snapshot.NewServiceWithKey(app, mk)
	reconciler := reconcile.NewExecutor(auditSvc)
	sysNet := &stubSysNet{ipv4: "192.168.1.50", ipv6: "2001:db8:3d::10"}
	netMgr := netx.NewManager(netx.Config{
		Sys:          sysNet,
		DNSUpstreams: []string{"127.0.0.1:1"},
	})

	fakeStore := provider.NewFakeStore()
	reg := provider.NewRegistry(provider.RegistryConfig{
		NetMgr:     netMgr,
		EnableFake: true,
		FakeStore:  fakeStore,
	})
	ipRes := ipsource.NewResolver(netMgr, nil, nil)
	ddnsSvc, err := ddns.NewService(ddns.ServiceConfig{
		App:        app,
		NetMgr:     netMgr,
		Secrets:    secSvc,
		Audit:      auditSvc,
		Reconciler: reconciler,
		Registry:   reg,
		IPResolver: ipRes,
		Logger:     logger,
	})
	if err != nil {
		t.Fatal(err)
	}

	directPort := reserveFreeLoopbackPort(t)
	frpListenPort := reserveFreeLoopbackPort(t)
	ingressSvc, err := ingress.NewService(ingress.ServiceConfig{
		App:           app,
		NetMgr:        netMgr,
		Secrets:       secSvc,
		Audit:         auditSvc,
		Reconciler:    reconciler,
		Logger:        logger,
		AdminHTTPAddr: "127.0.0.1:8787",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ingressSvc.UpdateSettings(ctx, "admin", "127.0.0.1", ingress.Settings{
		DirectListen: []string{fmt.Sprintf("127.0.0.1:%d", directPort)},
		FRPListen:    fmt.Sprintf("127.0.0.1:%d", frpListenPort),
	}); err != nil {
		t.Fatalf("UpdateSettings ingress: %v", err)
	}

	caCert, caKey, caPool := generateTestRootCA(t)
	acmeSvc, err := acme.NewService(acme.ServiceConfig{
		App:              app,
		NetMgr:           netMgr,
		Secrets:          secSvc,
		Audit:            auditSvc,
		Reconciler:       reconciler,
		Registry:         reg,
		DNSProviders:     testACMEDNSProviderAdapter{svc: ddnsSvc},
		IngressHostnames: testACMEIngressHostnameAdapter{svc: ingressSvc},
		Logger:           logger,
		OnCertUpdated: func(c context.Context) error {
			return ingressSvc.ReloadCertificates(c)
		},
		RegisterAccountFunc: func(context.Context, string, string, string, crypto.PrivateKey) (string, error) {
			return "https://e2e-acme.test/acct/1", nil
		},
		IssueFunc: func(_ context.Context, req acme.IssueRequest) (*acme.IssueResult, error) {
			certPEM, keyPEM := signLeafWithRootCA(t, caCert, caKey, req.Domains)
			return &acme.IssueResult{CertPEM: certPEM, KeyPEM: keyPEM}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	ingressSvc.SetCertificateProvider(testIngressCertProviderAdapter{svc: acmeSvc})
	if err := ingressSvc.Start(ctx); err != nil {
		t.Fatalf("ingress.Start: %v", err)
	}
	t.Cleanup(ingressSvc.Stop)

	agentSvc, err := agent.NewService(agent.ServiceConfig{
		App:       app,
		NetMgr:    netMgr,
		Secrets:   secSvc,
		Snapshots: snapSvc,
		Executor:  reconciler,
		Audit:     auditSvc,
		Logger:    logger,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := reconciler.Register(agentSvc); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(agentSvc.Stop)

	tunnelSvc, err := tunnel.NewService(tunnel.ServiceConfig{
		App:                 app,
		DataRootDir:         rootDir,
		NetMgr:              netMgr,
		Secrets:             secSvc,
		Snapshots:           snapSvc,
		AgentProvider:       &e2eTunnelAgentAdapter{svc: agentSvc},
		Reconciler:          reconciler,
		Audit:               auditSvc,
		UserLookup:          func(string) (string, bool, error) { return "", true, nil },
		Logger:              logger,
		ReloadDelay:         30 * time.Millisecond,
		StartupStableWindow: 150 * time.Millisecond,
		ProxyCheckInterval:  50 * time.Millisecond,
		ResolveHostFunc: func(_ context.Context, _ string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
		},
		SelectLocalIPFunc: func(_ netip.Addr) (netip.Addr, error) {
			return netip.MustParseAddr("127.0.0.1"), nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(tunnelSvc.Stop)
	agentSvc.SetFRPServerRefChecker(tunnelSvc.CheckAgentReferences)
	agentSvc.SetOnFRPSConfigApplied(tunnelSvc.OnAgentFRPSConfigApplied)

	// 4. 配对 agent 并下发含 vhostHTTPSPort 的 frps 配置，联动启动 frpc
	paired, err := agentSvc.PairAgent(ctx, "admin", "127.0.0.1", agent.PairInput{
		Name:       "e2e-agent",
		URL:        "https://" + agentSrv.Addr(),
		SPKISHA256: agentSrv.SPKIFingerprint(),
		PairCode:   agentSrv.InitialPairCode(),
	})
	if err != nil {
		t.Fatalf("agentSvc.PairAgent: %v", err)
	}
	frpTokSec, err := secSvc.Create(ctx, "admin", "127.0.0.1", secret.CreateInput{
		Name:  "e2e-frps-token",
		Kind:  secret.KindFRP,
		Value: "e2e-frp-shared-secret-token-0123456789",
	})
	if err != nil {
		t.Fatalf("create frps token secret: %v", err)
	}
	if _, err := agentSvc.SaveDesiredFRPSConfig(ctx, "admin", "127.0.0.1", paired.ID, agent.DesiredFRPSConfigInput{
		Config: agentproto.FRPSConfig{
			BindPort:       frpsBindPort,
			VhostHTTPSPort: frpsVhostHTTPSPort,
			AllowPorts:     []agentproto.PortRange{{Start: 17000, End: 18000}},
		},
		AuthTokenSecretID: frpTokSec.ID,
	}); err != nil {
		t.Fatalf("SaveDesiredFRPSConfig: %v", err)
	}
	frpsPlan, err := agentSvc.PreviewFRPSConfig(ctx, paired.ID)
	if err != nil {
		t.Fatalf("PreviewFRPSConfig: %v", err)
	}
	if _, err := agentSvc.ApplyFRPSPlan(ctx, "admin", "127.0.0.1", paired.ID, frpsPlan.PlanID); err != nil {
		t.Fatalf("ApplyFRPSPlan: %v", err)
	}
	en := true
	frpSrv, err := tunnelSvc.CreateServer(ctx, "admin", "127.0.0.1", tunnel.ServerInput{
		Name:    "e2e-vps",
		AgentID: paired.ID,
		Enabled: &en,
	})
	if err != nil {
		t.Fatalf("CreateServer linked to agent: %v", err)
	}
	tunPlan, err := tunnelSvc.PreviewPendingChanges(ctx, "admin", frpSrv.ID)
	if err != nil {
		t.Fatalf("PreviewPendingChanges: %v", err)
	}
	if _, err := tunnelSvc.ApplyPendingPlan(ctx, "admin", "127.0.0.1", tunPlan.PlanID); err != nil {
		t.Fatalf("ApplyPendingPlan: %v", err)
	}
	if _, err := tunnelSvc.StartServer(ctx, "admin", "127.0.0.1", frpSrv.ID); err != nil {
		t.Fatalf("StartServer: %v", err)
	}
	waitUntil(t, 10*time.Second, "frp server running", func() bool {
		return tunnelSvc.IsServerRunning(frpSrv.ID)
	})

	devSvc, err := device.NewService(device.ServiceConfig{App: app, Audit: auditSvc, Logger: logger})
	if err != nil {
		t.Fatal(err)
	}
	ndStub := &stubNetdiag{}
	ndStub.setProfile(time.Now().UTC(), true, "e2e loopback ipv6")
	ndStub.setPort(directPort, true, time.Now().UTC())
	mihomoStub := newStubMihomoManaged()

	expSvc, err := exposure.NewService(exposure.ServiceConfig{
		App:           app,
		Reconciler:    reconciler,
		Audit:         auditSvc,
		Logger:        logger,
		Secrets:       secSvc,
		Devices:       devSvc,
		DDNS:          ddnsSvc,
		ACME:          acmeSvc,
		Ingress:       ingressSvc,
		Tunnel:        tunnelSvc,
		Agent:         agentSvc,
		Netdiag:       ndStub,
		MihomoManaged: mihomoStub,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(expSvc.Stop)

	// 5. 准备 DNS 服务商、ACME 账户、Basic Auth 密钥与内网 Service
	zones := []string{"m3d.test"}
	dnsProv, err := ddnsSvc.CreateProvider(ctx, "admin", "127.0.0.1", ddns.ProviderInput{
		Name:  "e2e-fake-dns",
		Type:  provider.TypeFake,
		Zones: &zones,
	})
	if err != nil {
		t.Fatal(err)
	}
	acmeAcc, err := acmeSvc.CreateAccount(ctx, "admin", "127.0.0.1", acme.AccountInput{
		CA:           acme.CACustom,
		DirectoryURL: "https://127.0.0.1:14000/dir",
		Email:        "e2e@m3d.test",
	})
	if err != nil {
		t.Fatal(err)
	}
	baSec, err := secSvc.Create(ctx, "admin", "127.0.0.1", secret.CreateInput{
		Name:  "e2e-basic-auth",
		Kind:  secret.KindBasicAuth,
		Value: "tester:e2e-pass-123",
	})
	if err != nil {
		t.Fatal(err)
	}
	svcDTO, err := expSvc.CreateService(ctx, "admin", "127.0.0.1", exposure.ServiceInput{
		Name:   "echo-upstream",
		Scheme: "http",
		Host:   upHost,
		Port:   upPort,
	})
	if err != nil {
		t.Fatal(err)
	}

	applyJob := func(t *testing.T, expID, action string) *exposure.JobDTO {
		t.Helper()
		prev, err := expSvc.PreviewPlan(ctx, "admin", expID, action)
		if err != nil {
			t.Fatalf("PreviewPlan(%s, %s): %v", expID, action, err)
		}
		acc, err := expSvc.ApplyPlan(ctx, "admin", "127.0.0.1", expID, prev.PlanID, exposure.ApplyRequest{})
		if err != nil {
			t.Fatalf("ApplyPlan(%s, %s): %v", expID, action, err)
		}
		var job *exposure.JobDTO
		waitUntil(t, 15*time.Second, "exposure job done", func() bool {
			j, jErr := expSvc.GetJob(acc.JobID)
			if jErr == nil && j.Status != exposure.JobStatusRunning {
				job = j
				return true
			}
			return false
		})
		if job == nil || job.Status != exposure.JobStatusSucceeded {
			t.Fatalf("job(%s, %s) failed: %+v", expID, action, job)
		}
		return job
	}

	newHTTPSClient := func(serverName, dialAddr string) *http.Client {
		return &http.Client{
			Timeout: 5 * time.Second,
			Transport: &http.Transport{
				TLSClientConfig: &tls.Config{
					RootCAs:    caPool,
					ServerName: serverName,
				},
				DialContext: func(dctx context.Context, _, _ string) (net.Conn, error) {
					var d net.Dialer
					return d.DialContext(dctx, "tcp", dialAddr)
				},
			},
		}
	}

	// =========================================================================
	// Case A: frp 策略（tls=acme, access=public）
	// 路径：HTTPS 客户端 -> 127.0.0.1:<frpsVhostHTTPSPort> -> frpc -> ingress frp 监听 (PROXY v2) -> 上游
	// =========================================================================
	expFRP, err := expSvc.CreateExposure(ctx, "admin", "127.0.0.1", exposure.ExposureInput{
		Service:     svcDTO.ID,
		Hostname:    "frp-e2e.m3d.test",
		Strategy:    exposure.StrategyFRP,
		TLSMode:     exposure.TLSModeACME,
		Access:      exposure.AccessPublic,
		FRPServer:   frpSrv.ID,
		DNSProvider: dnsProv.ID,
		ACMEAccount: acmeAcc.ID,
	})
	if err != nil {
		t.Fatalf("CreateExposure frp: %v", err)
	}
	applyJob(t, expFRP.ID, exposure.PlanActionApply)

	frpClient := newHTTPSClient("frp-e2e.m3d.test", fmt.Sprintf("127.0.0.1:%d", frpsVhostHTTPSPort))
	var frpEcho echoResp
	waitUntil(t, 10*time.Second, "frp HTTPS proxy reachable", func() bool {
		resp, reqErr := frpClient.Get("https://frp-e2e.m3d.test/via-frp")
		if reqErr != nil {
			return false
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return false
		}
		return json.NewDecoder(resp.Body).Decode(&frpEcho) == nil
	})
	if frpEcho.Path != "/via-frp" || frpEcho.XForwardedHost != "frp-e2e.m3d.test" || frpEcho.XForwardedProto != "https" {
		t.Fatalf("unexpected frp echo response: %+v", frpEcho)
	}
	if !strings.Contains(frpEcho.XForwardedFor, "127.0.0.1") {
		t.Fatalf("expected X-Forwarded-For to contain client IP 127.0.0.1 via PROXY v2, got %q", frpEcho.XForwardedFor)
	}
	if snap := fakeStore.SnapshotAll()[dnsProv.ID]; len(snap) != 1 || snap[0].Type != "A" || snap[0].Value != "198.51.100.20" {
		t.Fatalf("expected fake DNS A=198.51.100.20, got %+v", snap)
	}

	// =========================================================================
	// Case B: ipv6 策略（tls=acme, access=basic_auth），经 ingress direct 监听验证 401/200 与 AAAA 记录
	// =========================================================================
	expV6Auth, err := expSvc.CreateExposure(ctx, "admin", "127.0.0.1", exposure.ExposureInput{
		Service:     svcDTO.ID,
		Hostname:    "v6-auth.m3d.test",
		Strategy:    exposure.StrategyIPv6,
		TLSMode:     exposure.TLSModeACME,
		Access:      exposure.AccessBasicAuth,
		BasicAuth:   baSec.ID,
		DNSProvider: dnsProv.ID,
		ACMEAccount: acmeAcc.ID,
	})
	if err != nil {
		t.Fatalf("CreateExposure ipv6 basic_auth: %v", err)
	}
	applyJob(t, expV6Auth.ID, exposure.PlanActionApply)

	directClient := newHTTPSClient("v6-auth.m3d.test", fmt.Sprintf("127.0.0.1:%d", directPort))
	resp401, err := directClient.Get("https://v6-auth.m3d.test/secret")
	if err != nil {
		t.Fatalf("direct GET without auth: %v", err)
	}
	_ = resp401.Body.Close()
	if resp401.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 without basic_auth credentials, got %d", resp401.StatusCode)
	}

	authReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://v6-auth.m3d.test/secret", nil)
	authReq.SetBasicAuth("tester", "e2e-pass-123")
	resp200, err := directClient.Do(authReq)
	if err != nil {
		t.Fatalf("direct GET with basic_auth: %v", err)
	}
	defer resp200.Body.Close()
	if resp200.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 with valid basic_auth credentials, got %d", resp200.StatusCode)
	}
	var v6Echo echoResp
	if err := json.NewDecoder(resp200.Body).Decode(&v6Echo); err != nil || v6Echo.Path != "/secret" {
		t.Fatalf("unexpected direct ipv6 echo: %+v err=%v", v6Echo, err)
	}

	// =========================================================================
	// Case C: ipv6 策略（tls=acme, access=lan_only）：统一局域网直连判定下，回环地址与 frp 监听均返回 403
	// =========================================================================
	expLAN, err := expSvc.CreateExposure(ctx, "admin", "127.0.0.1", exposure.ExposureInput{
		Service:     svcDTO.ID,
		Hostname:    "lan-only.m3d.test",
		Strategy:    exposure.StrategyIPv6,
		TLSMode:     exposure.TLSModeACME,
		Access:      exposure.AccessLANOnly,
		DNSProvider: dnsProv.ID,
		ACMEAccount: acmeAcc.ID,
	})
	if err != nil {
		t.Fatalf("CreateExposure lan_only: %v", err)
	}
	applyJob(t, expLAN.ID, exposure.PlanActionApply)

	ownedLANRoutes, err := ingressSvc.ListOwned(ctx, exposure.OwnerKey(expLAN.ID))
	if err != nil || len(ownedLANRoutes) != 1 || ownedLANRoutes[0].Access != ingress.AccessLANOnly {
		t.Fatalf("expected 1 owned lan_only ingress route, got %+v err=%v", ownedLANRoutes, err)
	}

	// 回环地址视为本机转发来源，不再视作局域网对端；TLS 握手正常完成但返回 403
	lanClient := newHTTPSClient("lan-only.m3d.test", fmt.Sprintf("127.0.0.1:%d", directPort))
	respLANLoopback, err := lanClient.Get("https://lan-only.m3d.test/lan-loopback")
	if err != nil {
		t.Fatalf("direct GET lan_only from loopback: %v", err)
	}
	_ = respLANLoopback.Body.Close()
	if respLANLoopback.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for lan_only from loopback under unified LAN peer policy, got %d", respLANLoopback.StatusCode)
	}

	pubClient := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				RootCAs:    caPool,
				ServerName: "lan-only.m3d.test",
			},
			DialContext: func(dctx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				raw, dErr := d.DialContext(dctx, "tcp", fmt.Sprintf("127.0.0.1:%d", frpListenPort))
				if dErr != nil {
					return nil, dErr
				}
				hdr := &proxyproto.Header{
					Version:           2,
					Command:           proxyproto.PROXY,
					TransportProtocol: proxyproto.TCPv4,
					SourceAddr:        &net.TCPAddr{IP: net.ParseIP("198.51.100.77"), Port: 54321},
					DestinationAddr:   &net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: frpListenPort},
				}
				if _, wErr := hdr.WriteTo(raw); wErr != nil {
					_ = raw.Close()
					return nil, wErr
				}
				return raw, nil
			},
		},
	}
	respLAN403, err := pubClient.Get("https://lan-only.m3d.test/lan-blocked")
	if err != nil {
		t.Fatalf("frp PROXY v2 GET lan_only: %v", err)
	}
	_ = respLAN403.Body.Close()
	if respLAN403.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for lan_only over frp/public IP, got %d", respLAN403.StatusCode)
	}

	// =========================================================================
	// Case D: 删除 frp Exposure 后全部资源清理干净，再次经 frps 访问失败
	// =========================================================================
	frpOwner := exposure.OwnerKey(expFRP.ID)
	applyJob(t, expFRP.ID, exposure.PlanActionDelete)

	if certs, _ := acmeSvc.ListOwned(ctx, frpOwner); len(certs) != 0 {
		t.Fatalf("expected 0 owned certs after delete, got %d", len(certs))
	}
	if routes, _ := ingressSvc.ListOwned(ctx, frpOwner); len(routes) != 0 {
		t.Fatalf("expected 0 owned routes after delete, got %d", len(routes))
	}
	if proxies, _ := tunnelSvc.ListOwned(ctx, frpOwner); len(proxies) != 0 {
		t.Fatalf("expected 0 owned proxies after delete, got %d", len(proxies))
	}
	if recs, _ := ddnsSvc.ListOwned(frpOwner); len(recs) != 0 {
		t.Fatalf("expected 0 owned dns records after delete, got %d", len(recs))
	}
	for _, r := range fakeStore.SnapshotAll()[dnsProv.ID] {
		if r.Name == "frp-e2e.m3d.test" {
			t.Fatalf("expected frp-e2e.m3d.test deleted from fake DNS, still found: %+v", r)
		}
	}
	waitUntil(t, 8*time.Second, "deleted frp proxy unreachable", func() bool {
		c := newHTTPSClient("frp-e2e.m3d.test", fmt.Sprintf("127.0.0.1:%d", frpsVhostHTTPSPort))
		resp, reqErr := c.Get("https://frp-e2e.m3d.test/after-delete")
		if reqErr != nil {
			return true
		}
		_ = resp.Body.Close()
		return resp.StatusCode != http.StatusOK
	})
	if _, err := expSvc.GetExposure(ctx, expFRP.ID); !errors.Is(err, exposure.ErrNotFound) {
		t.Fatalf("expected deleted exposure ErrNotFound, got %v", err)
	}
}

func waitUntil(t *testing.T, timeout time.Duration, desc string, fn func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if fn() {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for: %s", desc)
}
