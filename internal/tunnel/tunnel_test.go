package tunnel_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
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
	"github.com/Derrors/ohmynet/internal/core/auth"
	"github.com/Derrors/ohmynet/internal/core/collections"
	"github.com/Derrors/ohmynet/internal/core/reconcile"
	"github.com/Derrors/ohmynet/internal/core/secret"
	"github.com/Derrors/ohmynet/internal/core/snapshot"
	"github.com/Derrors/ohmynet/internal/mihomo"
	"github.com/Derrors/ohmynet/internal/mihomo/managed"
	"github.com/Derrors/ohmynet/internal/netx"
	"github.com/Derrors/ohmynet/internal/testutil/pbtest"
	"github.com/Derrors/ohmynet/internal/tunnel"
	"github.com/Derrors/ohmynet/internal/tunnel/frpengine"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
	v1 "github.com/fatedier/frp/pkg/config/v1"
	frpserver "github.com/fatedier/frp/server"
)

type tunnelTestEnv struct {
	app         *core.BaseApp
	dataRoot    string
	auditSvc    *audit.Service
	authSvc     *auth.Service
	secretSvc   *secret.Service
	snapshotSvc *snapshot.Service
	reconciler  *reconcile.Executor
	mihomoSvc   *mihomo.Service
	managedSvc  *managed.Service
	tunnelSvc   *tunnel.Service
	netMgr      *netx.Manager

	dnsMu      sync.Mutex
	dnsMap     map[string][]netip.Addr
	dnsErrs    map[string]error
	dnsEntered atomic.Pointer[chan struct{}]
}

type noopProxyStateBridge struct{}

func (noopProxyStateBridge) GetProxyState(_ context.Context, _ string) (managed.ProxyInstanceState, error) {
	return managed.ProxyInstanceState{ProxyMode: "off"}, nil
}
func (noopProxyStateBridge) AdvanceProxyApplySHA(_ context.Context, _, _, _ string) error {
	return nil
}
func (noopProxyStateBridge) SaveProxyFullApplyState(_ context.Context, _, _ string, _ *managed.ProxyApplyState) error {
	return nil
}
func (noopProxyStateBridge) RecordApplyWarnings(_ context.Context, _ string, _ []reconcile.StepWarning, _ managed.ApplyWarningsBaseline) error {
	return nil
}

func setupTunnelTestEnv(t *testing.T) *tunnelTestEnv {
	t.Helper()
	dataRoot := t.TempDir()
	pbData := filepath.Join(dataRoot, "pb_data")
	app := pbtest.NewAppAt(t, pbData)

	auditSvc := audit.NewService(app, nil)
	authSvc := auth.NewService(app, auditSvc, nil)
	keyBytes := make([]byte, secret.MasterKeySize)
	if _, err := rand.Read(keyBytes); err != nil {
		t.Fatal(err)
	}
	mk := &secret.MasterKey{Bytes: keyBytes, Version: 1, Source: "test"}
	secSvc, err := secret.NewService(app, mk, auditSvc)
	if err != nil {
		t.Fatal(err)
	}
	snapSvc := snapshot.NewServiceWithKey(app, mk)
	recExec := reconcile.NewExecutor(auditSvc)
	netMgr := netx.NewManager(netx.Config{
		OverrideSourceV4: netip.MustParseAddr("192.0.2.10"),
		OverrideSourceV6: netip.MustParseAddr("2001:db8::10"),
	})

	mihomoSvc, err := mihomo.NewService(mihomo.ServiceConfig{
		App:     app,
		NetMgr:  netMgr,
		Secrets: secSvc,
		Audit:   auditSvc,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(mihomoSvc.Stop)

	managedSvc, err := managed.NewService(managed.ServiceConfig{
		App:        app,
		NetMgr:     netMgr,
		Secrets:    secSvc,
		Snapshots:  snapSvc,
		Audit:      auditSvc,
		Reconciler: recExec,
		ProxyState: noopProxyStateBridge{},
	})
	if err != nil {
		t.Fatal(err)
	}

	env := &tunnelTestEnv{
		app:         app,
		dataRoot:    dataRoot,
		auditSvc:    auditSvc,
		authSvc:     authSvc,
		secretSvc:   secSvc,
		snapshotSvc: snapSvc,
		reconciler:  recExec,
		mihomoSvc:   mihomoSvc,
		managedSvc:  managedSvc,
		netMgr:      netMgr,
		dnsMap: map[string][]netip.Addr{
			"frps.example.test":  {netip.MustParseAddr("198.51.100.10")},
			"frps2.example.test": {netip.MustParseAddr("198.51.100.20")},
			"fake.example.test":  {netip.MustParseAddr("198.18.0.55")},
		},
		dnsErrs: map[string]error{},
	}

	tunSvc, err := tunnel.NewService(tunnel.ServiceConfig{
		App:                 app,
		DataRootDir:         dataRoot,
		NetMgr:              netMgr,
		Secrets:             secSvc,
		Snapshots:           snapSvc,
		MihomoManaged:       managedSvc,
		Reconciler:          recExec,
		Audit:               auditSvc,
		UserLookup:          authSvc.LookupUserTokenKey,
		ResolveTimeout:      2 * time.Second,
		ResolveInterval:     time.Hour,
		StartupStableWindow: 150 * time.Millisecond,
		ProxyCheckInterval:  100 * time.Millisecond,
		ReloadDelay:         50 * time.Millisecond,
		ResolveHostFunc: func(_ context.Context, host string) ([]netip.Addr, error) {
			if ip, err := netip.ParseAddr(host); err == nil {
				return []netip.Addr{ip.Unmap()}, nil
			}
			if chPtr := env.dnsEntered.Swap(nil); chPtr != nil {
				close(*chPtr)
			}
			env.dnsMu.Lock()
			defer env.dnsMu.Unlock()
			if err, hasErr := env.dnsErrs[host]; hasErr {
				return nil, err
			}
			if ips, ok := env.dnsMap[host]; ok {
				return append([]netip.Addr(nil), ips...), nil
			}
			return nil, fmt.Errorf("NXDOMAIN %s", host)
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(tunSvc.Stop)
	env.tunnelSvc = tunSvc

	mihomoSvc.RegisterHooks(mihomo.InstanceHooks{
		OnInstanceChanged: tunSvc.OnMihomoInstanceChanged,
		OnAfterDelete:     managedSvc.OnAfterDeleteInstance,
	})
	secSvc.RegisterRefCheckerForTest(mihomoSvc.FindSecretReferences)
	secSvc.RegisterRefCheckerForTest(tunSvc.FindSecretReferences)

	return env
}

func publishTunnelChanges(t *testing.T, svc *tunnel.Service, serverID string) *tunnel.TunnelPlanApplyResponse {
	t.Helper()
	ctx := context.Background()
	preview, err := svc.PreviewPendingChanges(ctx, "admin", serverID)
	if err != nil {
		t.Fatalf("PreviewPendingChanges(%q): %v", serverID, err)
	}
	if preview.Noop {
		return nil
	}
	resp, err := svc.ApplyPendingPlan(ctx, "admin", "127.0.0.1", preview.PlanID)
	if err != nil {
		t.Fatalf("ApplyPendingPlan(%q): %v", preview.PlanID, err)
	}
	return resp
}

func (e *tunnelTestEnv) createFRPSecret(t *testing.T, name, value string) string {
	t.Helper()
	meta, err := e.secretSvc.Create(context.Background(), "admin", "127.0.0.1", secret.CreateInput{
		Name:  name,
		Kind:  secret.KindFRP,
		Value: value,
	})
	if err != nil {
		t.Fatalf("create frp secret %q: %v", name, err)
	}
	return meta.ID
}

func (e *tunnelTestEnv) createMihomoInstance(t *testing.T, name string, manageConfig, autoApplyOwned bool) (*mihomo.InstanceDTO, string) {
	t.Helper()
	cfgPath := filepath.Join(e.dataRoot, name+"-config.yaml")
	initialYAML := "port: 7890\ntun:\n  enable: true\n  stack: system\n"
	if err := os.WriteFile(cfgPath, []byte(initialYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	mockMihomo := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/configs" && r.Method == http.MethodPut {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"version":"1.19.0"}`))
	}))
	t.Cleanup(mockMihomo.Close)

	inst, err := e.mihomoSvc.CreateInstance(context.Background(), "admin", "127.0.0.1", mihomo.InstanceInput{
		Name:           name,
		ControllerURL:  mockMihomo.URL,
		Enabled:        boolPtr(true),
		CollectTraffic: boolPtr(false),
		ManageConfig:   boolPtr(manageConfig),
		AutoApplyOwned: boolPtr(autoApplyOwned),
		ConfigPath:     mihomo.OptionalString{Set: true, Value: cfgPath},
	})
	if err != nil {
		t.Fatalf("create mihomo instance %q: %v", name, err)
	}
	return inst, cfgPath
}

func boolPtr(v bool) *bool { return &v }

// TestRuntimeRestrictionsAndLocalTargetLiteralValidation 覆盖运行期禁用项与本地目标地址校验。
func TestRuntimeRestrictionsAndLocalTargetLiteralValidation(t *testing.T) {
	env := setupTunnelTestEnv(t)
	ctx := context.Background()

	for _, tc := range []struct {
		name string
		in   tunnel.ServerInput
	}{
		{"kcp protocol", tunnel.ServerInput{Name: "s-kcp", ServerAddr: "frps.example.test", ServerPort: 7000, AuthMethod: "none", Transport: frpengine.TransportSpec{Protocol: "kcp"}}},
		{"quic protocol", tunnel.ServerInput{Name: "s-quic", ServerAddr: "frps.example.test", ServerPort: 7000, AuthMethod: "none", Transport: frpengine.TransportSpec{Protocol: "quic"}}},
		{"oidc auth", tunnel.ServerInput{Name: "s-oidc", ServerAddr: "frps.example.test", ServerPort: 7000, AuthMethod: "oidc"}},
		{"proxyURL forbidden", tunnel.ServerInput{Name: "s-px", ServerAddr: "frps.example.test", ServerPort: 7000, AuthMethod: "none", Transport: frpengine.TransportSpec{Protocol: "tcp", ProxyURL: "http://127.0.0.1:7890"}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := env.tunnelSvc.CreateServer(ctx, "admin", "127.0.0.1", tc.in); err == nil {
				t.Fatalf("expected error for %s, got nil", tc.name)
			}
		})
	}

	srv, err := env.tunnelSvc.CreateServer(ctx, "admin", "127.0.0.1", tunnel.ServerInput{
		Name:       "valid-srv",
		ServerAddr: "frps.example.test",
		ServerPort: 7000,
		AuthMethod: "none",
	})
	if err != nil {
		t.Fatalf("create valid server: %v", err)
	}

	for _, tc := range []struct {
		name string
		in   tunnel.ProxyInput
	}{
		{"xtcp proxy", tunnel.ProxyInput{Name: "p-xtcp", ProxyType: "xtcp", LocalIP: "127.0.0.1", LocalPort: 22}},
		{"http_proxy plugin", tunnel.ProxyInput{Name: "p-hp", ProxyType: "tcp", RemotePort: 6001, Plugin: map[string]any{"type": "http_proxy"}}},
		{"socks5 plugin", tunnel.ProxyInput{Name: "p-s5", ProxyType: "tcp", RemotePort: 6002, Plugin: map[string]any{"type": "socks5"}}},
		{"hostname local_ip", tunnel.ProxyInput{Name: "p-host", ProxyType: "tcp", LocalIP: "nas.lan.example.test", LocalPort: 80, RemotePort: 6003}},
		{"hostname plugin localAddr", tunnel.ProxyInput{Name: "p-plug-host", ProxyType: "https", CustomDomains: []string{"a.example.test"}, Plugin: map[string]any{"type": "https2http", "localAddr": "backend.example.test:8080"}}},
		{"relative static_file localPath", tunnel.ProxyInput{Name: "p-rel", ProxyType: "tcp", RemotePort: 6004, Plugin: map[string]any{"type": "static_file", "localPath": "relative/dir"}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := env.tunnelSvc.CreateProxy(ctx, "admin", "127.0.0.1", srv.ID, tc.in); err == nil {
				t.Fatalf("expected error for %s, got nil", tc.name)
			}
		})
	}

	if _, err := env.tunnelSvc.CreateProxy(ctx, "admin", "127.0.0.1", srv.ID, tunnel.ProxyInput{
		Name: "ok-localhost", ProxyType: "tcp", LocalIP: "localhost", LocalPort: 8080, RemotePort: 6010,
	}); err != nil {
		t.Fatalf("localhost local_ip should be accepted: %v", err)
	}
	if _, err := env.tunnelSvc.CreateProxy(ctx, "admin", "127.0.0.1", srv.ID, tunnel.ProxyInput{
		Name: "ok-ipv6-plugin", ProxyType: "https", CustomDomains: []string{"v6.example.test"},
		Plugin: map[string]any{"type": "https2http", "localAddr": "[::1]:8080"},
	}); err != nil {
		t.Fatalf("[::1]:8080 plugin localAddr should be accepted: %v", err)
	}

	if _, err := env.tunnelSvc.CreateVisitor(ctx, "admin", "127.0.0.1", srv.ID, tunnel.VisitorInput{
		Name: "v-xtcp", VisitorType: "xtcp", ServerName: "nas", BindAddr: "127.0.0.1", BindPort: 6100,
	}); err == nil {
		t.Fatal("expected xtcp visitor to be rejected when enabled")
	}
	if _, err := env.tunnelSvc.CreateVisitor(ctx, "admin", "127.0.0.1", srv.ID, tunnel.VisitorInput{
		Name: "v-host", VisitorType: "stcp", ServerName: "nas", BindAddr: "local.example.test", BindPort: 6101,
	}); err == nil {
		t.Fatal("expected hostname bind_addr visitor to be rejected")
	}
}

// TestPlaintextSecretSentinelRejectionRefCheckerAndCascadeCleanup 验证明文密钥拒绝、引用检查与级联清理。
func TestPlaintextSecretSentinelRejectionRefCheckerAndCascadeCleanup(t *testing.T) {
	env := setupTunnelTestEnv(t)
	ctx := context.Background()
	const sentinel = "Q3-SUPER-SECRET-SENTINEL-998877"

	wrongSec, err := env.secretSvc.Create(ctx, "admin", "127.0.0.1", secret.CreateInput{
		Name: "not-frp-sec", Kind: secret.KindGeneric, Value: "abc",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := env.tunnelSvc.CreateServer(ctx, "admin", "127.0.0.1", tunnel.ServerInput{
		Name: "bad-scope", ServerAddr: "frps.example.test", ServerPort: 7000, AuthMethod: "token", AuthSecret: wrongSec.ID,
	}); !errors.Is(err, secret.ErrScopeMismatch) {
		t.Fatalf("expected ErrScopeMismatch for generic secret, got %v", err)
	}

	if _, err := env.tunnelSvc.CreateServer(ctx, "admin", "127.0.0.1", tunnel.ServerInput{
		Name: "srv-plain-auth", ServerAddr: "frps.example.test", ServerPort: 7000, AuthMethod: "none",
		AuthConfig: map[string]any{"token": sentinel},
	}); !errors.Is(err, tunnel.ErrPlaintextSecret) || strings.Contains(err.Error(), sentinel) {
		t.Fatalf("expected ErrPlaintextSecret without sentinel, got %v", err)
	}
	if _, err := env.tunnelSvc.CreateServer(ctx, "admin", "127.0.0.1", tunnel.ServerInput{
		Name: "srv-plain-key", ServerAddr: "frps.example.test", ServerPort: 7000, AuthMethod: "none",
		TLSClientCert: "-----BEGIN PRIVATE KEY-----\n" + sentinel + "\n-----END PRIVATE KEY-----",
	}); !errors.Is(err, tunnel.ErrPlaintextSecret) || strings.Contains(err.Error(), sentinel) {
		t.Fatalf("expected ErrPlaintextSecret for private key in tls_client_cert without sentinel, got %v", err)
	}

	sharedAuthSec := env.createFRPSecret(t, "s-shared-auth", "tok-shared")
	tlsKeySec := env.createFRPSecret(t, "s-tls-key", "-----BEGIN PRIVATE KEY-----\nTEST\n-----END PRIVATE KEY-----")
	proxySK := env.createFRPSecret(t, "s-proxy-sk", "sk-1")
	proxyHTTPPwd := env.createFRPSecret(t, "s-proxy-http-pwd", "http-pwd-1")
	proxyPlugPwd := env.createFRPSecret(t, "s-proxy-plug-pwd", "plug-pwd-1")
	proxyPlugKey := env.createFRPSecret(t, "s-proxy-plug-key", "-----BEGIN PRIVATE KEY-----\nPLUG\n-----END PRIVATE KEY-----")
	visitorSK := env.createFRPSecret(t, "s-visitor-sk", "vsk-1")

	srv1, err := env.tunnelSvc.CreateServer(ctx, "admin", "127.0.0.1", tunnel.ServerInput{
		Name: "srv1", ServerAddr: "frps.example.test", ServerPort: 7000,
		AuthMethod: "token", AuthSecret: sharedAuthSec, TLSClientKey: tlsKeySec,
	})
	if err != nil {
		t.Fatal(err)
	}
	_, err = env.tunnelSvc.CreateServer(ctx, "admin", "127.0.0.1", tunnel.ServerInput{
		Name: "srv2", ServerAddr: "frps2.example.test", ServerPort: 7000,
		AuthMethod: "token", AuthSecret: sharedAuthSec,
	})
	if err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name string
		in   tunnel.ProxyInput
	}{
		{"options httpPassword", tunnel.ProxyInput{
			Name: "p-bad1", ProxyType: "http", LocalIP: "127.0.0.1", LocalPort: 80, CustomDomains: []string{"bad1.example.test"},
			Options: map[string]any{"httpPassword": sentinel},
		}},
		{"plugin httpPasswd", tunnel.ProxyInput{
			Name: "p-bad2", ProxyType: "tcp", RemotePort: 6020,
			Plugin: map[string]any{"type": "static_file", "localPath": "/tmp", "httpPasswd": sentinel},
		}},
		{"plugin keyPath", tunnel.ProxyInput{
			Name: "p-bad3", ProxyType: "https", CustomDomains: []string{"bad3.example.test"},
			Plugin: map[string]any{"type": "https2http", "localAddr": "127.0.0.1:80", "keyPath": sentinel},
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, perr := env.tunnelSvc.CreateProxy(ctx, "admin", "127.0.0.1", srv1.ID, tc.in)
			if !errors.Is(perr, tunnel.ErrPlaintextSecret) {
				t.Fatalf("expected ErrPlaintextSecret, got %v", perr)
			}
			if strings.Contains(perr.Error(), sentinel) {
				t.Fatalf("error leaked sentinel value: %v", perr)
			}
		})
	}

	pHTTP, err := env.tunnelSvc.CreateProxy(ctx, "admin", "127.0.0.1", srv1.ID, tunnel.ProxyInput{
		Name: "web", ProxyType: "http", LocalIP: "127.0.0.1", LocalPort: 8080,
		CustomDomains: []string{"web.example.test"}, HTTPPassword: proxyHTTPPwd,
		Options: map[string]any{"httpUser": "alice"},
	})
	if err != nil {
		t.Fatal(err)
	}
	_, err = env.tunnelSvc.CreateProxy(ctx, "admin", "127.0.0.1", srv1.ID, tunnel.ProxyInput{
		Name: "stcp-nas", ProxyType: "stcp", LocalIP: "127.0.0.1", LocalPort: 5000, SecretKey: proxySK,
	})
	if err != nil {
		t.Fatal(err)
	}
	_, err = env.tunnelSvc.CreateProxy(ctx, "admin", "127.0.0.1", srv1.ID, tunnel.ProxyInput{
		Name: "files", ProxyType: "tcp", RemotePort: 6030,
		Plugin:         map[string]any{"type": "static_file", "localPath": "/srv/pub", "httpUser": "u"},
		PluginPassword: proxyPlugPwd,
	})
	if err != nil {
		t.Fatal(err)
	}
	_, err = env.tunnelSvc.CreateProxy(ctx, "admin", "127.0.0.1", srv1.ID, tunnel.ProxyInput{
		Name: "tls-wrap", ProxyType: "https", CustomDomains: []string{"tls.example.test"},
		Plugin:       map[string]any{"type": "https2http", "localAddr": "127.0.0.1:8080"},
		PluginTLSKey: proxyPlugKey,
	})
	if err != nil {
		t.Fatal(err)
	}
	_, err = env.tunnelSvc.CreateVisitor(ctx, "admin", "127.0.0.1", srv1.ID, tunnel.VisitorInput{
		Name: "vis-nas", VisitorType: "stcp", ServerName: "stcp-nas", SecretKey: visitorSK, BindPort: 6110,
	})
	if err != nil {
		t.Fatal(err)
	}

	for _, secID := range []string{sharedAuthSec, tlsKeySec, proxySK, proxyHTTPPwd, proxyPlugPwd, proxyPlugKey, visitorSK} {
		delErr := env.secretSvc.Delete(ctx, "admin", "127.0.0.1", secID)
		var inUse *secret.InUseError
		if !errors.As(delErr, &inUse) {
			t.Fatalf("expected InUseError when deleting referenced secret %s, got %v", secID, delErr)
		}
	}

	if err := env.tunnelSvc.DeleteProxy(ctx, "admin", "127.0.0.1", pHTTP.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := env.secretSvc.Get(ctx, proxyHTTPPwd); !errors.Is(err, secret.ErrNotFound) {
		t.Fatalf("expected proxy http_password secret to be cascade-deleted, got %v", err)
	}

	if err := env.tunnelSvc.DeleteServer(ctx, "admin", "127.0.0.1", srv1.ID); err != nil {
		t.Fatal(err)
	}
	for _, goneID := range []string{tlsKeySec, proxySK, proxyPlugPwd, proxyPlugKey, visitorSK} {
		if _, err := env.secretSvc.Get(ctx, goneID); !errors.Is(err, secret.ErrNotFound) {
			t.Fatalf("expected secret %s to be cascade-deleted with server, got %v", goneID, err)
		}
	}
	if _, err := env.secretSvc.Get(ctx, sharedAuthSec); err != nil {
		t.Fatalf("shared secret must survive deleting only one referencing server: %v", err)
	}
}

// TestTUNExcludeSyncLifecycle 覆盖隧道服务器与 mihomo TUN 排除条目的全生命周期联动。
func TestTUNExcludeSyncLifecycle(t *testing.T) {
	env := setupTunnelTestEnv(t)
	ctx := context.Background()

	instManaged, cfgManaged := env.createMihomoInstance(t, "mihomo-managed", true, false)
	instUnmanaged, _ := env.createMihomoInstance(t, "mihomo-unmanaged", false, false)

	srv, err := env.tunnelSvc.CreateServer(ctx, "admin", "127.0.0.1", tunnel.ServerInput{
		Name: "edge-1", ServerAddr: "frps.example.test", ServerPort: 7000, AuthMethod: "none",
	})
	if err != nil {
		t.Fatalf("create server: %v", err)
	}
	publishTunnelChanges(t, env.tunnelSvc, srv.ID)
	srv, err = env.tunnelSvc.GetServer(ctx, srv.ID)
	if err != nil {
		t.Fatalf("get server after apply: %v", err)
	}
	if len(srv.ResolvedIPs) != 1 || srv.ResolvedIPs[0] != "198.51.100.10" {
		t.Fatalf("expected resolved_ips=[198.51.100.10] after apply, got %v", srv.ResolvedIPs)
	}

	entries, err := env.managedSvc.ListEntries(ctx, instManaged.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Kind != managed.KindRouteExclude || entries[0].Value != "198.51.100.10/32" || entries[0].OwnedBy != "frp_server:"+srv.ID {
		t.Fatalf("unexpected managed entries after CreateServer: %+v", entries)
	}
	unmanagedEntries, err := env.managedSvc.ListEntries(ctx, instUnmanaged.ID)
	if err != nil || len(unmanagedEntries) != 0 {
		t.Fatalf("expected 0 entries on unmanaged instance, got %+v (err=%v)", unmanagedEntries, err)
	}
	diskBytes, _ := os.ReadFile(cfgManaged)
	if strings.Contains(string(diskBytes), "198.51.100.10/32") {
		t.Fatal("auto_apply_owned=false must not auto-write mihomo config.yaml")
	}
	if err := env.managedSvc.DeleteEntry(ctx, "admin", "127.0.0.1", instManaged.ID, entries[0].ID); !errors.Is(err, managed.ErrConflict) {
		t.Fatalf("expected managed.ErrConflict when deleting owned entry, got %v", err)
	}

	fakeSrv, err := env.tunnelSvc.CreateServer(ctx, "admin", "127.0.0.1", tunnel.ServerInput{
		Name: "fake-edge", ServerAddr: "fake.example.test", ServerPort: 7000, AuthMethod: "none",
		Transport: frpengine.TransportSpec{Protocol: "tcp", TLS: frpengine.TLSTransport{Enable: boolPtr(false)}},
	})
	if err != nil {
		t.Fatalf("fake-ip resolution failure must not block CreateServer: %v", err)
	}
	publishTunnelChanges(t, env.tunnelSvc, fakeSrv.ID)
	fakeSrv, _ = env.tunnelSvc.GetServer(ctx, fakeSrv.ID)
	if len(fakeSrv.ResolvedIPs) != 0 || fakeSrv.LastError == "" {
		t.Fatalf("expected empty resolved_ips and non-empty last_error for fake-ip, got ips=%v err=%q", fakeSrv.ResolvedIPs, fakeSrv.LastError)
	}
	if _, startErr := env.tunnelSvc.StartServer(ctx, "admin", "127.0.0.1", fakeSrv.ID); !errors.Is(startErr, tunnel.ErrFakeIPRejected) {
		t.Fatalf("expected ErrFakeIPRejected on StartServer, got %v", startErr)
	}
	entries, _ = env.managedSvc.ListEntries(ctx, instManaged.ID)
	if len(entries) != 1 {
		t.Fatalf("fake-ip server must not create TUN exclude entry, got %+v", entries)
	}

	env.dnsMu.Lock()
	env.dnsMap["fake.example.test"] = []netip.Addr{netip.MustParseAddr("203.0.113.44")}
	env.dnsMu.Unlock()

	env.tunnelSvc.RefreshAllServers(ctx)
	entries, _ = env.managedSvc.ListEntries(ctx, instManaged.ID)
	if len(entries) != 2 {
		t.Fatalf("expected 2 entries after DNS recovery refresh, got %+v", entries)
	}

	env.dnsMu.Lock()
	env.dnsMap["frps.example.test"] = []netip.Addr{netip.MustParseAddr("198.51.100.99")}
	env.dnsMu.Unlock()

	env.tunnelSvc.RefreshAllServers(ctx)
	entries, _ = env.managedSvc.ListEntries(ctx, instManaged.ID)
	vals := map[string]string{}
	for _, ent := range entries {
		vals[ent.OwnedBy] = ent.Value
	}
	if vals["frp_server:"+srv.ID] != "198.51.100.99/32" {
		t.Fatalf("expected updated route_exclude 198.51.100.99/32, got %+v", vals)
	}

	if _, err := env.mihomoSvc.UpdateInstance(ctx, "admin", "127.0.0.1", instUnmanaged.ID, mihomo.InstanceInput{
		Name:           instUnmanaged.Name,
		ControllerURL:  instUnmanaged.ControllerURL,
		Enabled:        boolPtr(true),
		CollectTraffic: boolPtr(false),
		ManageConfig:   boolPtr(true),
		AutoApplyOwned: boolPtr(false),
		ConfigPath:     mihomo.OptionalString{Set: true, Value: instUnmanaged.ConfigPath},
	}); err != nil {
		t.Fatalf("enable manage_config on second instance: %v", err)
	}
	backfilled, err := env.managedSvc.ListEntries(ctx, instUnmanaged.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(backfilled) != 2 {
		t.Fatalf("expected 2 backfilled entries after manage_config false->true, got %+v", backfilled)
	}

	if err := env.tunnelSvc.DeleteServer(ctx, "admin", "127.0.0.1", srv.ID); err != nil {
		t.Fatal(err)
	}
	publishTunnelChanges(t, env.tunnelSvc, srv.ID)
	entries, _ = env.managedSvc.ListEntries(ctx, instManaged.ID)
	if len(entries) != 1 || entries[0].OwnedBy != "frp_server:"+fakeSrv.ID {
		t.Fatalf("expected deleted server entry removed, got %+v", entries)
	}
	backfilled, _ = env.managedSvc.ListEntries(ctx, instUnmanaged.ID)
	if len(backfilled) != 1 || backfilled[0].OwnedBy != "frp_server:"+fakeSrv.ID {
		t.Fatalf("expected deleted server entry removed from second instance, got %+v", backfilled)
	}
}

// TestPortedPoduxConflicts 移植 podux internal/application/proxy/conflicts_test.go 全部冲突用例。
func TestPortedPoduxConflicts(t *testing.T) {
	env := setupTunnelTestEnv(t)
	ctx := context.Background()

	s1, err := env.tunnelSvc.CreateServer(ctx, "admin", "127.0.0.1", tunnel.ServerInput{
		Name: "s1", ServerAddr: "frps.example.test", ServerPort: 7000, AuthMethod: "none",
	})
	if err != nil {
		t.Fatal(err)
	}
	s2, err := env.tunnelSvc.CreateServer(ctx, "admin", "127.0.0.1", tunnel.ServerInput{
		Name: "s2", ServerAddr: "frps2.example.test", ServerPort: 7000, AuthMethod: "none",
	})
	if err != nil {
		t.Fatal(err)
	}

	ssh, err := env.tunnelSvc.CreateProxy(ctx, "admin", "127.0.0.1", s1.ID, tunnel.ProxyInput{
		Name: "ssh", ProxyType: "tcp", LocalIP: "127.0.0.1", LocalPort: 22, RemotePort: 6000,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := env.tunnelSvc.CreateProxy(ctx, "admin", "127.0.0.1", s1.ID, tunnel.ProxyInput{
		Name: "web", ProxyType: "http", LocalIP: "127.0.0.1", LocalPort: 80, Subdomain: "Blog", CustomDomains: []string{"a.example.test"},
	}); err != nil {
		t.Fatal(err)
	}

	conflictField := func(err error) string {
		var ve *tunnel.ValidationError
		if errors.As(err, &ve) {
			return ve.Field
		}
		return ""
	}

	for _, tc := range []struct {
		name      string
		serverID  string
		in        tunnel.ProxyInput
		wantField string
	}{
		{"same tcp port", s1.ID, tunnel.ProxyInput{Name: "x1", ProxyType: "tcp", LocalPort: 80, RemotePort: 6000}, "remote_port"},
		{"udp may share tcp port", s1.ID, tunnel.ProxyInput{Name: "x2", ProxyType: "udp", LocalPort: 80, RemotePort: 6000}, ""},
		{"other server may reuse port", s2.ID, tunnel.ProxyInput{Name: "x3", ProxyType: "tcp", LocalPort: 80, RemotePort: 6000}, ""},
		{"disabled not checked", s1.ID, tunnel.ProxyInput{Name: "x4", ProxyType: "tcp", LocalPort: 80, RemotePort: 6000, Enabled: boolPtr(false)}, ""},
		{"random remotePort 0", s1.ID, tunnel.ProxyInput{Name: "x5", ProxyType: "tcp", LocalPort: 80, RemotePort: 0}, ""},
		{"same subdomain case-insensitive", s1.ID, tunnel.ProxyInput{Name: "x6", ProxyType: "http", LocalPort: 80, Subdomain: "blog"}, "subdomain"},
		{"shared custom domain", s1.ID, tunnel.ProxyInput{Name: "x7", ProxyType: "http", LocalPort: 80, CustomDomains: []string{"b.example.test", "A.example.test"}}, "custom_domains"},
		{"https may reuse http domain", s1.ID, tunnel.ProxyInput{Name: "x8", ProxyType: "https", LocalPort: 443, CustomDomains: []string{"a.example.test"}}, ""},
		{"http different routeByHTTPUser allowed", s1.ID, tunnel.ProxyInput{
			Name: "x9", ProxyType: "http", LocalPort: 80, CustomDomains: []string{"a.example.test"},
			Options: map[string]any{"routeByHTTPUser": "bob"},
		}, ""},
		{"http different location allowed", s1.ID, tunnel.ProxyInput{
			Name: "x10", ProxyType: "http", LocalPort: 80, CustomDomains: []string{"a.example.test"},
			Options: map[string]any{"locations": []string{"/api"}},
		}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			created, err := env.tunnelSvc.CreateProxy(ctx, "admin", "127.0.0.1", tc.serverID, tc.in)
			if got := conflictField(err); got != tc.wantField {
				t.Fatalf("conflictField = %q, want %q (err=%v)", got, tc.wantField, err)
			}
			if created != nil {
				_ = env.tunnelSvc.DeleteProxy(ctx, "admin", "127.0.0.1", created.ID)
			}
		})
	}

	if _, err := env.tunnelSvc.UpdateProxy(ctx, "admin", "127.0.0.1", ssh.ID, tunnel.ProxyInput{
		Name: "ssh", ProxyType: "tcp", LocalIP: "127.0.0.1", LocalPort: 22, RemotePort: 6000, Description: "updated",
	}); err != nil {
		t.Fatalf("updating proxy itself should not conflict: %v", err)
	}

	lb := map[string]any{"loadBalancer": map[string]any{"group": "web", "groupKey": "k"}}
	pLB1, err := env.tunnelSvc.CreateProxy(ctx, "admin", "127.0.0.1", s1.ID, tunnel.ProxyInput{
		Name: "lb-1", ProxyType: "tcp", LocalPort: 80, RemotePort: 6050, Options: lb,
	})
	if err != nil {
		t.Fatal(err)
	}
	pLB2, err := env.tunnelSvc.CreateProxy(ctx, "admin", "127.0.0.1", s1.ID, tunnel.ProxyInput{
		Name: "lb-2", ProxyType: "tcp", LocalPort: 81, RemotePort: 6050, Options: lb,
	})
	if err != nil {
		t.Fatalf("matching loadBalancer group should share tcp port: %v", err)
	}
	_ = env.tunnelSvc.DeleteProxy(ctx, "admin", "127.0.0.1", pLB2.ID)
	if _, err := env.tunnelSvc.CreateProxy(ctx, "admin", "127.0.0.1", s1.ID, tunnel.ProxyInput{
		Name: "lb-bad-key", ProxyType: "tcp", LocalPort: 81, RemotePort: 6050,
		Options: map[string]any{"loadBalancer": map[string]any{"group": "web", "groupKey": "other"}},
	}); conflictField(err) != "remote_port" {
		t.Fatalf("mismatched loadBalancer groupKey should conflict, got %v", err)
	}
	_ = env.tunnelSvc.DeleteProxy(ctx, "admin", "127.0.0.1", pLB1.ID)

	if _, err := env.tunnelSvc.CreateVisitor(ctx, "admin", "127.0.0.1", s1.ID, tunnel.VisitorInput{
		Name: "nas-v", VisitorType: "stcp", ServerName: "nas", BindAddr: "127.0.0.1", BindPort: 6200,
	}); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name      string
		serverID  string
		in        tunnel.VisitorInput
		wantField string
	}{
		{"same port default addr across servers", s2.ID, tunnel.VisitorInput{Name: "v1", VisitorType: "stcp", ServerName: "p", BindPort: 6200}, "bind_port"},
		{"wildcard 0.0.0.0 overlaps", s2.ID, tunnel.VisitorInput{Name: "v2", VisitorType: "stcp", ServerName: "p", BindAddr: "0.0.0.0", BindPort: 6200}, "bind_port"},
		{"sudp separate udp space", s2.ID, tunnel.VisitorInput{Name: "v3", VisitorType: "sudp", ServerName: "p", BindAddr: "127.0.0.1", BindPort: 6200}, ""},
		{"different loopback IP allowed", s2.ID, tunnel.VisitorInput{Name: "v4", VisitorType: "stcp", ServerName: "p", BindAddr: "127.0.0.2", BindPort: 6200}, ""},
		{"bindPort -1 unbound allowed", s2.ID, tunnel.VisitorInput{Name: "v5", VisitorType: "stcp", ServerName: "p", BindPort: -1}, ""},
	} {
		t.Run("visitor/"+tc.name, func(t *testing.T) {
			created, err := env.tunnelSvc.CreateVisitor(ctx, "admin", "127.0.0.1", tc.serverID, tc.in)
			if got := conflictField(err); got != tc.wantField {
				t.Fatalf("visitor conflictField = %q, want %q (err=%v)", got, tc.wantField, err)
			}
			if created != nil {
				_ = env.tunnelSvc.DeleteVisitor(ctx, "admin", "127.0.0.1", created.ID)
			}
		})
	}
}

// TestExportRedactionAuditAndLogTicketOneTimeUse 验证导出脱敏/带凭据审计以及 SSE 一次性票据不可重放。
func TestExportRedactionAuditAndLogTicketOneTimeUse(t *testing.T) {
	env := setupTunnelTestEnv(t)
	ctx := context.Background()

	const sentinelTok = "EXPORT-AUTH-SENTINEL-776655"
	const sentinelHTTP = "EXPORT-HTTP-PWD-443322"

	authSec := env.createFRPSecret(t, "exp-auth", sentinelTok)
	httpSec := env.createFRPSecret(t, "exp-http", sentinelHTTP)

	srv, err := env.tunnelSvc.CreateServer(ctx, "admin", "127.0.0.1", tunnel.ServerInput{
		Name: "exp-srv", ServerAddr: "frps.example.test", ServerPort: 7000, AuthMethod: "token", AuthSecret: authSec,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := env.tunnelSvc.CreateProxy(ctx, "admin", "127.0.0.1", srv.ID, tunnel.ProxyInput{
		Name: "web", ProxyType: "http", LocalIP: "127.0.0.1", LocalPort: 8080,
		CustomDomains: []string{"web.example.test"}, HTTPPassword: httpSec,
		Options: map[string]any{"httpUser": "admin"},
	}); err != nil {
		t.Fatal(err)
	}

	redacted, err := env.tunnelSvc.ExportServerToml(ctx, "viewer", "127.0.0.1", srv.ID, false)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(redacted.TOML, sentinelTok) || strings.Contains(redacted.TOML, sentinelHTTP) {
		t.Fatalf("redacted export leaked secret sentinel:\n%s", redacted.TOML)
	}
	if !strings.Contains(redacted.TOML, frpengine.RedactedValue) {
		t.Fatalf("redacted export missing <redacted> marker:\n%s", redacted.TOML)
	}

	full, err := env.tunnelSvc.ExportServerToml(ctx, "admin1", "127.0.0.1", srv.ID, true)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(full.TOML, sentinelTok) || !strings.Contains(full.TOML, sentinelHTTP) {
		t.Fatalf("include_secrets export missing credentials:\n%s", full.TOML)
	}
	logs, err := env.auditSvc.Query(ctx, audit.QueryFilter{Action: "tunnel.server.export_with_secrets"})
	if err != nil || len(logs.Items) != 1 {
		t.Fatalf("expected 1 export_with_secrets audit entry, got %+v (err=%v)", logs, err)
	}
	auditJSON, _ := json.Marshal(logs.Items)
	if bytes.Contains(auditJSON, []byte(sentinelTok)) || bytes.Contains(auditJSON, []byte(sentinelHTTP)) {
		t.Fatalf("audit log leaked exported secret sentinel: %s", auditJSON)
	}

	ticket, err := env.tunnelSvc.IssueLogTicket("user-1", "tok-1")
	if err != nil || ticket.Ticket == "" {
		t.Fatalf("issue ticket: %v", err)
	}
	if n := env.tunnelSvc.RevokeUserIfTokenKeyChanged("user-1", "tok-2"); n != 0 {
		t.Fatalf("expected 0 active streams revoked, got %d", n)
	}
	if n := env.tunnelSvc.RevokeUser("user-1"); n != 0 {
		t.Fatalf("expected 0 active streams revoked on user delete, got %d", n)
	}
}

func startMinimalLoopbackFRPS(t *testing.T, bindAddr string, bindPort int, token string) *atomic.Int64 {
	t.Helper()
	var hits atomic.Int64
	hookSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"reject":false,"unchange":true}`))
	}))
	t.Cleanup(hookSrv.Close)

	cfg := &v1.ServerConfig{
		BindAddr: bindAddr,
		BindPort: bindPort,
		Auth: v1.AuthServerConfig{
			Method: v1.AuthMethodToken,
			Token:  token,
		},
		HTTPPlugins: []v1.HTTPPluginOptions{
			{
				Name: "login-counter",
				Addr: strings.TrimPrefix(hookSrv.URL, "http://"),
				Path: "/hook",
				Ops:  []string{"Login"},
			},
		},
	}
	if err := cfg.Complete(); err != nil {
		t.Fatalf("frps ServerConfig.Complete: %v", err)
	}

	svr, err := frpserver.NewService(cfg)
	if err != nil {
		t.Fatalf("new frps on %s:%d: %v", bindAddr, bindPort, err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	go svr.Run(ctx)
	t.Cleanup(func() {
		cancel()
		_ = svr.Close()
	})

	deadline := time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		c, err := (&net.Dialer{Timeout: 100 * time.Millisecond}).DialContext(context.Background(), "tcp", net.JoinHostPort(bindAddr, fmt.Sprintf("%d", bindPort)))
		if err == nil {
			_ = c.Close()
			return &hits
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("frps did not start on %s:%d", bindAddr, bindPort)
	return nil
}

// TestResolvedIPChangeRestartsRunningFRPCAndUpdatesTUNExclude 验证 M3b §8 #3 与 §3 #4：
// 运行中的 frpc 解析目标从 127.0.0.10 变为 127.0.0.11 后，
// RefreshAllServers 自动更新 mihomo TUN 排除条目，并重启这一路 frpc 连到新的 frps 实例。
func TestResolvedIPChangeRestartsRunningFRPCAndUpdatesTUNExclude(t *testing.T) {
	env := setupTunnelTestEnv(t)
	ctx := context.Background()

	// 分配一个在 127.0.0.10 与 127.0.0.11 都空闲的端口（有限次重试，耗尽报错而非静默跳过）
	var port int
	for attempt := 0; attempt < 32; attempt++ {
		ln, err := net.Listen("tcp", "127.0.0.10:0")
		if err != nil {
			t.Fatalf("loopback alias 127.0.0.10 unavailable: %v", err)
		}
		cand := ln.Addr().(*net.TCPAddr).Port
		_ = ln.Close()
		ln2, err := net.Listen("tcp", fmt.Sprintf("127.0.0.11:%d", cand))
		if err == nil {
			_ = ln2.Close()
			port = cand
			break
		}
	}
	if port == 0 {
		t.Fatalf("unable to allocate shared free port on 127.0.0.10 and 127.0.0.11 after 32 attempts")
	}

	const tok = "dns-switch-tok"
	frps1 := startMinimalLoopbackFRPS(t, "127.0.0.10", port, tok)
	frps2 := startMinimalLoopbackFRPS(t, "127.0.0.11", port, tok)

	env.dnsMu.Lock()
	env.dnsMap["dynamic.example.test"] = []netip.Addr{netip.MustParseAddr("127.0.0.10")}
	env.dnsMu.Unlock()

	inst, _ := env.createMihomoInstance(t, "switch-mihomo", true, false)
	secID := env.createFRPSecret(t, "switch-auth", tok)
	srv, err := env.tunnelSvc.CreateServer(ctx, "admin", "127.0.0.1", tunnel.ServerInput{
		Name:       "switch-srv",
		ServerAddr: "dynamic.example.test",
		ServerPort: port,
		AuthMethod: "token",
		AuthSecret: secID,
		Transport:  frpengine.TransportSpec{Protocol: "tcp", TLS: frpengine.TLSTransport{Enable: boolPtr(false)}},
	})
	if err != nil {
		t.Fatalf("create server: %v", err)
	}
	publishTunnelChanges(t, env.tunnelSvc, srv.ID)
	if _, err := env.tunnelSvc.StartServer(ctx, "admin", "127.0.0.1", srv.ID); err != nil {
		t.Fatalf("start server: %v", err)
	}

	deadline := time.Now().Add(5 * time.Second)
	for frps1.Load() == 0 {
		if time.Now().After(deadline) {
			t.Fatal("timed out waiting for frpc login on initial IP 127.0.0.10")
		}
		time.Sleep(30 * time.Millisecond)
	}

	// DNS 切换至 127.0.0.11 并触发定时重新解析
	env.dnsMu.Lock()
	env.dnsMap["dynamic.example.test"] = []netip.Addr{netip.MustParseAddr("127.0.0.11")}
	env.dnsMu.Unlock()

	env.tunnelSvc.RefreshAllServers(ctx)

	// 验证 TUN 排除已切到 127.0.0.11/32 且 frpc 重启后登录到 frps2
	entries, err := env.managedSvc.ListEntries(ctx, inst.ID)
	if err != nil || len(entries) != 1 || entries[0].Value != "127.0.0.11/32" {
		t.Fatalf("expected TUN exclude updated to 127.0.0.11/32, got %+v (err=%v)", entries, err)
	}
	deadline = time.Now().Add(5 * time.Second)
	for frps2.Load() == 0 {
		if time.Now().After(deadline) {
			t.Fatal("timed out waiting for frpc restart to login on new IP 127.0.0.11")
		}
		time.Sleep(30 * time.Millisecond)
	}
}

func countManagedOwnerEntries(t *testing.T, env *tunnelTestEnv, instID, owner string) int {
	t.Helper()
	ents, err := env.managedSvc.ListEntries(context.Background(), instID)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, e := range ents {
		if e.OwnedBy == owner {
			n++
		}
	}
	return n
}

// TestQ5TLSCAValidationAndInsecureAudit 回归 review-1 B1 / Q5：
//   - TLS 开启但无 CA 且 tls_insecure_skip_verify=false 时拒绝启动并写明 last_error；
//   - 同时填写 CA 与 tls_insecure_skip_verify=true 时，保存返回提示（以 CA 校验为准）；
//   - 开启或关闭 tls_insecure_skip_verify 均记录 tunnel.server.tls_insecure_changed 审计日志；
//   - API 校验拒绝插件 LocalAddr 大小写变体域名。
func TestTLSCAValidationAndInsecureAudit(t *testing.T) {
	env := setupTunnelTestEnv(t)
	ctx := context.Background()

	const validCA = "-----BEGIN CERTIFICATE-----\nTUlJQg==\n-----END CERTIFICATE-----"

	// 1. 无 CA + tls_insecure_skip_verify=false -> StartServer 拒绝并写明原因
	srv, err := env.tunnelSvc.CreateServer(ctx, "admin", "127.0.0.1", tunnel.ServerInput{
		Name: "q5-no-ca", ServerAddr: "frps.example.test", ServerPort: 7000, AuthMethod: "none",
		Transport: frpengine.TransportSpec{Protocol: "tcp", TLS: frpengine.TLSTransport{Enable: boolPtr(true)}},
	})
	if err != nil {
		t.Fatalf("create server: %v", err)
	}
	if srv.TLSUnverified {
		t.Fatalf("expected TLSUnverified=false when tls_insecure_skip_verify=false")
	}
	publishTunnelChanges(t, env.tunnelSvc, srv.ID)
	if _, err := env.tunnelSvc.StartServer(ctx, "admin", "127.0.0.1", srv.ID); !errors.Is(err, frpengine.ErrTLSCAUnverified) {
		t.Fatalf("Q5: expected ErrTLSCAUnverified on StartServer, got %v", err)
	}
	afterStart, _ := env.tunnelSvc.GetServer(ctx, srv.ID)
	if !strings.Contains(afterStart.LastError, "未提供 frps CA") || afterStart.Status != "error" {
		t.Fatalf("Q5: expected error status and explicit last_error, got status=%q last_error=%q", afterStart.Status, afterStart.LastError)
	}

	// 2. 开启 tls_insecure_skip_verify=true（无 CA）-> TLSUnverified=true 且记录审计；再关闭同样记录审计
	upd1, err := env.tunnelSvc.UpdateServer(ctx, "admin", "127.0.0.1", srv.ID, tunnel.ServerInput{
		Name: "q5-no-ca", ServerAddr: "frps.example.test", ServerPort: 7000, AuthMethod: "none",
		Transport:             frpengine.TransportSpec{Protocol: "tcp", TLS: frpengine.TLSTransport{Enable: boolPtr(true)}},
		TLSInsecureSkipVerify: true,
	})
	if err != nil {
		t.Fatalf("enable insecure skip verify: %v", err)
	}
	if !upd1.TLSUnverified {
		t.Fatalf("expected TLSUnverified=true when TLS enabled, no CA, insecure=true")
	}
	// 同时提供 CA + insecure=true -> 返回以 CA 为准的保存提示且 TLSUnverified=false
	updBoth, err := env.tunnelSvc.UpdateServer(ctx, "admin", "127.0.0.1", srv.ID, tunnel.ServerInput{
		Name: "q5-no-ca", ServerAddr: "frps.example.test", ServerPort: 7000, AuthMethod: "none",
		Transport:             frpengine.TransportSpec{Protocol: "tcp", TLS: frpengine.TLSTransport{Enable: boolPtr(true)}},
		TLSTrustedCA:          validCA,
		TLSInsecureSkipVerify: true,
	})
	if err != nil {
		t.Fatalf("update with CA + insecure: %v", err)
	}
	if updBoth.TLSUnverified || len(updBoth.Warnings) == 0 {
		t.Fatalf("Q5 #3: expected TLSUnverified=false and warning when CA + insecure both set, got unverified=%v warnings=%v", updBoth.TLSUnverified, updBoth.Warnings)
	}
	// 关闭 tls_insecure_skip_verify -> 记录第二次变更审计
	if _, err := env.tunnelSvc.UpdateServer(ctx, "admin", "127.0.0.1", srv.ID, tunnel.ServerInput{
		Name: "q5-no-ca", ServerAddr: "frps.example.test", ServerPort: 7000, AuthMethod: "none",
		Transport:             frpengine.TransportSpec{Protocol: "tcp", TLS: frpengine.TLSTransport{Enable: boolPtr(true)}},
		TLSTrustedCA:          validCA,
		TLSInsecureSkipVerify: false,
	}); err != nil {
		t.Fatalf("disable insecure skip verify: %v", err)
	}
	logs, err := env.auditSvc.Query(ctx, audit.QueryFilter{Action: "tunnel.server.tls_insecure_changed", Page: 1, PerPage: 10})
	if err != nil || len(logs.Items) != 2 {
		t.Fatalf("Q5 #2/#6: expected 2 tls_insecure_changed audit records (on + off), got %d err=%v", len(logs.Items), err)
	}

	// 3. M1：API 校验必须拒绝 plugin.LocalAddr 大小写变体域名及冲突重复键
	if _, err := env.tunnelSvc.CreateProxy(ctx, "admin", "127.0.0.1", srv.ID, tunnel.ProxyInput{
		Name: "case-bypass", ProxyType: "http", CustomDomains: []string{"a.example.test"},
		Plugin: map[string]any{"type": "http2https", "LocalAddr": "internal.example.com:443"},
	}); err == nil {
		t.Fatalf("M1: expected API CreateProxy to reject plugin.LocalAddr domain")
	}
	if _, err := env.tunnelSvc.CreateProxy(ctx, "admin", "127.0.0.1", srv.ID, tunnel.ProxyInput{
		Name: "case-dup", ProxyType: "http", CustomDomains: []string{"b.example.test"},
		Plugin: map[string]any{"type": "http2https", "localAddr": "127.0.0.1:443", "LocalAddr": "127.0.0.1:8443"},
	}); err == nil {
		t.Fatalf("M1: expected API CreateProxy to reject duplicate colliding plugin keys")
	}
}

// TestConcurrentRefreshPreservesUserEditsAndDeletedServer 回归 review-1 B2、B3、S2、S4：
//   - 解析阻塞期间用户修改 server_port 不得被定时刷新覆写（B2）；
//   - 解析阻塞期间用户禁用 server 不得被还原或重写托管条目（B2）；
//   - 解析阻塞期间用户删除 server 不得复活记录或残留永久删不掉的 frp_server:<id> 托管条目（B3）；
//   - 关停取消上下文时不得把 context canceled 写入 last_error（S2）；
//   - RefreshAllServers / OnMihomoInstanceChanged 兜底清理孤儿 frp_server:* 托管条目（B3/S4）。
func TestConcurrentRefreshPreservesUserEditsAndDeletedServer(t *testing.T) {
	t.Run("refresh preserves concurrent port edit", func(t *testing.T) {
		env := setupTunnelTestEnv(t)
		ctx := context.Background()
		srv, err := env.tunnelSvc.CreateServer(ctx, "admin", "127.0.0.1", tunnel.ServerInput{
			Name: "edge", ServerAddr: "frps.example.test", ServerPort: 7000, AuthMethod: "none",
		})
		if err != nil {
			t.Fatal(err)
		}
		publishTunnelChanges(t, env.tunnelSvc, srv.ID)
		entered := make(chan struct{})
		env.dnsEntered.Store(&entered)
		env.dnsMu.Lock()
		done := make(chan struct{})
		go func() { env.tunnelSvc.RefreshAllServers(ctx); close(done) }()
		select {
		case <-entered:
		case <-time.After(5 * time.Second):
			env.dnsMu.Unlock()
			t.Fatal("timed out waiting for RefreshAllServers to reach DNS resolver")
		}
		if _, err := env.tunnelSvc.UpdateServer(ctx, "admin", "127.0.0.1", srv.ID, tunnel.ServerInput{
			Name: "edge", ServerAddr: "frps.example.test", ServerPort: 7443, AuthMethod: "none",
		}); err != nil {
			env.dnsMu.Unlock()
			t.Fatal(err)
		}
		env.dnsMu.Unlock()
		<-done
		got, _ := env.tunnelSvc.GetServer(ctx, srv.ID)
		if got.ServerPort != 7443 {
			t.Fatalf("periodic refresh reverted server_port to %d (want 7443)", got.ServerPort)
		}
	})

	t.Run("refresh preserves concurrent disable", func(t *testing.T) {
		env := setupTunnelTestEnv(t)
		ctx := context.Background()
		inst, _ := env.createMihomoInstance(t, "m1", true, false)
		in := tunnel.ServerInput{Name: "edge", ServerAddr: "frps.example.test", ServerPort: 7000, AuthMethod: "none"}
		srv, err := env.tunnelSvc.CreateServer(ctx, "admin", "127.0.0.1", in)
		if err != nil {
			t.Fatal(err)
		}
		publishTunnelChanges(t, env.tunnelSvc, srv.ID)
		entered := make(chan struct{})
		env.dnsEntered.Store(&entered)
		env.dnsMu.Lock()
		env.dnsMap["frps.example.test"] = []netip.Addr{netip.MustParseAddr("198.51.100.77")}
		done := make(chan struct{})
		go func() { env.tunnelSvc.RefreshAllServers(ctx); close(done) }()
		select {
		case <-entered:
		case <-time.After(5 * time.Second):
			env.dnsMu.Unlock()
			t.Fatal("timed out waiting for RefreshAllServers to reach DNS resolver")
		}
		in.Enabled = boolPtr(false)
		if _, err := env.tunnelSvc.UpdateServer(ctx, "admin", "127.0.0.1", srv.ID, in); err != nil {
			env.dnsMu.Unlock()
			t.Fatal(err)
		}
		publishTunnelChanges(t, env.tunnelSvc, srv.ID)
		env.dnsMu.Unlock()
		<-done
		got, _ := env.tunnelSvc.GetServer(ctx, srv.ID)
		n := countManagedOwnerEntries(t, env, inst.ID, "frp_server:"+srv.ID)
		if got.Enabled || n != 0 {
			t.Fatalf("disable reverted: enabled=%v entries=%d", got.Enabled, n)
		}
	})

	t.Run("refresh after delete never resurrects record or managed entry", func(t *testing.T) {
		env := setupTunnelTestEnv(t)
		ctx := context.Background()
		inst, _ := env.createMihomoInstance(t, "m1", true, false)
		srv, err := env.tunnelSvc.CreateServer(ctx, "admin", "127.0.0.1", tunnel.ServerInput{
			Name: "edge", ServerAddr: "frps.example.test", ServerPort: 7000, AuthMethod: "none",
		})
		if err != nil {
			t.Fatal(err)
		}
		publishTunnelChanges(t, env.tunnelSvc, srv.ID)
		owner := "frp_server:" + srv.ID
		entered := make(chan struct{})
		env.dnsEntered.Store(&entered)
		env.dnsMu.Lock()
		env.dnsMap["frps.example.test"] = []netip.Addr{netip.MustParseAddr("198.51.100.77")}
		done := make(chan struct{})
		go func() { env.tunnelSvc.RefreshAllServers(ctx); close(done) }()
		select {
		case <-entered:
		case <-time.After(5 * time.Second):
			env.dnsMu.Unlock()
			t.Fatal("timed out waiting for RefreshAllServers to reach DNS resolver")
		}
		if err := env.tunnelSvc.DeleteServer(ctx, "admin", "127.0.0.1", srv.ID); err != nil {
			env.dnsMu.Unlock()
			t.Fatal(err)
		}
		publishTunnelChanges(t, env.tunnelSvc, srv.ID)
		env.dnsMu.Unlock()
		<-done
		if n := countManagedOwnerEntries(t, env, inst.ID, owner); n != 0 {
			t.Fatalf("resurrected %d managed entries for deleted owner %s", n, owner)
		}
		if _, err := env.app.FindRecordById(collections.CollectionFRPServers, srv.ID); err == nil {
			t.Fatalf("deleted server record resurrected")
		}
	})

	t.Run("orphan owner cleanup and canceled context leaves last_error clean", func(t *testing.T) {
		env := setupTunnelTestEnv(t)
		ctx := context.Background()
		inst, _ := env.createMihomoInstance(t, "m1", true, false)
		// 人工注入一条孤儿 frp_server:ghost 托管条目，验证 RefreshAllServers 兜底清理（B3/S4）
		if _, err := env.managedSvc.OwnerSync(ctx, "system:tunnel", "frp_server:ghostorphan123", []managed.OwnerEntrySpec{
			{Kind: managed.KindRouteExclude, Value: "198.51.100.250/32", Note: "ghost"},
		}); err != nil {
			t.Fatal(err)
		}
		if n := countManagedOwnerEntries(t, env, inst.ID, "frp_server:ghostorphan123"); n != 1 {
			t.Fatalf("expected 1 orphan entry before cleanup, got %d", n)
		}
		env.tunnelSvc.RefreshAllServers(ctx)
		if n := countManagedOwnerEntries(t, env, inst.ID, "frp_server:ghostorphan123"); n != 0 {
			t.Fatalf("B3: expected orphan owner cleaned up, still has %d", n)
		}

		// S2：取消上下文时不把 context canceled 写进 last_error
		srv, err := env.tunnelSvc.CreateServer(ctx, "admin", "127.0.0.1", tunnel.ServerInput{
			Name: "cancel-srv", ServerAddr: "frps.example.test", ServerPort: 7000, AuthMethod: "none",
		})
		if err != nil {
			t.Fatal(err)
		}
		cancelCtx, cancel := context.WithCancel(ctx)
		cancel()
		_, _ = env.tunnelSvc.ResolveServer(cancelCtx, "admin", "127.0.0.1", srv.ID)
		got, _ := env.tunnelSvc.GetServer(ctx, srv.ID)
		if strings.Contains(strings.ToLower(got.LastError), "context canceled") {
			t.Fatalf("S2: canceled context polluted last_error: %q", got.LastError)
		}
	})
}

// TestReenableAfterResolveFailureAndSharedIPHandoff 回归 review-1 M4、M5：
//   - M4：禁用 -> 重新启用时解析失败 -> DNS 恢复且 IP 未变 -> 定时刷新必须补回 TUN 排除条目；
//   - M5：A、B 共享同一 IP（条目由 A 持有），A 改地址后，共享 IP 必须自动交接给 B。
func TestReenableAfterResolveFailureAndSharedIPHandoff(t *testing.T) {
	t.Run("M4 re-enable after DNS failure recovers TUN exclude on periodic refresh", func(t *testing.T) {
		env := setupTunnelTestEnv(t)
		ctx := context.Background()
		inst, _ := env.createMihomoInstance(t, "m1", true, false)
		in := tunnel.ServerInput{Name: "edge", ServerAddr: "frps.example.test", ServerPort: 7000, AuthMethod: "none"}
		srv, err := env.tunnelSvc.CreateServer(ctx, "admin", "127.0.0.1", in)
		if err != nil {
			t.Fatal(err)
		}
		publishTunnelChanges(t, env.tunnelSvc, srv.ID)
		owner := "frp_server:" + srv.ID
		in.Enabled = boolPtr(false)
		if _, err := env.tunnelSvc.UpdateServer(ctx, "admin", "127.0.0.1", srv.ID, in); err != nil {
			t.Fatal(err)
		}
		publishTunnelChanges(t, env.tunnelSvc, srv.ID)
		if n := countManagedOwnerEntries(t, env, inst.ID, owner); n != 0 {
			t.Fatalf("expected 0 entries after disable, got %d", n)
		}
		env.dnsMu.Lock()
		env.dnsErrs["frps.example.test"] = errors.New("SERVFAIL")
		env.dnsMu.Unlock()
		in.Enabled = boolPtr(true)
		if _, err := env.tunnelSvc.UpdateServer(ctx, "admin", "127.0.0.1", srv.ID, in); err != nil {
			t.Fatal(err)
		}
		publishTunnelChanges(t, env.tunnelSvc, srv.ID)
		env.dnsMu.Lock()
		delete(env.dnsErrs, "frps.example.test")
		env.dnsMu.Unlock()
		env.tunnelSvc.RefreshAllServers(ctx)
		if n := countManagedOwnerEntries(t, env, inst.ID, owner); n != 1 {
			t.Fatalf("re-enabled server failed to restore TUN exclude entry after DNS recovery (got %d)", n)
		}
	})

	t.Run("M5 address change hands off shared IP to sibling server", func(t *testing.T) {
		env := setupTunnelTestEnv(t)
		ctx := context.Background()
		inst, _ := env.createMihomoInstance(t, "m1", true, false)
		a, err := env.tunnelSvc.CreateServer(ctx, "admin", "127.0.0.1", tunnel.ServerInput{Name: "a", ServerAddr: "frps.example.test", ServerPort: 7000, AuthMethod: "none"})
		if err != nil {
			t.Fatal(err)
		}
		b, err := env.tunnelSvc.CreateServer(ctx, "admin", "127.0.0.1", tunnel.ServerInput{Name: "b", ServerAddr: "frps.example.test", ServerPort: 7001, AuthMethod: "none"})
		if err != nil {
			t.Fatal(err)
		}
		publishTunnelChanges(t, env.tunnelSvc, "")
		if _, err := env.tunnelSvc.UpdateServer(ctx, "admin", "127.0.0.1", a.ID, tunnel.ServerInput{Name: "a", ServerAddr: "frps2.example.test", ServerPort: 7000, AuthMethod: "none"}); err != nil {
			t.Fatal(err)
		}
		publishTunnelChanges(t, env.tunnelSvc, a.ID)
		ents, _ := env.managedSvc.ListEntries(ctx, inst.ID)
		vals := map[string]string{}
		for _, e := range ents {
			vals[e.Value] = e.OwnedBy
		}
		if vals["198.51.100.10/32"] != "frp_server:"+b.ID {
			t.Fatalf("expected shared IP 198.51.100.10/32 handed off to server b (%s), got map=%v", b.ID, vals)
		}
		if vals["198.51.100.20/32"] != "frp_server:"+a.ID {
			t.Fatalf("expected new IP 198.51.100.20/32 owned by server a (%s), got map=%v", a.ID, vals)
		}
	})
}

// TestUpdateServerProxyPreservesRuntimeCols verifies M3b review-2 §2 #1:
// UpdateServer and UpdateProxy only update config columns so concurrent OnServerState / OnProxiesObserved
// runtime updates are never clobbered back to stale values.
func TestUpdateServerProxyPreservesRuntimeCols(t *testing.T) {
	env := setupTunnelTestEnv(t)
	ctx := context.Background()

	srv, err := env.tunnelSvc.CreateServer(ctx, "admin", "127.0.0.1", tunnel.ServerInput{
		Name:       "rt-srv",
		ServerAddr: "198.51.100.10",
		ServerPort: 7000,
		AuthMethod: "none",
		Transport:  frpengine.TransportSpec{TLS: frpengine.TLSTransport{Enable: boolPtr(false)}},
	})
	if err != nil {
		t.Fatal(err)
	}
	pxy, err := env.tunnelSvc.CreateProxy(ctx, "admin", "127.0.0.1", srv.ID, tunnel.ProxyInput{
		Name:       "rt-tcp",
		ProxyType:  "tcp",
		LocalIP:    "127.0.0.1",
		LocalPort:  8080,
		RemotePort: 18080,
	})
	if err != nil {
		t.Fatal(err)
	}

	env.tunnelSvc.OnServerState(srv.ID, frpengine.ServerStateRunning, "198.51.100.2", "")
	env.tunnelSvc.OnProxiesObserved(srv.ID, []frpengine.ProxyRuntimeState{
		{ID: pxy.ID, Name: pxy.Name, Online: true, Phase: "running"},
	})

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := 0; i < 10; i++ {
			env.tunnelSvc.OnServerState(srv.ID, frpengine.ServerStateRunning, "198.51.100.2", "")
			env.tunnelSvc.OnProxiesObserved(srv.ID, []frpengine.ProxyRuntimeState{
				{ID: pxy.ID, Name: pxy.Name, Online: true, Phase: "running"},
			})
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 5; i++ {
			if _, uerr := env.tunnelSvc.UpdateServer(ctx, "admin", "127.0.0.1", srv.ID, tunnel.ServerInput{
				Name:        "rt-srv",
				ServerAddr:  "198.51.100.10",
				ServerPort:  7000 + i,
				AuthMethod:  "none",
				Description: "updated",
				Transport:   frpengine.TransportSpec{TLS: frpengine.TLSTransport{Enable: boolPtr(false)}},
			}); uerr != nil {
				t.Errorf("UpdateServer %d: %v", i, uerr)
				return
			}
			if _, uerr := env.tunnelSvc.UpdateProxy(ctx, "admin", "127.0.0.1", pxy.ID, tunnel.ProxyInput{
				Name:        "rt-tcp",
				ProxyType:   "tcp",
				LocalIP:     "127.0.0.1",
				LocalPort:   8080 + i,
				RemotePort:  18080,
				Description: "updated",
			}); uerr != nil {
				t.Errorf("UpdateProxy %d: %v", i, uerr)
				return
			}
		}
	}()
	wg.Wait()

	gotSrv, err := env.tunnelSvc.GetServer(ctx, srv.ID)
	if err != nil {
		t.Fatal(err)
	}
	if gotSrv.Status != string(frpengine.ServerStateRunning) || gotSrv.BoundLocalIP != "198.51.100.2" {
		t.Fatalf("expected runtime status=running & bound_local_ip=198.51.100.2 preserved after UpdateServer, got status=%q bound=%q", gotSrv.Status, gotSrv.BoundLocalIP)
	}
	if gotSrv.Description != "updated" || gotSrv.ServerPort != 7004 {
		t.Fatalf("expected updated server config persisted, got port=%d desc=%q", gotSrv.ServerPort, gotSrv.Description)
	}

	gotProxies, err := env.tunnelSvc.ListProxies(ctx, srv.ID)
	if err != nil || len(gotProxies) != 1 {
		t.Fatalf("list proxies: %v (len=%d)", err, len(gotProxies))
	}
	if gotProxies[0].BootStatus != "online" {
		t.Fatalf("expected proxy boot_status=online preserved after UpdateProxy, got %q", gotProxies[0].BootStatus)
	}
	if gotProxies[0].LocalPort != 8084 || gotProxies[0].Description != "updated" {
		t.Fatalf("expected updated proxy config persisted, got local_port=%d desc=%q", gotProxies[0].LocalPort, gotProxies[0].Description)
	}
}

func TestResolveServerFailureAuditRedacted(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	env := setupTunnelTestEnv(t)

	const (
		sentinelPass = "SENTINEL_TUN_PASS_401"
		sentinelTok  = "SENTINEL_TUN_TOK_402"
	)
	tokID := env.createFRPSecret(t, "tun-redact-tok", "test-frp-tok")
	srv, err := env.tunnelSvc.CreateServer(ctx, "admin1", "192.0.2.1", tunnel.ServerInput{
		Name:       "redact-srv",
		ServerAddr: "frps.example.test",
		ServerPort: 7000,
		AuthMethod: "token",
		AuthSecret: tokID,
	})
	if err != nil {
		t.Fatal(err)
	}
	publishTunnelChanges(t, env.tunnelSvc, srv.ID)

	env.dnsMu.Lock()
	env.dnsErrs["frps.example.test"] = errors.New("doh lookup failed at https://dns:" + sentinelPass + "@doh.example.com/dns-query?token=" + sentinelTok)
	env.dnsMu.Unlock()

	if _, err := env.tunnelSvc.ResolveServer(ctx, "admin1", "192.0.2.1", srv.ID); err == nil {
		t.Fatal("expected ResolveServer error")
	}

	page, qErr := env.auditSvc.Query(ctx, audit.QueryFilter{Action: "tunnel.server.resolve"})
	if qErr != nil || len(page.Items) != 1 {
		t.Fatalf("query tunnel audit: len=%d err=%v", len(page.Items), qErr)
	}
	raw, _ := json.Marshal(page.Items[0])
	stored := string(raw)
	for _, s := range []string{sentinelPass, sentinelTok} {
		if strings.Contains(stored, s) {
			t.Errorf("sentinel %q leaked in tunnel audit log: %s", s, stored)
		}
	}
}
