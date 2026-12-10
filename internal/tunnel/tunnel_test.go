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
	"github.com/Derrors/ohmynet/internal/core/reconcile"
	"github.com/Derrors/ohmynet/internal/core/secret"
	"github.com/Derrors/ohmynet/internal/core/snapshot"
	"github.com/Derrors/ohmynet/internal/mihomo"
	"github.com/Derrors/ohmynet/internal/mihomo/managed"
	"github.com/Derrors/ohmynet/internal/netx"
	"github.com/Derrors/ohmynet/internal/tunnel"
	"github.com/Derrors/ohmynet/internal/tunnel/frpengine"
	"github.com/Derrors/ohmynet/migrations"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
	v1 "github.com/fatedier/frp/pkg/config/v1"
	frpserver "github.com/fatedier/frp/server"
)

type tunnelTestEnv struct {
	app        *core.BaseApp
	dataRoot   string
	auditSvc   *audit.Service
	authSvc    *auth.Service
	secretSvc  *secret.Service
	mihomoSvc  *mihomo.Service
	managedSvc *managed.Service
	tunnelSvc  *tunnel.Service
	netMgr     *netx.Manager

	dnsMu   sync.Mutex
	dnsMap  map[string][]netip.Addr
	dnsErrs map[string]error
}

func setupTunnelTestEnv(t *testing.T) *tunnelTestEnv {
	t.Helper()
	dataRoot := t.TempDir()
	pbData := filepath.Join(dataRoot, "pb_data")
	app := core.NewBaseApp(core.BaseAppConfig{DataDir: pbData})
	if err := app.Bootstrap(); err != nil {
		t.Fatalf("bootstrap app: %v", err)
	}
	t.Cleanup(func() { _ = app.ResetBootstrapState() })
	if err := app.RunAllMigrations(); err != nil {
		t.Fatalf("run migrations: %v", err)
	}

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
	})
	if err != nil {
		t.Fatal(err)
	}

	env := &tunnelTestEnv{
		app:        app,
		dataRoot:   dataRoot,
		auditSvc:   auditSvc,
		authSvc:    authSvc,
		secretSvc:  secSvc,
		mihomoSvc:  mihomoSvc,
		managedSvc: managedSvc,
		netMgr:     netMgr,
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
		MihomoManaged:       managedSvc,
		Audit:               auditSvc,
		ResolveTimeout:      2 * time.Second,
		ResolveInterval:     time.Hour,
		StartupStableWindow: 150 * time.Millisecond,
		ProxyCheckInterval:  100 * time.Millisecond,
		ReloadDelay:         50 * time.Millisecond,
		ResolveHostFunc: func(_ context.Context, host string) ([]netip.Addr, error) {
			if ip, err := netip.ParseAddr(host); err == nil {
				return []netip.Addr{ip.Unmap()}, nil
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
	secSvc.RegisterRefChecker(mihomoSvc.FindSecretReferences)
	secSvc.RegisterRefChecker(tunSvc.FindSecretReferences)

	return env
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

// TestQ1RestrictionsAndLocalTargetLiteralValidation 覆盖 M3b Q1 全部运行期禁用项与本地目标地址校验。
func TestQ1RestrictionsAndLocalTargetLiteralValidation(t *testing.T) {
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

// TestQ3PlaintextSecretSentinelRejectionRefCheckerAndCascadeCleanup 验证 M3b Q3 全部要求。
func TestQ3PlaintextSecretSentinelRejectionRefCheckerAndCascadeCleanup(t *testing.T) {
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

// TestQ4AndSection5TUNExcludeSyncLifecycle 覆盖 M3b §5 与 Q4 全部联动要求。
func TestQ4AndSection5TUNExcludeSyncLifecycle(t *testing.T) {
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
	if len(srv.ResolvedIPs) != 1 || srv.ResolvedIPs[0] != "198.51.100.10" {
		t.Fatalf("expected immediate resolved_ips=[198.51.100.10], got %v", srv.ResolvedIPs)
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
	})
	if err != nil {
		t.Fatalf("fake-ip resolution failure must not block CreateServer (Q4 #2): %v", err)
	}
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

	ticket, err := env.tunnelSvc.IssueLogTicket("user-1")
	if err != nil || ticket.Ticket == "" {
		t.Fatalf("issue ticket: %v", err)
	}
	uid, ok := env.tunnelSvc.ConsumeLogTicket(ticket.Ticket)
	if !ok || uid != "user-1" {
		t.Fatalf("first consume failed: ok=%v uid=%q", ok, uid)
	}
	if _, ok := env.tunnelSvc.ConsumeLogTicket(ticket.Ticket); ok {
		t.Fatal("ticket must be single-use and rejected on replay")
	}

	srvRec, err := env.app.FindRecordById(migrations.CollectionFRPServers, srv.ID)
	if err != nil {
		t.Fatal(err)
	}
	srvRec.Set("owned_by", "exposure:exp1")
	if err := env.app.Save(srvRec); err != nil {
		t.Fatal(err)
	}
	if err := env.tunnelSvc.DeleteServer(ctx, "admin", "127.0.0.1", srv.ID); !errors.Is(err, tunnel.ErrOwnedByReadOnly) {
		t.Fatalf("expected ErrOwnedByReadOnly for owned server, got %v", err)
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

	// 分配一个在 127.0.0.10 与 127.0.0.11 都空闲的端口
	var port int
	for attempt := 0; attempt < 10; attempt++ {
		ln, err := net.Listen("tcp", "127.0.0.10:0")
		if err != nil {
			t.Skipf("loopback alias 127.0.0.10 unavailable: %v", err)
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
		t.Skip("unable to allocate shared free port on 127.0.0.10 and 127.0.0.11")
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
