// Ported and adapted from Derrors/podux@b8b12a47085c (Apache-2.0):
//   - internal/application/frpc/security_regression_test.go
//   - internal/application/frpc/lifecycle_regression_test.go
//   - internal/application/frpc/export_test.go
//   - internal/application/frpc/logs_test.go
package frpengine

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"go/parser"
	"go/token"
	"log/slog"
	"net"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/fatedier/frp/pkg/config"
	v1 "github.com/fatedier/frp/pkg/config/v1"
	"github.com/fatedier/frp/pkg/config/v1/validation"
)

func boolPtr(v bool) *bool { return &v }

func waitForCondition(t *testing.T, timeout time.Duration, fn func() bool, msg string) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if fn() {
			return
		}
		time.Sleep(15 * time.Millisecond)
	}
	t.Fatalf("timed out waiting: %s", msg)
}

// TestFrpEngineHasZeroPocketBaseImports 验证 D2：frpengine 严禁依赖任何 PocketBase 包。
func TestFrpEngineHasZeroPocketBaseImports(t *testing.T) {
	_, thisFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("cannot resolve test file path")
	}
	dir := filepath.Dir(thisFile)
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".go") || strings.HasSuffix(entry.Name(), "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, filepath.Join(dir, entry.Name()), nil, parser.ImportsOnly)
		if err != nil {
			t.Fatalf("parse %s: %v", entry.Name(), err)
		}
		for _, imp := range f.Imports {
			if strings.Contains(strings.ToLower(imp.Path.Value), "pocketbase") {
				t.Fatalf("frpengine file %s must not import PocketBase: %s", entry.Name(), imp.Path.Value)
			}
		}
	}
}

func TestStructuredRedactionCoversNestedSecretsAndURLs(t *testing.T) {
	input := map[string]any{
		"httpPassword": "synthetic-http-value",
		"transport":    map[string]any{"proxyURL": "http://demo:" + strings.Repeat("test", 3) + "@proxy.example.test:3128"},
		"headers":      map[string]any{"Authorization": "synthetic-header-value"},
		"keyFile":      strings.Join([]string{"-----BEGIN", "PRIVATE KEY-----\nSYNTHETIC-KEY", "-----END PRIVATE KEY-----"}, " "),
		"oidc":         map[string]any{"tokenEndpointURL": "https://example.test/token?client_secret=synthetic-query-value"},
		"nested":       []any{map[string]any{"HTTP_PASSWORD": "synthetic-escaped-\"-value"}},
	}
	safe, err := Plain(input, false)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(safe)
	for _, value := range []string{"synthetic-", "SYNTHETIC-KEY", "BEGIN PRIVATE KEY", "demo:"} {
		if strings.Contains(string(b), value) {
			t.Fatalf("structured redactor leaked a test credential: %s", string(b))
		}
	}
	if input["httpPassword"] != "synthetic-http-value" {
		t.Fatal("redaction mutated source")
	}
}

func TestFindPlaintextSecretField(t *testing.T) {
	cases := []struct {
		name  string
		input map[string]any
		want  bool
	}{
		{"clean options", map[string]any{"httpUser": "alice", "locations": []any{"/api"}}, false},
		{"httpPassword key", map[string]any{"httpPassword": "SENTINEL-123"}, true},
		{"nested token key", map[string]any{"nested": map[string]any{"auth_token": "SENTINEL-456"}}, true},
		{"private key PEM", map[string]any{"crtPath": "-----BEGIN PRIVATE KEY-----\nSENTINEL\n-----END PRIVATE KEY-----"}, true},
		{"public cert PEM allowed", map[string]any{"crtPath": "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----"}, false},
		{"url userinfo", map[string]any{"endpoint": "https://user:SENTINEL@example.test/path"}, true},
		{"url secret query", map[string]any{"endpoint": "https://example.test/token?client_secret=SENTINEL"}, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			hit, found := FindPlaintextSecretField(tc.input)
			if found != tc.want {
				t.Fatalf("FindPlaintextSecretField(%v) = (%q, %v), want %v", tc.input, hit, found, tc.want)
			}
			if strings.Contains(hit, "SENTINEL") {
				t.Fatalf("hit key name leaked sentinel value: %q", hit)
			}
		})
	}
}

func TestBuildClientCommonConfigValidationAndWhitelist(t *testing.T) {
	const testCertPEM = "-----BEGIN CERTIFICATE-----\nTUlJQg==\n-----END CERTIFICATE-----"
	base := ServerSpec{
		OriginalAddr:   "frps.example.test",
		ResolvedIP:     "198.51.100.10",
		ConnectLocalIP: "192.0.2.5",
		ServerPort:     7000,
		Auth:           AuthSpec{Method: "token", Token: "tok-1"},
		Transport:      TransportSpec{Protocol: "tcp", TLS: TLSTransport{Enable: boolPtr(true)}},
		TLSTrustedCA:   testCertPEM,
	}

	// Q5 / B1：开启 TLS（含 wss）但无 CA 且未开启 tls_insecure_skip_verify 时必须拒绝启动
	noCASpec := base
	noCASpec.TLSTrustedCA = ""
	if _, err := BuildClientCommonConfig(noCASpec); !errors.Is(err, ErrTLSCAUnverified) {
		t.Fatalf("Q5: expected ErrTLSCAUnverified when TLS enabled without CA, got %v", err)
	}
	wssNoCA := noCASpec
	wssNoCA.Transport.Protocol = "wss"
	wssNoCA.Transport.TLS.Enable = boolPtr(false) // wss 强制开启 TLS
	if _, err := BuildClientCommonConfig(wssNoCA); !errors.Is(err, ErrTLSCAUnverified) {
		t.Fatalf("Q5: expected ErrTLSCAUnverified for wss without CA, got %v", err)
	}
	// Q5：显式开启 tls_insecure_skip_verify=true 允许无 CA 启动，且导出顶部注明未校验服务端证书
	insecureSpec := noCASpec
	insecureSpec.TLSInsecureSkipVerify = true
	if cfgInsec, err := BuildClientCommonConfig(insecureSpec); err != nil {
		t.Fatalf("Q5: expected TLSInsecureSkipVerify=true without CA allowed, got %v", err)
	} else if cfgInsec.Transport.TLS.TrustedCaFile != "" {
		t.Fatalf("Q5: expected empty TrustedCaFile when no CA supplied, got %q", cfgInsec.Transport.TLS.TrustedCaFile)
	}
	if expOut, err := ExportToml(ExportInput{Server: insecureSpec}); err != nil {
		t.Fatalf("Q5: export insecure server failed: %v", err)
	} else if !strings.Contains(string(expOut.TOML), "未校验服务端证书") || strings.Contains(string(expOut.TOML), "trustedCaFile") {
		t.Fatalf("Q5: expected unverified warning comment and no trustedCaFile in export:\n%s", string(expOut.TOML))
	}
	// Q5 #3：同时提供 CA 与 tls_insecure_skip_verify=true 时，以 CA 校验为准
	bothSpec := base
	bothSpec.TLSInsecureSkipVerify = true
	if cfgBoth, err := BuildClientCommonConfig(bothSpec); err != nil {
		t.Fatalf("Q5 #3: expected CA + insecure allowed, got %v", err)
	} else if cfgBoth.Transport.TLS.TrustedCaFile != testCertPEM {
		t.Fatalf("Q5 #3: expected TrustedCaFile preserved so CA takes precedence, got %q", cfgBoth.Transport.TLS.TrustedCaFile)
	}

	cfg, err := BuildClientCommonConfig(base)
	if err != nil {
		t.Fatalf("valid base spec failed: %v", err)
	}
	if cfg.ServerAddr != "198.51.100.10" {
		t.Fatalf("expected IP literal ServerAddr, got %q", cfg.ServerAddr)
	}
	if cfg.Transport.ConnectServerLocalIP != "192.0.2.5" {
		t.Fatalf("expected bound local IP 192.0.2.5, got %q", cfg.Transport.ConnectServerLocalIP)
	}
	if cfg.Transport.TLS.ServerName != "frps.example.test" {
		t.Fatalf("expected original hostname in TLS.ServerName, got %q", cfg.Transport.TLS.ServerName)
	}
	if cfg.DNSServer != "" || cfg.Transport.ProxyURL != "" {
		t.Fatalf("DNSServer and ProxyURL must remain empty")
	}

	// IPv6 必须补方括号以兼容 golib/net/dial.go:99 的 fmt.Sprintf("%s:", laddr)
	v6Spec := base
	v6Spec.ResolvedIP = "2001:db8::10"
	v6Spec.ConnectLocalIP = "2001:db8::2"
	v6Cfg, err := BuildClientCommonConfig(v6Spec)
	if err != nil {
		t.Fatalf("valid IPv6 spec failed: %v", err)
	}
	if v6Cfg.Transport.ConnectServerLocalIP != "[2001:db8::2]" {
		t.Fatalf("expected bracketed IPv6 connectServerLocalIP, got %q", v6Cfg.Transport.ConnectServerLocalIP)
	}
	if FormatConnectServerLocalIP(netip.MustParseAddr("::1")) != "[::1]" {
		t.Fatalf("FormatConnectServerLocalIP(::1) mismatch")
	}

	// 拒绝 fake-ip
	fakeSpec := base
	fakeSpec.ResolvedIP = "198.18.0.55"
	if _, err := BuildClientCommonConfig(fakeSpec); !errors.Is(err, ErrFakeIPRejected) {
		t.Fatalf("expected ErrFakeIPRejected for 198.18.0.55, got %v", err)
	}

	// 拒绝域名直接传入 ResolvedIP
	hostSpec := base
	hostSpec.ResolvedIP = "frps.example.test"
	if _, err := BuildClientCommonConfig(hostSpec); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("expected ErrInvalidConfig for hostname ResolvedIP, got %v", err)
	}

	// 拒绝 kcp / quic
	for _, badProto := range []string{"kcp", "quic"} {
		s := base
		s.Transport.Protocol = badProto
		if _, err := BuildClientCommonConfig(s); !errors.Is(err, ErrUnsupportedProtocol) {
			t.Fatalf("expected ErrUnsupportedProtocol for %s, got %v", badProto, err)
		}
	}

	// 放行 websocket / wss
	for _, okProto := range []string{"websocket", "wss"} {
		s := base
		s.Transport.Protocol = okProto
		if _, err := BuildClientCommonConfig(s); err != nil {
			t.Fatalf("expected protocol %s allowed, got %v", okProto, err)
		}
	}

	// 运行期拒绝 oidc（Q1 #2）
	oidcSpec := base
	oidcSpec.Auth = AuthSpec{
		Method:               "oidc",
		OIDCClientID:         "cid",
		OIDCClientSecret:     "sec",
		OIDCTokenEndpointURL: "https://idp.example.test/token",
	}
	if _, err := BuildClientCommonConfig(oidcSpec); !errors.Is(err, ErrUnsupportedAuthMethod) {
		t.Fatalf("expected ErrUnsupportedAuthMethod for oidc at runtime, got %v", err)
	}
	// 导出模式允许 oidc 以便保留配置
	oidcSpec.ForExport = true
	if _, err := BuildClientCommonConfig(oidcSpec); err != nil {
		t.Fatalf("expected oidc allowed in ForExport mode, got %v", err)
	}

	// 拒绝 proxyURL（§3 #3）
	proxySpec := base
	proxySpec.Transport.ProxyURL = "http://127.0.0.1:7890"
	if _, err := BuildClientCommonConfig(proxySpec); !errors.Is(err, ErrProxyURLForbidden) {
		t.Fatalf("expected ErrProxyURLForbidden, got %v", err)
	}
}

func TestBuildProxyAndVisitorQ1Restrictions(t *testing.T) {
	// 1. xtcp 代理与访问者运行期禁用
	if _, err := BuildProxyConfig(ProxySpec{
		ID: "p1", Name: "p2p", ProxyType: "xtcp", LocalIP: "127.0.0.1", LocalPort: 22, SecretKey: "sk",
	}); !errors.Is(err, ErrUnsupportedProxyType) {
		t.Fatalf("expected ErrUnsupportedProxyType for xtcp proxy, got %v", err)
	}
	if _, err := BuildVisitorConfig(VisitorSpec{
		ID: "v1", Name: "p2p-v", VisitorType: "xtcp", ServerName: "p2p", BindAddr: "127.0.0.1", BindPort: 6000, SecretKey: "sk",
	}); !errors.Is(err, ErrUnsupportedProxyType) {
		t.Fatalf("expected ErrUnsupportedProxyType for xtcp visitor, got %v", err)
	}

	// 2. http_proxy / socks5 插件运行期禁用（Q1 #3）
	for _, badPlug := range []string{"http_proxy", "socks5"} {
		if _, err := BuildProxyConfig(ProxySpec{
			ID: "p2", Name: "open-proxy", ProxyType: "tcp", RemotePort: 6001,
			Plugin: map[string]any{"type": badPlug},
		}); !errors.Is(err, ErrUnsupportedPlugin) {
			t.Fatalf("expected ErrUnsupportedPlugin for %s, got %v", badPlug, err)
		}
	}

	// 3. static_file localPath 必须绝对路径
	if _, err := BuildProxyConfig(ProxySpec{
		ID: "p3", Name: "files", ProxyType: "tcp", RemotePort: 6002,
		Plugin: map[string]any{"type": "static_file", "localPath": "relative/dir"},
	}); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("expected ErrInvalidConfig for relative static_file localPath, got %v", err)
	}

	// 4. Q1 #4: local_ip 与 plugin.localAddr 只接受 IP 字面量或 localhost，拒绝域名
	if _, err := BuildProxyConfig(ProxySpec{
		ID: "p4", Name: "dom-local", ProxyType: "tcp", LocalIP: "nas.internal.test", LocalPort: 8080, RemotePort: 6003,
	}); !errors.Is(err, ErrLocalHostNotLiteral) {
		t.Fatalf("expected ErrLocalHostNotLiteral for domain local_ip, got %v", err)
	}
	if _, err := BuildProxyConfig(ProxySpec{
		ID: "p5", Name: "dom-plug", ProxyType: "https", CustomDomains: []string{"app.example.test"},
		Plugin: map[string]any{"type": "http2https", "localAddr": "backend.internal.test:443"},
	}); !errors.Is(err, ErrLocalHostNotLiteral) {
		t.Fatalf("expected ErrLocalHostNotLiteral for domain plugin.localAddr, got %v", err)
	}

	// localhost 与 IP 字面量均通过，且运行期使用裸 name（Q2）
	cfg, err := BuildProxyConfig(ProxySpec{
		ID: "p6", Name: "web-app", ProxyType: "http", LocalIP: "localhost", LocalPort: 8080,
		CustomDomains: []string{"web.example.test"},
		Options:       map[string]any{"http_user": "alice"},
		HTTPPassword:  "secret-pass",
	})
	if err != nil {
		t.Fatalf("valid localhost proxy failed: %v", err)
	}
	if cfg.GetBaseConfig().Name != "web-app" {
		t.Fatalf("Q2: expected bare proxy name 'web-app', got %q", cfg.GetBaseConfig().Name)
	}
	httpCfg, ok := cfg.(*v1.HTTPProxyConfig)
	if !ok || httpCfg.HTTPPassword != "secret-pass" || httpCfg.HTTPUser != "alice" {
		t.Fatalf("expected injected HTTPPassword and HTTPUser, got %+v", cfg)
	}

	// M1：插件键名大小写变体（如 LocalAddr / LOCAL_ADDR）不得绕过域名校验，且拒绝冲突重复键
	for _, badKey := range []string{"LocalAddr", "LOCAL_ADDR", "localaddr", "local-addr"} {
		if _, err := BuildProxyConfig(ProxySpec{
			ID: "p-case", Name: "p-case", ProxyType: "http",
			CustomDomains: []string{"a.example.test"},
			Plugin:        map[string]any{"type": "http2https", badKey: "internal.example.com:443"},
		}); !errors.Is(err, ErrLocalHostNotLiteral) {
			t.Fatalf("M1: expected ErrLocalHostNotLiteral for plugin key %q, got %v", badKey, err)
		}
	}
	if _, err := BuildProxyConfig(ProxySpec{
		ID: "p-dup", Name: "p-dup", ProxyType: "http",
		CustomDomains: []string{"a.example.test"},
		Plugin:        map[string]any{"type": "http2https", "localAddr": "127.0.0.1:443", "LocalAddr": "127.0.0.1:8443"},
	}); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("M1: expected ErrInvalidConfig for colliding plugin keys, got %v", err)
	}

	// B5：ValidatePublicCertificatePEM 拒绝私钥与非 CERTIFICATE 块；非含凭据导出纵深脱敏私钥 PEM
	if err := ValidatePublicCertificatePEM("-----BEGIN PRIVATE KEY-----\nTUlJQg==\n-----END PRIVATE KEY-----"); err == nil {
		t.Fatalf("B5: expected private key rejected by ValidatePublicCertificatePEM")
	}
	if err := ValidatePublicCertificatePEM("-----BEGIN PUBLIC KEY-----\nTUlJQg==\n-----END PUBLIC KEY-----"); err == nil {
		t.Fatalf("B5: expected non-CERTIFICATE PEM rejected by ValidatePublicCertificatePEM")
	}
	if err := ValidatePublicCertificatePEM("-----BEGIN CERTIFICATE-----\nTUlJQg==\n-----END CERTIFICATE-----"); err != nil {
		t.Fatalf("B5: expected valid CERTIFICATE PEM accepted, got %v", err)
	}
	leakKey := "-----BEGIN PRIVATE KEY-----\nLEAK-DEFENSE-SENTINEL\n-----END PRIVATE KEY-----"
	expDefense, err := ExportToml(ExportInput{
		Server: ServerSpec{
			OriginalAddr: "198.51.100.10", ServerPort: 7000,
			Auth:         AuthSpec{Method: "none"},
			Transport:    TransportSpec{Protocol: "tcp", TLS: TLSTransport{Enable: boolPtr(true)}},
			TLSTrustedCA: leakKey,
		},
		Proxies: []ProxySpec{{
			ID: "p1", Name: "s", ProxyType: "https", CustomDomains: []string{"a.example.test"},
			Plugin: map[string]any{"type": "https2http", "localAddr": "127.0.0.1:80", "crtPath": leakKey},
		}},
		IncludeSecrets: false,
	})
	if err != nil {
		t.Fatalf("B5 export defense: %v", err)
	}
	for _, cf := range expDefense.CertFiles {
		if strings.Contains(cf.Content, "LEAK-DEFENSE-SENTINEL") {
			t.Fatalf("B5: non-secret export leaked private key in %s", cf.RelPath)
		}
	}
}

func TestDisabledTLSExportDropsResidualMaterial(t *testing.T) {
	spec := ServerSpec{
		OriginalAddr:  "127.0.0.1",
		ServerPort:    7000,
		Transport:     TransportSpec{Protocol: "tcp", TLS: TLSTransport{Enable: boolPtr(false)}},
		TLSClientCert: "-----BEGIN CERTIFICATE-----\nSYNTHETIC-CERT",
		TLSClientKey:  "-----BEGIN PRIVATE KEY-----\nSYNTHETIC-KEY",
		TLSTrustedCA:  "-----BEGIN CERTIFICATE-----\nSYNTHETIC-CA",
	}
	for _, includeSecrets := range []bool{false, true} {
		out, err := ExportToml(ExportInput{Server: spec, IncludeSecrets: includeSecrets})
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(out.TOML), "SYNTHETIC-") || strings.Contains(string(out.TOML), "BEGIN") {
			t.Fatalf("disabled TLS material leaked:\n%s", string(out.TOML))
		}
	}
}

func TestExportTomlLoadsInFrpc(t *testing.T) {
	in := ExportInput{
		Server: ServerSpec{
			OriginalAddr: "frps.example.com",
			ServerPort:   7000,
			User:         "home",
			Auth:         AuthSpec{Method: "token", Token: "tok-secret"},
			Transport:    TransportSpec{Protocol: "tcp", TLS: TLSTransport{Enable: boolPtr(true)}},
			TLSTrustedCA: "-----BEGIN CERTIFICATE-----\nx\n-----END CERTIFICATE-----",
			Log:          LogSpec{Level: "debug", MaxDays: 5},
		},
		Proxies: []ProxySpec{
			{
				ID: "proxy0000000001", Name: "ssh", ProxyType: "tcp", LocalIP: "127.0.0.1", LocalPort: 22, RemotePort: 6022,
				Transport:   map[string]any{"useEncryption": true, "bandwidthLimit": "1MB"},
				HealthCheck: map[string]any{"type": "tcp", "intervalSeconds": 10},
			},
			{
				ID: "proxy0000000002", Name: "nas", ProxyType: "stcp", LocalIP: "127.0.0.1", LocalPort: 5000,
				SecretKey: "stcp-secret",
			},
			{
				ID: "proxy0000000003", Name: "web", ProxyType: "http", LocalIP: "127.0.0.1", LocalPort: 8080,
				CustomDomains: []string{"web.example.com"},
				Options:       map[string]any{"httpUser": "bob"},
				HTTPPassword:  "http-secret",
			},
		},
		Visitors: []VisitorSpec{
			{
				ID: "visit0000000001", Name: "office", VisitorType: "stcp", ServerName: "desk",
				SecretKey: "visitor-secret", BindPort: 6000,
			},
		},
	}

	for _, includeSecrets := range []bool{false, true} {
		in.IncludeSecrets = includeSecrets
		out, err := ExportToml(in)
		if err != nil {
			t.Fatal(err)
		}
		text := string(out.TOML)
		for _, sec := range []string{"tok-secret", "stcp-secret", "http-secret", "visitor-secret"} {
			if strings.Contains(text, sec) != includeSecrets {
				t.Errorf("includeSecrets=%v: secret %q present=%v", includeSecrets, sec, strings.Contains(text, sec))
			}
		}
		// Q2: 裸名，不含 -<id> 后缀
		if !strings.Contains(text, "name = 'ssh'") || strings.Contains(text, "ssh-proxy0000000001") {
			t.Fatalf("expected bare proxy name 'ssh' in export:\n%s", text)
		}
		if !strings.Contains(text, `trustedCaFile = 'certs/ca.pem'`) || strings.Contains(text, "BEGIN CERTIFICATE") {
			t.Fatalf("CA path rewrite failed:\n%s", text)
		}

		// 严格模式加载验证每个键均为合法 frpc 键
		path := filepath.Join(t.TempDir(), "frpc.toml")
		if err := os.WriteFile(path, out.TOML, 0o600); err != nil {
			t.Fatal(err)
		}
		common, proxies, visitors, _, err := config.LoadClientConfig(path, true)
		if err != nil {
			t.Fatalf("frpc strict LoadClientConfig failed: %v\n%s", err, text)
		}
		if _, err := validation.ValidateAllClientConfig(common, proxies, visitors, nil); err != nil {
			t.Fatalf("ValidateAllClientConfig failed: %v\n%s", err, text)
		}
		if len(proxies) != 3 || len(visitors) != 1 || common.User != "home" || common.Log.Level != "debug" {
			t.Fatalf("unexpected loaded counts: proxies=%d visitors=%d user=%q", len(proxies), len(visitors), common.User)
		}
	}
}

func TestPluginCertIdentityRotationPruningAndSymlinkRejection(t *testing.T) {
	dataDir := t.TempDir()
	serverID := "srv000000000001"
	proxyID := "prx000000000001"

	var previous map[string]bool
	var prior v1.ProxyConfigurer
	for n := 0; n < 5; n++ {
		cfg, err := BuildProxyConfig(ProxySpec{
			ID: proxyID, Name: "../outside-attempt", ProxyType: "tcp", RemotePort: 6000,
			Plugin: map[string]any{
				"type":      "tls2raw",
				"localAddr": "127.0.0.1:8080",
				"crtPath":   fmt.Sprintf("-----BEGIN CERTIFICATE-----\nQUJDREVGRw%d=\n-----END CERTIFICATE-----", n),
			},
			PluginTLSKey: "-----BEGIN PRIVATE KEY-----\nSYNTHETIC-KEY\n-----END PRIVATE KEY-----",
		})
		if err != nil {
			t.Fatal(err)
		}
		items := []ProxyItem{{ID: proxyID, Name: "../outside-attempt", Config: cfg}}
		if err := writePluginCerts(dataDir, serverID, items); err != nil {
			t.Fatal(err)
		}
		crt, key := pluginCertFields(cfg)
		expectedDir := filepath.Join(dataDir, "frpc", serverID, "plugin-certs")
		if !strings.HasPrefix(filepath.Base(*crt), proxyID+"-") || filepath.Dir(*crt) != expectedDir {
			t.Fatalf("plugin cert escaped directory or used editable name: %q", *crt)
		}
		for _, p := range []string{*crt, *key} {
			info, err := os.Stat(p)
			if err != nil {
				t.Fatal(err)
			}
			if info.Mode().Perm() != 0o600 {
				t.Fatalf("expected 0600 permission on %s, got %o", p, info.Mode().Perm())
			}
		}
		if prior != nil && reflect.DeepEqual(prior, cfg) {
			t.Fatal("PEM rotation must change config path so frp detects reload")
		}
		files := pluginCertFileNames(items)
		if err := prunePluginCerts(dataDir, serverID, files, previous); err != nil {
			t.Fatal(err)
		}
		previous, prior = files, cfg
	}
	entries, err := os.ReadDir(filepath.Join(dataDir, "frpc", serverID, "plugin-certs"))
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) > 4 {
		t.Fatalf("old plugin cert generations accumulated: %d files", len(entries))
	}

	// 符号链接目录拒绝
	symData := t.TempDir()
	outside := t.TempDir()
	if err := os.MkdirAll(filepath.Join(symData, "frpc"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(symData, "frpc", serverID)); err != nil {
		t.Fatal(err)
	}
	if _, _, err := certRoot(symData, serverID, "certs"); err == nil {
		t.Fatal("expected symlink directory under frpc/ to be rejected")
	}
}

func silentTCPEndpoint(t *testing.T) (int, func()) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() { defer func() { _ = c.Close() }(); <-done }()
		}
	}()
	var once sync.Once
	return l.Addr().(*net.TCPAddr).Port, func() { once.Do(func() { close(done); _ = l.Close() }) }
}

// TestReloadDuringStartupSnapshotIsNotLost 移植自 podux lifecycle_regression_test.go：
// 启动快照阻塞期间触发 RequestReload，发布 svr 后必须补做 Reconcile 不丢变更。
func TestReloadDuringStartupSnapshotIsNotLost(t *testing.T) {
	port, closeEndpoint := silentTCPEndpoint(t)
	defer closeEndpoint()

	var reads atomic.Int32
	paused := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once

	eng, err := New(Options{
		DataDir:     t.TempDir(),
		ReloadDelay: 30 * time.Millisecond,
		Loader: func(_ context.Context, serverID string) (*RuntimeBundle, error) {
			n := reads.Add(1)
			if n == 1 {
				once.Do(func() { close(paused) })
				<-release
			}
			common, err := BuildClientCommonConfig(ServerSpec{
				OriginalAddr:   "127.0.0.1",
				ResolvedIP:     "127.0.0.1",
				ConnectLocalIP: "127.0.0.1",
				ServerPort:     port,
				Transport:      TransportSpec{Protocol: "tcp", TLS: TLSTransport{Enable: boolPtr(false)}},
			})
			if err != nil {
				return nil, err
			}
			pCfg, err := BuildProxyConfig(ProxySpec{
				ID: "p1", Name: "ssh", ProxyType: "tcp", LocalIP: "127.0.0.1", LocalPort: 8080 + int(n), RemotePort: 6000,
			})
			if err != nil {
				return nil, err
			}
			return &RuntimeBundle{
				ServerID:     serverID,
				Common:       common,
				CommonHash:   CommonConfigHash(common),
				BoundLocalIP: "127.0.0.1",
				Proxies:      []ProxyItem{{ID: "p1", Name: "ssh", Config: pCfg}},
			}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer eng.StopAll()

	launched := make(chan error, 1)
	go func() { launched <- eng.Start("srv000000000001") }()

	select {
	case <-paused:
	case <-time.After(3 * time.Second):
		t.Fatal("start did not reach paused loader")
	}

	eng.RequestReload("srv000000000001")
	waitForCondition(t, 2*time.Second, func() bool {
		eng.mu.Lock()
		defer eng.mu.Unlock()
		return len(eng.reloadTimers) == 0
	}, "reload timer to fire while startup paused")

	close(release)
	if err := <-launched; err != nil {
		t.Fatalf("Start failed: %v", err)
	}
	if reads.Load() < 2 {
		t.Fatalf("expected post-publish Reconcile (>=2 loader reads), got %d", reads.Load())
	}
}

type reentrantObserver struct {
	eng *Engine
}

func (o *reentrantObserver) OnServerState(id string, _ ServerState, _, _ string) {
	_ = o.eng.IsRunning(id)
	_ = o.eng.Reconcile(id)
}
func (o *reentrantObserver) OnProxiesObserved(_ string, _ []ProxyRuntimeState) {}
func (o *reentrantObserver) OnUnexpectedExit(_ string, _ error)                {}
func (o *reentrantObserver) OnStopped(_ string)                                {}

// TestCommonEditRestartManualStopWinsAndLockFreeCallbacks 移植自 podux lifecycle_regression_test.go。
func TestCommonEditRestartManualStopWinsAndLockFreeCallbacks(t *testing.T) {
	port, closeEndpoint := silentTCPEndpoint(t)
	defer closeEndpoint()

	var tokenVer atomic.Int32
	tokenVer.Store(1)

	obs := &reentrantObserver{}
	eng, err := New(Options{
		DataDir:     t.TempDir(),
		ReloadDelay: 20 * time.Millisecond,
		Observer:    obs,
		Loader: func(_ context.Context, serverID string) (*RuntimeBundle, error) {
			common, err := BuildClientCommonConfig(ServerSpec{
				OriginalAddr:   "127.0.0.1",
				ResolvedIP:     "127.0.0.1",
				ConnectLocalIP: "127.0.0.1",
				ServerPort:     port,
				Auth:           AuthSpec{Method: "token", Token: fmt.Sprintf("tok-%d", tokenVer.Load())},
				Transport:      TransportSpec{Protocol: "tcp", TLS: TLSTransport{Enable: boolPtr(false)}},
			})
			if err != nil {
				return nil, err
			}
			return &RuntimeBundle{
				ServerID:     serverID,
				Common:       common,
				CommonHash:   CommonConfigHash(common),
				BoundLocalIP: "127.0.0.1",
			}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	obs.eng = eng
	defer eng.StopAll()

	// 1. 构造运行中实例并触发公共配置变化 -> restartRequested=true，但手动 Stop 必须覆盖自动重启
	svr, bundle, files, err := eng.buildService("srv000000000001")
	if err != nil {
		t.Fatal(err)
	}
	defer svr.Close()
	ctx, cancel := context.WithCancel(context.Background())
	inst := &instance{
		svr:        svr,
		common:     bundle.Common,
		sourceHash: bundle.CommonHash,
		certFiles:  files,
		cancel:     cancel,
		stopped:    make(chan struct{}),
	}
	eng.instances["srv000000000001"] = inst

	tokenVer.Store(2)
	eng.RequestReload("srv000000000001")
	waitForCondition(t, 2*time.Second, func() bool { return ctx.Err() != nil }, "common edit to cancel running context")

	eng.mu.Lock()
	restartReq := inst.restartRequested
	eng.mu.Unlock()
	if !restartReq {
		t.Fatal("expected restartRequested=true on common config change")
	}

	stopDone := make(chan error, 1)
	go func() { stopDone <- eng.Stop("srv000000000001") }()
	waitForCondition(t, 2*time.Second, func() bool {
		eng.mu.Lock()
		defer eng.mu.Unlock()
		return inst.stopRequested
	}, "Stop to mark stopRequested")

	// destroying 回调 reentrantObserver（会重入 IsRunning + Reconcile）绝不能死锁
	destroyDone := make(chan struct{})
	go func() {
		eng.destroying("srv000000000001", inst, nil)
		close(destroyDone)
	}()
	select {
	case <-destroyDone:
	case <-time.After(3 * time.Second):
		t.Fatal("destroying deadlocked while invoking reentrant observer callback")
	}
	if err := <-stopDone; err != nil {
		t.Fatalf("Stop returned error: %v", err)
	}
	if eng.IsRunning("srv000000000001") {
		t.Fatal("automatic restart defeated manual Stop")
	}
}

func TestLogFilteringAndSSEStreamIsolation(t *testing.T) {
	dataDir := t.TempDir()
	eng, err := New(Options{
		DataDir: dataDir,
		Loader:  func(_ context.Context, _ string) (*RuntimeBundle, error) { return nil, errors.New("unused") },
	})
	if err != nil {
		t.Fatal(err)
	}
	defer eng.StopAll()

	logPath := SharedLogPath(dataDir)
	if err := os.MkdirAll(filepath.Dir(logPath), 0o700); err != nil {
		t.Fatal(err)
	}
	lines := strings.Join([]string{
		"2026-12-11 06:00:01.000 [D] [c.go:1] [ohmynet:srvA] debug from A",
		"2026-12-11 06:00:02.000 [I] [c.go:2] [ohmynet:srvA] info from A",
		"2026-12-11 06:00:03.000 [I] [c.go:3] [ohmynet:srvB] info from B",
		"2026-12-11 06:00:04.000 [W] [c.go:4] [ohmynet:srvA] warn from A",
		"",
	}, "\n")
	if err := os.WriteFile(logPath, []byte(lines), 0o600); err != nil {
		t.Fatal(err)
	}

	gotA, err := eng.TailLogs("srvA", "info", nil, 50)
	if err != nil {
		t.Fatal(err)
	}
	if len(gotA) != 2 || strings.Contains(strings.Join(gotA, "\n"), "from B") || strings.Contains(strings.Join(gotA, "\n"), "debug from A") {
		t.Fatalf("srvA info filter failed: %v", gotA)
	}
	if strings.Contains(gotA[0], "[ohmynet:srvA]") {
		t.Fatalf("expected server tag stripped for single-server view, got %q", gotA[0])
	}

	gotB, err := eng.TailLogs("srvB", "info", nil, 50)
	if err != nil {
		t.Fatal(err)
	}
	if len(gotB) != 1 || !strings.Contains(gotB[0], "info from B") {
		t.Fatalf("srvB filter leaked or missed lines: %v", gotB)
	}

	gotAll, err := eng.TailLogs(AllServers, "trace", map[string]string{"srvA": "VPS-Alpha", "srvB": "VPS-Beta"}, 50)
	if err != nil {
		t.Fatal(err)
	}
	joinedAll := strings.Join(gotAll, "\n")
	if !strings.Contains(joinedAll, "[VPS-Alpha]") || !strings.Contains(joinedAll, "[VPS-Beta]") {
		t.Fatalf("AllServers view did not map IDs to server names: %s", joinedAll)
	}

	// SSE 流式回放验证
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	rec := httptest.NewRecorder()
	if err := eng.StreamLog("srvA", "info", nil, ctx, rec, rec); err != nil {
		t.Fatalf("StreamLog failed: %v", err)
	}
	body := rec.Body.String()
	if !strings.Contains(body, "data: 2026-12-11 06:00:02.000 [I] [c.go:2] info from A\n\n") ||
		!strings.Contains(body, replayEndFrame) ||
		strings.Contains(body, "from B") {
		t.Fatalf("unexpected SSE output:\n%s", body)
	}
}

type nopInnerConnector struct{}

func (nopInnerConnector) Open() error                { return nil }
func (nopInnerConnector) Connect() (net.Conn, error) { return nil, errors.New("unused") }
func (nopInnerConnector) Close() error               { return nil }

type blockingHookObserver struct {
	calls     atomic.Int32
	onState   func(serverID string, state ServerState, boundLocalIP, lastErr string)
	onProxies func(serverID string, states []ProxyRuntimeState)
}

func (o *blockingHookObserver) OnServerState(serverID string, state ServerState, boundLocalIP, lastErr string) {
	o.calls.Add(1)
	if o.onState != nil {
		o.onState(serverID, state, boundLocalIP, lastErr)
	}
}

func (o *blockingHookObserver) OnProxiesObserved(serverID string, states []ProxyRuntimeState) {
	o.calls.Add(1)
	if o.onProxies != nil {
		o.onProxies(serverID, states)
	}
}

func (o *blockingHookObserver) OnUnexpectedExit(string, error) { o.calls.Add(1) }
func (o *blockingHookObserver) OnStopped(string)               { o.calls.Add(1) }

type syncBytesBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBytesBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBytesBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// TestStopAllWaitsForInFlightObserverCallback 验证 M4c R1：
// observedConnector.Close() 进入 OnServerState 后阻塞，StopAll() 必须等到该回调完成后才返回。
func TestStopAllWaitsForInFlightObserverCallback(t *testing.T) {
	entered := make(chan struct{})
	release := make(chan struct{})
	var cbFinished atomic.Bool

	obs := &blockingHookObserver{
		onState: func(_ string, _ ServerState, _, _ string) {
			close(entered)
			<-release
			cbFinished.Store(true)
		},
	}

	eng, err := New(Options{
		DataDir:              t.TempDir(),
		Loader:               func(_ context.Context, _ string) (*RuntimeBundle, error) { return nil, errors.New("unused") },
		Observer:             obs,
		ObserverDrainTimeout: 3 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}

	const srvID = "srv-r1-wait"
	inst := &instance{stopped: make(chan struct{})}
	close(inst.stopped)
	eng.mu.Lock()
	eng.instances[srvID] = inst
	eng.mu.Unlock()

	var everOpened atomic.Bool
	everOpened.Store(true)
	conn := &observedConnector{
		inner:        nopInnerConnector{},
		engine:       eng,
		serverID:     srvID,
		boundLocalIP: "192.0.2.10",
		everOpened:   &everOpened,
	}
	conn.opened.Store(true)

	closeDone := make(chan struct{})
	go func() {
		defer close(closeDone)
		_ = conn.Close()
	}()

	select {
	case <-entered:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for observer callback to start")
	}

	stopDone := make(chan struct{})
	go func() {
		defer close(stopDone)
		eng.StopAll()
	}()

	// 回调未解除阻塞前，StopAll() 绝不能提前返回。
	select {
	case <-stopDone:
		t.Fatal("StopAll returned before in-flight observer callback finished")
	case <-time.After(100 * time.Millisecond):
	}
	if cbFinished.Load() {
		t.Fatal("callback should still be blocked")
	}

	close(release)
	select {
	case <-stopDone:
	case <-time.After(2 * time.Second):
		t.Fatal("StopAll did not return after observer callback completed")
	}
	if !cbFinished.Load() {
		t.Fatal("StopAll returned before callback set finished flag")
	}
	<-closeDone
}

// TestStopAllSuppressesObserverAfterReturn 验证 M4c R1：
// StopAll() 返回之后再次触发 observedConnector.Close()，不得再调用 observer。
func TestStopAllSuppressesObserverAfterReturn(t *testing.T) {
	obs := &blockingHookObserver{}
	eng, err := New(Options{
		DataDir:  t.TempDir(),
		Loader:   func(_ context.Context, _ string) (*RuntimeBundle, error) { return nil, errors.New("unused") },
		Observer: obs,
	})
	if err != nil {
		t.Fatal(err)
	}

	const srvID = "srv-r1-after"
	inst := &instance{stopped: make(chan struct{})}
	close(inst.stopped)
	eng.mu.Lock()
	eng.instances[srvID] = inst
	eng.mu.Unlock()

	eng.StopAll()

	var everOpened atomic.Bool
	everOpened.Store(true)
	conn := &observedConnector{
		inner:        nopInnerConnector{},
		engine:       eng,
		serverID:     srvID,
		boundLocalIP: "192.0.2.11",
		everOpened:   &everOpened,
	}
	conn.opened.Store(true)
	_ = conn.Close()

	// 同时直接验证 invokeObserver 路径在关闭后也会静默跳过。
	eng.invokeObserver(srvID, func(o Observer) {
		o.OnServerState(srvID, ServerStateError, "192.0.2.11", "late event")
	})

	if got := obs.calls.Load(); got != 0 {
		t.Fatalf("expected 0 observer calls after StopAll, got %d", got)
	}
}

// TestStopAllObserverDrainTimeoutLogsServerIDOnly 验证 M4c R1：
// 在途回调超过 ObserverDrainTimeout 时，StopAll() 必须有界返回并记 warn 日志（仅含 server_id，不含地址或凭据）。
func TestStopAllObserverDrainTimeoutLogsServerIDOnly(t *testing.T) {
	entered := make(chan struct{})
	release := make(chan struct{})
	released := false
	defer func() {
		if !released {
			close(release)
		}
	}()

	const (
		srvID          = "srv-r1-timeout"
		sentinelIP     = "198.51.100.88"
		sentinelSecret = "SENTINEL_R1_SECRET_TOKEN"
	)

	obs := &blockingHookObserver{
		onState: func(_ string, _ ServerState, _, _ string) {
			close(entered)
			<-release
		},
	}

	logBuf := &syncBytesBuffer{}
	logger := slog.New(slog.NewTextHandler(logBuf, &slog.HandlerOptions{Level: slog.LevelWarn}))

	eng, err := New(Options{
		DataDir:              t.TempDir(),
		Loader:               func(_ context.Context, _ string) (*RuntimeBundle, error) { return nil, errors.New("unused") },
		Observer:             obs,
		Logger:               logger,
		ObserverDrainTimeout: 120 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}

	inst := &instance{stopped: make(chan struct{})}
	close(inst.stopped)
	eng.mu.Lock()
	eng.instances[srvID] = inst
	eng.mu.Unlock()

	var everOpened atomic.Bool
	everOpened.Store(true)
	conn := &observedConnector{
		inner:        nopInnerConnector{},
		engine:       eng,
		serverID:     srvID,
		boundLocalIP: sentinelIP,
		everOpened:   &everOpened,
	}
	conn.opened.Store(true)

	closeDone := make(chan struct{})
	go func() {
		defer close(closeDone)
		_ = conn.Close()
	}()

	select {
	case <-entered:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for observer callback to enter")
	}

	start := time.Now()
	eng.StopAll()
	elapsed := time.Since(start)
	if elapsed < 90*time.Millisecond || elapsed > 2*time.Second {
		t.Fatalf("expected StopAll timeout return near 120ms, got %v", elapsed)
	}

	logs := logBuf.String()
	if !strings.Contains(logs, "level=WARN") || !strings.Contains(logs, "server_id="+srvID) {
		t.Fatalf("expected WARN log with server_id=%s, got:\n%s", srvID, logs)
	}
	if strings.Contains(logs, sentinelIP) || strings.Contains(logs, sentinelSecret) {
		t.Fatalf("timeout WARN log leaked address or secret:\n%s", logs)
	}

	// 解除阻塞并等待后台协程结束（避免测试残留协程）。
	released = true
	close(release)
	<-closeDone
}
