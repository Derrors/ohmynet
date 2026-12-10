package tunnel_test

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/Derrors/ohmynet/internal/core/secret"
	"github.com/Derrors/ohmynet/internal/tunnel"
	"github.com/Derrors/ohmynet/internal/tunnel/frpengine"
	"github.com/Derrors/ohmynet/migrations"
)

func buildTestZip(t *testing.T, entries map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, content := range entries {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatalf("zip create %q: %v", name, err)
		}
		if _, err := w.Write([]byte(content)); err != nil {
			t.Fatalf("zip write %q: %v", name, err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("zip close: %v", err)
	}
	return buf.Bytes()
}

// TestImportPreviewNeverEchoesSecretsAndStripsPoduxSuffix 覆盖 M3b §6、Q2、Q3。
func TestImportPreviewNeverEchoesSecretsAndStripsPoduxSuffix(t *testing.T) {
	env := setupTunnelTestEnv(t)
	ctx := context.Background()

	const tokSentinel = "IMPORT-TOK-SENTINEL-111"
	const skSentinel = "IMPORT-SK-SENTINEL-222"
	const httpPwdSentinel = "IMPORT-HTTPPWD-SENTINEL-333"
	const plugPwdSentinel = "IMPORT-PLUGPWD-SENTINEL-444"

	src := `
serverAddr = "frps.example.test"
serverPort = 7000
user = "home"

[auth]
method = "token"
token = "` + tokSentinel + `"

[transport.tls]
certFile = "/etc/frp/host-cert.pem"
keyFile = "/etc/frp/host-key.pem"
trustedCaFile = """-----BEGIN CERTIFICATE-----
MIIBTESTCA
-----END CERTIFICATE-----"""

[[proxies]]
name = "web-a1b2c3d4e5f6g7h"
type = "http"
localIP = "127.0.0.1"
localPort = 8080
customDomains = ["web.example.test"]
locations = ["/api"]
httpUser = "alice"
httpPassword = "` + httpPwdSentinel + `"
hostHeaderRewrite = "internal"
loadBalancer.group = "web"
loadBalancer.groupKey = "gkey"

[[proxies]]
name = "nas-9z8y7x6w5v4u3t2"
type = "stcp"
localIP = "127.0.0.1"
localPort = 5000
secretKey = "` + skSentinel + `"
allowUsers = ["*"]

[[proxies]]
name = "files-112233445566778"
type = "tcp"
remotePort = 6020
[proxies.plugin]
type = "static_file"
localPath = "/srv/files"
httpUser = "pub"
httpPasswd = "` + plugPwdSentinel + `"

[[proxies]]
name = "unsupported-ftp"
type = "ftp"
localPort = 21

[[visitors]]
name = "office-aaabbbcccdddeee"
type = "stcp"
serverName = "nas-9z8y7x6w5v4u3t2"
secretKey = "` + skSentinel + `"
bindAddr = "127.0.0.1"
bindPort = 6100
keepTunnelOpen = true

[[visitors]]
name = "untyped"
serverName = "x"
bindPort = 6101
`

	preview, err := env.tunnelSvc.PreviewPoduxImport(ctx, []byte(src), "frpc.toml")
	if err != nil {
		t.Fatalf("preview failed: %v", err)
	}
	previewJSON, _ := json.Marshal(preview)
	for _, s := range []string{tokSentinel, skSentinel, httpPwdSentinel, plugPwdSentinel} {
		if bytes.Contains(previewJSON, []byte(s)) {
			t.Fatalf("import preview leaked secret sentinel %q: %s", s, previewJSON)
		}
	}
	if len(preview.Proxies) != 3 || len(preview.Visitors) != 1 {
		t.Fatalf("expected 3 proxies and 1 visitor in preview, got %d / %d", len(preview.Proxies), len(preview.Visitors))
	}
	if preview.Proxies[0].Name != "web" || preview.Proxies[0].OriginalName != "web-a1b2c3d4e5f6g7h" {
		t.Fatalf("proxy podux suffix not stripped: %+v", preview.Proxies[0])
	}
	if preview.Visitors[0].Name != "office" || preview.Visitors[0].ServerName != "nas" || preview.Visitors[0].OriginalServerName != "nas-9z8y7x6w5v4u3t2" {
		t.Fatalf("visitor name/serverName podux suffix not stripped: %+v", preview.Visitors[0])
	}
	warnCodes := map[string]bool{}
	for _, w := range preview.Warnings {
		warnCodes[w.Code] = true
	}
	for _, want := range []string{tunnel.WarnTLSFilePathIgnored, tunnel.WarnUnsupportedProxySkipped, tunnel.WarnUnsupportedVisitorSkipped, tunnel.WarnPoduxSuffixStripped} {
		if !warnCodes[want] {
			t.Errorf("expected warning %q, got %+v", want, preview.Warnings)
		}
	}

	res, err := env.tunnelSvc.ConfirmPoduxImport(ctx, "admin", "127.0.0.1", []byte(src), "frpc.toml", tunnel.ImportConfirmOptions{
		ConflictMode: tunnel.ConflictSkip,
	})
	if err != nil {
		t.Fatalf("confirm import failed: %v", err)
	}
	if res.ServerAction != "created" || res.ProxiesCreated != 3 || res.VisitorsCreated != 1 || res.SecretsCreated != 5 {
		t.Fatalf("unexpected import result: %+v", res)
	}

	proxies, err := env.tunnelSvc.ListProxies(ctx, res.ServerID)
	if err != nil {
		t.Fatal(err)
	}
	proxiesJSON, _ := json.Marshal(proxies)
	for _, s := range []string{tokSentinel, skSentinel, httpPwdSentinel, plugPwdSentinel} {
		if bytes.Contains(proxiesJSON, []byte(s)) {
			t.Fatalf("stored proxy DTO/JSON leaked plaintext secret %q: %s", s, proxiesJSON)
		}
	}
	byName := map[string]tunnel.ProxyDTO{}
	for _, p := range proxies {
		byName[p.Name] = p
	}
	tunnelCtx := secret.WithCaller(ctx, tunnel.SecretCallerModule)
	if got, err := env.secretSvc.Resolve(tunnelCtx, byName["web"].HTTPPassword); err != nil || got != httpPwdSentinel {
		t.Fatalf("web http_password mismatch: got=%q err=%v", got, err)
	}
	if got, err := env.secretSvc.Resolve(tunnelCtx, byName["nas"].SecretKey); err != nil || got != skSentinel {
		t.Fatalf("nas secret_key mismatch: got=%q err=%v", got, err)
	}
	if got, err := env.secretSvc.Resolve(tunnelCtx, byName["files"].PluginPassword); err != nil || got != plugPwdSentinel {
		t.Fatalf("files plugin_password mismatch: got=%q err=%v", got, err)
	}

	if _, err := env.tunnelSvc.ConfirmPoduxImport(ctx, "admin", "127.0.0.1", []byte(src), "frpc.toml", tunnel.ImportConfirmOptions{
		ConflictMode: "overwrite",
	}); !errors.Is(err, tunnel.ErrInvalidInput) {
		t.Fatalf("expected overwrite mode to be rejected, got %v", err)
	}
	skipRes, err := env.tunnelSvc.ConfirmPoduxImport(ctx, "admin", "127.0.0.1", []byte(src), "frpc.toml", tunnel.ImportConfirmOptions{
		ConflictMode: tunnel.ConflictSkip,
	})
	if err != nil {
		t.Fatal(err)
	}
	if skipRes.ServerAction != "skipped" || skipRes.ProxiesSkipped != 3 || skipRes.VisitorsSkipped != 1 || skipRes.SecretsCreated != 0 {
		t.Fatalf("expected skip mode to skip everything cleanly, got %+v", skipRes)
	}
	renameRes, err := env.tunnelSvc.ConfirmPoduxImport(ctx, "admin", "127.0.0.1", []byte(src), "frpc.toml", tunnel.ImportConfirmOptions{
		ConflictMode: tunnel.ConflictRename,
	})
	if err != nil {
		t.Fatal(err)
	}
	if renameRes.ServerAction != "renamed" || renameRes.ServerID == res.ServerID || renameRes.ProxiesCreated != 3 {
		t.Fatalf("expected rename mode to create renamed server copy, got %+v", renameRes)
	}

	noneSrc := "serverAddr = 'frps2.example.test'\n[auth]\nmethod = 'none'\ntoken = 'DORMANT-TOKEN'\n"
	noneRes, err := env.tunnelSvc.ConfirmPoduxImport(ctx, "admin", "127.0.0.1", []byte(noneSrc), "none.toml", tunnel.ImportConfirmOptions{
		ConflictMode: tunnel.ConflictRename,
	})
	if err != nil {
		t.Fatal(err)
	}
	noneSrv, err := env.tunnelSvc.GetServer(ctx, noneRes.ServerID)
	if err != nil || noneSrv.AuthSecret != "" || noneRes.SecretsCreated != 0 {
		t.Fatalf("none auth must not revive dormant token: srv=%+v res=%+v", noneSrv, noneRes)
	}

	beforeCount, _ := env.app.FindAllRecords(migrations.CollectionFRPServers)
	if _, err := env.tunnelSvc.ConfirmPoduxImport(ctx, "admin", "127.0.0.1", []byte("serverAddr='127.0.0.1'\nauth.method='unsupported'\n"), "bad.toml", tunnel.ImportConfirmOptions{}); err == nil {
		t.Fatal("expected invalid auth.method to fail")
	}
	afterCount, _ := env.app.FindAllRecords(migrations.CollectionFRPServers)
	if len(afterCount) != len(beforeCount) {
		t.Fatal("failed import left residual server record")
	}
}

// TestImportQ1UnsupportedAutoDisabled 验证 M3b Q1 & §6 不支持项导入自动禁用。
func TestImportQ1UnsupportedAutoDisabled(t *testing.T) {
	env := setupTunnelTestEnv(t)
	ctx := context.Background()

	src := `
serverAddr = "frps.example.test"
serverPort = 7000
dnsServer = "8.8.8.8"

[auth]
method = "oidc"
[auth.oidc]
clientID = "cid"
clientSecret = "OIDC-SECRET-999"
tokenEndpointURL = "https://idp.example.test/token"

[transport]
protocol = "kcp"
proxyURL = "http://127.0.0.1:7890"

[[proxies]]
name = "p-xtcp"
type = "xtcp"
localIP = "127.0.0.1"
localPort = 22

[[proxies]]
name = "p-socks"
type = "tcp"
remotePort = 6050
[proxies.plugin]
type = "socks5"

[[proxies]]
name = "p-host-ip"
type = "tcp"
localIP = "nas.lan.example.test"
localPort = 80
remotePort = 6051

[[proxies]]
name = "p-host-plug"
type = "https"
customDomains = ["app.example.test"]
[proxies.plugin]
type = "https2http"
localAddr = "app.internal.test:8080"

[[visitors]]
name = "v-xtcp"
type = "xtcp"
serverName = "p-xtcp"
bindPort = 6120
fallbackTo = "v-relay"
fallbackTimeoutMs = 500

[[visitors]]
name = "v-relay"
type = "stcp"
serverName = "p-xtcp"
bindPort = -1
`

	preview, err := env.tunnelSvc.PreviewPoduxImport(ctx, []byte(src), "unsupported.toml")
	if err != nil {
		t.Fatalf("preview failed: %v", err)
	}
	if !preview.Server.WillDisable {
		t.Fatal("expected server with kcp+oidc+proxyURL+dnsServer to be marked will_disable=true")
	}
	for _, p := range preview.Proxies {
		if !p.WillDisable {
			t.Fatalf("expected proxy %q to be marked will_disable=true", p.Name)
		}
	}
	if !preview.Visitors[0].WillDisable || preview.Visitors[1].WillDisable {
		t.Fatalf("expected only xtcp visitor disabled, got %+v", preview.Visitors)
	}

	res, err := env.tunnelSvc.ConfirmPoduxImport(ctx, "admin", "127.0.0.1", []byte(src), "unsupported.toml", tunnel.ImportConfirmOptions{
		ConflictMode: tunnel.ConflictRename,
	})
	if err != nil {
		t.Fatalf("confirm failed: %v", err)
	}
	srv, err := env.tunnelSvc.GetServer(ctx, res.ServerID)
	if err != nil {
		t.Fatal(err)
	}
	if srv.Enabled || srv.AuthMethod != "oidc" || srv.Transport.Protocol != "kcp" || srv.Transport.ProxyURL != "" || srv.AuthSecret == "" {
		t.Fatalf("server model not preserved cleanly as disabled: %+v", srv)
	}
	tunnelCtx := secret.WithCaller(ctx, tunnel.SecretCallerModule)
	if got, err := env.secretSvc.Resolve(tunnelCtx, srv.AuthSecret); err != nil || got != "OIDC-SECRET-999" {
		t.Fatalf("oidc clientSecret not stored in vault: got=%q err=%v", got, err)
	}

	visitors, _ := env.tunnelSvc.ListVisitors(ctx, res.ServerID)
	vMap := map[string]tunnel.VisitorDTO{}
	for _, v := range visitors {
		vMap[v.Name] = v
	}
	if vMap["v-xtcp"].Enabled || !vMap["v-relay"].Enabled {
		t.Fatalf("unexpected visitor enabled states: %+v", vMap)
	}
	if vMap["v-xtcp"].FallbackTo != vMap["v-relay"].ID {
		t.Fatalf("fallback_to = %q, want %q", vMap["v-xtcp"].FallbackTo, vMap["v-relay"].ID)
	}
}

// TestImportZipSecurityAndExportImportRoundTrip 验证 zip 安全边界与全量导出/导入往返一致。
func TestImportZipSecurityAndExportImportRoundTrip(t *testing.T) {
	env := setupTunnelTestEnv(t)
	ctx := context.Background()

	traversalZip := buildTestZip(t, map[string]string{
		"frpc.toml":     "serverAddr = 'frps.example.test'\n",
		"../escape.pem": "evil",
	})
	if _, err := env.tunnelSvc.PreviewPoduxImport(ctx, traversalZip, "bad.zip"); err == nil {
		t.Fatal("expected zip path traversal to be rejected")
	}

	bombZip := buildTestZip(t, map[string]string{
		"frpc.toml":      "serverAddr = 'frps.example.test'\n",
		"certs/huge.pem": strings.Repeat("A", 5<<20),
	})
	if len(bombZip) >= tunnel.MaxImportUploadBytes {
		t.Fatalf("bomb zip unexpectedly large: %d", len(bombZip))
	}
	if _, err := env.tunnelSvc.PreviewPoduxImport(ctx, bombZip, "bomb.zip"); err == nil {
		t.Fatal("expected zip bomb (>4 MiB decompressed) to be rejected")
	}

	oversize := bytes.Repeat([]byte("a"), tunnel.MaxImportUploadBytes+1)
	if _, err := env.tunnelSvc.PreviewPoduxImport(ctx, oversize, "huge.toml"); err == nil {
		t.Fatal("expected >1 MiB upload to be rejected")
	}

	const (
		tokVal     = "RT-AUTH-TOK-101"
		tlsKeyVal  = "-----BEGIN PRIVATE KEY-----\nRT-TLS-KEY-102\n-----END PRIVATE KEY-----"
		certPEM    = "-----BEGIN CERTIFICATE-----\nRT-CLIENT-CERT\n-----END CERTIFICATE-----"
		caPEM      = "-----BEGIN CERTIFICATE-----\nRT-TRUSTED-CA\n-----END CERTIFICATE-----"
		httpPwdVal = "RT-HTTP-PWD-103"
		stcpSKVal  = "RT-STCP-SK-104"
		plugPwdVal = "RT-PLUG-PWD-105"
		plugKeyVal = "-----BEGIN PRIVATE KEY-----\nRT-PLUG-KEY-106\n-----END PRIVATE KEY-----"
		plugCrtPEM = "-----BEGIN CERTIFICATE-----\nRT-PLUG-CERT\n-----END CERTIFICATE-----"
		visSKVal   = "RT-VIS-SK-107"
	)

	sAuth := env.createFRPSecret(t, "rt-auth", tokVal)
	sTLSKey := env.createFRPSecret(t, "rt-tlskey", tlsKeyVal)
	sHTTPPwd := env.createFRPSecret(t, "rt-httppwd", httpPwdVal)
	sStcpSK := env.createFRPSecret(t, "rt-stcpsk", stcpSKVal)
	sPlugPwd := env.createFRPSecret(t, "rt-plugpwd", plugPwdVal)
	sPlugKey := env.createFRPSecret(t, "rt-plugkey", plugKeyVal)
	sVisSK := env.createFRPSecret(t, "rt-vissk", visSKVal)

	origSrv, err := env.tunnelSvc.CreateServer(ctx, "admin", "127.0.0.1", tunnel.ServerInput{
		Name:          "roundtrip-orig",
		ServerAddr:    "frps.example.test",
		ServerPort:    7000,
		User:          "rtuser",
		AuthMethod:    "token",
		AuthSecret:    sAuth,
		TLSClientKey:  sTLSKey,
		TLSClientCert: certPEM,
		TLSTrustedCA:  caPEM,
		Transport:     frpengine.TransportSpec{Protocol: "tcp", TLS: frpengine.TLSTransport{Enable: boolPtr(true)}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := env.tunnelSvc.CreateProxy(ctx, "admin", "127.0.0.1", origSrv.ID, tunnel.ProxyInput{
		Name: "web", ProxyType: "http", LocalIP: "127.0.0.1", LocalPort: 8080,
		CustomDomains: []string{"web.example.test"}, HTTPPassword: sHTTPPwd,
		Options: map[string]any{"httpUser": "bob"},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := env.tunnelSvc.CreateProxy(ctx, "admin", "127.0.0.1", origSrv.ID, tunnel.ProxyInput{
		Name: "nas", ProxyType: "stcp", LocalIP: "127.0.0.1", LocalPort: 5000, SecretKey: sStcpSK,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := env.tunnelSvc.CreateProxy(ctx, "admin", "127.0.0.1", origSrv.ID, tunnel.ProxyInput{
		Name: "pubfiles", ProxyType: "tcp", RemotePort: 6040,
		Plugin:         map[string]any{"type": "static_file", "localPath": "/srv/pub", "httpUser": "pub"},
		PluginPassword: sPlugPwd,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := env.tunnelSvc.CreateProxy(ctx, "admin", "127.0.0.1", origSrv.ID, tunnel.ProxyInput{
		Name: "tlsapp", ProxyType: "https", CustomDomains: []string{"tls.example.test"},
		Plugin:       map[string]any{"type": "https2http", "localAddr": "127.0.0.1:8081", "crtPath": plugCrtPEM},
		PluginTLSKey: sPlugKey,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := env.tunnelSvc.CreateVisitor(ctx, "admin", "127.0.0.1", origSrv.ID, tunnel.VisitorInput{
		Name: "nas-client", VisitorType: "stcp", ServerName: "nas", ServerUser: "rtuser", SecretKey: sVisSK, BindAddr: "127.0.0.1", BindPort: 6150,
	}); err != nil {
		t.Fatal(err)
	}

	exported, err := env.tunnelSvc.ExportServerToml(ctx, "admin", "127.0.0.1", origSrv.ID, true)
	if err != nil {
		t.Fatalf("export failed: %v", err)
	}

	zipEntries := map[string]string{
		"podux-bundle/frpc.toml": exported.TOML,
	}
	for _, cf := range exported.CertFiles {
		zipEntries["podux-bundle/"+cf.RelPath] = cf.Content
	}
	bundleZip := buildTestZip(t, zipEntries)

	impRes, err := env.tunnelSvc.ConfirmPoduxImport(ctx, "admin", "127.0.0.1", bundleZip, "export.zip", tunnel.ImportConfirmOptions{
		ConflictMode:       tunnel.ConflictRename,
		ServerNameOverride: "roundtrip-imported",
	})
	if err != nil {
		t.Fatalf("zip round-trip import failed: %v", err)
	}
	if impRes.ProxiesCreated != 4 || impRes.VisitorsCreated != 1 {
		t.Fatalf("unexpected round-trip counts: %+v", impRes)
	}

	impSrv, err := env.tunnelSvc.GetServer(ctx, impRes.ServerID)
	if err != nil {
		t.Fatal(err)
	}
	tunnelCtx := secret.WithCaller(ctx, tunnel.SecretCallerModule)
	checkSecret := func(label, secID, want string) {
		t.Helper()
		if secID == "" {
			t.Fatalf("%s secret ID is empty after round-trip", label)
		}
		got, err := env.secretSvc.Resolve(tunnelCtx, secID)
		if err != nil || got != want {
			t.Fatalf("%s secret mismatch: got=%q want=%q err=%v", label, got, want, err)
		}
	}
	checkSecret("server.auth_secret", impSrv.AuthSecret, tokVal)
	checkSecret("server.tls_client_key", impSrv.TLSClientKey, tlsKeyVal)
	if strings.TrimSpace(impSrv.TLSClientCert) != certPEM || strings.TrimSpace(impSrv.TLSTrustedCA) != caPEM {
		t.Fatalf("server TLS public certs mismatch after round-trip")
	}

	impProxies, _ := env.tunnelSvc.ListProxies(ctx, impSrv.ID)
	pMap := map[string]tunnel.ProxyDTO{}
	for _, p := range impProxies {
		pMap[p.Name] = p
	}
	checkSecret("web.http_password", pMap["web"].HTTPPassword, httpPwdVal)
	checkSecret("nas.secret_key", pMap["nas"].SecretKey, stcpSKVal)
	checkSecret("pubfiles.plugin_password", pMap["pubfiles"].PluginPassword, plugPwdVal)
	checkSecret("tlsapp.plugin_tls_key", pMap["tlsapp"].PluginTLSKey, plugKeyVal)
	if strings.TrimSpace(pMap["tlsapp"].Plugin["crtPath"].(string)) != plugCrtPEM {
		t.Fatalf("tlsapp plugin crtPath mismatch after round-trip: %+v", pMap["tlsapp"].Plugin)
	}

	impVisitors, _ := env.tunnelSvc.ListVisitors(ctx, impSrv.ID)
	if len(impVisitors) != 1 || impVisitors[0].Name != "nas-client" || impVisitors[0].ServerName != "nas" {
		t.Fatalf("visitor round-trip mismatch: %+v", impVisitors)
	}
	checkSecret("visitor.secret_key", impVisitors[0].SecretKey, visSKVal)
}
