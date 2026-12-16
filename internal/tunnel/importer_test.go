package tunnel_test

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"strings"
	"testing"

	"github.com/Derrors/ohmynet/internal/core/collections"
	"github.com/Derrors/ohmynet/internal/core/secret"
	"github.com/Derrors/ohmynet/internal/tunnel"
	"github.com/Derrors/ohmynet/internal/tunnel/frpengine"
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
TUlJQlRFU1RDQQ==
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

	beforeCount, _ := env.app.FindAllRecords(collections.CollectionFRPServers)
	if _, err := env.tunnelSvc.ConfirmPoduxImport(ctx, "admin", "127.0.0.1", []byte("serverAddr='127.0.0.1'\nauth.method='unsupported'\n"), "bad.toml", tunnel.ImportConfirmOptions{}); err == nil {
		t.Fatal("expected invalid auth.method to fail")
	}
	afterCount, _ := env.app.FindAllRecords(collections.CollectionFRPServers)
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
		certPEM    = "-----BEGIN CERTIFICATE-----\nUlRDTElFTlRDRVJU\n-----END CERTIFICATE-----"
		caPEM      = "-----BEGIN CERTIFICATE-----\nUlRUUlVTVEVEQ0E=\n-----END CERTIFICATE-----"
		httpPwdVal = "RT-HTTP-PWD-103"
		stcpSKVal  = "RT-STCP-SK-104"
		plugPwdVal = "RT-PLUG-PWD-105"
		plugKeyVal = "-----BEGIN PRIVATE KEY-----\nRT-PLUG-KEY-106\n-----END PRIVATE KEY-----"
		plugCrtPEM = "-----BEGIN CERTIFICATE-----\nUlRQTFVHQ0VSVA==\n-----END CERTIFICATE-----"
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

// TestImportPlaintextSecretGuardAndZipPrivateKeyRejection 回归 review-1 B4、B5：
//   - B4：导入路径对 server/proxy/visitor 走与 API 相同的明文凭据守卫（metadatas.token、oidc additionalEndpointParams、
//     requestHeaders.set.Authorization、plugin.requestHeaders.set.X-Api-Token），不通过的对象不导入且在预览标明原因，绝不回显哨兵；
//   - B5：zip 中 certFile / trustedCaFile / plugin.crtPath 指向私钥文件时被拒绝入库，且 DTO 与脱敏导出纵深脱敏私钥 PEM。
func TestImportPlaintextSecretGuardAndZipPrivateKeyRejection(t *testing.T) {
	const sentinel = "IMPORT-GUARD-SENTINEL-999"

	t.Run("B4 server metadatas.token rejected in preview and confirm without sentinel leak", func(t *testing.T) {
		env := setupTunnelTestEnv(t)
		ctx := context.Background()
		src := `
serverAddr = "198.51.100.10"
serverPort = 7000
[transport.tls]
enable = false
[metadatas]
token = "` + sentinel + `-META"
[auth]
method = "token"
token = "abc"
`
		pv, err := env.tunnelSvc.PreviewPoduxImport(ctx, []byte(src), "frpc.toml")
		if err != nil {
			t.Fatalf("preview failed: %v", err)
		}
		pvJSON, _ := json.Marshal(pv)
		if strings.Contains(string(pvJSON), sentinel) {
			t.Fatalf("B4: preview leaked sentinel: %s", string(pvJSON))
		}
		if !pv.Server.WillReject || len(pv.Server.RejectReasons) == 0 {
			t.Fatalf("B4: expected server marked WillReject in preview, got %+v", pv.Server)
		}
		_, err = env.tunnelSvc.ConfirmPoduxImport(ctx, "admin", "127.0.0.1", []byte(src), "frpc.toml", tunnel.ImportConfirmOptions{})
		if err == nil {
			t.Fatalf("B4: expected confirm to reject server with plaintext metadatas.token")
		}
		if strings.Contains(err.Error(), sentinel) {
			t.Fatalf("B4: confirm error leaked sentinel: %v", err)
		}
		if recs, _ := env.app.FindAllRecords(collections.CollectionFRPServers); len(recs) != 0 {
			t.Fatalf("B4: rejected server must not be saved to DB, got %d", len(recs))
		}
	})

	t.Run("B4 OIDC additionalEndpointParams secrets rejected", func(t *testing.T) {
		env := setupTunnelTestEnv(t)
		ctx := context.Background()
		src := `
serverAddr = "198.51.100.10"
[transport.tls]
enable = false
[auth]
method = "oidc"
[auth.oidc]
clientID = "cid"
clientSecret = "cs"
tokenEndpointURL = "https://idp.example.test/token"
[auth.oidc.additionalEndpointParams]
client_assertion = "` + sentinel + `-ASSERT"
api_secret = "` + sentinel + `-APISEC"
`
		pv, err := env.tunnelSvc.PreviewPoduxImport(ctx, []byte(src), "frpc.toml")
		if err != nil {
			t.Fatal(err)
		}
		if !pv.Server.WillReject {
			t.Fatalf("B4: expected OIDC server with plaintext additionalEndpointParams marked WillReject")
		}
		_, err = env.tunnelSvc.ConfirmPoduxImport(ctx, "admin", "127.0.0.1", []byte(src), "frpc.toml", tunnel.ImportConfirmOptions{})
		if err == nil || strings.Contains(err.Error(), sentinel) {
			t.Fatalf("B4: expected clean rejection without sentinel, got %v", err)
		}
		if recs, _ := env.app.FindAllRecords(collections.CollectionFRPServers); len(recs) != 0 {
			t.Fatalf("B4: expected 0 server records in DB, got %d", len(recs))
		}
	})

	t.Run("B4 valid server imports clean proxy while rejecting proxies with nested plaintext headers", func(t *testing.T) {
		env := setupTunnelTestEnv(t)
		ctx := context.Background()
		src := `
serverAddr = "198.51.100.10"
serverPort = 7000
[transport.tls]
enable = false

[[proxies]]
name = "clean-tcp"
type = "tcp"
localIP = "127.0.0.1"
localPort = 22
remotePort = 6022

[[proxies]]
name = "bad-auth-hdr"
type = "http"
localIP = "127.0.0.1"
localPort = 8080
customDomains = ["bad1.example.test"]
[proxies.requestHeaders.set]
Authorization = "Bearer ` + sentinel + `-HDR"

[[proxies]]
name = "bad-plug-hdr"
type = "http"
customDomains = ["bad2.example.test"]
[proxies.plugin]
type = "http2https"
localAddr = "127.0.0.1:443"
[proxies.plugin.requestHeaders.set]
"X-Api-Token" = "` + sentinel + `-PLUG"
`
		pv, err := env.tunnelSvc.PreviewPoduxImport(ctx, []byte(src), "frpc.toml")
		if err != nil {
			t.Fatal(err)
		}
		pvJSON, _ := json.Marshal(pv)
		if strings.Contains(string(pvJSON), sentinel) {
			t.Fatalf("B4: preview leaked sentinel")
		}
		if pv.Proxies[0].WillReject || !pv.Proxies[1].WillReject || !pv.Proxies[2].WillReject {
			t.Fatalf("B4: unexpected preview reject flags: %+v", pv.Proxies)
		}
		res, err := env.tunnelSvc.ConfirmPoduxImport(ctx, "admin", "127.0.0.1", []byte(src), "frpc.toml", tunnel.ImportConfirmOptions{})
		if err != nil {
			t.Fatalf("confirm with clean server + rejected proxies failed: %v", err)
		}
		if res.ProxiesCreated != 1 || res.ProxiesRejected != 2 {
			t.Fatalf("B4: expected 1 created and 2 rejected proxies, got %+v", res)
		}
		pRecs, _ := env.app.FindAllRecords(collections.CollectionFRPProxies)
		if len(pRecs) != 1 || pRecs[0].GetString("name") != "clean-tcp" {
			t.Fatalf("B4: expected only clean-tcp stored, got %d records", len(pRecs))
		}
		for _, r := range pRecs {
			if strings.Contains(r.GetString("options")+r.GetString("plugin"), sentinel) {
				t.Fatalf("B4: plaintext sentinel stored in DB")
			}
		}
	})

	t.Run("B5 zip certFile/trustedCaFile/plugin.crtPath pointing to private key rejected and DTO/export redacts defense-in-depth", func(t *testing.T) {
		env := setupTunnelTestEnv(t)
		ctx := context.Background()
		keyPEM := "-----BEGIN PRIVATE KEY-----\n" + sentinel + "\n-----END PRIVATE KEY-----"
		tomlSrc := `
serverAddr = "198.51.100.10"
[transport.tls]
certFile = "certs/key.pem"
trustedCaFile = "certs/key.pem"
[[proxies]]
name = "s"
type = "https"
customDomains = ["a.example.test"]
[proxies.plugin]
type = "https2http"
localAddr = "127.0.0.1:80"
crtPath = "certs/key.pem"
`
		zb := buildTestZip(t, map[string]string{"frpc.toml": tomlSrc, "certs/key.pem": keyPEM})
		pv, err := env.tunnelSvc.PreviewPoduxImport(ctx, zb, "x.zip")
		if err != nil {
			t.Fatal(err)
		}
		if !pv.Server.WillReject || !pv.Proxies[0].WillReject {
			t.Fatalf("B5: expected server and proxy marked WillReject for private key in cert files, got srv=%+v prx=%+v", pv.Server, pv.Proxies[0])
		}
		if _, err := env.tunnelSvc.ConfirmPoduxImport(ctx, "admin", "127.0.0.1", zb, "x.zip", tunnel.ImportConfirmOptions{}); err == nil {
			t.Fatalf("B5: expected confirm to reject zip with private key in certFile/trustedCaFile")
		}
		if recs, _ := env.app.FindAllRecords(collections.CollectionFRPServers); len(recs) != 0 {
			t.Fatalf("B5: rejected zip server must not be stored in DB")
		}

		// 纵深防御：即使历史 DB 中被直接写入私钥到公开列，GetServer / ListProxies / 非含凭据导出也必须脱敏为 <redacted>
		srv, err := env.tunnelSvc.CreateServer(ctx, "admin", "127.0.0.1", tunnel.ServerInput{
			Name: "defense-srv", ServerAddr: "198.51.100.10", ServerPort: 7000, AuthMethod: "none",
			Transport: frpengine.TransportSpec{Protocol: "tcp", TLS: frpengine.TLSTransport{Enable: boolPtr(true)}},
		})
		if err != nil {
			t.Fatal(err)
		}
		prx, err := env.tunnelSvc.CreateProxy(ctx, "admin", "127.0.0.1", srv.ID, tunnel.ProxyInput{
			Name: "defense-prx", ProxyType: "https", CustomDomains: []string{"def.example.test"},
			Plugin: map[string]any{"type": "https2http", "localAddr": "127.0.0.1:80"},
		})
		if err != nil {
			t.Fatal(err)
		}
		// 直接模拟脏 DB 数据
		sRec, _ := env.app.FindRecordById(collections.CollectionFRPServers, srv.ID)
		sRec.Set("tls_trusted_ca", keyPEM)
		_ = env.app.Save(sRec)
		pRec, _ := env.app.FindRecordById(collections.CollectionFRPProxies, prx.ID)
		pRec.Set("plugin", `{"type":"https2http","localAddr":"127.0.0.1:80","crtPath":"-----BEGIN PRIVATE KEY-----\n`+sentinel+`\n-----END PRIVATE KEY-----"}`)
		_ = env.app.Save(pRec)

		gotSrv, _ := env.tunnelSvc.GetServer(ctx, srv.ID)
		if strings.Contains(gotSrv.TLSTrustedCA, sentinel) || gotSrv.TLSTrustedCA != frpengine.RedactedValue {
			t.Fatalf("B5 defense: GetServer leaked private key in TLSTrustedCA: %q", gotSrv.TLSTrustedCA)
		}
		gotProxies, _ := env.tunnelSvc.ListProxies(ctx, srv.ID)
		pb, _ := json.Marshal(gotProxies)
		if strings.Contains(string(pb), sentinel) {
			t.Fatalf("B5 defense: ListProxies leaked private key: %s", string(pb))
		}
		expOut, err := env.tunnelSvc.ExportServerToml(ctx, "viewer", "127.0.0.1", srv.ID, false)
		if err != nil {
			t.Fatal(err)
		}
		eb, _ := json.Marshal(expOut)
		if strings.Contains(string(eb), sentinel) {
			t.Fatalf("B5 defense: redacted export leaked private key: %s", string(eb))
		}
	})
}

// TestImportZipSymlinkM1CaseM7SuffixQ5TLSS7Skip 回归 review-1 M1、M2、M7、Q5 #4、S7：
//   - M1：导入中 plugin.LocalAddr 大小写变体域名必须自动禁用并标注原因；
//   - M2：zip 中符号链接条目（fs.ModeSymlink）必须被拒绝；
//   - M7：混合命名（如 ssh-homeassistant01 与 ssh）不得误剥离 podux 后缀；
//   - Q5 #4：开启 TLS 但无 CA 时导入设为禁用且 tls_insecure_skip_verify=false，预览注明原因；
//   - S7：skip 模式仅名称+地址+端口全相同时才复用，名称冲突但地址不同时报错拒绝。
func TestImportZipSymlinkM1CaseM7SuffixQ5TLSS7Skip(t *testing.T) {
	ctx := context.Background()

	t.Run("M2 zip symlink entry rejected", func(t *testing.T) {
		env := setupTunnelTestEnv(t)
		var buf bytes.Buffer
		zw := zip.NewWriter(&buf)
		w, _ := zw.Create("frpc.toml")
		_, _ = w.Write([]byte("serverAddr = \"198.51.100.10\"\n[transport.tls]\nenable = false\n"))
		h := &zip.FileHeader{Name: "certs/link.pem", Method: zip.Store}
		h.SetMode(fs.ModeSymlink | 0o777)
		w2, _ := zw.CreateHeader(h)
		_, _ = w2.Write([]byte("/etc/passwd"))
		_ = zw.Close()
		if _, err := env.tunnelSvc.PreviewPoduxImport(ctx, buf.Bytes(), "symlink.zip"); err == nil {
			t.Fatalf("M2: expected zip symlink entry rejected")
		}
	})

	t.Run("M1 import plugin LocalAddr case variant auto-disabled", func(t *testing.T) {
		env := setupTunnelTestEnv(t)
		src := `
serverAddr = "198.51.100.10"
[transport.tls]
enable = false
[[proxies]]
name = "p"
type = "http"
customDomains = ["a.example.test"]
[proxies.plugin]
type = "http2https"
LocalAddr = "internal.example.com:443"
`
		pv, err := env.tunnelSvc.PreviewPoduxImport(ctx, []byte(src), "frpc.toml")
		if err != nil {
			t.Fatal(err)
		}
		if len(pv.Proxies) != 1 || !pv.Proxies[0].WillDisable {
			t.Fatalf("M1: expected proxy with LocalAddr domain to be auto-disabled in preview, got %+v", pv.Proxies)
		}
		res, err := env.tunnelSvc.ConfirmPoduxImport(ctx, "admin", "127.0.0.1", []byte(src), "frpc.toml", tunnel.ImportConfirmOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if res.ProxiesDisabled != 1 {
			t.Fatalf("M1: expected 1 disabled proxy on confirm, got %+v", res)
		}
	})

	t.Run("M7 mixed names never falsely strip podux suffix", func(t *testing.T) {
		env := setupTunnelTestEnv(t)
		src := `
serverAddr = "198.51.100.10"
[transport.tls]
enable = false
[[proxies]]
name = "ssh-homeassistant01"
type = "tcp"
localPort = 22
remotePort = 6000
[[proxies]]
name = "ssh"
type = "tcp"
localPort = 2222
remotePort = 6001
`
		pv, err := env.tunnelSvc.PreviewPoduxImport(ctx, []byte(src), "frpc.toml")
		if err != nil {
			t.Fatalf("M7: mixed names should preview cleanly without false duplicate conflict, got %v", err)
		}
		if len(pv.Proxies) != 2 || pv.Proxies[0].Name != "ssh-homeassistant01" || pv.Proxies[1].Name != "ssh" {
			t.Fatalf("M7: expected original names preserved, got %+v", pv.Proxies)
		}
		hasKeptWarn := false
		for _, w := range pv.Warnings {
			if w.Code == tunnel.WarnPoduxSuffixKept {
				hasKeptWarn = true
			}
		}
		if !hasKeptWarn {
			t.Fatalf("M7: expected WarnPoduxSuffixKept warning in preview, got %+v", pv.Warnings)
		}
	})

	t.Run("Q5 #4 import TLS enabled without CA disables server and keeps tls_insecure_skip_verify false", func(t *testing.T) {
		env := setupTunnelTestEnv(t)
		src := "serverAddr = \"198.51.100.10\"\nserverPort = 7000\n" // frp 默认 TLS enable=true 且无 CA
		pv, err := env.tunnelSvc.PreviewPoduxImport(ctx, []byte(src), "frpc.toml")
		if err != nil {
			t.Fatal(err)
		}
		if !pv.Server.WillDisable {
			t.Fatalf("Q5 #4: expected TLS-without-CA server marked WillDisable in preview")
		}
		hasCAMissingWarn := false
		for _, w := range pv.Warnings {
			if w.Code == tunnel.WarnTLSCAMissing {
				hasCAMissingWarn = true
			}
		}
		if !hasCAMissingWarn {
			t.Fatalf("Q5 #4: expected WarnTLSCAMissing warning, got %+v", pv.Warnings)
		}
		res, err := env.tunnelSvc.ConfirmPoduxImport(ctx, "admin", "127.0.0.1", []byte(src), "frpc.toml", tunnel.ImportConfirmOptions{AutoStart: true})
		if err != nil {
			t.Fatal(err)
		}
		got, _ := env.tunnelSvc.GetServer(ctx, res.ServerID)
		if got.Enabled || got.AutoStart || got.TLSInsecureSkipVerify {
			t.Fatalf("Q5 #4: expected disabled, auto_start=false, tls_insecure_skip_verify=false, got %+v", got)
		}
	})

	t.Run("S7 skip mode rejects name conflict with different address/port", func(t *testing.T) {
		env := setupTunnelTestEnv(t)
		base := "serverAddr = \"198.51.100.10\"\nserverPort = 7000\n[transport.tls]\nenable = false\n"
		if _, err := env.tunnelSvc.ConfirmPoduxImport(ctx, "admin", "127.0.0.1", []byte(base), "a.toml", tunnel.ImportConfirmOptions{
			ServerNameOverride: "edge-vps",
		}); err != nil {
			t.Fatal(err)
		}
		other := "serverAddr = \"198.51.100.99\"\nserverPort = 7000\n[transport.tls]\nenable = false\n[auth]\ntoken = \"other-tok\"\n"
		if _, err := env.tunnelSvc.ConfirmPoduxImport(ctx, "admin", "127.0.0.1", []byte(other), "b.toml", tunnel.ImportConfirmOptions{
			ConflictMode:       tunnel.ConflictSkip,
			ServerNameOverride: "edge-vps",
		}); !errors.Is(err, tunnel.ErrConflict) {
			t.Fatalf("S7: expected ErrConflict when skip mode matches name only with different addr/port, got %v", err)
		}
	})
}
