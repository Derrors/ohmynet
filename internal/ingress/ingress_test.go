package ingress_test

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
	"encoding/base64"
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
	"github.com/Derrors/ohmynet/internal/testutil/pbtest"

	"ganigeorgiev.com/pocketbase/dbx"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
	"github.com/coder/websocket"
	proxyproto "github.com/pires/go-proxyproto"
)

type staticIngressTestSysNet struct{}

func (staticIngressTestSysNet) Links() ([]netx.LinkInfo, error) {
	return []netx.LinkInfo{{Index: 2, Name: "eth0", Type: "device", IsUp: true}}, nil
}
func (staticIngressTestSysNet) Addrs(string) ([]netx.IPAddrInfo, error) {
	return []netx.IPAddrInfo{
		{LinkIndex: 2, LinkName: "eth0", IP: netip.MustParseAddr("192.168.1.10"), PrefixLen: 24, Scope: netx.ScopeGlobal},
		{LinkIndex: 2, LinkName: "eth0", IP: netip.MustParseAddr("2001:db8::10"), PrefixLen: 64, Scope: netx.ScopeGlobal, Permanent: true},
	}, nil
}
func (staticIngressTestSysNet) Routes(table, family int) ([]netx.RouteInfo, error) {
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
func (staticIngressTestSysNet) Rules(int) ([]netx.RuleInfo, error) { return nil, nil }
func (staticIngressTestSysNet) RouteGet(netip.Addr, netip.Addr) (netx.RouteLookupResult, error) {
	return netx.RouteLookupResult{LinkIndex: 2, LinkName: "eth0", Gw: netip.MustParseAddr("192.168.1.1"), Src: netip.MustParseAddr("192.168.1.10"), Table: netx.RouteTableMain}, nil
}
func (staticIngressTestSysNet) Neighbors(string, int) ([]netx.NeighInfo, error) { return nil, nil }

type dbTestCertProvider struct {
	app core.App
}

func (p dbTestCertProvider) ListIngressCertificates(_ context.Context) ([]ingress.CertificateMaterial, error) {
	col, err := p.app.FindCollectionByNameOrId(collections.CollectionCertificates)
	if err != nil {
		return nil, err
	}
	var recs []*core.Record
	if err := p.app.RecordQuery(col).
		Where(dbx.HashExp{
			"deploy_ingress": true,
			"status":         []any{"valid", "pending", "renewing"},
		}).
		OrderBy("updated DESC", "id DESC").
		All(&recs); err != nil {
		return nil, err
	}
	out := make([]ingress.CertificateMaterial, 0, len(recs))
	for _, rec := range recs {
		out = append(out, ingress.CertificateMaterial{
			ID:          rec.Id,
			CertPEM:     strings.TrimSpace(rec.GetString("cert_pem")),
			KeySecretID: strings.TrimSpace(rec.GetString("key")),
		})
	}
	return out, nil
}

type ingressTestEnv struct {
	app        *core.BaseApp
	secrets    *secret.Service
	auditSvc   *audit.Service
	netMgr     *netx.Manager
	svc        *ingress.Service
	directAddr string
	frpAddr    string
}

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func setupIngressTestEnv(t *testing.T, adminAddr string) (*ingressTestEnv, *syncBuffer) {
	t.Helper()
	dir := t.TempDir()
	app := pbtest.NewAppAt(t, dir)

	auditSvc := audit.NewService(app, nil)
	keyBytes := make([]byte, secret.MasterKeySize)
	if _, err := rand.Read(keyBytes); err != nil {
		t.Fatal(err)
	}
	mk := &secret.MasterKey{Bytes: keyBytes, Version: 1, Source: "test"}
	secSvc, err := secret.NewService(app, mk, auditSvc)
	if err != nil {
		t.Fatal(err)
	}
	netMgr := netx.NewManager(netx.Config{Sys: staticIngressTestSysNet{}})

	logBuf := &syncBuffer{}
	accessLogger := slog.New(slog.NewJSONHandler(logBuf, &slog.HandlerOptions{Level: slog.LevelInfo}))

	env := &ingressTestEnv{
		app:      app,
		secrets:  secSvc,
		auditSvc: auditSvc,
		netMgr:   netMgr,
	}

	svc, err := ingress.NewService(ingress.ServiceConfig{
		App:           app,
		NetMgr:        netMgr,
		Secrets:       secSvc,
		CertProvider:  dbTestCertProvider{app: app},
		Audit:         auditSvc,
		AdminHTTPAddr: adminAddr,
		AccessLogger:  accessLogger,
		LocalAllIPs: func() ([]netip.Addr, error) {
			return []netip.Addr{
				netip.MustParseAddr("127.0.0.1"),
				netip.MustParseAddr("::1"),
				netip.MustParseAddr("192.0.2.10"),
				netip.MustParseAddr("2001:db8:1::10"),
			}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	env.svc = svc
	if err := svc.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(svc.Stop)

	st, err := svc.UpdateSettings(context.Background(), "admin", "127.0.0.1", ingress.Settings{
		DirectListen: []string{"127.0.0.1:0"},
		FRPListen:    "127.0.0.1:0",
	})
	if err != nil {
		t.Fatalf("UpdateSettings failed: %v", err)
	}
	for _, ln := range st.Listeners {
		if !ln.Listening {
			t.Fatalf("listener %s failed to listen: %s", ln.Type, ln.Error)
		}
		if ln.Type == ingress.ListenerDirect {
			env.directAddr = ln.BoundAddr
		}
		if ln.Type == ingress.ListenerFRP {
			env.frpAddr = ln.BoundAddr
		}
	}
	return env, logBuf
}

func makeSelfSignedCert(t *testing.T, domains []string, serial int64) (certPEM, keyPEM []byte, pool *x509.CertPool) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(serial),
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

func (e *ingressTestEnv) insertValidCert(t *testing.T, domains []string, serial int64, deployIngress bool) (string, *x509.CertPool) {
	t.Helper()
	certPEM, keyPEM, pool := makeSelfSignedCert(t, domains, serial)
	secMeta, err := e.secrets.Create(context.Background(), "admin", "127.0.0.1", secret.CreateInput{
		Name:  fmt.Sprintf("tls-key-%d-%d", serial, time.Now().UnixNano()),
		Kind:  secret.KindTLSKey,
		Value: string(keyPEM),
	})
	if err != nil {
		t.Fatal(err)
	}

	col, err := e.app.FindCollectionByNameOrId(collections.CollectionCertificates)
	if err != nil {
		t.Fatal(err)
	}
	domainsJSON, _ := json.Marshal(domains)
	rec := core.NewRecord(col)
	rec.Set("domains", string(domainsJSON))
	rec.Set("account", "acc-test")
	rec.Set("dns_provider", "prov-test")
	rec.Set("key_type", "ec256")
	rec.Set("status", "valid")
	rec.Set("cert_pem", string(certPEM))
	rec.Set("key", secMeta.ID)
	rec.Set("not_before", time.Now().Add(-time.Hour).UTC().Format(time.RFC3339))
	rec.Set("not_after", time.Now().Add(48*time.Hour).UTC().Format(time.RFC3339))
	rec.Set("deploy_ingress", deployIngress)
	if err := e.app.Save(rec); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.ReloadCertificates(context.Background()); err != nil {
		t.Fatal(err)
	}
	return rec.Id, pool
}

// doTLSRequest 通过 netx.Manager.DialContext 向指定 TCP 地址发起带可选 PROXY 头的 TLS + HTTP/1.1 请求。
func (e *ingressTestEnv) doTLSRequest(t *testing.T, targetAddr, sni, hostHeader, path string, extraHeaders map[string]string, rootCAs *x509.CertPool, proxyHeader []byte) (*http.Response, string, *x509.Certificate, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	tr := e.netMgr.NewReverseProxyTransport(netx.HTTPClientOptions{Timeout: 5 * time.Second})
	rawConn, err := tr.DialContext(ctx, "tcp4", targetAddr)
	if err != nil {
		return nil, "", nil, err
	}
	defer func() { _ = rawConn.Close() }()

	if len(proxyHeader) > 0 {
		if _, err := rawConn.Write(proxyHeader); err != nil {
			return nil, "", nil, err
		}
	}

	tlsConn := tls.Client(rawConn, &tls.Config{
		ServerName: sni,
		RootCAs:    rootCAs,
		MinVersion: tls.VersionTLS12,
	})
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		return nil, "", nil, err
	}
	var leaf *x509.Certificate
	if st := tlsConn.ConnectionState(); len(st.PeerCertificates) > 0 {
		leaf = st.PeerCertificates[0]
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+hostHeader+path, nil)
	if err != nil {
		return nil, "", leaf, err
	}
	req.Host = hostHeader
	for k, v := range extraHeaders {
		req.Header.Set(k, v)
	}
	if err := req.Write(tlsConn); err != nil {
		return nil, "", leaf, err
	}
	resp, err := http.ReadResponse(bufio.NewReader(tlsConn), req)
	if err != nil {
		return nil, "", leaf, err
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	return resp, string(body), leaf, nil
}

func TestIngressSNIHost421XFFOverwriteAndCertHotReload(t *testing.T) {
	t.Parallel()
	env, accessLog := setupIngressTestEnv(t, "0.0.0.0:8090")

	// 回显上游，返回它收到的所有关键请求头
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"xff":       r.Header.Values("X-Forwarded-For"),
			"xfp":       r.Header.Get("X-Forwarded-Proto"),
			"xfh":       r.Header.Get("X-Forwarded-Host"),
			"x_real_ip": r.Header.Get("X-Real-IP"),
			"forwarded": r.Header.Get("Forwarded"),
			"auth":      r.Header.Get("Authorization"),
			"path":      r.URL.Path,
			"raw_query": r.URL.RawQuery,
		})
	}))
	defer upstream.Close()

	certID, pool1 := env.insertValidCert(t, []string{"app.example.com", "*.app.example.com"}, 1001, true)

	_, err := env.svc.CreateRoute(context.Background(), "admin", "127.0.0.1", ingress.RouteInput{
		Hostname: "app.example.com",
		Upstream: upstream.URL,
		Access:   ingress.AccessPublic,
	})
	if err != nil {
		t.Fatalf("CreateRoute failed: %v", err)
	}
	// 同时建一条通配路由验证通配符 SNI 与 Host
	_, err = env.svc.CreateRoute(context.Background(), "admin", "127.0.0.1", ingress.RouteInput{
		Hostname: "*.app.example.com",
		Upstream: upstream.URL,
		Access:   ingress.AccessPublic,
	})
	if err != nil {
		t.Fatalf("CreateRoute wildcard failed: %v", err)
	}

	// 1. 无匹配证书的 SNI -> TLS 握手必须直接失败（绝不提供默认证书）
	if _, _, _, err := env.doTLSRequest(t, env.directAddr, "nocert.example.com", "nocert.example.com", "/", nil, pool1, nil); err == nil {
		t.Fatalf("expected TLS handshake failure when no matching certificate exists")
	}

	// 2. Host 与 SNI 不一致 -> 返回 421 Misdirected Request
	resp421, _, _, err := env.doTLSRequest(t, env.directAddr, "app.example.com", "sub.app.example.com", "/", nil, pool1, nil)
	if err != nil {
		t.Fatalf("TLS handshake unexpectedly failed: %v", err)
	}
	if resp421.StatusCode != http.StatusMisdirectedRequest {
		t.Fatalf("expected 421 Misdirected Request for Host != SNI, got %d", resp421.StatusCode)
	}

	// 3. 正常请求（带端口与大小写混合 Host）+ 客户端伪造 XFF / X-Real-IP / Forwarded -> XFF 必须被覆盖而非追加
	respOK, body, leaf1, err := env.doTLSRequest(t, env.directAddr, "app.example.com", "APP.Example.COM:8443", "/hello?secret=SHOULD_NOT_LOG", map[string]string{
		"X-Forwarded-For": "192.0.2.10, 198.51.100.20",
		"X-Real-IP":       "9.9.9.9",
		"Forwarded":       "for=203.0.113.99",
	}, pool1, nil)
	if err != nil {
		t.Fatalf("valid direct request failed: %v", err)
	}
	if respOK.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 OK, got %d (%s)", respOK.StatusCode, body)
	}
	if leaf1 == nil || leaf1.SerialNumber.Int64() != 1001 {
		t.Fatalf("expected cert serial 1001, got %v", leaf1)
	}
	var echo struct {
		XFF       []string `json:"xff"`
		XFP       string   `json:"xfp"`
		XRealIP   string   `json:"x_real_ip"`
		Forwarded string   `json:"forwarded"`
	}
	if err := json.Unmarshal([]byte(body), &echo); err != nil {
		t.Fatal(err)
	}
	if len(echo.XFF) != 1 || echo.XFF[0] != "127.0.0.1" {
		t.Fatalf("expected X-Forwarded-For strictly overwritten to [127.0.0.1], got %v", echo.XFF)
	}
	if echo.XRealIP != "" || echo.Forwarded != "" {
		t.Fatalf("expected spoofed X-Real-IP and Forwarded stripped, got x_real_ip=%q forwarded=%q", echo.XRealIP, echo.Forwarded)
	}
	if echo.XFP != "https" {
		t.Fatalf("expected X-Forwarded-Proto=https, got %q", echo.XFP)
	}

	// 验证访问日志不含查询串
	if strings.Contains(accessLog.String(), "SHOULD_NOT_LOG") {
		t.Fatalf("access log leaked query string: %s", accessLog.String())
	}

	// 4. 证书热更新：替换为序列号 2002 的新证书并 ReloadCertificates -> 新握手立即拿到 2002（无需重启监听）
	newCertPEM, newKeyPEM, pool2 := makeSelfSignedCert(t, []string{"app.example.com", "*.app.example.com"}, 2002)
	newKeyMeta, err := env.secrets.Create(context.Background(), "admin", "127.0.0.1", secret.CreateInput{
		Name:  "tls-key-2002",
		Kind:  secret.KindTLSKey,
		Value: string(newKeyPEM),
	})
	if err != nil {
		t.Fatal(err)
	}
	certRec, err := env.app.FindRecordById(collections.CollectionCertificates, certID)
	if err != nil {
		t.Fatal(err)
	}
	certRec.Set("cert_pem", string(newCertPEM))
	certRec.Set("key", newKeyMeta.ID)
	if err := env.app.Save(certRec); err != nil {
		t.Fatal(err)
	}
	if err := env.svc.ReloadCertificates(context.Background()); err != nil {
		t.Fatal(err)
	}

	respReloaded, _, leaf2, err := env.doTLSRequest(t, env.directAddr, "sub.app.example.com", "sub.app.example.com", "/", nil, pool2, nil)
	if err != nil {
		t.Fatalf("request after cert hot-reload failed: %v", err)
	}
	if respReloaded.StatusCode != http.StatusOK || leaf2 == nil || leaf2.SerialNumber.Int64() != 2002 {
		t.Fatalf("expected 200 OK with hot-reloaded cert serial 2002, got status=%d serial=%v", respReloaded.StatusCode, leaf2)
	}
}

func TestIngressProxyProtocolOnFRPAndIgnoredOnDirect(t *testing.T) {
	t.Parallel()
	env, _ := setupIngressTestEnv(t, "0.0.0.0:8090")

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{
			"xff": r.Header.Get("X-Forwarded-For"),
		})
	}))
	defer upstream.Close()

	_, pool := env.insertValidCert(t, []string{"frp.example.com"}, 3001, true)
	_, err := env.svc.CreateRoute(context.Background(), "admin", "127.0.0.1", ingress.RouteInput{
		Hostname: "frp.example.com",
		Upstream: upstream.URL,
		Access:   ingress.AccessPublic,
	})
	if err != nil {
		t.Fatal(err)
	}

	// 1. frp 监听缺少 PROXY 头 -> 连接必须失败/关闭
	if _, _, _, err := env.doTLSRequest(t, env.frpAddr, "frp.example.com", "frp.example.com", "/", nil, pool, nil); err == nil {
		t.Fatalf("expected frp listener to reject connection without PROXY protocol header")
	}

	// 2. frp 监听发送 PROXY v1 头 -> 成功，上游看到的 XFF 是 PROXY 头里的真实公网 IP（覆盖伪造头）
	v1Header := []byte("PROXY TCP4 198.51.100.77 127.0.0.1 54321 18443\r\n")
	respV1, bodyV1, _, err := env.doTLSRequest(t, env.frpAddr, "frp.example.com", "frp.example.com", "/", map[string]string{
		"X-Forwarded-For": "203.0.113.1",
	}, pool, v1Header)
	if err != nil || respV1.StatusCode != http.StatusOK {
		t.Fatalf("frp listener with PROXY v1 failed: err=%v resp=%v", err, respV1)
	}
	var outV1 map[string]string
	_ = json.Unmarshal([]byte(bodyV1), &outV1)
	if outV1["xff"] != "198.51.100.77" {
		t.Fatalf("expected XFF=198.51.100.77 from PROXY v1 header, got %q", outV1["xff"])
	}

	// 3. frp 监听发送 PROXY v2 头 -> 同样成功并提取源地址
	hdrV2 := &proxyproto.Header{
		Version:           2,
		Command:           proxyproto.PROXY,
		TransportProtocol: proxyproto.TCPv4,
		SourceAddr:        &net.TCPAddr{IP: net.ParseIP("203.0.113.88"), Port: 44444},
		DestinationAddr:   &net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 18443},
	}
	var v2Buf bytes.Buffer
	if _, err := hdrV2.WriteTo(&v2Buf); err != nil {
		t.Fatal(err)
	}
	respV2, bodyV2, _, err := env.doTLSRequest(t, env.frpAddr, "frp.example.com", "frp.example.com", "/", nil, pool, v2Buf.Bytes())
	if err != nil || respV2.StatusCode != http.StatusOK {
		t.Fatalf("frp listener with PROXY v2 failed: err=%v resp=%v", err, respV2)
	}
	var outV2 map[string]string
	_ = json.Unmarshal([]byte(bodyV2), &outV2)
	if outV2["xff"] != "203.0.113.88" {
		t.Fatalf("expected XFF=203.0.113.88 from PROXY v2 header, got %q", outV2["xff"])
	}

	// 4. direct 监听不解析 PROXY 头：发 PROXY 头给 direct 监听会导致 TLS 握手失败（绝不信任客户端 PROXY 头）
	if _, _, _, err := env.doTLSRequest(t, env.directAddr, "frp.example.com", "frp.example.com", "/", nil, pool, v1Header); err == nil {
		t.Fatalf("expected direct listener to NOT parse PROXY protocol header")
	}
}

func TestIngressLANOnlyAllCases(t *testing.T) {
	t.Parallel()
	// 端到端验证 lan_only 统一复用 netx.CheckDirectLANPeer：
	// 本机回环地址（127.0.0.1）与 frp 监听（即便 PROXY 头声称私网地址）一律返回 403 Forbidden。
	env, _ := setupIngressTestEnv(t, "0.0.0.0:8090")
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("lan-secret"))
	}))
	defer upstream.Close()

	_, pool := env.insertValidCert(t, []string{"lan.example.com"}, 4001, true)
	_, err := env.svc.CreateRoute(context.Background(), "admin", "127.0.0.1", ingress.RouteInput{
		Hostname: "lan.example.com",
		Upstream: upstream.URL,
		Access:   ingress.AccessLANOnly,
	})
	if err != nil {
		t.Fatal(err)
	}

	// direct 从回环 127.0.0.1 访问 -> 与 /sub 一致，回环/本机地址不再视为局域网对端，返回 403 Forbidden。
	respDirect, _, _, err := env.doTLSRequest(t, env.directAddr, "lan.example.com", "lan.example.com", "/", nil, pool, nil)
	if err != nil || respDirect.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 Forbidden on direct loopback for lan_only, got err=%v resp=%v", err, respDirect)
	}

	// frp 即使 PROXY 头声称 192.168.1.5 -> 必须返回 403 Forbidden。
	lanProxyHdr := []byte("PROXY TCP4 192.168.1.5 127.0.0.1 12345 18443\r\n")
	respFRP, _, _, err := env.doTLSRequest(t, env.frpAddr, "lan.example.com", "lan.example.com", "/", nil, pool, lanProxyHdr)
	if err != nil || respFRP.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 Forbidden on frp listener for lan_only route, got err=%v resp=%v", err, respFRP)
	}
}

func TestIngressBasicAuthRateLimitHeaderStripAndSentinel(t *testing.T) {
	t.Parallel()
	env, accessLog := setupIngressTestEnv(t, "0.0.0.0:8090")

	var upstreamSawAuth string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamSawAuth = r.Header.Get("Authorization")
		_, _ = w.Write([]byte("protected-ok"))
	}))
	defer upstream.Close()

	const sentinelPlainPass = "SENTINEL-BASICAUTH-PASS-9918"
	secMeta, err := env.secrets.Create(context.Background(), "admin", "127.0.0.1", secret.CreateInput{
		Name:  "ingress-basic-auth",
		Kind:  secret.KindBasicAuth,
		Value: "alice:" + sentinelPlainPass,
	})
	if err != nil {
		t.Fatal(err)
	}

	_, pool := env.insertValidCert(t, []string{"auth.example.com"}, 5001, true)
	routeDTO, err := env.svc.CreateRoute(context.Background(), "admin", "127.0.0.1", ingress.RouteInput{
		Hostname:          "auth.example.com",
		Upstream:          upstream.URL,
		Access:            ingress.AccessBasicAuth,
		BasicAuthSecretID: secMeta.ID,
	})
	if err != nil {
		t.Fatal(err)
	}

	// 1. 正确凭据 -> 200 OK，且上游收到的 Authorization 头必须为空（已剥离）
	goodHeader := "Basic " + base64.StdEncoding.EncodeToString([]byte("alice:"+sentinelPlainPass))
	respOK, bodyOK, _, err := env.doTLSRequest(t, env.directAddr, "auth.example.com", "auth.example.com", "/secret", map[string]string{
		"Authorization": goodHeader,
	}, pool, nil)
	if err != nil || respOK.StatusCode != http.StatusOK || bodyOK != "protected-ok" {
		t.Fatalf("valid basic_auth failed: err=%v resp=%v body=%q", err, respOK, bodyOK)
	}
	if upstreamSawAuth != "" {
		t.Fatalf("expected Authorization header stripped before proxying upstream, got %q", upstreamSawAuth)
	}

	// 2. 错误凭据前 10 次 -> 401；第 11 次（超过 10 次/分钟）-> 429 Too Many Requests
	badHeader := "Basic " + base64.StdEncoding.EncodeToString([]byte("alice:wrong-password"))
	for i := 1; i <= 10; i++ {
		resp, _, _, err := env.doTLSRequest(t, env.directAddr, "auth.example.com", "auth.example.com", "/", map[string]string{
			"Authorization": badHeader,
		}, pool, nil)
		if err != nil || resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("attempt %d: expected 401, got err=%v status=%v", i, err, resp)
		}
	}
	resp429, _, _, err := env.doTLSRequest(t, env.directAddr, "auth.example.com", "auth.example.com", "/", map[string]string{
		"Authorization": badHeader,
	}, pool, nil)
	if err != nil || resp429.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("11th attempt: expected 429 Too Many Requests, got err=%v resp=%v", err, resp429)
	}

	// 3. 哨兵检查：明文密码绝不出现在路由 API、访问日志或 secrets 表原始字段中
	routeJSON, _ := json.Marshal(routeDTO)
	secRec, _ := env.app.FindRecordById(collections.CollectionSecrets, secMeta.ID)
	if strings.Contains(string(routeJSON), sentinelPlainPass) ||
		strings.Contains(accessLog.String(), sentinelPlainPass) ||
		strings.Contains(secRec.GetString("ciphertext"), sentinelPlainPass) {
		t.Fatalf("basic_auth plaintext password leaked!")
	}
}

func TestIngressWebSocketAndStreamingResponse(t *testing.T) {
	t.Parallel()
	env, _ := setupIngressTestEnv(t, "0.0.0.0:8090")

	chunk2Gate := make(chan struct{})
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/ws":
			c, err := websocket.Accept(w, r, &websocket.AcceptOptions{InsecureSkipVerify: true})
			if err != nil {
				return
			}
			defer func() { _ = c.CloseNow() }()
			msgType, data, err := c.Read(r.Context())
			if err != nil {
				return
			}
			_ = c.Write(r.Context(), msgType, append([]byte("echo:"), data...))
			_ = c.Close(websocket.StatusNormalClosure, "bye")
		case "/stream":
			w.Header().Set("Content-Type", "text/event-stream")
			flusher := w.(http.Flusher)
			_, _ = w.Write([]byte("data: chunk-1\n\n"))
			flusher.Flush()
			// 等待客户端确认已实时收到 chunk-1 后再发 chunk-2，证明未缓冲整段响应
			select {
			case <-chunk2Gate:
			case <-time.After(3 * time.Second):
			}
			_, _ = w.Write([]byte("data: chunk-2\n\n"))
			flusher.Flush()
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer upstream.Close()

	_, pool := env.insertValidCert(t, []string{"stream.example.com"}, 6001, true)
	_, err := env.svc.CreateRoute(context.Background(), "admin", "127.0.0.1", ingress.RouteInput{
		Hostname: "stream.example.com",
		Upstream: upstream.URL,
		Access:   ingress.AccessPublic,
	})
	if err != nil {
		t.Fatal(err)
	}

	// 1. WebSocket Upgrade 回显（通过 netx HTTPClient + 自定义 Resolve）
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// 通过 netx.DialContext 建连并做 TLS 握手供 HTTP/WS 客户端复用
	baseDial := env.netMgr.NewReverseProxyTransport(netx.HTTPClientOptions{Timeout: 5 * time.Second}).DialContext
	wsTransport := env.netMgr.NewReverseProxyTransport(netx.HTTPClientOptions{
		RootCAs: pool,
	})
	wsTransport.DialContext = func(dctx context.Context, _ string, _ string) (net.Conn, error) {
		return baseDial(dctx, "tcp4", env.directAddr)
	}
	wsHTTPClient := env.netMgr.NewHTTPClient(netx.HTTPClientOptions{Timeout: 5 * time.Second, RootCAs: pool})
	wsHTTPClient.Transport = wsTransport

	wsConn, _, err := websocket.Dial(ctx, "wss://stream.example.com/ws", &websocket.DialOptions{
		HTTPClient: wsHTTPClient,
	})
	if err != nil {
		t.Fatalf("WebSocket over ingress failed: %v", err)
	}
	if err := wsConn.Write(ctx, websocket.MessageText, []byte("hello-ws")); err != nil {
		t.Fatalf("ws write: %v", err)
	}
	_, reply, err := wsConn.Read(ctx)
	if err != nil {
		t.Fatalf("ws read: %v", err)
	}
	_ = wsConn.Close(websocket.StatusNormalClosure, "")
	if string(reply) != "echo:hello-ws" {
		t.Fatalf("unexpected ws echo reply: %q", string(reply))
	}

	// 2. 流式响应（SSE）：必须在 chunk-2 发送前先读到 chunk-1
	streamClient := env.netMgr.NewHTTPClient(netx.HTTPClientOptions{Timeout: 10 * time.Second, RootCAs: pool})
	streamClient.Transport = wsTransport
	resp, err := streamClient.Get("https://stream.example.com/stream")
	if err != nil {
		t.Fatalf("stream request failed: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	reader := bufio.NewReader(resp.Body)
	line1, err := reader.ReadString('\n')
	if err != nil || strings.TrimSpace(line1) != "data: chunk-1" {
		t.Fatalf("expected immediate chunk-1 before chunk-2 sent, got err=%v line=%q", err, line1)
	}
	close(chunk2Gate)
	rest, err := io.ReadAll(reader)
	if err != nil || !strings.Contains(string(rest), "data: chunk-2") {
		t.Fatalf("expected chunk-2 in stream tail, got err=%v rest=%q", err, string(rest))
	}
}

func TestIngressAdminUIProtectionAndSettingsValidation(t *testing.T) {
	t.Parallel()
	env, _ := setupIngressTestEnv(t, "0.0.0.0:8090")
	ctx := context.Background()

	// 1. 管理界面保护：0.0.0.0:8090 应拒绝 127.0.0.1:8090、localhost:8090、[::1]:8090 以及本机网卡地址 192.0.2.10:8090
	for _, blocked := range []string{
		"http://127.0.0.1:8090",
		"http://localhost:8090",
		"http://[::1]:8090",
		"http://192.0.2.10:8090",
		"http://[2001:db8:1::10]:8090",
	} {
		_, err := env.svc.CreateRoute(ctx, "admin", "127.0.0.1", ingress.RouteInput{
			Hostname: "admin-blocked.example.com",
			Upstream: blocked,
			Access:   ingress.AccessPublic,
		})
		if !errors.Is(err, ingress.ErrAdminUIProtected) {
			t.Fatalf("expected ErrAdminUIProtected for upstream %q, got %v", blocked, err)
		}
	}

	// 显式 allow_admin_ui=true 时允许保存
	allowTrue := true
	created, err := env.svc.CreateRoute(ctx, "admin", "127.0.0.1", ingress.RouteInput{
		Hostname:     "admin-explicit.example.com",
		Upstream:     "http://127.0.0.1:8090",
		Access:       ingress.AccessPublic,
		AllowAdminUI: &allowTrue,
	})
	if err != nil || !created.AllowAdminUI {
		t.Fatalf("expected allow_admin_ui=true to succeed, got err=%v dto=%+v", err, created)
	}

	// 不同端口的上游默认放行
	if _, err := env.svc.CreateRoute(ctx, "admin", "127.0.0.1", ingress.RouteInput{
		Hostname: "other-port.example.com",
		Upstream: "http://127.0.0.1:9090",
		Access:   ingress.AccessPublic,
	}); err != nil {
		t.Fatalf("expected non-admin port upstream to succeed, got %v", err)
	}

	// 2. 监听设置校验：frp_listen 禁止非回环地址，direct/frp 禁止与管理端口冲突
	for _, bad := range []ingress.Settings{
		{FRPListen: "0.0.0.0:18443"},
		{FRPListen: "192.0.2.10:18443"},
		{DirectListen: []string{"127.0.0.1:8090"}},
		{FRPListen: "127.0.0.1:8090"},
		{DirectListen: []string{"127.0.0.1:9443"}, FRPListen: "127.0.0.1:9443"},
	} {
		if _, err := env.svc.UpdateSettings(ctx, "admin", "127.0.0.1", bad); !errors.Is(err, ingress.ErrInvalidInput) {
			t.Fatalf("expected ErrInvalidInput for settings %+v, got %v", bad, err)
		}
	}
}

// TestIngressBasicAuthHMACCacheAndInvalidation 验证：
// 1. 同一凭据第二次请求命中进程内 HMAC 缓存，不再重复调用 bcrypt；
// 2. 失败凭据绝不缓存；
// 3. 密钥更新并调用 InvalidateSecretCache 后缓存立即失效，旧密码被拒、新密码重新校验并缓存；
// 4. 超过 5 分钟 TTL 后缓存自动失效并重新校验。
func TestIngressBasicAuthHMACCacheAndInvalidation(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	app := pbtest.NewAppAt(t, dir)

	auditSvc := audit.NewService(app, nil)
	keyBytes := make([]byte, secret.MasterKeySize)
	if _, err := rand.Read(keyBytes); err != nil {
		t.Fatal(err)
	}
	mk := &secret.MasterKey{Bytes: keyBytes, Version: 1, Source: "test"}
	secSvc, err := secret.NewService(app, mk, auditSvc)
	if err != nil {
		t.Fatal(err)
	}
	netMgr := netx.NewManager(netx.Config{Sys: staticIngressTestSysNet{}})

	var clockMu sync.Mutex
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	nowFn := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return now
	}
	advanceClock := func(d time.Duration) {
		clockMu.Lock()
		now = now.Add(d)
		clockMu.Unlock()
	}

	var bcryptCalls atomic.Int64
	svc, err := ingress.NewService(ingress.ServiceConfig{
		App:           app,
		NetMgr:        netMgr,
		Secrets:       secSvc,
		CertProvider:  dbTestCertProvider{app: app},
		Audit:         auditSvc,
		AdminHTTPAddr: "0.0.0.0:8090",
		Now:           nowFn,
		VerifyBasicAuth: func(stored, user, pass string) bool {
			bcryptCalls.Add(1)
			return secret.VerifyBasicAuth(stored, user, pass)
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(svc.Stop)

	st, err := svc.UpdateSettings(context.Background(), "admin", "127.0.0.1", ingress.Settings{
		DirectListen: []string{"127.0.0.1:0"},
	})
	if err != nil || len(st.Listeners) == 0 || !st.Listeners[0].Listening {
		t.Fatalf("start direct listener failed: err=%v st=%+v", err, st)
	}
	env := &ingressTestEnv{
		app:        app,
		secrets:    secSvc,
		auditSvc:   auditSvc,
		netMgr:     netMgr,
		svc:        svc,
		directAddr: st.Listeners[0].BoundAddr,
	}

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("cached-ok"))
	}))
	defer upstream.Close()

	secMeta, err := secSvc.Create(context.Background(), "admin", "127.0.0.1", secret.CreateInput{
		Name:  "m4-basic-auth",
		Kind:  secret.KindBasicAuth,
		Value: "bob:pass-one-123",
	})
	if err != nil {
		t.Fatal(err)
	}
	_, pool := env.insertValidCert(t, []string{"cache.example.com"}, 7001, true)
	if _, err := svc.CreateRoute(context.Background(), "admin", "127.0.0.1", ingress.RouteInput{
		Hostname:          "cache.example.com",
		Upstream:          upstream.URL,
		Access:            ingress.AccessBasicAuth,
		BasicAuthSecretID: secMeta.ID,
	}); err != nil {
		t.Fatal(err)
	}

	authV1 := "Basic " + base64.StdEncoding.EncodeToString([]byte("bob:pass-one-123"))
	authBad := "Basic " + base64.StdEncoding.EncodeToString([]byte("bob:wrong-pass"))

	// 第 1 次成功请求触发 bcrypt (calls=1)
	resp, body, _, err := env.doTLSRequest(t, env.directAddr, "cache.example.com", "cache.example.com", "/a", map[string]string{"Authorization": authV1}, pool, nil)
	if err != nil || resp.StatusCode != http.StatusOK || body != "cached-ok" {
		t.Fatalf("first valid request failed: err=%v resp=%v body=%q", err, resp, body)
	}
	if got := bcryptCalls.Load(); got != 1 {
		t.Fatalf("expected 1 bcrypt call on first request, got %d", got)
	}

	// 第 2 次相同凭据请求必须命中缓存，bcrypt 次数不变 (calls=1)
	resp, _, _, err = env.doTLSRequest(t, env.directAddr, "cache.example.com", "cache.example.com", "/b", map[string]string{"Authorization": authV1}, pool, nil)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("second valid request failed: err=%v resp=%v", err, resp)
	}
	if got := bcryptCalls.Load(); got != 1 {
		t.Fatalf("expected cached hit without extra bcrypt call, got %d calls", got)
	}

	// 失败结果不缓存：连续两次错误密码均调用 bcrypt (calls=2, 3)
	for wantCalls := int64(2); wantCalls <= 3; wantCalls++ {
		resp, _, _, err = env.doTLSRequest(t, env.directAddr, "cache.example.com", "cache.example.com", "/bad", map[string]string{"Authorization": authBad}, pool, nil)
		if err != nil || resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("expected 401 for bad creds, got err=%v resp=%v", err, resp)
		}
		if got := bcryptCalls.Load(); got != wantCalls {
			t.Fatalf("failed credentials must not be cached: expected %d bcrypt calls, got %d", wantCalls, got)
		}
	}

	// 更新密钥密码并清空缓存：旧密码必须立即失效并触发 bcrypt (calls=4)
	newVal := "bob:pass-two-456"
	if _, err := secSvc.Update(context.Background(), "admin", "127.0.0.1", secMeta.ID, secret.UpdateInput{
		Value: &newVal,
	}); err != nil {
		t.Fatal(err)
	}
	svc.InvalidateSecretCache()

	resp, _, _, err = env.doTLSRequest(t, env.directAddr, "cache.example.com", "cache.example.com", "/old", map[string]string{"Authorization": authV1}, pool, nil)
	if err != nil || resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected old credentials rejected after secret update + cache invalidation, got err=%v resp=%v", err, resp)
	}
	if got := bcryptCalls.Load(); got != 4 {
		t.Fatalf("expected 4 bcrypt calls after invalidation, got %d", got)
	}

	// 新密码首次通过 (calls=5)，第二次命中缓存 (calls=5)
	authV2 := "Basic " + base64.StdEncoding.EncodeToString([]byte(newVal))
	resp, _, _, err = env.doTLSRequest(t, env.directAddr, "cache.example.com", "cache.example.com", "/new1", map[string]string{"Authorization": authV2}, pool, nil)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("expected new credentials accepted, got err=%v resp=%v", err, resp)
	}
	resp, _, _, err = env.doTLSRequest(t, env.directAddr, "cache.example.com", "cache.example.com", "/new2", map[string]string{"Authorization": authV2}, pool, nil)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("expected cached new credentials accepted, got err=%v resp=%v", err, resp)
	}
	if got := bcryptCalls.Load(); got != 5 {
		t.Fatalf("expected 5 bcrypt calls after caching new creds, got %d", got)
	}

	// 推进时钟超过 5 分钟 TTL 后缓存失效，再次请求重新校验 (calls=6)
	advanceClock(6 * time.Minute)
	resp, _, _, err = env.doTLSRequest(t, env.directAddr, "cache.example.com", "cache.example.com", "/ttl", map[string]string{"Authorization": authV2}, pool, nil)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("expected valid creds accepted after TTL expiry, got err=%v resp=%v", err, resp)
	}
	if got := bcryptCalls.Load(); got != 6 {
		t.Fatalf("expected bcrypt re-run after 5m TTL expiry (6 calls), got %d", got)
	}
}

// TestIngressTLSLeafSANOnlyAndRuntimeExpiration 验证：
// 1. ingress 仅按叶子证书 SAN（Leaf.DNSNames）建立 SNI 映射，忽略数据库 domains 字段的篡改/修改；
// 2. 即使不重新调用 ReloadCertificates，只要当前时间超过证书 NotAfter，GetCertificate 立即拒绝握手。
func TestIngressTLSLeafSANOnlyAndRuntimeExpiration(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	app := pbtest.NewAppAt(t, dir)

	auditSvc := audit.NewService(app, nil)
	keyBytes := make([]byte, secret.MasterKeySize)
	if _, err := rand.Read(keyBytes); err != nil {
		t.Fatal(err)
	}
	mk := &secret.MasterKey{Bytes: keyBytes, Version: 1, Source: "test"}
	secSvc, err := secret.NewService(app, mk, auditSvc)
	if err != nil {
		t.Fatal(err)
	}

	var clockMu sync.Mutex
	curNow := time.Now().UTC()
	cs := ingress.NewCertStore(func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return curNow
	})

	// 签发仅覆盖 real.example.com 的自签证书，但数据库中 domains 写为 fake.example.com
	certPEM, keyPEM, _ := makeSelfSignedCert(t, []string{"real.example.com"}, 8001)
	secMeta, err := secSvc.Create(context.Background(), "admin", "127.0.0.1", secret.CreateInput{
		Name:  "tls-leaf-san-only",
		Kind:  secret.KindTLSKey,
		Value: string(keyPEM),
	})
	if err != nil {
		t.Fatal(err)
	}
	col, err := app.FindCollectionByNameOrId(collections.CollectionCertificates)
	if err != nil {
		t.Fatal(err)
	}
	rec := core.NewRecord(col)
	rec.Set("domains", `["fake.example.com"]`)
	rec.Set("account", "acc-test")
	rec.Set("dns_provider", "prov-test")
	rec.Set("key_type", "ec256")
	rec.Set("status", "valid")
	rec.Set("cert_pem", string(certPEM))
	rec.Set("key", secMeta.ID)
	rec.Set("deploy_ingress", true)
	if err := app.Save(rec); err != nil {
		t.Fatal(err)
	}

	certProv := dbTestCertProvider{app: app}
	if err := cs.ReloadFromProvider(context.Background(), certProv, secSvc, nil); err != nil {
		t.Fatalf("ReloadFromProvider failed: %v", err)
	}

	// 数据库里的 fake.example.com 不在叶子 SAN 中，绝不可下发旧证书
	if _, err := cs.GetCertificate(&tls.ClientHelloInfo{ServerName: "fake.example.com"}); err == nil {
		t.Fatalf("expected GetCertificate to reject DB-only domain fake.example.com not in Leaf.DNSNames")
	}
	// 叶子 SAN 实际覆盖的 real.example.com 可以匹配
	certValid, err := cs.GetCertificate(&tls.ClientHelloInfo{ServerName: "real.example.com"})
	if err != nil {
		t.Fatalf("expected GetCertificate to match Leaf.DNSNames real.example.com, got: %v", err)
	}

	// 证书处于 pending 或 renewing 状态时，只要 deploy_ingress=true 且叶子证书未过期，
	// 仍按叶子证书 SAN 继续服务旧域名，且绝不下发给未覆盖的新域名；status=failed 时卸载。
	for _, st := range []string{"pending", "renewing"} {
		rec.Set("status", st)
		if err := app.Save(rec); err != nil {
			t.Fatal(err)
		}
		if err := cs.ReloadFromProvider(context.Background(), certProv, secSvc, nil); err != nil {
			t.Fatalf("ReloadFromProvider with status=%s failed: %v", st, err)
		}
		gotCert, err := cs.GetCertificate(&tls.ClientHelloInfo{ServerName: "real.example.com"})
		if err != nil {
			t.Fatalf("expected status=%s unexpired cert to keep serving real.example.com, got: %v", st, err)
		}
		if !bytes.Equal(gotCert.Certificate[0], certValid.Certificate[0]) {
			t.Fatalf("expected same leaf certificate served for status=%s", st)
		}
		if _, err := cs.GetCertificate(&tls.ClientHelloInfo{ServerName: "fake.example.com"}); err == nil {
			t.Fatalf("expected DB-only fake.example.com still rejected for status=%s", st)
		}
	}

	rec.Set("status", "failed")
	if err := app.Save(rec); err != nil {
		t.Fatal(err)
	}
	if err := cs.ReloadFromProvider(context.Background(), certProv, secSvc, nil); err != nil {
		t.Fatalf("ReloadFromProvider with status=failed failed: %v", err)
	}
	if _, err := cs.GetCertificate(&tls.ClientHelloInfo{ServerName: "real.example.com"}); err == nil {
		t.Fatalf("expected status=failed cert to not be loaded")
	}

	// 切回 valid 再验证运行时证书过期检查
	rec.Set("status", "valid")
	if err := app.Save(rec); err != nil {
		t.Fatal(err)
	}
	if err := cs.ReloadFromProvider(context.Background(), certProv, secSvc, nil); err != nil {
		t.Fatalf("ReloadFromProvider back to valid failed: %v", err)
	}

	// 不调用 Reload，推进时钟超过证书 48h NotAfter -> GetCertificate 必须立即拒绝
	clockMu.Lock()
	curNow = curNow.Add(72 * time.Hour)
	clockMu.Unlock()

	if _, err := cs.GetCertificate(&tls.ClientHelloInfo{ServerName: "real.example.com"}); err == nil {
		t.Fatalf("expected GetCertificate to reject expired certificate without needing Reload")
	}
}

// TestIngressAdminUIProtectionAtDialTime 验证：
// 即使数据库路由绕过了保存期检查（如保存时 DNS 解析失败或事后 DNS 变更），
// 只要 allow_admin_ui=false，DialContext 拨号期仍会拦截指向管理界面的连接并返回 403，管理端收到 0 次请求。
func TestIngressAdminUIProtectionAtDialTime(t *testing.T) {
	t.Parallel()
	var adminHits atomic.Int64
	mockAdmin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// 仅统计测试目标路径 /api/health，忽略宿主机本地端口探测器发往 GET / 的无关探针
		if r.URL.Path == "/api/health" {
			adminHits.Add(1)
		}
		_, _ = w.Write([]byte("secret-admin-ui"))
	}))
	defer mockAdmin.Close()

	adminAddr := strings.TrimPrefix(mockAdmin.URL, "http://")
	env, _ := setupIngressTestEnv(t, adminAddr)
	_, pool := env.insertValidCert(t, []string{"sneaky.example.com"}, 8501, true)

	// 直接写入数据库路由（allow_admin_ui=false），模拟保存时未解析出管理地址的情形
	col, err := env.app.FindCollectionByNameOrId(collections.CollectionIngressRoutes)
	if err != nil {
		t.Fatal(err)
	}
	rec := core.NewRecord(col)
	rec.Set("hostname", "sneaky.example.com")
	rec.Set("upstream", mockAdmin.URL)
	rec.Set("access", ingress.AccessPublic)
	rec.Set("allow_admin_ui", false)
	rec.Set("enabled", true)
	if err := env.app.Save(rec); err != nil {
		t.Fatal(err)
	}
	if err := env.svc.ReloadRoutes(context.Background()); err != nil {
		t.Fatal(err)
	}

	resp, _, _, err := env.doTLSRequest(t, env.directAddr, "sneaky.example.com", "sneaky.example.com", "/api/health", nil, pool, nil)
	if err != nil {
		t.Fatalf("TLS request failed: %v", err)
	}
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 Forbidden from dial-time admin UI protection, got %d", resp.StatusCode)
	}
	if got := adminHits.Load(); got != 0 {
		t.Fatalf("expected 0 requests reaching admin UI, got %d", got)
	}

	// 开启 allow_admin_ui=true 并重载后，请求放行
	rec.Set("allow_admin_ui", true)
	if err := env.app.Save(rec); err != nil {
		t.Fatal(err)
	}
	if err := env.svc.ReloadRoutes(context.Background()); err != nil {
		t.Fatal(err)
	}
	resp2, body2, _, err := env.doTLSRequest(t, env.directAddr, "sneaky.example.com", "sneaky.example.com", "/api/health", nil, pool, nil)
	if err != nil || resp2.StatusCode != http.StatusOK || body2 != "secret-admin-ui" {
		t.Fatalf("expected 200 OK when allow_admin_ui=true, got err=%v resp=%v body=%q", err, resp2, body2)
	}
	if got := adminHits.Load(); got != 1 {
		t.Fatalf("expected 1 hit to admin UI when explicitly allowed, got %d", got)
	}
}

// TestBasicAuthRateLimiterIPv6Slash64Bucketing 验证：
// 同一 IPv6 /64 前缀下的不同主机地址共享每分钟 10 次失败限流桶，不同 /64 互不影响。
func TestBasicAuthRateLimiterIPv6Slash64Bucketing(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	rl := ingress.NewBasicAuthRateLimiter(func() time.Time { return now })

	for i := 1; i <= 10; i++ {
		addr := fmt.Sprintf("2001:db8:cafe:1::%x", i)
		rl.RecordFailure(addr)
	}
	if !rl.IsLimited("2001:db8:cafe:1::ffff") {
		t.Fatalf("expected distinct host in same IPv6 /64 to be rate-limited after 10 failures")
	}
	if rl.IsLimited("2001:db8:cafe:2::1") {
		t.Fatalf("expected different IPv6 /64 not to be affected")
	}
}
