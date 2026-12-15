package ingress

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Derrors/ohmynet/internal/core/secret"
	"github.com/Derrors/ohmynet/internal/netx"
	"github.com/Derrors/ohmynet/migrations"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
	_ "ganigeorgiev.com/pocketbase/pocketbase/migrations"
)

func setupInternalIngressService(t *testing.T, netMgr *netx.Manager) (*Service, *core.BaseApp, *secret.Service) {
	t.Helper()
	dir := t.TempDir()
	app := core.NewBaseApp(core.BaseAppConfig{DataDir: dir})
	if err := app.Bootstrap(); err != nil {
		t.Fatal(err)
	}
	if err := app.RunAllMigrations(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = app.ClearBootstrap() })

	keyBytes := make([]byte, secret.MasterKeySize)
	_, _ = rand.Read(keyBytes)
	secSvc, err := secret.NewService(app, &secret.MasterKey{Bytes: keyBytes, Version: 1, Source: "test"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if netMgr == nil {
		netMgr = netx.NewManager(netx.Config{OverrideSourceV4: netip.MustParseAddr("192.168.1.10")})
	}
	svc, err := NewService(ServiceConfig{
		App:           app,
		NetMgr:        netMgr,
		Secrets:       secSvc,
		AdminHTTPAddr: "127.0.0.1:8787",
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(svc.Stop)
	return svc, app, secSvc
}

func insertInternalTestCert(t *testing.T, app *core.BaseApp, secSvc *secret.Service, svc *Service, domain string) *x509.CertPool {
	t.Helper()
	ctx := context.Background()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(9001),
		Subject:               pkix.Name{CommonName: domain},
		DNSNames:              []string{domain},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})

	keySec, err := secSvc.Create(ctx, "admin", "127.0.0.1", secret.CreateInput{
		Name:  "tls-" + domain,
		Kind:  secret.KindTLSKey,
		Value: string(keyPEM),
	})
	if err != nil {
		t.Fatal(err)
	}
	col, err := app.FindCollectionByNameOrId(migrations.CollectionCertificates)
	if err != nil {
		t.Fatal(err)
	}
	rec := core.NewRecord(col)
	rec.Set("account", "acc-test")
	rec.Set("dns_provider", "prov-test")
	rec.Set("key_type", "ec256")
	rec.Set("domains", fmt.Sprintf("[%q]", domain))
	rec.Set("cert_pem", string(certPEM))
	rec.Set("key", keySec.ID)
	rec.Set("not_before", time.Now().Add(-time.Hour).UTC().Format(time.RFC3339))
	rec.Set("not_after", tmpl.NotAfter.UTC().Format(time.RFC3339))
	rec.Set("status", "valid")
	rec.Set("deploy_ingress", true)
	if err := app.Save(rec); err != nil {
		t.Fatal(err)
	}
	if err := svc.ReloadCertificates(ctx); err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(certPEM)
	return pool
}

func TestBasicAuthVerifiedCacheBypassesRateLimiter(t *testing.T) {
	ctx := context.Background()
	svc, app, secSvc := setupInternalIngressService(t, nil)
	pool := insertInternalTestCert(t, app, secSvc, svc, "auth.example.com")

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("secret-ok"))
	}))
	defer upstream.Close()

	baSec, err := secSvc.Create(ctx, "admin", "127.0.0.1", secret.CreateInput{
		Name:  "portal-ba",
		Kind:  secret.KindBasicAuth,
		Value: "alice:correct-pass",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.CreateRoute(ctx, "admin", "127.0.0.1", RouteInput{
		Hostname:          "auth.example.com",
		Upstream:          upstream.URL,
		Access:            AccessBasicAuth,
		BasicAuthSecretID: baSec.ID,
	}); err != nil {
		t.Fatal(err)
	}

	if err := svc.Start(ctx); err != nil {
		t.Fatal(err)
	}
	st, err := svc.UpdateSettings(ctx, "admin", "127.0.0.1", Settings{
		DirectListen: []string{"127.0.0.1:0"},
	})
	if err != nil {
		t.Fatal(err)
	}
	addr := st.Listeners[0].BoundAddr

	client := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{ServerName: "auth.example.com", RootCAs: pool},
			DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, network, addr)
			},
		},
	}
	defer client.CloseIdleConnections()

	doAuth := func(userPass string) int {
		req, err := http.NewRequest(http.MethodGet, "https://auth.example.com/", nil)
		if err != nil {
			t.Fatal(err)
		}
		if userPass != "" {
			req.Header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(userPass)))
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		return resp.StatusCode
	}

	// 1. 合法客户端首次验证成功并进入验证缓存
	if code := doAuth("alice:correct-pass"); code != http.StatusOK {
		t.Fatalf("expected 200 for valid basic auth, got %d", code)
	}

	// 2. 同出口 IP 遭受暴力破解触发 429 限流
	for i := 0; i < 12; i++ {
		_ = doAuth("alice:wrong-pass")
	}
	if code := doAuth("alice:wrong-pass"); code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 for attacker after failures, got %d", code)
	}

	// 3. 已验证缓存中的合法客户端在同 IP 被限流期间仍应直接放行（200）
	if code := doAuth("alice:correct-pass"); code != http.StatusOK {
		t.Fatalf("expected 200 for cached authenticated client even while IP is rate-limited, got %d", code)
	}
}

func TestApplyListenersDiffPreservesUnchangedListenerAndActiveSSE(t *testing.T) {
	ctx := context.Background()
	svc, app, secSvc := setupInternalIngressService(t, nil)
	pool := insertInternalTestCert(t, app, secSvc, svc, "sse.example.com")

	sseReady := make(chan struct{})
	var sseReadyOnce sync.Once
	sseSendSecond := make(chan struct{})
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		flusher, ok := w.(http.Flusher)
		if !ok {
			http.Error(w, "no flusher", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		_, _ = fmt.Fprint(w, "data: event-1\n\n")
		flusher.Flush()
		sseReadyOnce.Do(func() { close(sseReady) })

		select {
		case <-sseSendSecond:
		case <-r.Context().Done():
			return
		}
		_, _ = fmt.Fprint(w, "data: event-2\n\n")
		flusher.Flush()
	}))
	defer upstream.Close()

	if _, err := svc.CreateRoute(ctx, "admin", "127.0.0.1", RouteInput{
		Hostname: "sse.example.com",
		Upstream: upstream.URL,
		Access:   AccessPublic,
	}); err != nil {
		t.Fatal(err)
	}
	if err := svc.Start(ctx); err != nil {
		t.Fatal(err)
	}

	// 找三个空闲端口用于显式配置地址（因为 diff 按 configAddr 匹配）
	allocFreeAddr := func() string {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		a := ln.Addr().String()
		_ = ln.Close()
		return a
	}
	addrKeep := allocFreeAddr()
	addrOld := allocFreeAddr()
	addrNew := allocFreeAddr()

	if _, err := svc.UpdateSettings(ctx, "admin", "127.0.0.1", Settings{
		DirectListen: []string{addrKeep, addrOld},
	}); err != nil {
		t.Fatal(err)
	}

	svc.listenerMu.Lock()
	if len(svc.listeners) != 2 {
		svc.listenerMu.Unlock()
		t.Fatalf("expected 2 listeners, got %d", len(svc.listeners))
	}
	origKeepListener := svc.listeners[0]
	svc.listenerMu.Unlock()

	// 在 addrKeep 上建立一条活跃的 SSE 长连接
	client := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{ServerName: "sse.example.com", RootCAs: pool},
			DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, network, addrKeep)
			},
		},
	}
	defer client.CloseIdleConnections()

	req, _ := http.NewRequest(http.MethodGet, "https://sse.example.com/events", nil)
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("open SSE on addrKeep: %v", err)
	}
	defer resp.Body.Close()

	reader := bufio.NewReader(resp.Body)
	select {
	case <-sseReady:
	case <-time.After(2 * time.Second):
		t.Fatal("SSE stream did not produce first event")
	}
	line1, err := reader.ReadString('\n')
	if err != nil || !strings.Contains(line1, "event-1") {
		t.Fatalf("read first SSE event failed: line=%q err=%v", line1, err)
	}
	_, _ = reader.ReadString('\n') // blank line

	// 修改第二个地址（addrOld -> addrNew），保留 addrKeep
	stAfter, err := svc.UpdateSettings(ctx, "admin", "127.0.0.1", Settings{
		DirectListen: []string{addrKeep, addrNew},
	})
	if err != nil {
		t.Fatalf("UpdateSettings diff failed: %v", err)
	}
	if len(stAfter.Listeners) != 2 || stAfter.Listeners[0].Address != addrKeep || stAfter.Listeners[1].Address != addrNew {
		t.Fatalf("unexpected listener order after diff update: %+v", stAfter.Listeners)
	}

	// 断言 addrKeep 仍是同一个 activeListener 实例
	svc.listenerMu.Lock()
	afterKeepListener := svc.listeners[0]
	svc.listenerMu.Unlock()
	if afterKeepListener != origKeepListener {
		t.Fatalf("unchanged listener %s was recreated instead of preserved", addrKeep)
	}

	// 释放第二个 SSE 事件，断言原有长连接仍然完好收到 event-2
	close(sseSendSecond)
	line2, err := reader.ReadString('\n')
	if err != nil || !strings.Contains(line2, "event-2") {
		t.Fatalf("active SSE connection on unchanged listener was broken during UpdateSettings: line=%q err=%v", line2, err)
	}

	// 验证失败占位项会在后续重载时被重试，且保持配置顺序。
	blocker, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	conflictAddr := blocker.Addr().String()
	stFail, err := svc.UpdateSettings(ctx, "admin", "127.0.0.1", Settings{
		DirectListen: []string{addrKeep, conflictAddr},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(stFail.Listeners) != 2 || !stFail.Listeners[0].Listening || stFail.Listeners[1].Listening || stFail.Listeners[1].Error == "" {
		t.Fatalf("expected failed placeholder for occupied port, got %+v", stFail.Listeners)
	}
	_ = blocker.Close()

	stRetry, err := svc.UpdateSettings(ctx, "admin", "127.0.0.1", Settings{
		DirectListen: []string{addrKeep, conflictAddr},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(stRetry.Listeners) != 2 || !stRetry.Listeners[0].Listening || !stRetry.Listeners[1].Listening || stRetry.Listeners[1].Address != conflictAddr {
		t.Fatalf("expected previously failed listener to succeed on retry in order, got %+v", stRetry.Listeners)
	}
}

func TestIngressListenerResourceLimitsAndSlowHeaderTimeout(t *testing.T) {
	ctx := context.Background()

	t.Run("default_limits_applied_to_direct_and_frp_without_overall_rw_timeout", func(t *testing.T) {
		svc, app, secSvc := setupInternalIngressService(t, nil)
		_ = insertInternalTestCert(t, app, secSvc, svc, "cfg.example.com")
		if err := svc.Start(ctx); err != nil {
			t.Fatal(err)
		}
		if _, err := svc.UpdateSettings(ctx, "admin", "127.0.0.1", Settings{
			DirectListen: []string{"127.0.0.1:0"},
			FRPListen:    "127.0.0.1:0",
		}); err != nil {
			t.Fatal(err)
		}

		svc.listenerMu.Lock()
		listeners := append([]*activeListener(nil), svc.listeners...)
		svc.listenerMu.Unlock()
		if len(listeners) != 2 {
			t.Fatalf("expected 2 listeners (direct+frp), got %d", len(listeners))
		}
		for _, al := range listeners {
			srv := al.server
			if srv == nil {
				t.Fatalf("listener %s has nil http.Server", al.listenerType)
			}
			if srv.ReadHeaderTimeout != ingressReadHeaderTimeout {
				t.Errorf("%s ReadHeaderTimeout=%v want %v", al.listenerType, srv.ReadHeaderTimeout, ingressReadHeaderTimeout)
			}
			if srv.IdleTimeout != ingressIdleTimeout {
				t.Errorf("%s IdleTimeout=%v want %v", al.listenerType, srv.IdleTimeout, ingressIdleTimeout)
			}
			if srv.ReadTimeout != 0 || srv.WriteTimeout != 0 {
				t.Errorf("%s must not set overall ReadTimeout/WriteTimeout, got read=%v write=%v", al.listenerType, srv.ReadTimeout, srv.WriteTimeout)
			}
			if srv.HTTP2 == nil || srv.HTTP2.MaxConcurrentStreams != ingressMaxConcurrentStreams {
				t.Errorf("%s HTTP2.MaxConcurrentStreams=%+v want %d", al.listenerType, srv.HTTP2, ingressMaxConcurrentStreams)
			}
		}
	})

	t.Run("max_connections_queues_excess_while_existing_connections_stay_unaffected", func(t *testing.T) {
		svc, app, secSvc := setupInternalIngressService(t, nil)
		svc.maxConnectionsOverride = 2
		pool := insertInternalTestCert(t, app, secSvc, svc, "cap.example.com")

		upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte("ok"))
		}))
		defer upstream.Close()
		if _, err := svc.CreateRoute(ctx, "admin", "127.0.0.1", RouteInput{
			Hostname: "cap.example.com",
			Upstream: upstream.URL,
			Access:   AccessPublic,
		}); err != nil {
			t.Fatal(err)
		}
		if err := svc.Start(ctx); err != nil {
			t.Fatal(err)
		}
		st, err := svc.UpdateSettings(ctx, "admin", "127.0.0.1", Settings{
			DirectListen: []string{"127.0.0.1:0"},
		})
		if err != nil {
			t.Fatal(err)
		}
		addr := st.Listeners[0].BoundAddr

		dialAndRequest := func(conn *tls.Conn) error {
			if _, err := fmt.Fprintf(conn, "GET / HTTP/1.1\r\nHost: cap.example.com\r\n\r\n"); err != nil {
				return err
			}
			br := bufio.NewReader(conn)
			resp, err := http.ReadResponse(br, nil)
			if err != nil {
				return err
			}
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				return fmt.Errorf("unexpected status %d", resp.StatusCode)
			}
			return nil
		}

		tlsCfg := &tls.Config{ServerName: "cap.example.com", RootCAs: pool}
		c1, err := tls.Dial("tcp", addr, tlsCfg)
		if err != nil {
			t.Fatalf("dial c1: %v", err)
		}
		defer c1.Close()
		if err := dialAndRequest(c1); err != nil {
			t.Fatalf("c1 first req: %v", err)
		}

		c2, err := tls.Dial("tcp", addr, tlsCfg)
		if err != nil {
			t.Fatalf("dial c2: %v", err)
		}
		defer c2.Close()
		if err := dialAndRequest(c2); err != nil {
			t.Fatalf("c2 first req: %v", err)
		}

		// 第 3 条连接超过上限（2）：在 c1/c2 保持打开时，第 3 条连接的 TLS 握手与请求必须等待空槽。
		c3Done := make(chan error, 1)
		go func() {
			c3, dErr := tls.Dial("tcp", addr, tlsCfg)
			if dErr != nil {
				c3Done <- dErr
				return
			}
			defer c3.Close()
			c3Done <- dialAndRequest(c3)
		}()

		select {
		case err := <-c3Done:
			t.Fatalf("expected 3rd connection to wait while 2 connections are active, completed early with err=%v", err)
		case <-time.After(120 * time.Millisecond):
		}

		// 已有连接 c1 在第 3 条连接排队期间不受影响，仍可继续复用 Keep-Alive 发请求。
		if err := dialAndRequest(c1); err != nil {
			t.Fatalf("existing connection c1 must remain unaffected while c3 waits: %v", err)
		}

		// 释放 c2 后，排队的 c3 立即获得空槽并成功返回 200。
		_ = c2.Close()
		select {
		case err := <-c3Done:
			if err != nil {
				t.Fatalf("queued 3rd connection failed after slot freed: %v", err)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("queued 3rd connection did not unblock after freeing a slot")
		}
	})

	t.Run("slow_request_header_closed_after_read_header_timeout", func(t *testing.T) {
		svc, app, secSvc := setupInternalIngressService(t, nil)
		svc.readHeaderTimeoutOverride = 120 * time.Millisecond
		pool := insertInternalTestCert(t, app, secSvc, svc, "slow.example.com")

		upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte("ok"))
		}))
		defer upstream.Close()
		if _, err := svc.CreateRoute(ctx, "admin", "127.0.0.1", RouteInput{
			Hostname: "slow.example.com",
			Upstream: upstream.URL,
			Access:   AccessPublic,
		}); err != nil {
			t.Fatal(err)
		}
		if err := svc.Start(ctx); err != nil {
			t.Fatal(err)
		}
		st, err := svc.UpdateSettings(ctx, "admin", "127.0.0.1", Settings{
			DirectListen: []string{"127.0.0.1:0"},
		})
		if err != nil {
			t.Fatal(err)
		}
		addr := st.Listeners[0].BoundAddr

		conn, err := tls.Dial("tcp", addr, &tls.Config{ServerName: "slow.example.com", RootCAs: pool})
		if err != nil {
			t.Fatalf("dial slow header test: %v", err)
		}
		defer conn.Close()

		// 只发送不完整的 HTTP 请求头，不发终止空行。
		if _, err := fmt.Fprint(conn, "GET / HTTP/1.1\r\nHost: slow.example.com\r\n"); err != nil {
			t.Fatalf("write partial headers: %v", err)
		}

		_ = conn.SetReadDeadline(time.Now().Add(1500 * time.Millisecond))
		buf := make([]byte, 64)
		_, readErr := conn.Read(buf)
		if readErr == nil {
			t.Fatal("expected server to close connection after slow request header timeout")
		}
		if ne, ok := readErr.(net.Error); ok && ne.Timeout() {
			t.Fatalf("client read timed out before server closed slow-header connection: %v", readErr)
		}
	})
}
