package ingress

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"net/http/httputil"
	"net/textproto"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Derrors/ohmynet/internal/core/collections"
	"github.com/Derrors/ohmynet/internal/core/secret"
	"github.com/Derrors/ohmynet/internal/netx"
	"github.com/Derrors/ohmynet/internal/testutil/pbtest"
	_ "github.com/Derrors/ohmynet/migrations"

	"ganigeorgiev.com/pocketbase/dbx"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

func TestBasicAuthRateLimiterBoundedCapacityAndEviction(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	var mu sync.Mutex
	clock := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	}

	rl := NewBasicAuthRateLimiter(clock)

	// 先将攻击源 IP 触发到限流状态（10 次失败）。
	attackerIP := "198.51.100.10"
	for i := 0; i < basicAuthMaxFails; i++ {
		if !rl.Acquire(attackerIP) {
			t.Fatalf("attempt %d should be allowed", i+1)
		}
	}
	if !rl.IsLimited(attackerIP) {
		t.Fatalf("expected attacker IP to be limited")
	}

	// 使用 5000 个不同的 IPv6 /64 前缀（RFC 3849）模拟分布式 IP 洪泛，验证桶数绝不超过 4096，且已限流攻击源不被挤出。
	for i := 0; i < 5000; i++ {
		mu.Lock()
		now = now.Add(time.Millisecond)
		mu.Unlock()
		ip := fmt.Sprintf("2001:db8:%04x:%04x::1", (i>>16)&0xffff, i&0xffff)
		rl.RecordFailure(ip)
	}

	if got := rl.TrackedCount(); got > basicAuthMaxTrackedIPs {
		t.Fatalf("tracked IP count exceeded cap: got %d > max %d", got, basicAuthMaxTrackedIPs)
	}
	if !rl.IsLimited(attackerIP) {
		t.Fatalf("expected actively limited attacker IP to be preserved during random IP spray")
	}

	// 推进超过 1 分钟窗口后，过期条目应被摊销清理并释放内存。
	mu.Lock()
	now = now.Add(basicAuthWindow + time.Second)
	mu.Unlock()
	if rl.IsLimited(attackerIP) {
		t.Fatalf("expected attacker IP to expire after window")
	}
	rl.RecordFailure("203.0.113.1")
	if got := rl.TrackedCount(); got != 1 {
		t.Fatalf("expected expired buckets pruned down to 1 active entry, got %d", got)
	}
}

func TestBasicAuthRateLimiterAcquireConcurrencyNoTOCTOU(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	rl := NewBasicAuthRateLimiter(func() time.Time { return now })

	const workers = 64
	clientIP := "192.0.2.42"

	var allowed atomic.Int32
	start := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(workers)
	for i := 0; i < workers; i++ {
		go func() {
			defer wg.Done()
			<-start
			if rl.Acquire(clientIP) {
				allowed.Add(1)
			}
		}()
	}
	close(start)
	wg.Wait()

	if got := int(allowed.Load()); got != basicAuthMaxFails {
		t.Fatalf("TOCTOU violation: expected exactly %d concurrent acquires allowed, got %d", basicAuthMaxFails, got)
	}
	if !rl.IsLimited(clientIP) {
		t.Fatalf("expected clientIP to be limited after %d acquires", basicAuthMaxFails)
	}

	// 模拟合法认证成功后退回 1 个槽位，应恢复允许 1 次并发尝试。
	rl.Release(clientIP)
	if !rl.Acquire(clientIP) {
		t.Fatalf("expected acquire to succeed after release")
	}
	if rl.Acquire(clientIP) {
		t.Fatalf("expected subsequent acquire to be rejected again")
	}
}

type recordingRW struct {
	header http.Header
	codes  []int
	body   []byte
}

func (r *recordingRW) Header() http.Header {
	if r.header == nil {
		r.header = make(http.Header)
	}
	return r.header
}

func (r *recordingRW) WriteHeader(code int) {
	r.codes = append(r.codes, code)
}

func (r *recordingRW) Write(p []byte) (int, error) {
	r.body = append(r.body, p...)
	return len(p), nil
}

func TestAccessLogResponseWriterInterim1xx(t *testing.T) {
	t.Parallel()
	t.Run("unit 103 Early Hints then 201 Created", func(t *testing.T) {
		rec := &recordingRW{}
		rw := newAccessLogResponseWriter(rec, nil)

		rw.Header().Add("Link", "</app.css>; rel=preload; as=style")
		rw.WriteHeader(http.StatusEarlyHints)
		if rw.wroteHeader.Load() {
			t.Fatalf("103 Early Hints must not latch wroteHeader")
		}

		rw.Header().Set("Content-Type", "text/plain")
		rw.WriteHeader(http.StatusCreated)
		_, _ = rw.Write([]byte("hello"))

		if len(rec.codes) != 2 || rec.codes[0] != http.StatusEarlyHints || rec.codes[1] != http.StatusCreated {
			t.Fatalf("expected underlying ResponseWriter to receive [103, 201], got %v", rec.codes)
		}
		if got := int(rw.status.Load()); got != http.StatusCreated {
			t.Fatalf("expected final status 201, got %d", got)
		}
		if got := rw.bytes.Load(); got != 5 {
			t.Fatalf("expected 5 bytes written, got %d", got)
		}
	})

	t.Run("unit 101 Switching Protocols latches status", func(t *testing.T) {
		rec := httptest.NewRecorder()
		rw := newAccessLogResponseWriter(rec, nil)
		rw.WriteHeader(http.StatusSwitchingProtocols)
		if !rw.wroteHeader.Load() {
			t.Fatalf("101 Switching Protocols must latch wroteHeader")
		}
		if got := int(rw.status.Load()); got != http.StatusSwitchingProtocols {
			t.Fatalf("expected status 101, got %d", got)
		}
	})

	t.Run("reverse proxy forwards 103 Early Hints and records final 200", func(t *testing.T) {
		upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Add("Link", "</assets/main.js>; rel=preload; as=script")
			w.WriteHeader(http.StatusEarlyHints)
			w.Header().Set("X-Final", "ok")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("final-body"))
		}))
		defer upstream.Close()

		target, err := url.Parse(upstream.URL)
		if err != nil {
			t.Fatal(err)
		}
		rp := &httputil.ReverseProxy{
			Rewrite: func(pr *httputil.ProxyRequest) {
				pr.SetURL(target)
			},
		}

		var recordedStatus atomic.Int32
		var recordedBytes atomic.Int64
		frontend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			rw := newAccessLogResponseWriter(w, nil)
			rp.ServeHTTP(rw, r)
			recordedStatus.Store(rw.status.Load())
			recordedBytes.Store(rw.bytes.Load())
		}))
		defer frontend.Close()

		var got1xxCode int
		var gotLink string
		trace := &httptrace.ClientTrace{
			Got1xxResponse: func(code int, header textproto.MIMEHeader) error {
				got1xxCode = code
				gotLink = header.Get("Link")
				return nil
			},
		}
		req, err := http.NewRequestWithContext(httptrace.WithClientTrace(context.Background(), trace), http.MethodGet, frontend.URL+"/early", nil)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := frontend.Client().Do(req)
		if err != nil {
			t.Fatalf("request failed: %v", err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()

		if got1xxCode != http.StatusEarlyHints {
			t.Fatalf("expected client to receive 103 Early Hints, got %d", got1xxCode)
		}
		if gotLink == "" {
			t.Fatalf("expected Link header forwarded on 103 Early Hints")
		}
		if resp.StatusCode != http.StatusOK || string(body) != "final-body" {
			t.Fatalf("unexpected final response: status=%d body=%q", resp.StatusCode, string(body))
		}
		if got := int(recordedStatus.Load()); got != http.StatusOK {
			t.Fatalf("expected accessLogResponseWriter to record final status 200, got %d", got)
		}
		if got := recordedBytes.Load(); got != int64(len("final-body")) {
			t.Fatalf("expected %d recorded bytes, got %d", len("final-body"), got)
		}
	})
}

func newInternalTestApp(t *testing.T) (core.App, *secret.Service) {
	t.Helper()
	app := pbtest.NewApp(t)
	keyBytes := make([]byte, secret.MasterKeySize)
	if _, err := rand.Read(keyBytes); err != nil {
		t.Fatalf("master key bytes: %v", err)
	}
	mk := &secret.MasterKey{Bytes: keyBytes, Version: 1, Source: "test"}
	secSvc, err := secret.NewService(app, mk, nil)
	if err != nil {
		t.Fatalf("secret service: %v", err)
	}
	return app, secSvc
}

func pickFreeTCPAddrs(t *testing.T, n int) []string {
	t.Helper()
	lns := make([]net.Listener, 0, n)
	addrs := make([]string, 0, n)
	for i := 0; i < n; i++ {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen free port: %v", err)
		}
		lns = append(lns, ln)
		addrs = append(addrs, ln.Addr().String())
	}
	for _, ln := range lns {
		_ = ln.Close()
	}
	return addrs
}

func TestServiceConcurrentListenerReloadNoLeak(t *testing.T) {
	app, secSvc := newInternalTestApp(t)
	svc, err := NewService(ServiceConfig{
		App:           app,
		NetMgr:        netx.NewManager(netx.Config{Sys: staticIngressInternalSysNet{}}),
		Secrets:       secSvc,
		CertProvider:  &dbInternalTestCertProvider{app: app},
		AdminHTTPAddr: "127.0.0.1:8787",
		Logger:        slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatalf("new service: %v", err)
	}

	ctx := context.Background()
	addrs := pickFreeTCPAddrs(t, 4)

	if err := svc.Start(ctx); err != nil {
		t.Fatalf("start service: %v", err)
	}

	// 并发调用 UpdateSettings / Start / Status，验证 reloadMu 串行化无竞争且不泄漏 TCP 监听端口。
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		addr := addrs[i%len(addrs)]
		wg.Add(1)
		go func(listenAddr string) {
			defer wg.Done()
			for j := 0; j < 3; j++ {
				if _, uErr := svc.UpdateSettings(ctx, "admin", "127.0.0.1", Settings{
					DirectListen: []string{listenAddr},
				}); uErr != nil {
					t.Errorf("UpdateSettings(%s): %v", listenAddr, uErr)
				}
				if _, sErr := svc.Status(ctx); sErr != nil {
					t.Errorf("Status: %v", sErr)
				}
			}
		}(addr)
	}
	wg.Wait()

	st, err := svc.Status(ctx)
	if err != nil {
		t.Fatalf("final status: %v", err)
	}
	if len(st.Listeners) != 1 || !st.Listeners[0].Listening {
		t.Fatalf("expected exactly 1 active listener after concurrent reloads, got %+v", st.Listeners)
	}

	// Stop 后所有曾经使用过的端口都必须完全释放（可重新绑定），证明无泄漏监听器。
	svc.Stop()
	for _, addr := range addrs {
		ln, lErr := net.Listen("tcp", addr)
		if lErr != nil {
			t.Fatalf("port %s still bound after Stop (leaked listener): %v", addr, lErr)
		}
		_ = ln.Close()
	}
}

type dbInternalTestCertProvider struct {
	app core.App
}

func (p *dbInternalTestCertProvider) ListIngressCertificates(_ context.Context) ([]CertificateMaterial, error) {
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
	out := make([]CertificateMaterial, 0, len(recs))
	for _, rec := range recs {
		out = append(out, CertificateMaterial{
			ID:          rec.Id,
			CertPEM:     strings.TrimSpace(rec.GetString("cert_pem")),
			KeySecretID: strings.TrimSpace(rec.GetString("key")),
		})
	}
	return out, nil
}

type stubCertProvider struct {
	materials []CertificateMaterial
	err       error
}

func (p *stubCertProvider) ListIngressCertificates(_ context.Context) ([]CertificateMaterial, error) {
	if p.err != nil {
		return nil, p.err
	}
	return p.materials, nil
}

func generateSelfSignedCertPEM(t *testing.T, dnsNames []string) (string, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1001),
		Subject:      pkix.Name{CommonName: dnsNames[0]},
		DNSNames:     dnsNames,
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(48 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	return string(certPEM), string(keyPEM)
}

func TestServiceCertificateProviderInjection(t *testing.T) {
	t.Parallel()
	app, secSvc := newInternalTestApp(t)
	certPEM1, keyPEM1 := generateSelfSignedCertPEM(t, []string{"provider1.example.com"})
	certPEM2, keyPEM2 := generateSelfSignedCertPEM(t, []string{"provider2.example.com"})

	keyMeta, err := secSvc.Create(context.Background(), "admin", "127.0.0.1", secret.CreateInput{
		Name:  "tls-key-provider2",
		Kind:  secret.KindTLSKey,
		Value: keyPEM2,
	})
	if err != nil {
		t.Fatal(err)
	}

	svc, err := NewService(ServiceConfig{
		App:           app,
		NetMgr:        netx.NewManager(netx.Config{Sys: staticIngressInternalSysNet{}}),
		Secrets:       secSvc,
		AdminHTTPAddr: "127.0.0.1:8787",
		Logger:        slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatal(err)
	}

	// 未注入必需依赖 CertificateProvider 时，Start 与 ReloadCertificates 均必须明确返回 ErrDependencyMissing。
	if err := svc.Start(context.Background()); !errors.Is(err, ErrDependencyMissing) {
		t.Fatalf("expected Start without CertProvider to fail with ErrDependencyMissing, got %v", err)
	}
	if err := svc.ReloadCertificates(context.Background()); !errors.Is(err, ErrDependencyMissing) {
		t.Fatalf("expected ReloadCertificates without CertProvider to fail with ErrDependencyMissing, got %v", err)
	}

	// 提供者返回错误时，ReloadCertificates 必须透传错误而不是静默吞掉。
	injectedErr := errors.New("cert provider read failed")
	svc.SetCertificateProvider(&stubCertProvider{err: injectedErr})
	if err := svc.ReloadCertificates(context.Background()); !errors.Is(err, injectedErr) {
		t.Fatalf("expected ReloadCertificates to propagate provider error, got %v", err)
	}

	svc.SetCertificateProvider(&stubCertProvider{
		materials: []CertificateMaterial{
			{ID: "cert-direct-pem", CertPEM: certPEM1, KeyPEM: keyPEM1},
			{ID: "cert-via-secret", CertPEM: certPEM2, KeySecretID: keyMeta.ID},
		},
	})

	if err := svc.ReloadCertificates(context.Background()); err != nil {
		t.Fatalf("ReloadCertificates via provider: %v", err)
	}
	if got := svc.certStore.LoadedCount(); got != 2 {
		t.Fatalf("expected 2 certs loaded from provider, got %d", got)
	}
	if _, err := svc.certStore.GetCertificate(&tls.ClientHelloInfo{ServerName: "provider1.example.com"}); err != nil {
		t.Fatalf("expected provider1.example.com cert matched: %v", err)
	}
	if _, err := svc.certStore.GetCertificate(&tls.ClientHelloInfo{ServerName: "provider2.example.com"}); err != nil {
		t.Fatalf("expected provider2.example.com cert matched: %v", err)
	}
}

type flakyCertProvider struct {
	mu           sync.Mutex
	failuresLeft int
	failErr      error
	materials    []CertificateMaterial
	calls        int
	onCall       chan int
}

func (p *flakyCertProvider) ListIngressCertificates(_ context.Context) ([]CertificateMaterial, error) {
	p.mu.Lock()
	p.calls++
	callNum := p.calls
	shouldFail := p.failuresLeft > 0
	if shouldFail {
		p.failuresLeft--
	}
	err := p.failErr
	mats := p.materials
	ch := p.onCall
	p.mu.Unlock()

	if ch != nil {
		ch <- callNum
	}
	if shouldFail {
		return nil, err
	}
	return mats, nil
}

// TestIngressStartupCertLoadFailureRetriesAndReportsStatus 验证启动时证书加载失败会：
// 1. 在 Status() 中暴露 cert_load_error；
// 2. 启动带指数退避的后台重试并在证书提供者恢复后自动加载证书；
// 3. 成功加载后清除 cert_load_error 并退出重试协程。
func TestIngressStartupCertLoadFailureRetriesAndReportsStatus(t *testing.T) {
	t.Parallel()
	app, secSvc := newInternalTestApp(t)
	certPEM, keyPEM := generateSelfSignedCertPEM(t, []string{"retry.example.com"})
	provider := &flakyCertProvider{
		failuresLeft: 2, // 首次启动 + 第 1 次重试失败，第 2 次重试成功
		failErr:      errors.New("temporary cert storage unavailable"),
		materials: []CertificateMaterial{
			{ID: "cert-retry-ok", CertPEM: certPEM, KeyPEM: keyPEM},
		},
		onCall: make(chan int, 8),
	}

	svc, err := NewService(ServiceConfig{
		App:                app,
		NetMgr:             netx.NewManager(netx.Config{Sys: staticIngressInternalSysNet{}}),
		Secrets:            secSvc,
		CertProvider:       provider,
		AdminHTTPAddr:      "127.0.0.1:8787",
		Logger:             slog.New(slog.NewTextHandler(io.Discard, nil)),
		CertRetryBaseDelay: 2 * time.Second,
		CertRetryMaxDelay:  5 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(svc.Stop)

	waitDelays := make(chan time.Duration, 8)
	releaseWait := make(chan struct{}, 8)
	svc.certRetryWaitFn = func(ctx context.Context, d time.Duration) error {
		waitDelays <- d
		select {
		case <-releaseWait:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}

	if err := svc.Start(context.Background()); err != nil {
		t.Fatalf("Start: %v", err)
	}

	// 首次加载（Start 内同步执行）失败：Status 必须暴露 cert_load_error 且 LoadedCerts 为 0。
	if call := <-provider.onCall; call != 1 {
		t.Fatalf("expected first provider call=1, got %d", call)
	}
	st, err := svc.Status(context.Background())
	if err != nil {
		t.Fatalf("Status: %v", err)
	}
	if st.LoadedCerts != 0 {
		t.Fatalf("expected 0 loaded certs after initial failure, got %d", st.LoadedCerts)
	}
	if !strings.Contains(st.CertLoadError, "temporary cert storage unavailable") {
		t.Fatalf("expected Status.CertLoadError to contain failure reason, got %q", st.CertLoadError)
	}

	// 第 1 次退避应为 2s；放行后第 2 次加载仍失败。
	select {
	case d := <-waitDelays:
		if d != 2*time.Second {
			t.Fatalf("expected first retry backoff 2s, got %v", d)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for first cert load retry")
	}
	releaseWait <- struct{}{}
	if call := <-provider.onCall; call != 2 {
		t.Fatalf("expected second provider call=2, got %d", call)
	}

	// 第 2 次退避应指数翻倍为 4s；放行后第 3 次加载成功并清除 cert_load_error。
	select {
	case d := <-waitDelays:
		if d != 4*time.Second {
			t.Fatalf("expected second retry backoff 4s, got %v", d)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for second cert load retry")
	}
	releaseWait <- struct{}{}
	if call := <-provider.onCall; call != 3 {
		t.Fatalf("expected third provider call=3, got %d", call)
	}

	// 同步等待重试协程完成状态更新并退出（Stop 会等待 certRetryWG 归零，也可先用 Reload 前后无竞态观测）。
	svc.certRetryWG.Wait()

	stAfter, err := svc.Status(context.Background())
	if err != nil {
		t.Fatalf("Status after recovery: %v", err)
	}
	if stAfter.LoadedCerts != 1 {
		t.Fatalf("expected 1 loaded cert after retry recovery, got %d", stAfter.LoadedCerts)
	}
	if stAfter.CertLoadError != "" {
		t.Fatalf("expected Status.CertLoadError cleared after recovery, got %q", stAfter.CertLoadError)
	}
}

type hookCertProvider struct {
	fn func(ctx context.Context) ([]CertificateMaterial, error)
}

func (p *hookCertProvider) ListIngressCertificates(ctx context.Context) ([]CertificateMaterial, error) {
	return p.fn(ctx)
}

func TestIngressCertReloadConcurrencyAndStopSafety(t *testing.T) {
	t.Parallel()
	t.Run("external_reload_during_inflight_retry_keeps_cert_load_error_clear", func(t *testing.T) {
		app, secSvc := newInternalTestApp(t)
		certPEM, keyPEM := generateSelfSignedCertPEM(t, []string{"recover.example.com"})

		var callSeq atomic.Int32
		extEntered := make(chan struct{}, 1)
		releaseExt := make(chan struct{})
		retryEnteredWait := make(chan struct{}, 1)
		releaseRetryWait := make(chan struct{})
		retryBeforeReload := make(chan struct{}, 1)

		type ctxKey struct{}
		extCtx := context.WithValue(context.Background(), ctxKey{}, "external")

		provider := &hookCertProvider{
			fn: func(ctx context.Context) ([]CertificateMaterial, error) {
				if ctx.Value(ctxKey{}) == "external" {
					extEntered <- struct{}{}
					<-releaseExt
					return []CertificateMaterial{
						{ID: "cert-ext-ok", CertPEM: certPEM, KeyPEM: keyPEM},
					}, nil
				}
				n := callSeq.Add(1)
				if n == 1 {
					return nil, errors.New("initial cert store unavailable")
				}
				// 后台重试被取消或正在读取时应感知 ctx 取消
				if err := ctx.Err(); err != nil {
					return nil, err
				}
				<-ctx.Done()
				return nil, ctx.Err()
			},
		}

		svc, err := NewService(ServiceConfig{
			App:                app,
			NetMgr:             netx.NewManager(netx.Config{Sys: staticIngressInternalSysNet{}}),
			Secrets:            secSvc,
			CertProvider:       provider,
			AdminHTTPAddr:      "127.0.0.1:8787",
			Logger:             slog.New(slog.NewTextHandler(io.Discard, nil)),
			CertRetryBaseDelay: time.Second,
			CertRetryMaxDelay:  2 * time.Second,
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(svc.Stop)

		svc.certRetryWaitFn = func(ctx context.Context, _ time.Duration) error {
			select {
			case retryEnteredWait <- struct{}{}:
			default:
			}
			select {
			case <-releaseRetryWait:
				return nil
			case <-ctx.Done():
				return ctx.Err()
			}
		}
		svc.onRetryBeforeReloadHook = func() {
			select {
			case retryBeforeReload <- struct{}{}:
			default:
			}
		}

		if err := svc.Start(context.Background()); err != nil {
			t.Fatalf("Start: %v", err)
		}
		select {
		case <-retryEnteredWait:
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for retry goroutine to enter wait")
		}

		// 外部重载先进入 provider；放行重试离开 waitCertRetry 进入重载路径，随后放行外部重载完成并取消重试。
		extDone := make(chan error, 1)
		go func() {
			extDone <- svc.ReloadCertificates(extCtx)
		}()
		select {
		case <-extEntered:
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for external reload to enter provider")
		}

		close(releaseRetryWait)
		select {
		case <-retryBeforeReload:
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for retry to proceed before reload")
		}

		close(releaseExt)
		select {
		case err := <-extDone:
			if err != nil {
				t.Fatalf("external ReloadCertificates: %v", err)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for external reload completion")
		}

		// 等待后台重试协程彻底退出
		doneWG := make(chan struct{})
		go func() {
			svc.certRetryWG.Wait()
			close(doneWG)
		}()
		select {
		case <-doneWG:
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for canceled retry goroutine to exit")
		}

		st, err := svc.Status(context.Background())
		if err != nil {
			t.Fatalf("Status: %v", err)
		}
		if st.LoadedCerts != 1 {
			t.Fatalf("expected LoadedCerts=1 after external reload, got %d", st.LoadedCerts)
		}
		if st.CertLoadError != "" {
			t.Fatalf("canceled background retry must not overwrite cleared CertLoadError, got %q", st.CertLoadError)
		}
	})

	t.Run("concurrent_reloads_do_not_resurrect_deleted_certificate", func(t *testing.T) {
		app, secSvc := newInternalTestApp(t)
		certA, keyA := generateSelfSignedCertPEM(t, []string{"keep.example.com"})
		certB, keyB := generateSelfSignedCertPEM(t, []string{"deleted.example.com"})

		var mu sync.Mutex
		currentMats := []CertificateMaterial{
			{ID: "cert-a", CertPEM: certA, KeyPEM: keyA},
			{ID: "cert-b", CertPEM: certB, KeyPEM: keyB},
		}
		provider := &hookCertProvider{
			fn: func(context.Context) ([]CertificateMaterial, error) {
				mu.Lock()
				defer mu.Unlock()
				cp := make([]CertificateMaterial, len(currentMats))
				copy(cp, currentMats)
				return cp, nil
			},
		}

		svc, err := NewService(ServiceConfig{
			App:           app,
			NetMgr:        netx.NewManager(netx.Config{Sys: staticIngressInternalSysNet{}}),
			Secrets:       secSvc,
			CertProvider:  provider,
			AdminHTTPAddr: "127.0.0.1:8787",
			Logger:        slog.New(slog.NewTextHandler(io.Discard, nil)),
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(svc.Stop)

		g1BeforeStore := make(chan struct{}, 1)
		releaseG1Store := make(chan struct{})
		g2Contended := make(chan struct{}, 1)

		svc.certStore.beforeStoreHook = func(total int) {
			if total == 2 {
				g1BeforeStore <- struct{}{}
				<-releaseG1Store
			}
		}
		svc.onCertReloadContended = func() {
			select {
			case g2Contended <- struct{}{}:
			default:
			}
		}

		g1Done := make(chan error, 1)
		go func() {
			g1Done <- svc.ReloadCertificates(context.Background())
		}()
		select {
		case <-g1BeforeStore:
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for g1 to pause before snap.Store")
		}

		// 模拟删除 cert-b，并由 g2 触发重载。
		mu.Lock()
		currentMats = []CertificateMaterial{
			{ID: "cert-a", CertPEM: certA, KeyPEM: keyA},
		}
		mu.Unlock()

		g2Done := make(chan error, 1)
		go func() {
			g2Done <- svc.ReloadCertificates(context.Background())
		}()

		// 串行化后 g2 会命中锁竞争（g2Contended）；若未串行化 g2 会抢先完成（g2Done），放行 g1 便会覆写复活 cert-b。
		select {
		case <-g2Contended:
			close(releaseG1Store)
		case g2Err := <-g2Done:
			close(releaseG1Store)
			if g2Err != nil {
				t.Fatalf("g2 ReloadCertificates: %v", g2Err)
			}
			if g1Err := <-g1Done; g1Err != nil {
				t.Fatalf("g1 ReloadCertificates: %v", g1Err)
			}
			if _, err := svc.certStore.GetCertificate(&tls.ClientHelloInfo{ServerName: "deleted.example.com"}); err == nil {
				t.Fatalf("deleted certificate resurrected by stale concurrent reload (ABA overwrite)")
			}
			return
		case <-time.After(2 * time.Second):
			close(releaseG1Store)
			t.Fatal("timed out waiting for g2 contention or completion")
		}

		if err := <-g1Done; err != nil {
			t.Fatalf("g1 ReloadCertificates: %v", err)
		}
		if err := <-g2Done; err != nil {
			t.Fatalf("g2 ReloadCertificates: %v", err)
		}
		if _, err := svc.certStore.GetCertificate(&tls.ClientHelloInfo{ServerName: "keep.example.com"}); err != nil {
			t.Fatalf("expected keep.example.com cert to remain loaded: %v", err)
		}
		if _, err := svc.certStore.GetCertificate(&tls.ClientHelloInfo{ServerName: "deleted.example.com"}); err == nil {
			t.Fatalf("deleted certificate must not remain loaded after serialized concurrent reloads")
		}
	})

	t.Run("start_failure_and_concurrent_stop_does_not_leak_retry_goroutine", func(t *testing.T) {
		app, secSvc := newInternalTestApp(t)
		provider := &hookCertProvider{
			fn: func(context.Context) ([]CertificateMaterial, error) {
				return nil, errors.New("initial cert load failure")
			},
		}

		svc, err := NewService(ServiceConfig{
			App:                app,
			NetMgr:             netx.NewManager(netx.Config{Sys: staticIngressInternalSysNet{}}),
			Secrets:            secSvc,
			CertProvider:       provider,
			AdminHTTPAddr:      "127.0.0.1:8787",
			Logger:             slog.New(slog.NewTextHandler(io.Discard, nil)),
			CertRetryBaseDelay: time.Second,
			CertRetryMaxDelay:  2 * time.Second,
		})
		if err != nil {
			t.Fatal(err)
		}

		beforeRetryEntered := make(chan struct{}, 1)
		releaseBeforeRetry := make(chan struct{})
		var retryStarted atomic.Bool
		retryEnteredWait := make(chan struct{}, 1)

		svc.beforeStartCertRetryHook = func() {
			beforeRetryEntered <- struct{}{}
			<-releaseBeforeRetry
		}
		svc.certRetryWaitFn = func(ctx context.Context, _ time.Duration) error {
			retryStarted.Store(true)
			select {
			case retryEnteredWait <- struct{}{}:
			default:
			}
			<-ctx.Done()
			return ctx.Err()
		}

		startDone := make(chan error, 1)
		go func() {
			startDone <- svc.Start(context.Background())
		}()

		select {
		case <-beforeRetryEntered:
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for Start to reach beforeStartCertRetryHook")
		}

		// 在 Start 调用 startCertRetry 前并发执行 Stop()，Stop 必须立即返回且阻止后续启动重试协程。
		stopDone := make(chan struct{})
		go func() {
			svc.Stop()
			close(stopDone)
		}()
		select {
		case <-stopDone:
		case <-time.After(2 * time.Second):
			close(releaseBeforeRetry)
			t.Fatal("Stop blocked while Start was paused before startCertRetry")
		}

		close(releaseBeforeRetry)
		select {
		case err := <-startDone:
			if err != nil {
				t.Fatalf("Start: %v", err)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for Start to finish")
		}

		svc.certRetryMu.Lock()
		leakedCancel := svc.certRetryCancel
		svc.certRetryMu.Unlock()
		if leakedCancel != nil {
			leakedCancel()
			svc.certRetryWG.Wait()
			t.Fatalf("retry goroutine was started after Stop() completed (goroutine leak)")
		}
		if retryStarted.Load() {
			t.Fatalf("retry wait loop executed after Stop() completed")
		}
	})
}

// TestReloadCertificatesIsolatesCanceledCallerCtxAndStoppedState 验证：
//  1. 外部调用 ReloadCertificates 时若调用方传入已取消或已超时的 callerCtx，不得将健康的 CertLoadError 污染为 context canceled/deadline exceeded，也不得覆写已有的真实加载故障；
//  2. Stop() 完成后外部调用 ReloadCertificates 必须直接短路且不得改写 CertLoadError。
func TestReloadCertificatesIsolatesCanceledCallerCtxAndStoppedState(t *testing.T) {
	t.Parallel()
	t.Run("canceled_or_timed_out_caller_ctx_preserves_healthy_and_existing_error", func(t *testing.T) {
		app, secSvc := newInternalTestApp(t)
		certPEM, keyPEM := generateSelfSignedCertPEM(t, []string{"caller-ctx.example.com"})

		var providerErr atomic.Pointer[error]
		provider := &hookCertProvider{
			fn: func(ctx context.Context) ([]CertificateMaterial, error) {
				if err := ctx.Err(); err != nil {
					return nil, err
				}
				if p := providerErr.Load(); p != nil && *p != nil {
					return nil, *p
				}
				return []CertificateMaterial{{
					ID:      "c1",
					CertPEM: certPEM,
					KeyPEM:  keyPEM,
				}}, nil
			},
		}

		svc, err := NewService(ServiceConfig{
			App:           app,
			NetMgr:        netx.NewManager(netx.Config{Sys: staticIngressInternalSysNet{}}),
			Secrets:       secSvc,
			CertProvider:  provider,
			AdminHTTPAddr: "127.0.0.1:8787",
			Logger:        slog.New(slog.NewTextHandler(io.Discard, nil)),
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := svc.Start(context.Background()); err != nil {
			t.Fatal(err)
		}
		defer svc.Stop()

		// 初始健康状态：1 张已加载证书，CertLoadError 为空。
		st0, err := svc.Status(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if st0.LoadedCerts != 1 || st0.CertLoadError != "" {
			t.Fatalf("unexpected initial status: %+v", st0)
		}

		// 传入已取消的 callerCtx 调用 ReloadCertificates：不得污染健康的 CertLoadError。
		canceledCtx, cancel := context.WithCancel(context.Background())
		cancel()
		_ = svc.ReloadCertificates(canceledCtx)
		st, err := svc.Status(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if st.CertLoadError != "" || st.LoadedCerts != 1 {
			t.Fatalf("canceled callerCtx polluted healthy CertLoadError: %+v", st)
		}

		// 传入已超时的 callerCtx 调用 ReloadCertificates：同样不得污染健康的 CertLoadError。
		expiredCtx, expCancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
		defer expCancel()
		_ = svc.ReloadCertificates(expiredCtx)
		st, err = svc.Status(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if st.CertLoadError != "" || st.LoadedCerts != 1 {
			t.Fatalf("expired callerCtx polluted healthy CertLoadError: %+v", st)
		}

		// 先触发一次真实加载错误，再以已取消 callerCtx 调用，真实故障诊断不得被 context canceled 覆写。
		realErr := errors.New("certificate storage temporarily unavailable")
		providerErr.Store(&realErr)
		if err := svc.ReloadCertificates(context.Background()); err == nil {
			t.Fatal("expected real provider failure")
		}
		st, err = svc.Status(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if st.CertLoadError != realErr.Error() {
			t.Fatalf("expected CertLoadError=%q, got %q", realErr.Error(), st.CertLoadError)
		}
		_ = svc.ReloadCertificates(canceledCtx)
		st, err = svc.Status(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if st.CertLoadError != realErr.Error() {
			t.Fatalf("canceled callerCtx overwrote real CertLoadError: got %q, want %q", st.CertLoadError, realErr.Error())
		}
	})

	t.Run("stopped_service_external_reload_short_circuits_without_mutating_cert_load_error", func(t *testing.T) {
		app, secSvc := newInternalTestApp(t)
		certPEM, keyPEM := generateSelfSignedCertPEM(t, []string{"stopped-reload.example.com"})

		var failAfterStop atomic.Bool
		var providerCallsAfterStop atomic.Int32
		provider := &hookCertProvider{
			fn: func(ctx context.Context) ([]CertificateMaterial, error) {
				if failAfterStop.Load() {
					providerCallsAfterStop.Add(1)
					return nil, context.DeadlineExceeded
				}
				return []CertificateMaterial{{
					ID:      "c1",
					CertPEM: certPEM,
					KeyPEM:  keyPEM,
				}}, nil
			},
		}

		svc, err := NewService(ServiceConfig{
			App:           app,
			NetMgr:        netx.NewManager(netx.Config{Sys: staticIngressInternalSysNet{}}),
			Secrets:       secSvc,
			CertProvider:  provider,
			AdminHTTPAddr: "127.0.0.1:8787",
			Logger:        slog.New(slog.NewTextHandler(io.Discard, nil)),
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := svc.Start(context.Background()); err != nil {
			t.Fatal(err)
		}
		svc.Stop()

		failAfterStop.Store(true)
		_ = svc.ReloadCertificates(context.Background())
		st, err := svc.Status(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if st.CertLoadError != "" {
			t.Fatalf("ReloadCertificates after Stop() mutated CertLoadError: %q", st.CertLoadError)
		}
		if got := providerCallsAfterStop.Load(); got != 0 {
			t.Fatalf("expected stopped service ReloadCertificates to short-circuit before provider query, got %d calls", got)
		}
	})

	t.Run("retry_updates_cert_load_error_on_downstream_sub_timeout", func(t *testing.T) {
		app, secSvc := newInternalTestApp(t)
		var provErr atomic.Pointer[error]
		initErr := errors.New("initial startup failure")
		provErr.Store(&initErr)
		provider := &hookCertProvider{
			fn: func(ctx context.Context) ([]CertificateMaterial, error) {
				if p := provErr.Load(); p != nil && *p != nil {
					return nil, *p
				}
				return nil, nil
			},
		}
		svc, err := NewService(ServiceConfig{
			App:           app,
			NetMgr:        netx.NewManager(netx.Config{Sys: staticIngressInternalSysNet{}}),
			Secrets:       secSvc,
			CertProvider:  provider,
			AdminHTTPAddr: "127.0.0.1:8787",
			Logger:        slog.New(slog.NewTextHandler(io.Discard, nil)),
		})
		if err != nil {
			t.Fatal(err)
		}
		// 阻塞自动重试等待，手动触发一次 fromRetry=true 的同步校验。
		svc.certRetryWaitFn = func(ctx context.Context, _ time.Duration) error {
			<-ctx.Done()
			return ctx.Err()
		}
		if err := svc.Start(context.Background()); err != nil {
			t.Fatal(err)
		}
		defer svc.Stop()

		downstreamTimeout := fmt.Errorf("downstream certificate store timeout: %w", context.DeadlineExceeded)
		provErr.Store(&downstreamTimeout)
		if err := svc.reloadCertificates(context.Background(), true); err == nil {
			t.Fatal("expected retry reload to fail with downstream timeout")
		}
		st, err := svc.Status(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if st.CertLoadError != downstreamTimeout.Error() {
			t.Fatalf("expected retry downstream sub-timeout to update CertLoadError to %q, got %q", downstreamTimeout.Error(), st.CertLoadError)
		}
	})

	t.Run("mid_query_caller_cancel_with_unwrapped_driver_interrupt_preserves_healthy_status", func(t *testing.T) {
		app, secSvc := newInternalTestApp(t)
		certPEM, keyPEM := generateSelfSignedCertPEM(t, []string{"mid-cancel.example.com"})

		var cancelMidQuery func()
		var triggerInterrupt atomic.Bool
		provider := &hookCertProvider{
			fn: func(ctx context.Context) ([]CertificateMaterial, error) {
				if triggerInterrupt.Load() {
					if cancelMidQuery != nil {
						cancelMidQuery()
					}
					return nil, errors.New("sqlite3: interrupted")
				}
				return []CertificateMaterial{{
					ID:      "c1",
					CertPEM: certPEM,
					KeyPEM:  keyPEM,
				}}, nil
			},
		}
		svc, err := NewService(ServiceConfig{
			App:           app,
			NetMgr:        netx.NewManager(netx.Config{Sys: staticIngressInternalSysNet{}}),
			Secrets:       secSvc,
			CertProvider:  provider,
			AdminHTTPAddr: "127.0.0.1:8787",
			Logger:        slog.New(slog.NewTextHandler(io.Discard, nil)),
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := svc.Start(context.Background()); err != nil {
			t.Fatal(err)
		}
		defer svc.Stop()

		callerCtx, cancel := context.WithCancel(context.Background())
		cancelMidQuery = cancel
		triggerInterrupt.Store(true)
		_ = svc.ReloadCertificates(callerCtx)

		st, err := svc.Status(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if st.CertLoadError != "" || st.LoadedCerts != 1 {
			t.Fatalf("mid-query canceled callerCtx with unwrapped driver interrupt polluted healthy CertLoadError: %+v", st)
		}
	})
}
