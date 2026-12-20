package ingress

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Derrors/ohmynet/internal/core/secret"
	proxyproto "github.com/pires/go-proxyproto"
)

func countSelfFDs(t *testing.T) int {
	t.Helper()
	entries, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Skipf("cannot read /proc/self/fd: %v", err)
	}
	return len(entries)
}

func TestFRPPreAdmitBoundedAndReclaimedOnDisconnectOrTimeout(t *testing.T) {
	// 本测试通过 /proc/self/fd 断言进程级文件描述符回落到基线，不可与同包其他网络测试并行，
	// 否则并行测试打开的监听/连接句柄会抬高进程总 FD 数导致误报。
	ctx := context.Background()
	svc, app, secSvc := setupInternalIngressService(t, nil)
	svc.maxConnectionsOverride = 2
	svc.maxConnsPerSourceOverride = 2
	svc.readHeaderTimeoutOverride = 200 * time.Millisecond
	pool := insertInternalTestCert(t, app, secSvc, svc, "frp-wait.example.com")

	holdStarted := make(chan struct{}, 2)
	releaseHold := make(chan struct{})
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/hold" {
			holdStarted <- struct{}{}
			select {
			case <-releaseHold:
			case <-r.Context().Done():
				return
			}
		}
		_, _ = w.Write([]byte("ok"))
	}))
	defer upstream.Close()

	if _, err := svc.CreateRoute(ctx, "admin", "127.0.0.1", RouteInput{
		Hostname: "frp-wait.example.com",
		Upstream: upstream.URL,
		Access:   AccessPublic,
	}); err != nil {
		t.Fatal(err)
	}
	if err := svc.Start(ctx); err != nil {
		t.Fatal(err)
	}
	st, err := svc.UpdateSettings(ctx, "admin", "127.0.0.1", Settings{
		FRPListen: "127.0.0.1:0",
	})
	if err != nil {
		t.Fatal(err)
	}
	addr := st.Listeners[0].BoundAddr
	_, portStr, _ := net.SplitHostPort(addr)
	var dstPort int
	_, _ = fmt.Sscanf(portStr, "%d", &dstPort)

	svc.listenerMu.Lock()
	var frpLn *frpLimitListener
	for _, al := range svc.listeners {
		if al.listenerType == ListenerFRP {
			frpLn = al.frpLimiter
		}
	}
	svc.listenerMu.Unlock()
	if frpLn == nil {
		t.Fatal("expected frpLimitListener to be attached to active FRP listener")
	}

	tlsCfg := &tls.Config{ServerName: "frp-wait.example.com", RootCAs: pool, NextProtos: []string{"http/1.1"}}
	writeProxyV2 := func(raw net.Conn, srcIP string) error {
		hdr := &proxyproto.Header{
			Version:           2,
			Command:           proxyproto.PROXY,
			TransportProtocol: proxyproto.TCPv4,
			SourceAddr:        &net.TCPAddr{IP: net.ParseIP(srcIP), Port: 45000},
			DestinationAddr:   &net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: dstPort},
		}
		_, err := hdr.WriteTo(raw)
		return err
	}

	// 1. 用 2 条活跃 /hold 请求占满全局名额（maxTotal=2）。
	openHold := func(srcIP string) (chan error, func()) {
		raw, err := (&net.Dialer{Timeout: 2 * time.Second}).Dial("tcp", addr)
		if err != nil {
			t.Fatalf("dial hold %s: %v", srcIP, err)
		}
		if err := writeProxyV2(raw, srcIP); err != nil {
			_ = raw.Close()
			t.Fatalf("write proxy header %s: %v", srcIP, err)
		}
		tc := tls.Client(raw, tlsCfg)
		if err := tc.Handshake(); err != nil {
			_ = raw.Close()
			t.Fatalf("handshake hold %s: %v", srcIP, err)
		}
		done := make(chan error, 1)
		go func() {
			defer tc.Close()
			if _, wErr := fmt.Fprintf(tc, "GET /hold HTTP/1.1\r\nHost: frp-wait.example.com\r\nConnection: close\r\n\r\n"); wErr != nil {
				done <- wErr
				return
			}
			resp, rErr := http.ReadResponse(bufio.NewReader(tc), nil)
			if rErr != nil {
				done <- rErr
				return
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				done <- fmt.Errorf("status=%d", resp.StatusCode)
				return
			}
			done <- nil
		}()
		return done, func() { _ = tc.Close() }
	}

	h1Done, closeH1 := openHold("198.51.100.1")
	defer closeH1()
	h2Done, closeH2 := openHold("198.51.100.2")
	defer closeH2()

	for i := 0; i < 2; i++ {
		select {
		case <-holdStarted:
		case <-time.After(3 * time.Second):
			t.Fatal("timed out waiting for 2 active hold requests")
		}
	}

	baselineFDs := countSelfFDs(t)

	// 2. 在全局名额占满状态下并发发起 120 条带合法 PROXY 头的连接，并监测预准入/等待者峰值不得超过 maxPreAdmit。
	const burstCount = 120
	var maxObservedPreAdmit atomic.Int64
	stopSampling := make(chan struct{})
	sampleDone := make(chan struct{})
	go func() {
		defer close(sampleDone)
		for {
			cur := frpLn.inFlightPreAdmit.Load()
			for {
				prev := maxObservedPreAdmit.Load()
				if cur <= prev || maxObservedPreAdmit.CompareAndSwap(prev, cur) {
					break
				}
			}
			select {
			case <-stopSampling:
				return
			case <-time.After(2 * time.Millisecond):
			}
		}
	}()

	var (
		burstMu    sync.Mutex
		burstConns []net.Conn
		wg         sync.WaitGroup
	)
	for i := 0; i < burstCount; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			raw, dErr := (&net.Dialer{Timeout: 2 * time.Second}).Dial("tcp", addr)
			if dErr != nil {
				return
			}
			srcIP := fmt.Sprintf("198.51.100.%d", 10+(idx%200))
			_ = writeProxyV2(raw, srcIP)
			// 发送 1 字节触发服务端 tls.Handshake -> frpLimitedConn.Read -> ensureAdmitted 进入等待。
			_, _ = raw.Write([]byte{0x16})
			burstMu.Lock()
			burstConns = append(burstConns, raw)
			burstMu.Unlock()
		}(i)
	}
	wg.Wait()

	// 确定性等待至少 1 条突发连接进入 connLimiter 等待队列，再关闭全部客户端连接模拟对端断开。
	waitDeadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(waitDeadline) && frpLn.limiter.waitersPeak.Load() == 0 {
		time.Sleep(5 * time.Millisecond)
	}
	close(stopSampling)
	<-sampleDone

	if peak := maxObservedPreAdmit.Load(); peak > frpLn.maxPreAdmit {
		t.Fatalf("frp inFlightPreAdmit peak=%d exceeded maxPreAdmit=%d", peak, frpLn.maxPreAdmit)
	}
	// 直接断言 connLimiter 内的真实等待协程峰值不超过 maxPreAdmit，且确有连接进入等待队列；
	// 若退化为「读完 PROXY 头即释放预准入计数」，120 条并发连接会大量涌入 acquireGlobalWithSource 导致 waitersPeak 远超 maxPreAdmit。
	if wPeak := frpLn.limiter.waitersPeak.Load(); wPeak == 0 || wPeak > frpLn.maxPreAdmit {
		t.Fatalf("frp connLimiter waitersPeak=%d out of expected range (0, %d]", wPeak, frpLn.maxPreAdmit)
	}

	burstMu.Lock()
	for _, c := range burstConns {
		_ = c.Close()
	}
	burstMu.Unlock()

	// 3. 等待等待截止时间（200ms）到期，断言全部等待者与预准入计数归零且进程 fd 回落至基线附近。
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if frpLn.inFlightPreAdmit.Load() == 0 && frpLn.limiter.waiters.Load() == 0 && countSelfFDs(t) <= baselineFDs+16 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if cur := frpLn.inFlightPreAdmit.Load(); cur != 0 {
		t.Fatalf("expected frp inFlightPreAdmit to drain to 0 after timeout/disconnect, got %d", cur)
	}
	if curW := frpLn.limiter.waiters.Load(); curW != 0 {
		t.Fatalf("expected frp connLimiter waiters to drain to 0 after timeout/disconnect, got %d", curW)
	}
	if afterFDs := countSelfFDs(t); afterFDs > baselineFDs+16 {
		t.Fatalf("expected fd count to return near baseline (%d), got %d", baselineFDs, afterFDs)
	}

	// 4. 释放 2 条活跃连接后，连续发起 maxPreAdmit+4 次正常请求并全部成功，
	// 若 releasePreAdmit 漏减 inFlightPreAdmit，超过 maxPreAdmit 后必然失败。
	close(releaseHold)
	for name, ch := range map[string]chan error{"h1": h1Done, "h2": h2Done} {
		select {
		case err := <-ch:
			if err != nil {
				t.Fatalf("%s failed: %v", name, err)
			}
		case <-time.After(3 * time.Second):
			t.Fatalf("%s did not complete", name)
		}
	}

	totalFollowups := int(frpLn.maxPreAdmit) + 4
	for i := 0; i < totalFollowups; i++ {
		raw, err := (&net.Dialer{Timeout: 2 * time.Second}).Dial("tcp", addr)
		if err != nil {
			t.Fatalf("followup %d dial: %v", i, err)
		}
		if err := writeProxyV2(raw, fmt.Sprintf("198.51.100.%d", 20+(i%50))); err != nil {
			_ = raw.Close()
			t.Fatalf("followup %d proxy header: %v", i, err)
		}
		tc := tls.Client(raw, tlsCfg)
		_ = tc.SetDeadline(time.Now().Add(2 * time.Second))
		if err := tc.Handshake(); err != nil {
			_ = raw.Close()
			t.Fatalf("followup %d handshake (possible preAdmit counter leak): %v", i, err)
		}
		if _, err := fmt.Fprintf(tc, "GET /fast HTTP/1.1\r\nHost: frp-wait.example.com\r\nConnection: close\r\n\r\n"); err != nil {
			_ = tc.Close()
			t.Fatalf("followup %d write: %v", i, err)
		}
		resp, err := http.ReadResponse(bufio.NewReader(tc), nil)
		if err != nil {
			_ = tc.Close()
			t.Fatalf("followup %d read resp: %v", i, err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		_ = tc.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("followup %d status=%d", i, resp.StatusCode)
		}
	}
	if cur := frpLn.inFlightPreAdmit.Load(); cur != 0 {
		t.Fatalf("expected inFlightPreAdmit=0 after followups, got %d", cur)
	}
}

func TestFRPLimitedConnDoubleCloseReleasesCountersOnce(t *testing.T) {
	t.Parallel()
	limiter := newConnLimiter(10, 4)
	frpLn := newFRPLimitListener(nil, limiter, time.Second)

	makeAdmittedConn := func(srcIP string) (*frpLimitedConn, net.Conn) {
		client, server := net.Pipe()
		pConn := proxyproto.NewConn(server, proxyproto.SetReadHeaderTimeout(time.Second))
		frpLn.inFlightPreAdmit.Add(1)
		fc := &frpLimitedConn{
			Conn:          pConn,
			limiter:       limiter,
			parent:        frpLn,
			admitDeadline: time.Now().Add(time.Second),
			closedCh:      make(chan struct{}),
		}
		go func() {
			hdr := &proxyproto.Header{
				Version:           2,
				Command:           proxyproto.PROXY,
				TransportProtocol: proxyproto.TCPv6,
				SourceAddr:        &net.TCPAddr{IP: net.ParseIP(srcIP), Port: 51000},
				DestinationAddr:   &net.TCPAddr{IP: net.ParseIP("::1"), Port: 8443},
			}
			_, _ = hdr.WriteTo(client)
		}()
		if err := fc.ensureAdmitted(); err != nil {
			t.Fatalf("ensureAdmitted(%s): %v", srcIP, err)
		}
		return fc, client
	}

	c1, peer1 := makeAdmittedConn("2001:db8:aa00:0101::1")
	defer peer1.Close()
	c2, peer2 := makeAdmittedConn("2001:db8:aa00:0101::2")
	defer peer2.Close()

	k64 := "2001:db8:aa00:101::/64"
	k56 := "2001:db8:aa00:100::/56"

	limiter.mu.Lock()
	if limiter.activeTotal != 2 || limiter.perSource[k64] != 2 || limiter.perSource56[k56] != 2 {
		t.Fatalf("expected counts (2,2,2), got total=%d k64=%d k56=%d", limiter.activeTotal, limiter.perSource[k64], limiter.perSource56[k56])
	}
	limiter.mu.Unlock()

	// 连续 Close 两次 c1，各项连接计数只能递减一次，且 preAdmit 计数保持 0。
	_ = c1.Close()
	_ = c1.Close()

	limiter.mu.Lock()
	if limiter.activeTotal != 1 || limiter.perSource[k64] != 1 || limiter.perSource56[k56] != 1 {
		t.Fatalf("double Close must decrement counters only once; got total=%d k64=%d k56=%d",
			limiter.activeTotal, limiter.perSource[k64], limiter.perSource56[k56])
	}
	limiter.mu.Unlock()
	if got := frpLn.inFlightPreAdmit.Load(); got != 0 {
		t.Fatalf("expected inFlightPreAdmit=0 after double Close, got %d", got)
	}

	_ = c2.Close()
	_ = c2.Close()

	limiter.mu.Lock()
	if limiter.activeTotal != 0 || len(limiter.perSource) != 0 || len(limiter.perSource56) != 0 {
		t.Fatalf("expected all counters 0 after closing both conns, got total=%d perSource=%v perSource56=%v",
			limiter.activeTotal, limiter.perSource, limiter.perSource56)
	}
	limiter.mu.Unlock()
}

func TestBasicAuthVerifyEpochRetryPerSecretIsolationAndReloadNoRetry(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	t.Run("unrelated_secret_invalidation_keeps_other_route_cookie_and_global_invalidation_during_verify_retries_to_200", func(t *testing.T) {
		svc, app, secSvc := setupInternalIngressService(t, nil)
		secA, err := secSvc.Create(ctx, "admin", "127.0.0.1", secret.CreateInput{
			Name:  "iso-sec-a",
			Kind:  secret.KindBasicAuth,
			Value: "alice:pw-a",
		})
		if err != nil {
			t.Fatal(err)
		}
		secB, err := secSvc.Create(ctx, "admin", "127.0.0.1", secret.CreateInput{
			Name:  "iso-sec-b",
			Kind:  secret.KindBasicAuth,
			Value: "bob:pw-b",
		})
		if err != nil {
			t.Fatal(err)
		}

		storeA := &blockingSecretStore{
			inner:       secSvc,
			targetID:    secA.ID,
			overrideVal: "alice:pw-a",
		}
		svc.secrets = storeA

		var triggerGlobalOnce sync.Once
		var triggerGlobalOnVerify atomic.Bool
		svc.verifyBasicAuthFn = func(stored, user, pass string) bool {
			if triggerGlobalOnVerify.Load() {
				triggerGlobalOnce.Do(func() {
					// 在 bcrypt 校验期间触发全量失效（模拟无关密钥走宽失效），但当前密码本身依然有效。
					svc.InvalidateSecretCache()
				})
			}
			return stored == user+":"+pass
		}

		poolA := insertInternalTestCert(t, app, secSvc, svc, "iso-a.example.com")
		_ = insertInternalTestCert(t, app, secSvc, svc, "iso-b.example.com")
		upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte("ok"))
		}))
		defer upstream.Close()

		if _, err := svc.CreateRoute(ctx, "admin", "127.0.0.1", RouteInput{
			Hostname:          "iso-a.example.com",
			Upstream:          upstream.URL,
			Access:            AccessBasicAuth,
			BasicAuthSecretID: secA.ID,
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := svc.CreateRoute(ctx, "admin", "127.0.0.1", RouteInput{
			Hostname:          "iso-b.example.com",
			Upstream:          upstream.URL,
			Access:            AccessBasicAuth,
			BasicAuthSecretID: secB.ID,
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

		clientA := &http.Client{
			Transport: &http.Transport{
				TLSClientConfig: &tls.Config{ServerName: "iso-a.example.com", RootCAs: poolA},
				DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
					return (&net.Dialer{}).DialContext(ctx, network, addr)
				},
			},
		}
		defer clientA.CloseIdleConnections()

		doReq := func(userPass, cookieHdr string) (*http.Response, error) {
			req, _ := http.NewRequest(http.MethodGet, "https://iso-a.example.com/", nil)
			req.Header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(userPass)))
			if cookieHdr != "" {
				req.Header.Set("Cookie", cookieHdr)
			}
			return clientA.Do(req)
		}

		// 1. 路由 A 校验期间发生全量 InvalidateSecretCache，但 A 的密码未变：必须重试校验并返回 200（不得误返回 401）。
		triggerGlobalOnVerify.Store(true)
		resp1, err := doReq("alice:pw-a", "")
		if err != nil {
			t.Fatal(err)
		}
		_ = resp1.Body.Close()
		if resp1.StatusCode != http.StatusOK {
			t.Fatalf("valid password must get 200 via retry when unrelated invalidation occurs during verify, got %d", resp1.StatusCode)
		}
		var cookieA *http.Cookie
		for _, c := range resp1.Cookies() {
			if c.Name == basicAuthBypassCookieName {
				cookieA = c
			}
		}
		if cookieA == nil {
			t.Fatalf("expected valid bypass cookie after retry, got %+v", resp1.Cookies())
		}
		triggerGlobalOnVerify.Store(false)

		// 2. 触发同 IP 限流后，修改无关密钥 secB（按 secretID 精准失效）：路由 A 的 Cookie 仍有效并绕过限流返回 200！
		for i := 0; i < 12; i++ {
			r, _ := doReq("alice:wrong", "")
			if r != nil {
				_ = r.Body.Close()
			}
		}
		svc.InvalidateSecret(secB.ID)
		respStillValid, err := doReq("alice:pw-a", cookieA.Name+"="+cookieA.Value)
		if err != nil {
			t.Fatal(err)
		}
		_ = respStillValid.Body.Close()
		if respStillValid.StatusCode != http.StatusOK {
			t.Fatalf("invalidating unrelated secret B must not invalidate route A cookie, got %d", respStillValid.StatusCode)
		}

		// 3. 精准失效 secA 后，路由 A 的旧 Cookie 立即失效并被限流（429）。
		svc.InvalidateSecret(secA.ID)
		respInvalid, err := doReq("alice:pw-a", cookieA.Name+"="+cookieA.Value)
		if err != nil {
			t.Fatal(err)
		}
		_ = respInvalid.Body.Close()
		if respInvalid.StatusCode != http.StatusTooManyRequests {
			t.Fatalf("invalidating secret A must invalidate route A cookie (expect 429), got %d", respInvalid.StatusCode)
		}
	})

	t.Run("target_secret_rotated_during_verify_rejects_old_password_without_cookie_on_normal_and_cookie_paths", func(t *testing.T) {
		var clockMu sync.Mutex
		now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
		nowFn := func() time.Time {
			clockMu.Lock()
			defer clockMu.Unlock()
			return now
		}
		advance := func(d time.Duration) {
			clockMu.Lock()
			now = now.Add(d)
			clockMu.Unlock()
		}

		svc, app, secSvc := setupInternalIngressServiceWithNow(t, nil, nowFn)
		secA, err := secSvc.Create(ctx, "admin", "127.0.0.1", secret.CreateInput{
			Name:  "rot-verify-sec",
			Kind:  secret.KindBasicAuth,
			Value: "alice:old-pw",
		})
		if err != nil {
			t.Fatal(err)
		}
		store := &blockingSecretStore{
			inner:       secSvc,
			targetID:    secA.ID,
			overrideVal: "alice:old-pw",
		}
		svc.secrets = store

		var rotateOnNextVerify atomic.Bool
		var rotateToVal atomic.Value
		svc.verifyBasicAuthFn = func(stored, user, pass string) bool {
			if rotateOnNextVerify.CompareAndSwap(true, false) {
				// 此时 resolveBasicAuthSecret 已经返回旧哈希；在 bcrypt 校验执行过程中发生真正的密码轮换！
				// 若 cacheBasicAuthVerifiedIfCurrent 去掉 epoch 校验或忽略返回值，此处旧密码将误返回 200 并签发 Cookie。
				nextVal := rotateToVal.Load().(string)
				store.setValue(nextVal)
				svc.InvalidateSecret(secA.ID)
			}
			return stored == user+":"+pass
		}

		pool := insertInternalTestCert(t, app, secSvc, svc, "rot-verify.example.com")
		upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte("ok"))
		}))
		defer upstream.Close()
		if _, err := svc.CreateRoute(ctx, "admin", "127.0.0.1", RouteInput{
			Hostname:          "rot-verify.example.com",
			Upstream:          upstream.URL,
			Access:            AccessBasicAuth,
			BasicAuthSecretID: secA.ID,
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
		cl := &http.Client{
			Transport: &http.Transport{
				TLSClientConfig: &tls.Config{ServerName: "rot-verify.example.com", RootCAs: pool},
				DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
					return (&net.Dialer{}).DialContext(ctx, network, addr)
				},
			},
		}
		defer cl.CloseIdleConnections()

		doReq := func(userPass, cookieHdr string) (*http.Response, error) {
			req, _ := http.NewRequest(http.MethodGet, "https://rot-verify.example.com/", nil)
			req.Header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(userPass)))
			if cookieHdr != "" {
				req.Header.Set("Cookie", cookieHdr)
			}
			return cl.Do(req)
		}

		// 1. 正常路径：verify 期间密钥由 old-pw 轮换为 new-pw-1 -> 旧密码必须返回 401 且不签发 Cookie。
		rotateToVal.Store("alice:new-pw-1")
		rotateOnNextVerify.Store(true)
		rOld, err := doReq("alice:old-pw", "")
		if err != nil {
			t.Fatal(err)
		}
		_ = rOld.Body.Close()
		if rOld.StatusCode != http.StatusUnauthorized {
			t.Fatalf("normal path: old password rotated during verify must return 401, got %d", rOld.StatusCode)
		}
		for _, c := range rOld.Cookies() {
			if c.Name == basicAuthBypassCookieName {
				t.Fatalf("normal path: rotated old password must not receive bypass cookie: %+v", c)
			}
		}

		// 新密码 new-pw-1 登录成功并获得 Cookie。
		rNew, err := doReq("alice:new-pw-1", "")
		if err != nil {
			t.Fatal(err)
		}
		_ = rNew.Body.Close()
		if rNew.StatusCode != http.StatusOK {
			t.Fatalf("new password should return 200, got %d", rNew.StatusCode)
		}
		var ck *http.Cookie
		for _, c := range rNew.Cookies() {
			if c.Name == basicAuthBypassCookieName {
				ck = c
			}
		}
		if ck == nil {
			t.Fatal("expected bypass cookie for new-pw-1")
		}

		// 2. Cookie 回退复核路径：推进时间使验证缓存过期（仍在 12h Cookie 有效期内），
		// 在复核的 verify 期间轮换为 new-pw-2 -> 带旧凭据的请求必须返回 401 且不刷新 Cookie。
		advance(basicAuthVerifiedCacheTTL + time.Minute)
		rotateToVal.Store("alice:new-pw-2")
		rotateOnNextVerify.Store(true)
		rCookieOld, err := doReq("alice:new-pw-1", ck.Name+"="+ck.Value)
		if err != nil {
			t.Fatal(err)
		}
		_ = rCookieOld.Body.Close()
		if rCookieOld.StatusCode != http.StatusUnauthorized {
			t.Fatalf("cookie fallback path: password rotated during verify must return 401, got %d", rCookieOld.StatusCode)
		}
		for _, c := range rCookieOld.Cookies() {
			if c.Name == basicAuthBypassCookieName {
				t.Fatalf("cookie fallback path: rejected credential must not receive bypass cookie: %+v", c)
			}
		}
	})

	t.Run("reload_routes_during_resolve_returns_value_without_retry_or_cache_poison", func(t *testing.T) {
		svc, app, secSvc := setupInternalIngressService(t, nil)
		secA, err := secSvc.Create(ctx, "admin", "127.0.0.1", secret.CreateInput{
			Name:  "reload-no-retry-sec",
			Kind:  secret.KindBasicAuth,
			Value: "alice:pw-reload",
		})
		if err != nil {
			t.Fatal(err)
		}
		enteredCh := make(chan struct{})
		releaseCh := make(chan struct{})
		store := &blockingSecretStore{
			inner:       secSvc,
			targetID:    secA.ID,
			overrideVal: "alice:pw-reload",
			blockNext:   true,
			enteredCh:   enteredCh,
			releaseCh:   releaseCh,
		}
		svc.secrets = store
		svc.verifyBasicAuthFn = func(stored, user, pass string) bool {
			return stored == user+":"+pass
		}

		pool := insertInternalTestCert(t, app, secSvc, svc, "reload-noretry.example.com")
		upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte("ok"))
		}))
		defer upstream.Close()
		if _, err := svc.CreateRoute(ctx, "admin", "127.0.0.1", RouteInput{
			Hostname:          "reload-noretry.example.com",
			Upstream:          upstream.URL,
			Access:            AccessBasicAuth,
			BasicAuthSecretID: secA.ID,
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
		cl := &http.Client{
			Transport: &http.Transport{
				TLSClientConfig: &tls.Config{ServerName: "reload-noretry.example.com", RootCAs: pool},
				DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
					return (&net.Dialer{}).DialContext(ctx, network, addr)
				},
			},
		}
		defer cl.CloseIdleConnections()

		statusCh := make(chan int, 1)
		errCh := make(chan error, 1)
		go func() {
			req, _ := http.NewRequest(http.MethodGet, "https://reload-noretry.example.com/", nil)
			req.Header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte("alice:pw-reload")))
			r, rErr := cl.Do(req)
			if rErr != nil {
				errCh <- rErr
				return
			}
			_ = r.Body.Close()
			statusCh <- r.StatusCode
		}()

		select {
		case <-enteredCh:
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for Resolve to block")
		}

		// 在 Resolve 阻塞期间连续执行 5 次 ReloadRoutes（只递增 authCacheGen，不递增凭据代数）。
		for i := 0; i < 5; i++ {
			if err := svc.ReloadRoutes(ctx); err != nil {
				close(releaseCh)
				t.Fatalf("ReloadRoutes #%d: %v", i, err)
			}
		}
		close(releaseCh)

		select {
		case rErr := <-errCh:
			t.Fatalf("request error: %v", rErr)
		case code := <-statusCh:
			if code != http.StatusOK {
				t.Fatalf("expected 200 despite concurrent ReloadRoutes during Resolve, got %d", code)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("timed out waiting for request")
		}
		if got := store.resolveCount.Load(); got != 1 {
			t.Fatalf("expected exactly 1 Resolve call without unnecessary retry on ReloadRoutes, got %d", got)
		}
		// 确认未写回过期缓存（authCache 为空）。
		svc.authCacheMu.RLock()
		_, cached := svc.authCache[secA.ID]
		svc.authCacheMu.RUnlock()
		if cached {
			t.Fatal("expected authCache not written back when authCacheGen advanced during Resolve")
		}
	})

	t.Run("failed_verify_retries_to_200_and_sets_cookie_when_epoch_rotates_to_submitted_new_password", func(t *testing.T) {
		svc, app, secSvc := setupInternalIngressService(t, nil)
		secA, err := secSvc.Create(ctx, "admin", "127.0.0.1", secret.CreateInput{
			Name:  "rot-newpw-sec",
			Kind:  secret.KindBasicAuth,
			Value: "alice:old-pw",
		})
		if err != nil {
			t.Fatal(err)
		}
		store := &blockingSecretStore{
			inner:       secSvc,
			targetID:    secA.ID,
			overrideVal: "alice:old-pw",
		}
		svc.secrets = store

		var verifyCalls atomic.Int32
		svc.verifyBasicAuthFn = func(stored, user, pass string) bool {
			if verifyCalls.Add(1) == 1 {
				// 首次 resolve 拿到旧值 alice:old-pw，而客户端提交的正是刚轮换的新密码 alice:new-pw；
				// 在本次失败校验期间密钥已轮换完成并递增 epoch，verifyAndCacheBasicAuth 必须重试并放行 200 + 签发 Cookie。
				store.setValue("alice:new-pw")
				svc.InvalidateSecret(secA.ID)
			}
			return stored == user+":"+pass
		}

		pool := insertInternalTestCert(t, app, secSvc, svc, "rot-newpw.example.com")
		upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte("ok"))
		}))
		defer upstream.Close()
		if _, err := svc.CreateRoute(ctx, "admin", "127.0.0.1", RouteInput{
			Hostname:          "rot-newpw.example.com",
			Upstream:          upstream.URL,
			Access:            AccessBasicAuth,
			BasicAuthSecretID: secA.ID,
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
		cl := &http.Client{
			Transport: &http.Transport{
				TLSClientConfig: &tls.Config{ServerName: "rot-newpw.example.com", RootCAs: pool},
				DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
					return (&net.Dialer{}).DialContext(ctx, network, addr)
				},
			},
		}
		defer cl.CloseIdleConnections()

		doReq := func(userPass, cookieHdr string) (*http.Response, error) {
			req, _ := http.NewRequest(http.MethodGet, "https://rot-newpw.example.com/", nil)
			req.Header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(userPass)))
			if cookieHdr != "" {
				req.Header.Set("Cookie", cookieHdr)
			}
			return cl.Do(req)
		}

		resp, err := doReq("alice:new-pw", "")
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("expected 200 via retry when submitted new password failed against stale resolved value and epoch rotated, got %d", resp.StatusCode)
		}
		if got := verifyCalls.Load(); got != 2 {
			t.Fatalf("expected 2 verify calls (stale fail + rotated success), got %d", got)
		}
		var ck *http.Cookie
		for _, c := range resp.Cookies() {
			if c.Name == basicAuthBypassCookieName {
				ck = c
			}
		}
		if ck == nil {
			t.Fatal("expected bypass cookie issued after failed-verify epoch retry")
		}

		// 触发限流后携带该 Cookie 访问仍返回 200，证明 Cookie 绑定了轮换后的新 epoch。
		for i := 0; i < 12; i++ {
			r, _ := doReq("alice:wrong", "")
			if r != nil {
				_ = r.Body.Close()
			}
		}
		respCK, err := doReq("alice:new-pw", ck.Name+"="+ck.Value)
		if err != nil {
			t.Fatal(err)
		}
		_ = respCK.Body.Close()
		if respCK.StatusCode != http.StatusOK {
			t.Fatalf("expected cookie issued on failed-verify retry to remain valid under rate limit, got %d", respCK.StatusCode)
		}
	})
}

// TestConnLimiterSingleWakeupAndQueueTransitions 验证 connLimiter 的 FIFO 单唤醒队列及全部状态转移分支：
//  1. 释放单个全局名额仅唤醒队头 1 个等待者，且队头因来源超限被拒绝时接力唤醒下一个不同来源的等待者；
//  2. 已被唤醒（出队）的队头等待者同时取消时，必须向下一个等待者接力唤醒，不发生饥饿；
//  3. 等待者超时离开时必须从 waitQueue 中彻底移除，不遗留僵尸元素；
//  4. 满载且有等待者排队时，某条活跃连接进入 http.StateIdle 必须唤醒等待者、驱逐该空闲连接并让等待者拿到名额。
func TestConnLimiterSingleWakeupAndQueueTransitions(t *testing.T) {
	t.Parallel()
	type acqRes struct {
		slot *connSlot
		ok   bool
		err  error
	}
	waitForWaiters := func(t *testing.T, limiter *connLimiter, want int64) {
		t.Helper()
		dl := time.Now().Add(2 * time.Second)
		for time.Now().Before(dl) {
			if limiter.waiters.Load() == want {
				return
			}
			time.Sleep(5 * time.Millisecond)
		}
		t.Fatalf("timed out waiting for waiters=%d, got %d", want, limiter.waiters.Load())
	}

	t.Run("single_wakeup_and_relay_on_source_limit_rejection", func(t *testing.T) {
		limiter := newConnLimiter(2, 1)
		defer limiter.close()

		kA := connSourceKeys{primary: "198.51.100.1"}
		kB := connSourceKeys{primary: "198.51.100.2"}
		kC := connSourceKeys{primary: "198.51.100.3"}
		kD := connSourceKeys{primary: "198.51.100.4"}

		// 先占满 2 个全局名额（来源 A 与来源 B 各 1 个）。
		sA, ok, err := limiter.acquireGlobalWithSource(kA, nil, time.Time{})
		if err != nil || !ok {
			t.Fatalf("acquire kA: ok=%v err=%v", ok, err)
		}
		sB, ok, err := limiter.acquireGlobalWithSource(kB, nil, time.Time{})
		if err != nil || !ok {
			t.Fatalf("acquire kB: ok=%v err=%v", ok, err)
		}

		// 按顺序排入 3 个等待者：C1、C2（同属来源 C，maxPerSource=1）、D1（来源 D）。
		c1Res := make(chan acqRes, 1)
		go func() {
			slot, ok, err := limiter.acquireGlobalWithSource(kC, nil, time.Now().Add(3*time.Second))
			c1Res <- acqRes{slot: slot, ok: ok, err: err}
		}()
		waitForWaiters(t, limiter, 1)

		c2Res := make(chan acqRes, 1)
		go func() {
			slot, ok, err := limiter.acquireGlobalWithSource(kC, nil, time.Now().Add(3*time.Second))
			c2Res <- acqRes{slot: slot, ok: ok, err: err}
		}()
		waitForWaiters(t, limiter, 2)

		d1Res := make(chan acqRes, 1)
		go func() {
			slot, ok, err := limiter.acquireGlobalWithSource(kD, nil, time.Now().Add(3*time.Second))
			d1Res <- acqRes{slot: slot, ok: ok, err: err}
		}()
		waitForWaiters(t, limiter, 3)

		// 1. 释放 kA：仅唤醒队头 C1 并获得名额；C2 与 D1 保持阻塞。
		limiter.releaseGlobal(sA, kA)
		var sC *connSlot
		select {
		case r := <-c1Res:
			if r.err != nil || !r.ok {
				t.Fatalf("expected C1 to acquire slot, got %+v", r)
			}
			sC = r.slot
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for C1")
		}
		if got := limiter.waiters.Load(); got != 2 {
			t.Fatalf("expected 2 remaining waiters (C2, D1) after single wakeup, got %d", got)
		}

		// 2. 释放 kB：唤醒队头 C2，但此时来源 C 已达上限 (perSource[C]==1>=1) 被拒绝，
		//    C2 必须接力唤醒队尾 D1，使 D1 拿到刚释放的全局名额而不饿死。
		limiter.releaseGlobal(sB, kB)
		select {
		case r := <-c2Res:
			if r.err != nil || r.ok {
				t.Fatalf("expected C2 rejected by per-source limit (false, nil), got %+v", r)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for C2 rejection")
		}
		var sD *connSlot
		select {
		case r := <-d1Res:
			if r.err != nil || !r.ok {
				t.Fatalf("expected D1 to receive relayed wakeup and acquire slot, got %+v", r)
			}
			sD = r.slot
		case <-time.After(2 * time.Second):
			t.Fatal("D1 starved: C2 rejection failed to relay wakeup to next waiter")
		}
		if got := limiter.waiters.Load(); got != 0 {
			t.Fatalf("expected 0 remaining waiters, got %d", got)
		}
		limiter.releaseGlobal(sC, kC)
		limiter.releaseGlobal(sD, kD)
	})

	t.Run("woken_head_waiter_canceled_relays_wakeup_to_next_waiter", func(t *testing.T) {
		limiter := newConnLimiter(1, 1)
		defer limiter.close()

		kA := connSourceKeys{primary: "198.51.100.11"}
		kB := connSourceKeys{primary: "198.51.100.12"}
		kC := connSourceKeys{primary: "198.51.100.13"}

		sA, ok, err := limiter.acquireGlobalWithSource(kA, nil, time.Time{})
		if err != nil || !ok {
			t.Fatalf("acquire kA: ok=%v err=%v", ok, err)
		}

		w1Paused := make(chan struct{})
		resumeW1 := make(chan struct{})
		var pauseOnce sync.Once
		limiter.beforeWaitSelect = func() {
			pauseOnce.Do(func() {
				close(w1Paused)
				<-resumeW1
			})
		}

		// 1. 启动队头等待者 headWaiter，并在入队之后、select 之前确定性暂停。
		w1Cancel := make(chan struct{})
		w1Res := make(chan acqRes, 1)
		go func() {
			slot, ok, err := limiter.acquireGlobalWithSource(kB, w1Cancel, time.Now().Add(3*time.Second))
			w1Res <- acqRes{slot: slot, ok: ok, err: err}
		}()
		select {
		case <-w1Paused:
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for head waiter to enqueue before select")
		}

		// 2. 启动第二个等待者 nextWaiter（排队在 headWaiter 之后）。
		w2Res := make(chan acqRes, 1)
		go func() {
			slot, ok, err := limiter.acquireGlobalWithSource(kC, nil, time.Now().Add(3*time.Second))
			w2Res <- acqRes{slot: slot, ok: ok, err: err}
		}()
		waitForWaiters(t, limiter, 2)

		// 3. 释放 kA：signalSlotLocked 将 headWaiter 出队（dequeued=true）并关闭其唤醒通道，nextWaiter 留在队列中。
		//    随即关闭 w1Cancel 并放行 headWaiter，确定性命中「已出队等待者因取消退出 -> 接力唤醒下一等待者」分支。
		limiter.releaseGlobal(sA, kA)
		close(w1Cancel)
		close(resumeW1)

		select {
		case r := <-w1Res:
			if r.ok || r.err != net.ErrClosed {
				t.Fatalf("expected canceled head waiter to return (false, net.ErrClosed), got %+v", r)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for canceled head waiter")
		}
		var sC *connSlot
		select {
		case r := <-w2Res:
			if r.err != nil || !r.ok {
				t.Fatalf("expected next waiter to acquire slot via cancel-relay wakeup, got %+v", r)
			}
			sC = r.slot
		case <-time.After(2 * time.Second):
			t.Fatal("next waiter starved: woken head waiter failed to relay wakeup on cancel")
		}

		limiter.mu.Lock()
		qLen := limiter.waitQueue.Len()
		limiter.mu.Unlock()
		if qLen != 0 || limiter.waiters.Load() != 0 {
			t.Fatalf("expected empty waitQueue and 0 waiters, got queue=%d waiters=%d", qLen, limiter.waiters.Load())
		}
		limiter.releaseGlobal(sC, kC)
	})

	t.Run("timed_out_waiter_is_removed_from_wait_queue", func(t *testing.T) {
		limiter := newConnLimiter(1, 1)
		defer limiter.close()

		kA := connSourceKeys{primary: "198.51.100.21"}
		kB := connSourceKeys{primary: "198.51.100.22"}
		kC := connSourceKeys{primary: "198.51.100.23"}

		sA, ok, err := limiter.acquireGlobalWithSource(kA, nil, time.Time{})
		if err != nil || !ok {
			t.Fatalf("acquire kA: ok=%v err=%v", ok, err)
		}

		// 等待者 firstWaiter 在短截止时间后超时返回，必须将自身从 waitQueue 移除。
		_, ok, err = limiter.acquireGlobalWithSource(kB, nil, time.Now().Add(20*time.Millisecond))
		if ok || err != os.ErrDeadlineExceeded {
			t.Fatalf("expected timeout (false, os.ErrDeadlineExceeded), got ok=%v err=%v", ok, err)
		}

		limiter.mu.Lock()
		qLen := limiter.waitQueue.Len()
		limiter.mu.Unlock()
		if qLen != 0 {
			t.Fatalf("timed-out waiter leaked in waitQueue: len=%d, want 0", qLen)
		}
		if got := limiter.waiters.Load(); got != 0 {
			t.Fatalf("expected waiters=0 after timeout, got %d", got)
		}

		// 随后排入 nextWaiter 并释放 kA：若 waitQueue 未移除超时节点，队头唤醒会被僵尸节点吞掉导致 nextWaiter 饥饿。
		w2Res := make(chan acqRes, 1)
		go func() {
			slot, ok, err := limiter.acquireGlobalWithSource(kC, nil, time.Now().Add(2*time.Second))
			w2Res <- acqRes{slot: slot, ok: ok, err: err}
		}()
		waitForWaiters(t, limiter, 1)
		limiter.releaseGlobal(sA, kA)
		var sC *connSlot
		select {
		case r := <-w2Res:
			if r.err != nil || !r.ok {
				t.Fatalf("expected next waiter to acquire slot after timeout cleanup, got %+v", r)
			}
			sC = r.slot
		case <-time.After(2 * time.Second):
			t.Fatal("next waiter starved: stale timed-out waiter remained at head of waitQueue")
		}
		limiter.releaseGlobal(sC, kC)
	})

	t.Run("idle_conn_wakes_queued_waiter_and_gets_evicted", func(t *testing.T) {
		limiter := newConnLimiter(1, 1)
		defer limiter.close()

		kA := connSourceKeys{primary: "198.51.100.31"}
		kB := connSourceKeys{primary: "198.51.100.32"}

		sA, ok, err := limiter.acquireGlobalWithSource(kA, nil, time.Time{})
		if err != nil || !ok {
			t.Fatalf("acquire kA: ok=%v err=%v", ok, err)
		}
		clientPipe, serverPipe := net.Pipe()
		defer clientPipe.Close()
		activeConn := &trackedConn{
			Conn:       serverPipe,
			limiter:    limiter,
			sourceKeys: kA,
			slot:       sA,
		}
		defer activeConn.Close()

		// 名额已满且尚无空闲连接：等待者入队等待。
		w1Res := make(chan acqRes, 1)
		go func() {
			slot, ok, err := limiter.acquireGlobalWithSource(kB, nil, time.Now().Add(300*time.Millisecond))
			w1Res <- acqRes{slot: slot, ok: ok, err: err}
		}()
		waitForWaiters(t, limiter, 1)

		// 活跃连接进入 StateIdle：onConnState 必须唤醒队头等待者，由其驱逐该空闲连接（触发 activeConn.Close -> releaseGlobal）并获得名额。
		limiter.onConnState(activeConn, http.StateIdle)

		var sB *connSlot
		select {
		case r := <-w1Res:
			if r.err != nil || !r.ok {
				t.Fatalf("expected queued waiter to be woken by StateIdle and acquire slot, got %+v", r)
			}
			sB = r.slot
		case <-time.After(2 * time.Second):
			t.Fatal("queued waiter was not woken when active connection transitioned to StateIdle")
		}

		// 验证空闲连接已被驱逐关闭且所有队列清空。
		_ = clientPipe.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
		buf := make([]byte, 1)
		if _, rErr := clientPipe.Read(buf); rErr == nil {
			t.Fatal("expected evicted idle connection peer to observe EOF/closed error")
		}
		limiter.mu.Lock()
		idleLen := limiter.idleList.Len()
		qLen := limiter.waitQueue.Len()
		active := limiter.activeTotal
		limiter.mu.Unlock()
		if idleLen != 0 || qLen != 0 || active != 1 {
			t.Fatalf("unexpected limiter state after idle eviction: idle=%d queue=%d active=%d", idleLen, qLen, active)
		}
		limiter.releaseGlobal(sB, kB)
	})
}
