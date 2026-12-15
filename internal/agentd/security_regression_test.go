package agentd

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Derrors/ohmynet/internal/agentproto"
)

func newTestAgentServer(t *testing.T, cfg ServerConfig) *Server {
	t.Helper()
	if cfg.DataDir == "" {
		cfg.DataDir = t.TempDir()
	}
	if cfg.ListenAddr == "" {
		cfg.ListenAddr = "127.0.0.1:0"
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	if cfg.OwnIPsFn == nil {
		cfg.OwnIPsFn = func() []netip.Addr { return []netip.Addr{netip.MustParseAddr("2001:db8::5")} }
	}
	if cfg.HasFamilyFn == nil {
		cfg.HasFamilyFn = func(bool) bool { return true }
	}
	srv, err := NewServer(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return srv
}

// TestLogScrubberRejectsUnauthenticatedInputAndEnforcesCap 回归验证 B1：
// 1. 未认证请求的 Authorization / pair_code / confirm token 绝不加入全局 logScrubWords；
// 2. 攻击者无法借未认证请求撑爆内存或擦除 frps 日志关键字；
// 3. 合法签发的 token 在换发确认与吊销后移出列表，且列表严格受 maxLogScrubWords 上限约束。
func TestLogScrubberRejectsUnauthenticatedInputAndEnforcesCap(t *testing.T) {
	cur := time.Now()
	var mu sync.Mutex
	now := func() time.Time { mu.Lock(); defer mu.Unlock(); return cur }
	srv := newTestAgentServer(t, ServerConfig{Now: now})
	h := srv.httpServer.Handler

	logScrubMu.RLock()
	before := len(logScrubWords)
	logScrubMu.RUnlock()

	big := strings.Repeat("A", 16<<10)
	for i := 0; i < 60; i++ {
		if i%20 == 0 {
			mu.Lock()
			cur = cur.Add(61 * time.Second)
			mu.Unlock()
		}
		req := httptest.NewRequest(http.MethodGet, agentproto.PathInfo, nil)
		req.RemoteAddr = "203.0.113.9:4444"
		req.Header.Set("Authorization", "Bearer "+big+strconv.Itoa(i))
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, req)
		if rr.Code != http.StatusUnauthorized {
			t.Fatalf("i=%d expected 401, got %d", i, rr.Code)
		}
	}

	// 尝试通过 /v1/pair 与 /v1/token/confirm 提交恶意明文词，也不得污染擦除列表。
	pairPayload, _ := json.Marshal(agentproto.PairRequest{PairCode: "tcp proxy listen port"})
	pReq := httptest.NewRequest(http.MethodPost, agentproto.PathPair, bytes.NewReader(pairPayload))
	pReq.RemoteAddr = "203.0.113.10:1"
	h.ServeHTTP(httptest.NewRecorder(), pReq)

	cReq := httptest.NewRequest(http.MethodPost, agentproto.PathTokenConfirm, nil)
	cReq.RemoteAddr = "203.0.113.11:1"
	cReq.Header.Set("Authorization", "Bearer tcp proxy listen port")
	h.ServeHTTP(httptest.NewRecorder(), cReq)

	logScrubMu.RLock()
	after := len(logScrubWords)
	logScrubMu.RUnlock()
	if after != before {
		t.Fatalf("B1 violated: unauthenticated requests modified logScrubWords (%d -> %d)", before, after)
	}
	if got := ScrubLogText("[x] tcp proxy listen port [16000]"); strings.Contains(got, "<redacted>") {
		t.Fatalf("B1 violated: unauthenticated input scrubbed frps log line: %q", got)
	}

	// 登记超过上限的合法秘密时，列表长度不得超过 maxLogScrubWords。
	for i := 0; i < maxLogScrubWords+25; i++ {
		RegisterLogScrubSecret("legit-cap-secret-" + strconv.Itoa(i))
	}
	logScrubMu.RLock()
	cappedLen := len(logScrubWords)
	logScrubMu.RUnlock()
	if cappedLen > maxLogScrubWords {
		t.Fatalf("expected logScrubWords length <= %d, got %d", maxLogScrubWords, cappedLen)
	}
	for i := 0; i < maxLogScrubWords+25; i++ {
		UnregisterLogScrubSecret("legit-cap-secret-" + strconv.Itoa(i))
	}

	// 验证合法签发 -> 换发确认 -> 吊销后，旧 token 会从擦除列表移出。
	_, code, _, err := srv.store.IssuePairCode()
	if err != nil {
		t.Fatal(err)
	}
	pairBody, _ := json.Marshal(agentproto.PairRequest{PairCode: code, ClientName: "scrub-lifecycle"})
	pr := httptest.NewRecorder()
	reqPair := httptest.NewRequest(http.MethodPost, agentproto.PathPair, bytes.NewReader(pairBody))
	reqPair.RemoteAddr = "203.0.113.12:1"
	h.ServeHTTP(pr, reqPair)
	if pr.Code != http.StatusOK {
		t.Fatalf("pair failed: %d %s", pr.Code, pr.Body.String())
	}
	var paired agentproto.PairResponse
	_ = json.NewDecoder(pr.Body).Decode(&paired)
	if !strings.Contains(ScrubLogText("tok="+paired.Token), "<redacted>") {
		t.Fatalf("expected active paired token to be scrubbed")
	}

	rotRR := httptest.NewRecorder()
	reqRot := httptest.NewRequest(http.MethodPost, agentproto.PathTokenRotate, nil)
	reqRot.RemoteAddr = "203.0.113.12:1"
	reqRot.Header.Set("Authorization", "Bearer "+paired.Token)
	h.ServeHTTP(rotRR, reqRot)
	if rotRR.Code != http.StatusOK {
		t.Fatalf("rotate failed: %d", rotRR.Code)
	}
	var rotated agentproto.TokenRotateResponse
	_ = json.NewDecoder(rotRR.Body).Decode(&rotated)

	confRR := httptest.NewRecorder()
	reqConf := httptest.NewRequest(http.MethodPost, agentproto.PathTokenConfirm, nil)
	reqConf.RemoteAddr = "203.0.113.12:1"
	reqConf.Header.Set("Authorization", "Bearer "+rotated.Token)
	h.ServeHTTP(confRR, reqConf)
	if confRR.Code != http.StatusOK {
		t.Fatalf("confirm failed: %d", confRR.Code)
	}
	if strings.Contains(ScrubLogText("old="+paired.Token), "<redacted>") {
		t.Fatalf("expected superseded token to be removed from scrub list after confirm")
	}
	if !strings.Contains(ScrubLogText("new="+rotated.Token), "<redacted>") {
		t.Fatalf("expected new confirmed token to remain in scrub list")
	}

	revRR := httptest.NewRecorder()
	reqRev := httptest.NewRequest(http.MethodPost, agentproto.PathTokenRevoke, nil)
	reqRev.RemoteAddr = "203.0.113.12:1"
	reqRev.Header.Set("Authorization", "Bearer "+rotated.Token)
	h.ServeHTTP(revRR, reqRev)
	if revRR.Code != http.StatusOK {
		t.Fatalf("revoke failed: %d", revRR.Code)
	}
	if strings.Contains(ScrubLogText("revoked="+rotated.Token), "<redacted>") {
		t.Fatalf("expected revoked token to be removed from scrub list")
	}
}

// TestProbeRejectsIPv6ZoneAndEmbeddedV4Ranges 回归验证 B2 与 M5：
// 1. 所有带 IPv6 zone（%eth0 / %lo）的地址均拒绝（无论严格模式还是测试开关）；
// 2. NAT64、6to4、Teredo、::/96、::ffff:0:0:0/96、fec0::/10、192.0.0.0/24、100::/64 全部拒绝；
// 3. RFC 5737 / RFC 3849 文档地址段仍允许放行；测试开关下 ::1 仍放行。
func TestProbeRejectsIPv6ZoneAndEmbeddedV4Ranges(t *testing.T) {
	own := []netip.Addr{netip.MustParseAddr("2001:db8::5")}
	strict := NewProber(ProberConfig{
		HasFamilyFn: func(bool) bool { return true },
		OwnIPsFn:    func() []netip.Addr { return own },
	})
	testMode := NewProber(ProberConfig{
		AllowPrivateTargets: true,
		HasFamilyFn:         func(bool) bool { return true },
		OwnIPsFn:            func() []netip.Addr { return own },
	})

	// B2: zone 后缀在所有模式下都必须拒绝
	for _, zoned := range []string{
		"2001:db8::5%eth0",
		"2001:db8::99%eth0",
		"::1%lo",
		"fe80::1%eth0",
		"::ffff:10.0.0.1%eth0",
	} {
		if _, err := strict.ValidateTargetIP(zoned, own); err == nil {
			t.Errorf("strict mode accepted zoned IPv6 %q", zoned)
		}
		if _, err := testMode.ValidateTargetIP(zoned, own); err == nil {
			t.Errorf("test mode accepted zoned IPv6 %q", zoned)
		}
	}

	// M5: 内嵌 IPv4 与特殊过渡网段全部拒绝
	forbidden := []string{
		"64:ff9b::a00:1",    // NAT64 -> 10.0.0.1
		"64:ff9b::7f00:1",   // NAT64 -> 127.0.0.1
		"64:ff9b:1::a00:1",  // local-use NAT64
		"2002:a00:1::1",     // 6to4
		"2001:0:a00:1::1",   // Teredo
		"::a00:1",           // IPv4-compatible
		"::127.0.0.1",       // IPv4-compatible loopback
		"::ffff:0:10.0.0.1", // IPv4-translated
		"fec0::1",           // deprecated site-local
		"192.0.0.1",         // IETF protocol assignments
		"100::1",            // discard-only
		"::ffff:10.0.0.1",   // IPv4-mapped
	}
	for _, addr := range forbidden {
		if _, err := strict.ValidateTargetIP(addr, own); err == nil {
			t.Errorf("strict mode accepted forbidden special range %q", addr)
		}
		if _, err := testMode.ValidateTargetIP(addr, own); err == nil {
			t.Errorf("test mode accepted forbidden special range %q", addr)
		}
	}

	// 文档地址段保持放行（除 agent 自身 2001:db8::5 外）
	for _, allowed := range []string{"192.0.2.10", "198.51.100.20", "203.0.113.30", "2001:db8::10"} {
		if _, err := strict.ValidateTargetIP(allowed, own); err != nil {
			t.Errorf("strict mode rejected allowed documentation IP %q: %v", allowed, err)
		}
	}
	// 测试开关下 ::1（纯回环）仍允许，但 ::127.0.0.1 拒绝
	if _, err := testMode.ValidateTargetIP("::1", own); err != nil {
		t.Errorf("test mode rejected ::1 loopback: %v", err)
	}
}

// TestSelfAddrFilteringAndContainerWarning 回归验证 M2：
// 1. --self-addr 声明的地址加入自身地址集合并上报 /v1/info.public_ips；
// 2. 开启 --allow-private-probe-targets 时，探测 --self-addr 声明的私网地址同样被拒绝；
// 3. 容器内未配置 --self-addr 时启动日志输出醒目警告且 /v1/info 返回 self_addr_configured=false, in_container=true。
func TestSelfAddrFilteringAndContainerWarning(t *testing.T) {
	if _, err := ParseSelfAddr("2001:db8::1%eth0"); err == nil {
		t.Fatalf("expected zoned --self-addr to be rejected")
	}
	if _, err := ParseSelfAddr("::ffff:192.0.2.1"); err == nil {
		t.Fatalf("expected IPv4-mapped --self-addr to be rejected")
	}

	// 1. 容器内未配置 --self-addr -> 启动警告 + self_addr_configured=false
	var logBuf bytes.Buffer
	warnLogger := slog.New(slog.NewJSONHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelInfo}))
	srvNoSelf := newTestAgentServer(t, ServerConfig{
		Logger:        warnLogger,
		InContainerFn: func() bool { return true },
		OwnIPsFn:      func() []netip.Addr { return []netip.Addr{netip.MustParseAddr("172.31.88.20")} },
	})
	if err := srvNoSelf.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srvNoSelf.Close(context.Background()) }()
	if !strings.Contains(logBuf.String(), "--self-addr") {
		t.Fatalf("expected startup warning mentioning --self-addr, got logs: %s", logBuf.String())
	}
	infoNoSelf := srvNoSelf.buildInfo()
	if infoNoSelf.SelfAddrConfigured || !infoNoSelf.InContainer {
		t.Fatalf("expected self_addr_configured=false and in_container=true, got %+v", infoNoSelf)
	}
	if len(infoNoSelf.PublicIPs.IPv4) != 0 {
		t.Fatalf("expected empty public_ips in container without --self-addr, got %+v", infoNoSelf.PublicIPs)
	}

	// 2. 配置 --self-addr（含公网 IP 与私网测试目标 IP）
	selfPub, _ := ParseSelfAddr("203.0.113.44")
	selfPriv, _ := ParseSelfAddr("172.31.88.14")
	srvWithSelf := newTestAgentServer(t, ServerConfig{
		AllowPrivateTargets: true,
		SelfAddrs:           []netip.Addr{selfPub, selfPriv},
		InContainerFn:       func() bool { return true },
		OwnIPsFn:            func() []netip.Addr { return []netip.Addr{netip.MustParseAddr("172.31.88.20")} },
	})
	infoWithSelf := srvWithSelf.buildInfo()
	if !infoWithSelf.SelfAddrConfigured || !infoWithSelf.InContainer {
		t.Fatalf("expected self_addr_configured=true and in_container=true, got %+v", infoWithSelf)
	}
	if len(infoWithSelf.PublicIPs.IPv4) != 1 || infoWithSelf.PublicIPs.IPv4[0] != "203.0.113.44" {
		t.Fatalf("expected --self-addr public IP in /v1/info.public_ips, got %+v", infoWithSelf.PublicIPs)
	}

	srvWithSelf.prober.dialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		t.Errorf("unexpected dial attempt for rejected --self-addr target %s (%s)", addr, network)
		return nil, errors.New("non-loopback dial forbidden in test")
	}
	resp, err := srvWithSelf.prober.Probe(context.Background(), agentproto.ProbeRequest{
		Targets: []agentproto.ProbeTarget{
			{IP: "172.31.88.14", Port: 8080, Mode: agentproto.ProbeModeTCP, TimeoutSec: 1},
			{IP: "203.0.113.44", Port: 443, Mode: agentproto.ProbeModeTCP, TimeoutSec: 1},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	for i, r := range resp.Results {
		if r.Status != agentproto.ProbeStatusRejected {
			t.Fatalf("target[%d] (%s) expected rejected as --self-addr, got %+v", i, r.IP, r)
		}
	}
}

// TestProbeConcurrencyAndDeadlineSkipped 回归验证 M3 两种保障：
// 1. 16 个慢目标并发探测总耗时远低于 15s handler 超时，不会把剩余目标 0ms 误判为 timeout；
// 2. 当外层 context 提前到期时，未完成/未开始的剩余目标明确标记为 skipped（而非 timeout）。
func TestProbeConcurrencyAndDeadlineSkipped(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, aErr := ln.Accept()
			if aErr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				time.Sleep(6 * time.Second)
			}(c)
		}
	}()
	port := ln.Addr().(*net.TCPAddr).Port

	// 1. 并发执行：16 个 1s 目标在 MaxConcurrency=8 下仅需 ~2s 全部按真实 timeout 返回。
	pConc := NewProber(ProberConfig{
		AllowPrivateTargets: true,
		MaxConcurrency:      8,
		HasFamilyFn:         func(bool) bool { return true },
		OwnIPsFn:            func() []netip.Addr { return nil },
	})
	targets := make([]agentproto.ProbeTarget, 16)
	for i := range targets {
		targets[i] = agentproto.ProbeTarget{IP: "127.0.0.1", Port: port, Mode: agentproto.ProbeModeNonce, TimeoutSec: 1}
	}
	ctx1, cancel1 := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel1()
	start := time.Now()
	resp1, err := pConc.Probe(ctx1, agentproto.ProbeRequest{Targets: targets})
	if err != nil {
		t.Fatal(err)
	}
	elapsed := time.Since(start)
	if elapsed > 6*time.Second {
		t.Fatalf("expected 16x1s targets with concurrency=8 to complete well under 6s, took %v", elapsed)
	}
	for i, r := range resp1.Results {
		if r.Status != agentproto.ProbeStatusTimeout {
			t.Fatalf("target[%d] expected real timeout, got %+v", i, r)
		}
		if r.DurationMS < 500 {
			t.Fatalf("target[%d] returned premature timeout in %dms", i, r.DurationMS)
		}
	}

	// 2. 外层 context 提前到期：剩余目标必须标记为 skipped，而不是误报为 timeout。
	pSeq := NewProber(ProberConfig{
		AllowPrivateTargets: true,
		MaxConcurrency:      1,
		HasFamilyFn:         func(bool) bool { return true },
		OwnIPsFn:            func() []netip.Addr { return nil },
	})
	slowTargets := []agentproto.ProbeTarget{
		{IP: "127.0.0.1", Port: port, Mode: agentproto.ProbeModeNonce, TimeoutSec: 5},
		{IP: "127.0.0.1", Port: port, Mode: agentproto.ProbeModeNonce, TimeoutSec: 5},
		{IP: "127.0.0.1", Port: port, Mode: agentproto.ProbeModeNonce, TimeoutSec: 5},
	}
	ctx2, cancel2 := context.WithTimeout(context.Background(), 250*time.Millisecond)
	defer cancel2()
	resp2, err := pSeq.Probe(ctx2, agentproto.ProbeRequest{Targets: slowTargets})
	if err != nil {
		t.Fatal(err)
	}
	for i, r := range resp2.Results {
		if r.Status != agentproto.ProbeStatusSkipped {
			t.Fatalf("target[%d] expected skipped on expired parent context, got %+v", i, r)
		}
	}
}

// TestProbeNonceParentDeadlineTruncationAllSkipped 回归验证 M3-r：
// 当 nonce 读取分支的有效截止时间被父 ctx 截断时，即使 socket netpoll 读截止时间先于 ctx 计时器触发、
// 返回 i/o timeout 时 ctx.Err() 仍为 nil，所有被父截止时间截断的目标也必须全部判为 skipped，不得误报 timeout。
func TestProbeNonceParentDeadlineTruncationAllSkipped(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var connsMu sync.Mutex
	var accepted []net.Conn
	t.Cleanup(func() {
		_ = ln.Close()
		connsMu.Lock()
		for _, c := range accepted {
			_ = c.Close()
		}
		connsMu.Unlock()
	})
	go func() {
		for {
			c, aErr := ln.Accept()
			if aErr != nil {
				return
			}
			// 接受连接但从不发送任何数据，模拟慢服务，精确触发 nonce ReadString 在 parentDL 处到期。
			connsMu.Lock()
			accepted = append(accepted, c)
			connsMu.Unlock()
		}
	}()
	port := ln.Addr().(*net.TCPAddr).Port

	p := NewProber(ProberConfig{
		AllowPrivateTargets: true,
		MaxConcurrency:      8,
		HasFamilyFn:         func(bool) bool { return true },
		OwnIPsFn:            func() []netip.Addr { return nil },
	})

	t.Run("single_wave_parent_shorter_than_target", func(t *testing.T) {
		targets := make([]agentproto.ProbeTarget, 8)
		for i := range targets {
			targets[i] = agentproto.ProbeTarget{
				IP:         "127.0.0.1",
				Port:       port,
				Mode:       agentproto.ProbeModeNonce,
				TimeoutSec: 5,
			}
		}
		ctx, cancel := context.WithTimeout(context.Background(), 350*time.Millisecond)
		defer cancel()

		resp, err := p.Probe(ctx, agentproto.ProbeRequest{Targets: targets})
		if err != nil {
			t.Fatalf("Probe failed: %v", err)
		}
		for i, r := range resp.Results {
			if r.Status != agentproto.ProbeStatusSkipped {
				t.Errorf("target[%d] expected skipped when parent deadline < target timeout, got status=%s duration_ms=%d err=%q",
					i, r.Status, r.DurationMS, r.Error)
			}
		}
	})

	t.Run("second_wave_truncated_by_parent_deadline", func(t *testing.T) {
		// 16 个 nonce 目标、单目标 2s、并发 8、总 ctx 3s：
		// 第一批（0..7）完整跑满 2s 应全部为真实 timeout；
		// 第二批（8..15）在约 2s 时启动、仅剩 ~1s 即触达父 ctx 截止时间，必须全部为 skipped（不得出现 timeout）。
		targets := make([]agentproto.ProbeTarget, 16)
		for i := range targets {
			targets[i] = agentproto.ProbeTarget{
				IP:         "127.0.0.1",
				Port:       port,
				Mode:       agentproto.ProbeModeNonce,
				TimeoutSec: 2,
			}
		}
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()

		resp, err := p.Probe(ctx, agentproto.ProbeRequest{Targets: targets})
		if err != nil {
			t.Fatalf("Probe failed: %v", err)
		}
		if len(resp.Results) != 16 {
			t.Fatalf("expected 16 results, got %d", len(resp.Results))
		}
		for i := 0; i < 8; i++ {
			r := resp.Results[i]
			if r.Status != agentproto.ProbeStatusTimeout {
				t.Errorf("first-wave target[%d] expected timeout, got status=%s duration_ms=%d err=%q",
					i, r.Status, r.DurationMS, r.Error)
			}
			if r.DurationMS < 1500 {
				t.Errorf("first-wave target[%d] returned premature timeout in %dms", i, r.DurationMS)
			}
		}
		for i := 8; i < 16; i++ {
			r := resp.Results[i]
			if r.Status != agentproto.ProbeStatusSkipped {
				t.Errorf("truncated second-wave target[%d] expected skipped, got status=%s duration_ms=%d err=%q",
					i, r.Status, r.DurationMS, r.Error)
			}
		}
	})
}

// TestAuthRateLimitPostValidationIPv6AggregationAndCap 回归验证 M4：
// 1. 同一 NAT IP 发满 20 次错误 token 触发 429 后，同 IP 携带有效 token 的合法请求依然返回 200；
// 2. 同一 IPv6 /64 子网内切换不同地址共享同一个限速桶；
// 3. 大量不同来源 IP 冲击时，限速表大小严格不超过 maxKeys，并在时间窗口后清理过期键。
func TestAuthRateLimitPostValidationIPv6AggregationAndCap(t *testing.T) {
	cur := time.Now()
	var mu sync.Mutex
	now := func() time.Time { mu.Lock(); defer mu.Unlock(); return cur }

	srv := newTestAgentServer(t, ServerConfig{
		Now:                 now,
		AuthFailLimitPerMin: 5,
		AuthFailMaxKeys:     16,
	})
	h := srv.httpServer.Handler

	_, activeTok, err := srv.store.Pair(srv.InitialPairCode(), "legit-ohmynet")
	if err != nil {
		t.Fatal(err)
	}

	// 同 NAT IPv4 发送 5 次失败请求 -> 第 6 次返回 429
	for i := 0; i < 5; i++ {
		req := httptest.NewRequest(http.MethodGet, agentproto.PathInfo, nil)
		req.RemoteAddr = "198.51.100.7:12345"
		req.Header.Set("Authorization", "Bearer wrong-tok")
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, req)
		if rr.Code != http.StatusUnauthorized {
			t.Fatalf("attempt %d expected 401, got %d", i+1, rr.Code)
		}
	}
	reqBlocked := httptest.NewRequest(http.MethodGet, agentproto.PathInfo, nil)
	reqBlocked.RemoteAddr = "198.51.100.7:12346"
	reqBlocked.Header.Set("Authorization", "Bearer wrong-tok")
	rrBlocked := httptest.NewRecorder()
	h.ServeHTTP(rrBlocked, reqBlocked)
	if rrBlocked.Code != http.StatusTooManyRequests {
		t.Fatalf("6th failed attempt expected 429, got %d", rrBlocked.Code)
	}

	// 同一 NAT IP 携带合法 token 仍必须返回 200！
	reqValid := httptest.NewRequest(http.MethodGet, agentproto.PathInfo, nil)
	reqValid.RemoteAddr = "198.51.100.7:12347"
	reqValid.Header.Set("Authorization", "Bearer "+activeTok)
	rrValid := httptest.NewRecorder()
	h.ServeHTTP(rrValid, reqValid)
	if rrValid.Code != http.StatusOK {
		t.Fatalf("M4 violated: valid token from shared NAT IP got %d instead of 200", rrValid.Code)
	}

	// 同一 IPv6 /64 子网不同主机位共享限速桶：前 5 次 401，第 6 次 429。
	for i := 1; i <= 5; i++ {
		req := httptest.NewRequest(http.MethodGet, agentproto.PathInfo, nil)
		req.RemoteAddr = "[2001:db8:abcd:1::" + strconv.Itoa(i) + "]:5000"
		req.Header.Set("Authorization", "Bearer wrong-v6")
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, req)
		if rr.Code != http.StatusUnauthorized {
			t.Fatalf("v6 /64 attempt %d expected 401, got %d", i, rr.Code)
		}
	}
	reqV6Sixth := httptest.NewRequest(http.MethodGet, agentproto.PathInfo, nil)
	reqV6Sixth.RemoteAddr = "[2001:db8:abcd:1::ff99]:5000"
	reqV6Sixth.Header.Set("Authorization", "Bearer wrong-v6")
	rrV6Sixth := httptest.NewRecorder()
	h.ServeHTTP(rrV6Sixth, reqV6Sixth)
	if rrV6Sixth.Code != http.StatusTooManyRequests {
		t.Fatalf("M4 violated: 6th attempt from same IPv6 /64 expected 429, got %d", rrV6Sixth.Code)
	}

	// 大量不同来源 IP 冲击：限速表键数严格 <= AuthFailMaxKeys (16)
	for i := 1; i <= 100; i++ {
		req := httptest.NewRequest(http.MethodGet, agentproto.PathInfo, nil)
		req.RemoteAddr = "203.0.113." + strconv.Itoa(i) + ":9999"
		req.Header.Set("Authorization", "Bearer spray")
		h.ServeHTTP(httptest.NewRecorder(), req)
	}
	if n := srv.authFailLimiter.Len(); n > 16 {
		t.Fatalf("M4 violated: authFailLimiter map grew to %d > maxKeys 16", n)
	}

	// 窗口过期后下一次访问触发定期清理，过期键全部清空。
	mu.Lock()
	cur = cur.Add(2 * time.Minute)
	mu.Unlock()
	reqAfter := httptest.NewRequest(http.MethodGet, agentproto.PathInfo, nil)
	reqAfter.RemoteAddr = "192.0.2.1:9999"
	reqAfter.Header.Set("Authorization", "Bearer post-expiry")
	h.ServeHTTP(httptest.NewRecorder(), reqAfter)
	if n := srv.authFailLimiter.Len(); n != 1 {
		t.Fatalf("expected expired limiter entries to be swept leaving 1 key, got %d", n)
	}
}

// TestNonceProbeNeverLeaksArbitraryBanner 回归验证 M6：
// 目标端口返回非 OHMYNET-NONCE 前缀的任意 banner（例如 SSH 版本行）时，
// 仅返回 status=open, nonce_matched=false，且 nonce 字段为空，绝不回传原始 banner。
func TestNonceProbeNeverLeaksArbitraryBanner(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			conn, aErr := ln.Accept()
			if aErr != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_, _ = io.WriteString(c, "SSH-2.0-OpenSSH_9.6p1 SecretBanner\r\n")
			}(conn)
		}
	}()
	port := ln.Addr().(*net.TCPAddr).Port

	p := NewProber(ProberConfig{
		AllowPrivateTargets: true,
		HasFamilyFn:         func(bool) bool { return true },
		OwnIPsFn:            func() []netip.Addr { return nil },
	})
	resp, err := p.Probe(context.Background(), agentproto.ProbeRequest{
		Targets: []agentproto.ProbeTarget{
			{IP: "127.0.0.1", Port: port, Mode: agentproto.ProbeModeNonce, TimeoutSec: 2},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	r := resp.Results[0]
	if r.Status != agentproto.ProbeStatusOpen {
		t.Fatalf("expected status=open, got %+v", r)
	}
	if r.NonceMatched == nil || *r.NonceMatched {
		t.Fatalf("expected nonce_matched=false, got %+v", r)
	}
	if r.Nonce != "" || strings.Contains(r.Error, "OpenSSH") {
		t.Fatalf("M6 violated: arbitrary banner leaked in probe result: %+v", r)
	}
}

// TestConfirmTokenDiskWriteFailureReturns500AndPreservesState 回归验证 M7 与 S6：
// 1. 状态目录不可写时，POST /v1/token/confirm 返回 500（绝不返回 401 invalid_pending_token）；
// 2. 内存状态被恢复，旧 active token 依然有效，pending token 未提前生效；
// 3. 恢复可写权限后，重试 confirm 成功且旧 token 失效。
func TestConfirmTokenDiskWriteFailureReturns500AndPreservesState(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("running as root bypasses chmod 0500 directory restriction")
	}
	srv := newTestAgentServer(t, ServerConfig{})
	h := srv.httpServer.Handler

	cid, oldTok, err := srv.store.Pair(srv.InitialPairCode(), "m7-client")
	if err != nil {
		t.Fatal(err)
	}
	newTok, _, err := srv.store.RotateToken(cid)
	if err != nil {
		t.Fatal(err)
	}

	// 将数据目录设为只读（0500），.state.lock 仍可打开但 atomicWriteBytes 创建临时文件将失败。
	if err := os.Chmod(srv.store.dataDir, 0o500); err != nil {
		t.Skip(err)
	}
	defer func() { _ = os.Chmod(srv.store.dataDir, 0o700) }()

	reqConf := httptest.NewRequest(http.MethodPost, agentproto.PathTokenConfirm, nil)
	reqConf.RemoteAddr = "203.0.113.50:1000"
	reqConf.Header.Set("Authorization", "Bearer "+newTok)
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, reqConf)
	if rr.Code != http.StatusInternalServerError {
		t.Fatalf("M7 violated: expected 500 on confirm write failure, got %d body=%s", rr.Code, rr.Body.String())
	}
	if strings.Contains(rr.Body.String(), "invalid_pending_token") {
		t.Fatalf("M7 violated: internal error mapped to invalid_pending_token: %s", rr.Body.String())
	}

	// 内存状态必须恢复：旧 token 仍有效，pending token 尚未变成 active。
	if _, err := srv.store.AuthenticateActive(oldTok); err != nil {
		t.Fatalf("M7 violated: old active token broken in memory after failed confirm write: %v", err)
	}
	if _, err := srv.store.AuthenticateActive(newTok); err == nil {
		t.Fatalf("M7 violated: pending token prematurely activated in memory despite write failure")
	}

	// 恢复可写权限后重试 confirm 必须成功，且旧 token 失效。
	if err := os.Chmod(srv.store.dataDir, 0o700); err != nil {
		t.Fatal(err)
	}
	rrRetry := httptest.NewRecorder()
	reqRetry := httptest.NewRequest(http.MethodPost, agentproto.PathTokenConfirm, nil)
	reqRetry.RemoteAddr = "203.0.113.50:1000"
	reqRetry.Header.Set("Authorization", "Bearer "+newTok)
	h.ServeHTTP(rrRetry, reqRetry)
	if rrRetry.Code != http.StatusOK {
		t.Fatalf("expected retry confirm to succeed (200), got %d body=%s", rrRetry.Code, rrRetry.Body.String())
	}
	if _, err := srv.store.AuthenticateActive(oldTok); err == nil {
		t.Fatalf("expected old token to be invalid after successful confirm")
	}
	if _, err := srv.store.AuthenticateActive(newTok); err != nil {
		t.Fatalf("expected new token to be active after successful confirm: %v", err)
	}
}

// TestPairConcurrentRaceAndRODirFailureCounter 回归验证并发配对唯一性与 S6 只读目录失败计数保活。
func TestPairConcurrentRaceAndRODirFailureCounter(t *testing.T) {
	srv := newTestAgentServer(t, ServerConfig{})
	code := srv.InitialPairCode()
	var wg sync.WaitGroup
	var okMu sync.Mutex
	okCount := 0
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, _, err := srv.store.Pair(code, "race"); err == nil {
				okMu.Lock()
				okCount++
				okMu.Unlock()
			}
		}()
	}
	wg.Wait()
	if okCount != 1 {
		t.Fatalf("expected exactly 1 successful concurrent pair, got %d", okCount)
	}

	// S6: 即使数据目录暂时只读导致失败计数落盘失败，连续 5 次错误后配对码依然在内存中作废。
	if os.Geteuid() != 0 {
		srv2 := newTestAgentServer(t, ServerConfig{})
		realCode := srv2.InitialPairCode()
		if err := os.Chmod(srv2.store.dataDir, 0o500); err == nil {
			defer func() { _ = os.Chmod(srv2.store.dataDir, 0o700) }()
			for i := 0; i < PairCodeMaxFailures; i++ {
				_, _, _ = srv2.store.Pair("WRONG-CODE-0000", "x")
			}
			_ = os.Chmod(srv2.store.dataDir, 0o700)
			if _, _, err := srv2.store.Pair(realCode, "x"); err == nil {
				t.Fatalf("S6 violated: real pair code succeeded after %d failures during read-only dir", PairCodeMaxFailures)
			}
		}
	}
}

// TestFRPSPortDialsSpecificBindAddrAndErrorNoEcho 回归验证 S5（具体 bindAddr 探测）与 S7（不回显用户输入）。
func TestFRPSPortDialsSpecificBindAddrAndErrorNoEcho(t *testing.T) {
	// S7: log_level 校验错误不回显原始提交值
	_, err := agentproto.NormalizeAndValidateFRPSConfig(agentproto.FRPSConfig{
		BindPort: 7000,
		LogLevel: "SENTINEL-RAW-INPUT-LEVEL",
	})
	if err == nil || strings.Contains(err.Error(), "SENTINEL-RAW-INPUT-LEVEL") {
		t.Fatalf("S7 violated: expected error without echoing user input, got: %v", err)
	}

	// S5: 指定具体 127.0.0.2（或 127.0.0.1）为 frps-bind-addr 时，frps_port 应直拨该具体地址。
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	port := ln.Addr().(*net.TCPAddr).Port

	srv := newTestAgentServer(t, ServerConfig{
		FRPSBindAddr: "127.0.0.1",
	})
	srv.frps.mu.Lock()
	srv.frps.running = true
	srv.frps.activeCfg.BindPort = port
	srv.frps.mu.Unlock()

	resp, err := srv.prober.Probe(context.Background(), agentproto.ProbeRequest{
		Targets: []agentproto.ProbeTarget{
			{Port: port, Mode: agentproto.ProbeModeFRPSPort, TimeoutSec: 2},
			{Port: port, Mode: "SENTINEL-BAD-MODE", TimeoutSec: 1},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if resp.Results[0].Status != agentproto.ProbeStatusOpen {
		t.Fatalf("S5: expected frps_port open on specific bind addr, got %+v", resp.Results[0])
	}
	if resp.Results[1].Status != agentproto.ProbeStatusRejected || strings.Contains(resp.Results[1].Error, "SENTINEL-BAD-MODE") {
		t.Fatalf("S7: expected rejected without echoing mode, got %+v", resp.Results[1])
	}
}
