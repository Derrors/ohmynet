package agentd_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Derrors/ohmynet/internal/agentd"
	"github.com/Derrors/ohmynet/internal/agentproto"

	frptransport "github.com/fatedier/frp/pkg/transport"
)

func reserveFreeLoopbackPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port
}

func newPinnedTestClient(t *testing.T, expectedSPKI string) *http.Client {
	t.Helper()
	verifier, err := agentproto.NewSPKIVerifier(expectedSPKI)
	if err != nil {
		t.Fatal(err)
	}
	return &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				MinVersion:            tls.VersionTLS13,
				InsecureSkipVerify:    true, //nolint:gosec // verified via VerifyPeerCertificate SPKI pinning
				VerifyPeerCertificate: verifier,
			},
		},
	}
}

type syncedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// TestAgentDAndCmdZeroPocketBaseImports 通过 go list -deps 校验传递依赖白名单：
// ohmynet-agent 绝不直接或间接依赖 PocketBase，且仓内模块依赖严格限制在白名单内。
func TestAgentDAndCmdZeroPocketBaseImports(t *testing.T) {
	_, thisFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	repoRoot := filepath.Clean(filepath.Join(filepath.Dir(thisFile), "..", ".."))

	const modulePrefix = "github.com/Derrors/ohmynet/"
	allowedInternalDeps := map[string]bool{
		modulePrefix + "cmd/ohmynet-agent":     true,
		modulePrefix + "internal/agentd":       true,
		modulePrefix + "internal/agentproto":   true,
		modulePrefix + "internal/core/version": true,
		modulePrefix + "internal/netx/ipclass": true,
	}

	cmd := exec.Command("go", "list", "-deps", "./cmd/ohmynet-agent", "./internal/agentd", "./internal/agentproto")
	cmd.Dir = repoRoot
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("go list -deps failed: %v\n%s", err, string(out))
	}
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		pkg := strings.TrimSpace(line)
		if pkg == "" {
			continue
		}
		if strings.Contains(strings.ToLower(pkg), "pocketbase") {
			t.Errorf("ohmynet-agent transitive dependency must not include pocketbase: %s", pkg)
		}
		if strings.HasPrefix(pkg, modulePrefix) && !allowedInternalDeps[pkg] {
			t.Errorf("ohmynet-agent transitive internal dependency %q is outside allowlist", pkg)
		}
	}
}

// TestStateStoreAtomicPermissionsAndCorruptRejection 覆盖：
// 权限 0700/0600、API 与 frps 独立密钥、frps 证书含 IsCA/ServerAuth/SAN、损坏状态拒绝启动不静默重置。
func TestStateStoreAtomicPermissionsAndCorruptRejection(t *testing.T) {
	dataDir := filepath.Join(t.TempDir(), "agent-state")
	store, initialCode, err := agentd.OpenStateStore(dataDir, time.Now)
	if err != nil {
		t.Fatalf("OpenStateStore initial: %v", err)
	}
	if initialCode == "" {
		t.Fatalf("expected non-empty initial pair code")
	}

	dirInfo, err := os.Stat(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	if dirInfo.Mode().Perm() != 0o700 {
		t.Fatalf("expected data dir perm 0700, got %04o", dirInfo.Mode().Perm())
	}

	statePath := filepath.Join(dataDir, agentd.StateFileName)
	stInfo, err := os.Stat(statePath)
	if err != nil {
		t.Fatal(err)
	}
	if stInfo.Mode().Perm() != 0o600 {
		t.Fatalf("expected state.json perm 0600, got %04o", stInfo.Mode().Perm())
	}

	// 验证 frps 证书符合要求（独立 ECDSA 密钥、ServerAuth、IsCA、SAN=ohmynet-frps.internal）
	frpsCertPath, frpsKeyPath := store.FRPSTLSPaths()
	for _, p := range []string{frpsCertPath, frpsKeyPath} {
		fi, err := os.Stat(p)
		if err != nil {
			t.Fatalf("stat %s: %v", p, err)
		}
		if fi.Mode().Perm() != 0o600 {
			t.Fatalf("expected %s perm 0600, got %04o", p, fi.Mode().Perm())
		}
	}
	block, _ := pem.Decode([]byte(store.FRPSCACertPEM()))
	if block == nil || block.Type != "CERTIFICATE" {
		t.Fatalf("expected CERTIFICATE PEM for frps CA")
	}
	frpsCert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if !frpsCert.IsCA || len(frpsCert.DNSNames) != 1 || frpsCert.DNSNames[0] != agentproto.FRPSInternalServerName {
		t.Fatalf("unexpected frps cert attributes: IsCA=%v DNSNames=%v", frpsCert.IsCA, frpsCert.DNSNames)
	}
	hasServerAuth := false
	for _, eku := range frpsCert.ExtKeyUsage {
		if eku == x509.ExtKeyUsageServerAuth {
			hasServerAuth = true
		}
	}
	if !hasServerAuth {
		t.Fatalf("expected frps cert EKU to include ExtKeyUsageServerAuth")
	}
	if agentproto.ComputeSPKISHA256(frpsCert) == store.SPKIFingerprint() {
		t.Fatalf("frps TLS key must be separate from agent API SPKI key")
	}

	// 再次打开时复用持久化身份，不生成新配对码
	store2, code2, err := agentd.OpenStateStore(dataDir, time.Now)
	if err != nil {
		t.Fatalf("reopen state: %v", err)
	}
	if code2 != "" {
		t.Fatalf("expected empty initial pair code on reopen, got %q", code2)
	}
	if store2.SPKIFingerprint() != store.SPKIFingerprint() || store2.FRPSCACertPEM() != store.FRPSCACertPEM() {
		t.Fatalf("expected persisted API & frps certs to remain identical across restarts")
	}

	// 破坏 state.json -> 拒绝启动，绝不静默重置
	if err := os.WriteFile(statePath, []byte("{corrupt-json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := agentd.OpenStateStore(dataDir, time.Now); !errors.Is(err, agentd.ErrCorruptState) {
		t.Fatalf("expected ErrCorruptState on corrupt state.json, got %v", err)
	}
	// 确认未覆盖原文件
	rawAfter, _ := os.ReadFile(statePath)
	if string(rawAfter) != "{corrupt-json" {
		t.Fatalf("corrupt state file must not be overwritten")
	}
}

// TestPairingAuthRotationConfirmTimeoutRevokeAndRateLimit 覆盖配对、鉴权、两阶段令牌轮换确认/超时、吊销与限流。
func TestPairingAuthRotationConfirmTimeoutRevokeAndRateLimit(t *testing.T) {
	now := time.Date(2026, 12, 11, 10, 0, 0, 0, time.UTC)
	var nowMu sync.Mutex
	clock := func() time.Time {
		nowMu.Lock()
		defer nowMu.Unlock()
		return now
	}
	advance := func(d time.Duration) {
		nowMu.Lock()
		now = now.Add(d)
		nowMu.Unlock()
	}

	var logBuf syncedBuffer
	logger := slog.New(slog.NewJSONHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelDebug}))

	dataDir := filepath.Join(t.TempDir(), "agent")
	store, initCode, err := agentd.OpenStateStore(dataDir, clock)
	if err != nil {
		t.Fatal(err)
	}
	if initCode != "" {
		agentd.RegisterLogScrubSecret(initCode)
	}
	srv, err := agentd.NewServer(agentd.ServerConfig{
		DataDir:             dataDir,
		ListenAddr:          "127.0.0.1:0",
		FRPSBindAddr:        "127.0.0.1",
		Version:             "test-v1",
		Logger:              logger,
		Now:                 clock,
		AuthFailLimitPerMin: 12,
		OwnIPsFn:            func() []netip.Addr { return nil },
		HasFamilyFn:         func(ipv6 bool) bool { return !ipv6 },
		Store:               store,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		cctx, ccancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
		defer ccancel()
		_ = srv.Close(cctx)
	}()

	baseURL := "https://" + srv.Addr()
	client := newPinnedTestClient(t, srv.SPKIFingerprint())
	defer client.CloseIdleConnections()

	doPair := func(code string) (int, []byte) {
		body, _ := json.Marshal(agentproto.PairRequest{PairCode: code, ClientName: "ohmynet-test"})
		resp, err := client.Post(baseURL+agentproto.PathPair, "application/json", bytes.NewReader(body))
		if err != nil {
			t.Fatalf("pair post: %v", err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, b
	}

	// 1. 错码、过期、重复使用返回完全相同的错误响应，且多次错码不会全局作废配对码（按来源 IP 限流）。
	stWrong, bodyWrong := doPair("WRONG-CODE-0000")
	if stWrong != http.StatusUnauthorized {
		t.Fatalf("expected 401 on wrong pair code, got %d %s", stWrong, bodyWrong)
	}
	for i := 0; i < 4; i++ {
		st, _ := doPair("WRONG-CODE-0000")
		if st != http.StatusUnauthorized {
			t.Fatalf("attempt %d expected 401, got %d", i+2, st)
		}
	}
	// 5 次错码后（未达限流 12）初始配对码仍有效，可直接配对成功；随后二次复用返回与错码一致的 401。
	stInitOK, _ := doPair(initCode)
	if stInitOK != http.StatusOK {
		t.Fatalf("expected initial pair code to remain valid after 5 wrong attempts within rate limit, got %d", stInitOK)
	}
	stInitReuse, bodyInitReuse := doPair(initCode)
	if stInitReuse != http.StatusUnauthorized || string(bodyInitReuse) != string(bodyWrong) {
		t.Fatalf("expected identical 401 after successful single-use consumption, got %d %s vs %s", stInitReuse, bodyInitReuse, bodyWrong)
	}

	// 2. 通过在线刷新（模拟 pair-code 子命令）签发新码 -> 过期返回相同错误。
	_, expCode, _, err := store.IssuePairCode()
	if err != nil {
		t.Fatal(err)
	}
	advance(16 * time.Minute)
	stExp, bodyExp := doPair(expCode)
	if stExp != http.StatusUnauthorized || string(bodyExp) != string(bodyWrong) {
		t.Fatalf("expected identical 401 on expired pair code, got %d %s", stExp, bodyExp)
	}

	// 3. 正确配对两个客户端（A、B），且同一配对码二次复用返回相同错误。
	_, codeA, _, err := store.IssuePairCode()
	if err != nil {
		t.Fatal(err)
	}
	stA, bodyA := doPair(codeA)
	if stA != http.StatusOK {
		t.Fatalf("pair A failed: %d %s", stA, bodyA)
	}
	var pairA agentproto.PairResponse
	if err := json.Unmarshal(bodyA, &pairA); err != nil {
		t.Fatal(err)
	}
	stReuse, bodyReuse := doPair(codeA)
	if stReuse != http.StatusUnauthorized || string(bodyReuse) != string(bodyWrong) {
		t.Fatalf("expected identical 401 on reused pair code, got %d %s", stReuse, bodyReuse)
	}

	_, codeB, _, err := store.IssuePairCode()
	if err != nil {
		t.Fatal(err)
	}
	stB, bodyB := doPair(codeB)
	if stB != http.StatusOK {
		t.Fatalf("pair B failed: %d %s", stB, bodyB)
	}
	var pairB agentproto.PairResponse
	_ = json.Unmarshal(bodyB, &pairB)

	doAuth := func(method, path, token string) (int, []byte) {
		req, _ := http.NewRequest(method, baseURL+path, nil)
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("%s %s: %v", method, path, err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, b
	}

	// 4. 缺 token、错 token 均 401；有效 token 正常。
	if st, _ := doAuth(http.MethodGet, agentproto.PathInfo, ""); st != http.StatusUnauthorized {
		t.Fatalf("expected 401 without token, got %d", st)
	}
	if st, _ := doAuth(http.MethodGet, agentproto.PathInfo, "bad-token-sentinel-123456"); st != http.StatusUnauthorized {
		t.Fatalf("expected 401 with bad token, got %d", st)
	}
	if st, _ := doAuth(http.MethodGet, agentproto.PathInfo, pairA.Token); st != http.StatusOK {
		t.Fatalf("expected 200 with token A, got %d", st)
	}

	// 5. 两阶段换发超时场景（>10m 未确认 -> pending 作废，旧 token 依然有效）。
	stRot1, bodyRot1 := doAuth(http.MethodPost, agentproto.PathTokenRotate, pairA.Token)
	if stRot1 != http.StatusOK {
		t.Fatalf("rotate 1 failed: %d %s", stRot1, bodyRot1)
	}
	var rot1 agentproto.TokenRotateResponse
	_ = json.Unmarshal(bodyRot1, &rot1)
	// 用旧 token 调 confirm 必须失败 401
	if st, _ := doAuth(http.MethodPost, agentproto.PathTokenConfirm, pairA.Token); st != http.StatusUnauthorized {
		t.Fatalf("confirm with old token must fail 401, got %d", st)
	}
	// 推进 11 分钟 -> pending token 过期，confirm 返回 401，旧 token 仍可用
	advance(11 * time.Minute)
	if st, _ := doAuth(http.MethodPost, agentproto.PathTokenConfirm, rot1.Token); st != http.StatusUnauthorized {
		t.Fatalf("confirm after 11m expiry must fail 401, got %d", st)
	}
	if st, _ := doAuth(http.MethodGet, agentproto.PathInfo, pairA.Token); st != http.StatusOK {
		t.Fatalf("old token must remain valid after expired pending token, got %d", st)
	}

	// 6. 正常两阶段换发：rotate -> confirm（用新 token）-> 旧 token 立即失效，新 token 正常。
	stRot2, bodyRot2 := doAuth(http.MethodPost, agentproto.PathTokenRotate, pairA.Token)
	if stRot2 != http.StatusOK {
		t.Fatalf("rotate 2 failed: %d %s", stRot2, bodyRot2)
	}
	var rot2 agentproto.TokenRotateResponse
	_ = json.Unmarshal(bodyRot2, &rot2)
	if st, _ := doAuth(http.MethodPost, agentproto.PathTokenConfirm, rot2.Token); st != http.StatusOK {
		t.Fatalf("confirm with pending token failed: %d", st)
	}
	if st, _ := doAuth(http.MethodGet, agentproto.PathInfo, pairA.Token); st != http.StatusUnauthorized {
		t.Fatalf("old token must be invalidated immediately after confirm, got %d", st)
	}
	if st, _ := doAuth(http.MethodGet, agentproto.PathInfo, rot2.Token); st != http.StatusOK {
		t.Fatalf("new confirmed token should work, got %d", st)
	}

	// 7. revoke 仅作废调用方自身，不影响客户端 B。
	if st, _ := doAuth(http.MethodPost, agentproto.PathTokenRevoke, rot2.Token); st != http.StatusOK {
		t.Fatalf("revoke A failed: %d", st)
	}
	if st, _ := doAuth(http.MethodGet, agentproto.PathInfo, rot2.Token); st != http.StatusUnauthorized {
		t.Fatalf("revoked token A must be rejected, got %d", st)
	}
	if st, _ := doAuth(http.MethodGet, agentproto.PathInfo, pairB.Token); st != http.StatusOK {
		t.Fatalf("client B token must remain unaffected when client A revokes, got %d", st)
	}

	// 8. 认证失败按来源 IP 限速 -> 触发 429。
	got429 := false
	for i := 0; i < 20; i++ {
		if st, _ := doAuth(http.MethodGet, agentproto.PathInfo, "invalid-brute-force-token"); st == http.StatusTooManyRequests {
			got429 = true
			break
		}
	}
	if !got429 {
		t.Fatalf("expected auth failure rate limiter to return 429")
	}

	// 9. 哨兵检查：所有配对码、token 均不得出现在日志中。
	logs := logBuf.String()
	for _, sentinel := range []string{
		srv.InitialPairCode(), codeA, codeB, pairA.Token, pairB.Token, rot1.Token, rot2.Token, "bad-token-sentinel-123456",
	} {
		if sentinel != "" && strings.Contains(logs, sentinel) {
			t.Fatalf("secret sentinel %q leaked into agent logs!", sentinel)
		}
	}
}

// TestProbeTargetFilterModesAndRateLimit 覆盖入站探测目标过滤与限速（全量禁止地址表、私网测试开关、tls/nonce/tcp/no_route_family 与限速）。
func TestProbeTargetFilterModesAndRateLimit(t *testing.T) {
	ownIPs := []netip.Addr{
		netip.MustParseAddr("198.51.100.99"),
		netip.MustParseAddr("172.31.88.19"),
		netip.MustParseAddr("127.0.0.1"),
	}

	strictProber := agentd.NewProber(agentd.ProberConfig{
		AllowPrivateTargets: false,
		OwnIPsFn:            func() []netip.Addr { return nil },
		HasFamilyFn:         func(ipv6 bool) bool { return !ipv6 },
	})
	forbiddenStrict := []string{
		"127.0.0.1",
		"::1",
		"10.0.0.1",
		"172.16.0.1",
		"192.168.1.1",
		"169.254.1.1",
		"fe80::1",
		"100.64.0.1",
		"100.127.255.254",
		"224.0.0.1",
		"ff02::1",
		"0.0.0.0",
		"::",
		"::ffff:8.8.8.8",
		"::ffff:127.0.0.1",
		"fc00::1",
		"fd12:3456::1",
		"198.18.0.55",
		"240.0.0.1",
		"255.255.255.255",
		"198.51.100.99", // agent own IP
		"example.com",   // hostname forbidden
	}
	for _, raw := range forbiddenStrict {
		if _, err := strictProber.ValidateTargetIP(raw, ownIPs); err == nil {
			t.Errorf("strict prober expected %q to be rejected", raw)
		}
	}
	for _, okIP := range []string{"203.0.113.10", "2001:db8::10"} {
		if _, err := strictProber.ValidateTargetIP(okIP, ownIPs); err != nil {
			t.Errorf("strict prober expected public IP %q to be allowed, got: %v", okIP, err)
		}
	}

	// 开启 --allow-private-probe-targets 放行私网与回环，但仍拒绝 IPv4-mapped IPv6、组播、未指定与 agent 非回环自身 IP。
	testProber := agentd.NewProber(agentd.ProberConfig{
		AllowPrivateTargets: true,
		OwnIPsFn:            func() []netip.Addr { return nil },
		HasFamilyFn:         func(ipv6 bool) bool { return !ipv6 },
	})
	for _, allowed := range []string{"127.0.0.1", "::1", "172.31.88.17", "10.0.0.5", "192.168.1.10"} {
		if _, err := testProber.ValidateTargetIP(allowed, ownIPs); err != nil {
			t.Errorf("test prober expected %q allowed, got: %v", allowed, err)
		}
	}
	for _, stillForbidden := range []string{"::ffff:8.8.8.8", "0.0.0.0", "224.0.0.1", "172.31.88.19"} {
		if _, err := testProber.ValidateTargetIP(stillForbidden, ownIPs); err == nil {
			t.Errorf("test prober expected %q to stay rejected", stillForbidden)
		}
	}

	// 实测 tcp / refused / tls / nonce（校验零发送字节） / no_route_family 与限速 6/min。
	// 1. nonce 监听器：循环 accept，向每条连接写 nonce 并按对端地址记录收到的字节数，
	//    忽略本机无关探测连接，仅对 prober 实际拨出的连接断言零应用层字节发送。
	nonceLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer nonceLn.Close()
	noncePort := nonceLn.Addr().(*net.TCPAddr).Port
	const expectedNonce = "deadbeefcafebabe1234567890abcdef"
	var (
		nonceMu          sync.Mutex
		nonceSentByPeer  = make(map[string]int)
		noncePeerUpdated = make(chan struct{}, 16)
		proberNoncePeer  string
	)
	go func() {
		for {
			conn, aErr := nonceLn.Accept()
			if aErr != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				peer := c.RemoteAddr().String()
				_, _ = io.WriteString(c, agentproto.NonceLinePrefix+expectedNonce+"\n")
				_ = c.SetReadDeadline(time.Now().Add(150 * time.Millisecond))
				buf := make([]byte, 16)
				n, _ := c.Read(buf)
				nonceMu.Lock()
				nonceSentByPeer[peer] = n
				nonceMu.Unlock()
				select {
				case noncePeerUpdated <- struct{}{}:
				default:
				}
			}(conn)
		}
	}()

	// 2. TLS 监听器
	tlsPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tlsTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(42),
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		DNSNames:     []string{"ingress.example.test"},
	}
	tlsDER, _ := x509.CreateCertificate(rand.Reader, tlsTmpl, tlsTmpl, &tlsPriv.PublicKey, tlsPriv)
	tlsLeaf, _ := x509.ParseCertificate(tlsDER)
	expectedCertFP := agentproto.CertSHA256(tlsLeaf)
	tlsLn, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{tlsDER}, PrivateKey: tlsPriv}},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer tlsLn.Close()
	tlsPort := tlsLn.Addr().(*net.TCPAddr).Port
	go func() {
		for {
			c, err := tlsLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_ = conn.(*tls.Conn).Handshake()
			}(c)
		}
	}()

	closedPort := reserveFreeLoopbackPort(t)

	srv, err := agentd.NewServer(agentd.ServerConfig{
		DataDir:             filepath.Join(t.TempDir(), "probe-agent"),
		ListenAddr:          "127.0.0.1:0",
		FRPSBindAddr:        "127.0.0.1",
		AllowPrivateTargets: true,
		OwnIPsFn:            func() []netip.Addr { return nil },
		HasFamilyFn: func(ipv6 bool) bool {
			return !ipv6 // 模拟无 IPv6 出口
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	agentd.SetServerProberDialHookForTest(srv, func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, _, splitErr := net.SplitHostPort(addr)
		if splitErr == nil {
			if ip, parseErr := netip.ParseAddr(host); parseErr == nil && !ip.Unmap().IsLoopback() {
				t.Errorf("unexpected non-loopback probe dial attempt to %s (%s)", addr, network)
				return nil, errors.New("non-loopback dial forbidden in test")
			}
		}
		d := &net.Dialer{Timeout: 3 * time.Second}
		c, dErr := d.DialContext(ctx, network, addr)
		if dErr == nil && addr == nonceLn.Addr().String() {
			nonceMu.Lock()
			proberNoncePeer = c.LocalAddr().String()
			nonceMu.Unlock()
		}
		return c, dErr
	})
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		cctx, ccancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
		defer ccancel()
		_ = srv.Close(cctx)
	}()

	client := newPinnedTestClient(t, srv.SPKIFingerprint())
	defer client.CloseIdleConnections()
	baseURL := "https://" + srv.Addr()
	pairBody, _ := json.Marshal(agentproto.PairRequest{PairCode: srv.InitialPairCode()})
	resp, err := client.Post(baseURL+agentproto.PathPair, "application/json", bytes.NewReader(pairBody))
	if err != nil {
		t.Fatal(err)
	}
	var pr agentproto.PairResponse
	_ = json.NewDecoder(resp.Body).Decode(&pr)
	resp.Body.Close()

	probeReq := agentproto.ProbeRequest{
		Targets: []agentproto.ProbeTarget{
			{IP: "127.0.0.1", Port: noncePort, Mode: agentproto.ProbeModeNonce, TimeoutSec: 3},
			{IP: "127.0.0.1", Port: tlsPort, Mode: agentproto.ProbeModeTLS, SNI: "ingress.example.test", TimeoutSec: 3},
			{IP: "127.0.0.1", Port: closedPort, Mode: agentproto.ProbeModeTCP, TimeoutSec: 2},
			{IP: "2001:db8::11", Port: 443, Mode: agentproto.ProbeModeTCP, TimeoutSec: 2},
		},
	}
	rawProbe, _ := json.Marshal(probeReq)
	req, _ := http.NewRequest(http.MethodPost, baseURL+agentproto.PathProbe, bytes.NewReader(rawProbe))
	req.Header.Set("Authorization", "Bearer "+pr.Token)
	req.Header.Set("Content-Type", "application/json")
	pResp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer pResp.Body.Close()
	if pResp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(pResp.Body)
		t.Fatalf("probe status %d: %s", pResp.StatusCode, b)
	}
	var out agentproto.ProbeResponse
	if err := json.NewDecoder(pResp.Body).Decode(&out); err != nil {
		t.Fatal(err)
	}
	if len(out.Results) != 4 {
		t.Fatalf("expected 4 results, got %d", len(out.Results))
	}
	if out.Results[0].Status != agentproto.ProbeStatusOpen || out.Results[0].Nonce != expectedNonce {
		t.Fatalf("nonce probe mismatch: %+v", out.Results[0])
	}
	waitDeadline := time.NewTimer(2 * time.Second)
	defer waitDeadline.Stop()
	var (
		gotSent int
		found   bool
	)
	for !found {
		nonceMu.Lock()
		peer := proberNoncePeer
		if peer != "" {
			gotSent, found = nonceSentByPeer[peer]
		}
		nonceMu.Unlock()
		if found {
			break
		}
		select {
		case <-noncePeerUpdated:
		case <-waitDeadline.C:
			t.Fatalf("timed out waiting for nonce listener to record prober peer %q", peer)
		}
	}
	if gotSent != 0 {
		t.Fatalf("nonce prober sent %d bytes (must send 0 application bytes)", gotSent)
	}
	if out.Results[1].Status != agentproto.ProbeStatusOpen || out.Results[1].CertSHA256 != expectedCertFP {
		t.Fatalf("tls probe mismatch: got %+v want cert=%s", out.Results[1], expectedCertFP)
	}
	if out.Results[2].Status != agentproto.ProbeStatusRefused {
		t.Fatalf("expected refused on closed port, got %+v", out.Results[2])
	}
	if out.Results[3].Status != agentproto.ProbeStatusNoRouteFamily {
		t.Fatalf("expected no_route_family on IPv6 target without IPv6 egress, got %+v", out.Results[3])
	}

	// 限速：每分钟最多 6 次（上面已用 1 次，再发 5 次应 200，第 7 次应 429）。
	smallReq, _ := json.Marshal(agentproto.ProbeRequest{
		Targets: []agentproto.ProbeTarget{{IP: "127.0.0.1", Port: closedPort, Mode: agentproto.ProbeModeTCP}},
	})
	for i := 0; i < 5; i++ {
		r, _ := http.NewRequest(http.MethodPost, baseURL+agentproto.PathProbe, bytes.NewReader(smallReq))
		r.Header.Set("Authorization", "Bearer "+pr.Token)
		res, err := client.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		if res.StatusCode != http.StatusOK {
			t.Fatalf("request %d expected 200, got %d", i+2, res.StatusCode)
		}
	}
	r7, _ := http.NewRequest(http.MethodPost, baseURL+agentproto.PathProbe, bytes.NewReader(smallReq))
	r7.Header.Set("Authorization", "Bearer "+pr.Token)
	res7, err := client.Do(r7)
	if err != nil {
		t.Fatal(err)
	}
	res7.Body.Close()
	if res7.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("expected 7th probe request within 1m to return 429, got %d", res7.StatusCode)
	}
}

// TestEmbeddedFRPSConfigRollbackTLSAndGenPorts 覆盖配置失败回滚、日志脱敏哨兵、独立 CA TLS 握手与 frps_port 代次端口过滤。
func TestEmbeddedFRPSConfigRollbackTLSAndGenPorts(t *testing.T) {
	var logBuf syncedBuffer
	logger := slog.New(slog.NewJSONHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelDebug}))

	frpsDir := filepath.Join(t.TempDir(), "frps-agent")
	frpsStore, frpsInitCode, err := agentd.OpenStateStore(frpsDir, nil)
	if err != nil {
		t.Fatal(err)
	}
	if frpsInitCode != "" {
		agentd.RegisterLogScrubSecret(frpsInitCode)
	}
	frpsMgr := agentd.NewFRPSManager(frpsStore, "127.0.0.1", logger)
	srv, err := agentd.NewServer(agentd.ServerConfig{
		DataDir:             frpsDir,
		ListenAddr:          "127.0.0.1:0",
		FRPSBindAddr:        "127.0.0.1",
		AllowPrivateTargets: false, // frps_port 例外在关闭测试开关时也必须工作！
		Logger:              logger,
		OwnIPsFn:            func() []netip.Addr { return nil },
		HasFamilyFn:         func(ipv6 bool) bool { return !ipv6 },
		Store:               frpsStore,
		FRPS:                frpsMgr,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		cctx, ccancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
		defer ccancel()
		_ = srv.Close(cctx)
	}()

	client := newPinnedTestClient(t, srv.SPKIFingerprint())
	defer client.CloseIdleConnections()
	baseURL := "https://" + srv.Addr()
	pairBody, _ := json.Marshal(agentproto.PairRequest{PairCode: frpsInitCode})
	resp, err := client.Post(baseURL+agentproto.PathPair, "application/json", bytes.NewReader(pairBody))
	if err != nil {
		t.Fatal(err)
	}
	var pr agentproto.PairResponse
	_ = json.NewDecoder(resp.Body).Decode(&pr)
	resp.Body.Close()

	// 1. 拒绝白名单以外字段（webServer）
	reqBad, _ := http.NewRequest(http.MethodPut, baseURL+agentproto.PathFRPSConfig, strings.NewReader(`{"config":{"bind_port":7000,"web_server":{"port":7500}}}`))
	reqBad.Header.Set("Authorization", "Bearer "+pr.Token)
	reqBad.Header.Set("If-Match", `"0"`)
	resBad, err := client.Do(reqBad)
	if err != nil {
		t.Fatal(err)
	}
	resBad.Body.Close()
	if resBad.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for non-whitelist frps field, got %d", resBad.StatusCode)
	}

	// 2. If-Match 版本冲突 -> 412
	frpsPort := reserveFreeLoopbackPort(t)
	frpsSentinel := "FRPS-TOKEN-SENTINEL-987654321"
	putBody, _ := json.Marshal(agentproto.PutFRPSConfigRequest{
		Config:    agentproto.FRPSConfig{BindPort: frpsPort, LogLevel: "info"},
		AuthToken: &frpsSentinel,
	})
	reqStale, _ := http.NewRequest(http.MethodPut, baseURL+agentproto.PathFRPSConfig, bytes.NewReader(putBody))
	reqStale.Header.Set("Authorization", "Bearer "+pr.Token)
	reqStale.Header.Set("If-Match", `"999"`)
	resStale, err := client.Do(reqStale)
	if err != nil {
		t.Fatal(err)
	}
	resStale.Body.Close()
	if resStale.StatusCode != http.StatusPreconditionFailed {
		t.Fatalf("expected 412 on stale If-Match, got %d", resStale.StatusCode)
	}

	// 3. 正确推送配置并启动内嵌 frps
	reqOK, _ := http.NewRequest(http.MethodPut, baseURL+agentproto.PathFRPSConfig, bytes.NewReader(putBody))
	reqOK.Header.Set("Authorization", "Bearer "+pr.Token)
	reqOK.Header.Set("If-Match", `"0"`)
	resOK, err := client.Do(reqOK)
	if err != nil {
		t.Fatal(err)
	}
	rawOK, _ := io.ReadAll(resOK.Body)
	resOK.Body.Close()
	if resOK.StatusCode != http.StatusOK {
		t.Fatalf("apply frps config failed: %d %s", resOK.StatusCode, rawOK)
	}
	if strings.Contains(string(rawOK), frpsSentinel) {
		t.Fatalf("frps token sentinel leaked in PUT response")
	}

	// GET /v1/frps/config 不得回显 token 明文
	reqGet, _ := http.NewRequest(http.MethodGet, baseURL+agentproto.PathFRPSConfig, nil)
	reqGet.Header.Set("Authorization", "Bearer "+pr.Token)
	resGet, err := client.Do(reqGet)
	if err != nil {
		t.Fatal(err)
	}
	rawGet, _ := io.ReadAll(resGet.Body)
	resGet.Body.Close()
	if strings.Contains(string(rawGet), frpsSentinel) {
		t.Fatalf("frps token sentinel leaked in GET /v1/frps/config")
	}

	// 4. 用 frp transport.NewClientTLSConfig 校验内嵌 frps TLS（正确 CA 成功，换 CA 失败）
	caFile := filepath.Join(t.TempDir(), "frps-ca.pem")
	if err := os.WriteFile(caFile, []byte(pr.AgentInfo.FRPSCACertPEM), 0o600); err != nil {
		t.Fatal(err)
	}
	goodTLSCfg, err := frptransport.NewClientTLSConfig("", "", caFile, agentproto.FRPSInternalServerName)
	if err != nil {
		t.Fatalf("NewClientTLSConfig good CA: %v", err)
	}
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 3 * time.Second}, "tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(frpsPort)), goodTLSCfg)
	if err != nil {
		t.Fatalf("expected TLS handshake with derived agent frps CA to succeed: %v", err)
	}
	_ = conn.Close()

	// 换一个无关 CA -> TLS 握手必须失败
	wrongPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	wrongTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(99),
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		DNSNames:              []string{agentproto.FRPSInternalServerName},
	}
	wrongDER, _ := x509.CreateCertificate(rand.Reader, wrongTmpl, wrongTmpl, &wrongPriv.PublicKey, wrongPriv)
	wrongCAFile := filepath.Join(t.TempDir(), "wrong-ca.pem")
	_ = os.WriteFile(wrongCAFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: wrongDER}), 0o600)
	badTLSCfg, err := frptransport.NewClientTLSConfig("", "", wrongCAFile, agentproto.FRPSInternalServerName)
	if err != nil {
		t.Fatal(err)
	}
	if badConn, badErr := tls.DialWithDialer(&net.Dialer{Timeout: 3 * time.Second}, "tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(frpsPort)), badTLSCfg); badErr == nil {
		_ = badConn.Close()
		t.Fatalf("expected TLS handshake with wrong CA to fail")
	}

	// 5. frps_port 探测：放行当前监听的 bindPort，拒绝未由 frps 监听的端口
	occupiedLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer occupiedLn.Close()
	otherPort := occupiedLn.Addr().(*net.TCPAddr).Port

	probeBody, _ := json.Marshal(agentproto.ProbeRequest{
		Targets: []agentproto.ProbeTarget{
			{Port: frpsPort, Mode: agentproto.ProbeModeFRPSPort},
			{Port: otherPort, Mode: agentproto.ProbeModeFRPSPort},
			{IP: "127.0.0.1", Port: frpsPort, Mode: agentproto.ProbeModeFRPSPort},
		},
	})
	reqProbe, _ := http.NewRequest(http.MethodPost, baseURL+agentproto.PathProbe, bytes.NewReader(probeBody))
	reqProbe.Header.Set("Authorization", "Bearer "+pr.Token)
	resProbe, err := client.Do(reqProbe)
	if err != nil {
		t.Fatal(err)
	}
	var pOut agentproto.ProbeResponse
	_ = json.NewDecoder(resProbe.Body).Decode(&pOut)
	resProbe.Body.Close()
	if pOut.Results[0].Status != agentproto.ProbeStatusOpen {
		t.Fatalf("expected frps_port probe on bindPort to be open, got %+v", pOut.Results[0])
	}
	if pOut.Results[1].Status != agentproto.ProbeStatusRejected {
		t.Fatalf("expected frps_port probe on non-frps port to be rejected, got %+v", pOut.Results[1])
	}
	if pOut.Results[2].Status != agentproto.ProbeStatusRejected {
		t.Fatalf("expected frps_port probe with explicit IP to be rejected, got %+v", pOut.Results[2])
	}

	// 6. 推送占用的端口 -> 启动失败且自动回滚至原端口继续服务！
	badPortBody, _ := json.Marshal(agentproto.PutFRPSConfigRequest{
		Config: agentproto.FRPSConfig{BindPort: otherPort, LogLevel: "info"},
	})
	reqFail, _ := http.NewRequest(http.MethodPut, baseURL+agentproto.PathFRPSConfig, bytes.NewReader(badPortBody))
	reqFail.Header.Set("Authorization", "Bearer "+pr.Token)
	reqFail.Header.Set("If-Match", `"1"`)
	resFail, err := client.Do(reqFail)
	if err != nil {
		t.Fatal(err)
	}
	resFail.Body.Close()
	if resFail.StatusCode != http.StatusInternalServerError {
		t.Fatalf("expected 500 on occupied bindPort apply failure, got %d", resFail.StatusCode)
	}
	// 验证已自动回滚回 frpsPort 仍在运行且版本号仍为 1
	stAfter := frpsMgr.Status()
	if !stAfter.Running || stAfter.BindPort != frpsPort || stAfter.ConfigVersion != "1" {
		t.Fatalf("expected auto-rollback to running port %d version 1, got %+v", frpsPort, stAfter)
	}

	if strings.Contains(logBuf.String(), frpsSentinel) {
		t.Fatalf("frps token sentinel leaked into agent logs!")
	}
}

// TestConfirmTokenIdempotentAfterCommit 验证令牌提交后的幂等确认边界场景：
// confirm 在 agent 侧已提交生效但 HTTP 响应丢包时，ohmynet 重试 confirm 仍返回 200 OK，
// 同时未轮换过的初始 token 或已被淘汰的旧 token 绝不被 confirm 接受。
func TestConfirmTokenIdempotentAfterCommit(t *testing.T) {
	now := time.Date(2026, 12, 11, 10, 0, 0, 0, time.UTC)
	store, initCode, err := agentd.OpenStateStore(t.TempDir(), func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	clientID, tok1, err := store.Pair(initCode, "ohmynet-idem")
	if err != nil {
		t.Fatal(err)
	}
	// 从未轮换过的初始 token 调用 confirm 必须被拒绝
	if _, err := store.ConfirmToken(tok1); !errors.Is(err, agentd.ErrInvalidPendingToken) {
		t.Fatalf("expected unrotated initial token confirm to fail, got %v", err)
	}

	tok2, _, err := store.RotateToken(clientID)
	if err != nil {
		t.Fatal(err)
	}
	// 存在 pending 时，用旧 token 调 confirm 必须失败
	if _, err := store.ConfirmToken(tok1); !errors.Is(err, agentd.ErrInvalidPendingToken) {
		t.Fatalf("expected old token confirm to fail while pending exists, got %v", err)
	}
	// 第一次 confirm 成功
	if gotID, err := store.ConfirmToken(tok2); err != nil || gotID != clientID {
		t.Fatalf("first confirm failed: id=%q err=%v", gotID, err)
	}
	// 模拟响应丢包后的重试：用 tok2 再次 confirm 应幂等成功
	if gotID, err := store.ConfirmToken(tok2); err != nil || gotID != clientID {
		t.Fatalf("idempotent retry confirm failed: id=%q err=%v", gotID, err)
	}
	// 旧 token 依然被拒绝
	if _, err := store.ConfirmToken(tok1); !errors.Is(err, agentd.ErrInvalidPendingToken) {
		t.Fatalf("expected superseded old token confirm to fail, got %v", err)
	}
}

// TestNewServerEnforcesSingleConsistentStateStore 验证 ServerConfig.Store 与 ServerConfig.FRPS
// 绝不会造成 GET/CA 与 PUT 读写两份不同 StateStore 的分裂状态。
func TestNewServerEnforcesSingleConsistentStateStore(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	storeA, _, err := agentd.OpenStateStore(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	storeB, initCodeB, err := agentd.OpenStateStore(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	frpsB := agentd.NewFRPSManager(storeB, "127.0.0.1", logger)

	// 1. 传入指向不同 StateStore 的 Store 与 FRPS 时，NewServer 必须直接报错拒绝。
	if _, err := agentd.NewServer(agentd.ServerConfig{
		ListenAddr: "127.0.0.1:0",
		Logger:     logger,
		Store:      storeA,
		FRPS:       frpsB,
	}); err == nil {
		t.Fatalf("expected NewServer to reject mismatched Store and FRPS StateStore")
	}

	// 2. 传入内部 store 为 nil 的零值 FRPSManager 时，NewServer 必须拒绝。
	if _, err := agentd.NewServer(agentd.ServerConfig{
		ListenAddr: "127.0.0.1:0",
		Logger:     logger,
		FRPS:       &agentd.FRPSManager{},
	}); err == nil {
		t.Fatalf("expected NewServer to reject FRPSManager with nil StateStore")
	}

	// 3. 仅传入 FRPS（不传 Store，且 DataDir 指向另一空目录）时，NewServer 必须派生复用 FRPS 的同一 StateStore，
	//    保证 GET /v1/frps/config 与 PUT /v1/frps/config 读写完全一致。
	srv, err := agentd.NewServer(agentd.ServerConfig{
		DataDir:      t.TempDir(),
		ListenAddr:   "127.0.0.1:0",
		FRPSBindAddr: "127.0.0.1",
		Logger:       logger,
		OwnIPsFn:     func() []netip.Addr { return nil },
		HasFamilyFn:  func(ipv6 bool) bool { return !ipv6 },
		FRPS:         frpsB,
	})
	if err != nil {
		t.Fatalf("NewServer with FRPS only failed: %v", err)
	}
	if err := srv.Start(); err != nil {
		t.Fatalf("Start failed: %v", err)
	}
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_ = srv.Close(ctx)
	}()

	if srv.SPKIFingerprint() != storeB.SPKIFingerprint() {
		t.Fatalf("expected server to reuse FRPS StateStore SPKI %q, got %q", storeB.SPKIFingerprint(), srv.SPKIFingerprint())
	}

	client := newPinnedTestClient(t, srv.SPKIFingerprint())
	defer client.CloseIdleConnections()
	baseURL := "https://" + srv.Addr()
	pairBody, _ := json.Marshal(agentproto.PairRequest{PairCode: initCodeB})
	resp, err := client.Post(baseURL+agentproto.PathPair, "application/json", bytes.NewReader(pairBody))
	if err != nil {
		t.Fatalf("pair against derived store failed: %v", err)
	}
	var pr agentproto.PairResponse
	_ = json.NewDecoder(resp.Body).Decode(&pr)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || pr.Token == "" {
		t.Fatalf("expected pair with storeB initCode to succeed, got status=%d", resp.StatusCode)
	}

	freeLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	frpsPort := freeLn.Addr().(*net.TCPAddr).Port
	_ = freeLn.Close()

	authTok := "consistent-store-token-01"
	putBody, _ := json.Marshal(agentproto.PutFRPSConfigRequest{
		Config:    agentproto.FRPSConfig{BindPort: frpsPort, LogLevel: "info"},
		AuthToken: &authTok,
	})
	putReq, _ := http.NewRequest(http.MethodPut, baseURL+agentproto.PathFRPSConfig, bytes.NewReader(putBody))
	putReq.Header.Set("Authorization", "Bearer "+pr.Token)
	putReq.Header.Set("If-Match", `"0"`)
	putResp, err := client.Do(putReq)
	if err != nil {
		t.Fatalf("PUT frps config failed: %v", err)
	}
	putResp.Body.Close()
	if putResp.StatusCode != http.StatusOK {
		t.Fatalf("expected PUT frps config 200, got %d", putResp.StatusCode)
	}

	getReq, _ := http.NewRequest(http.MethodGet, baseURL+agentproto.PathFRPSConfig, nil)
	getReq.Header.Set("Authorization", "Bearer "+pr.Token)
	getResp, err := client.Do(getReq)
	if err != nil {
		t.Fatalf("GET frps config failed: %v", err)
	}
	var gotCfg agentproto.GetFRPSConfigResponse
	_ = json.NewDecoder(getResp.Body).Decode(&gotCfg)
	getResp.Body.Close()
	if getResp.StatusCode != http.StatusOK || !gotCfg.Configured || !gotCfg.AuthTokenSet || gotCfg.Config.BindPort != frpsPort || gotCfg.Version != "1" {
		t.Fatalf("expected GET frps config to reflect PUT on same store (port=%d ver=1), got status=%d resp=%+v", frpsPort, getResp.StatusCode, gotCfg)
	}
}
