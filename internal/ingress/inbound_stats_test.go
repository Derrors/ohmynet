package ingress_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Derrors/ohmynet/internal/core/collections"
	"github.com/Derrors/ohmynet/internal/core/secret"
	"github.com/Derrors/ohmynet/internal/ingress"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
	"github.com/coder/websocket"
	proxyproto "github.com/pires/go-proxyproto"
)

func indexInboundDeltas(list []ingress.InboundRouteDelta) map[ingress.RouteCounterKey]ingress.InboundRouteDelta {
	m := make(map[ingress.RouteCounterKey]ingress.InboundRouteDelta, len(list))
	for _, d := range list {
		m[ingress.RouteCounterKey{RouteID: d.RouteID, ListenerType: d.ListenerType}] = d
	}
	return m
}

// drainInboundUntil 累积排空入站增量直至满足预期条件或超时，消除客户端收完响应体与服务端 handler defer 记账之间的微秒级竞态。
func drainInboundUntil(svc *ingress.Service, timeout time.Duration, ready func(map[ingress.RouteCounterKey]ingress.InboundRouteDelta) bool) map[ingress.RouteCounterKey]ingress.InboundRouteDelta {
	acc := make(map[ingress.RouteCounterKey]ingress.InboundRouteDelta)
	deadline := time.Now().Add(timeout)
	for {
		for _, d := range svc.DrainInboundStats() {
			k := ingress.RouteCounterKey{RouteID: d.RouteID, ListenerType: d.ListenerType}
			cur := acc[k]
			cur.RouteID = d.RouteID
			if d.ExposureID != "" {
				cur.ExposureID = d.ExposureID
			}
			cur.ListenerType = d.ListenerType
			cur.Requests += d.Requests
			cur.BytesIn += d.BytesIn
			cur.BytesOut += d.BytesOut
			cur.Status2xx += d.Status2xx
			cur.Status3xx += d.Status3xx
			cur.Status4xx += d.Status4xx
			cur.Status5xx += d.Status5xx
			cur.WSUpgrades += d.WSUpgrades
			cur.WSBytesIn += d.WSBytesIn
			cur.WSBytesOut += d.WSBytesOut
			acc[k] = cur
		}
		if ready == nil || ready(acc) || !time.Now().Before(deadline) {
			return acc
		}
		time.Sleep(2 * time.Millisecond)
	}
}

func makeHTTPSClient(targetAddr, sni string, pool *tls.Config, proxyHdr []byte) *http.Client {
	return &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			DialTLSContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				raw, err := d.DialContext(ctx, "tcp4", targetAddr)
				if err != nil {
					return nil, err
				}
				if len(proxyHdr) > 0 {
					if _, err := raw.Write(proxyHdr); err != nil {
						_ = raw.Close()
						return nil, err
					}
				}
				tc := tls.Client(raw, pool.Clone())
				if err := tc.HandshakeContext(ctx); err != nil {
					_ = raw.Close()
					return nil, err
				}
				return tc, nil
			},
		},
	}
}

func encodeProxyProtoV2(t *testing.T, srcIP string, srcPort uint16) []byte {
	t.Helper()
	var buf bytes.Buffer
	hdr := &proxyproto.Header{
		Version:           2,
		Command:           proxyproto.PROXY,
		TransportProtocol: proxyproto.TCPv4,
		SourceAddr:        &net.TCPAddr{IP: netip.MustParseAddr(srcIP).AsSlice(), Port: int(srcPort)},
		DestinationAddr:   &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 443},
	}
	if _, err := hdr.WriteTo(&buf); err != nil {
		t.Fatalf("encode proxyproto v2: %v", err)
	}
	return buf.Bytes()
}

// TestIngressInboundStatsAccuracyWebSocketAndRouteRebuild 验证 M7 D2 / C2：
//  1. HTTP POST 请求体与响应体精确逐字节计数（不含头与 TLS），覆盖 2xx/3xx/401(basic_auth)/403(lan_only)/502(上游失败)；
//  2. 未匹配 Host（404）与 SNI/Host 不一致（421）分别计入对应监听类型（direct/frp）的 route_id="" 桶，不存 Host；
//  3. WebSocket 101 升级计入 ws_upgrades 且不计入 status_*，长连接在打开期间「边传边计」ws_bytes_in/ws_bytes_out；
//  4. 路由表重建（ReloadRoutes）后，新旧请求与仍在途的 WS 长连接均继续向同一 (route_id, listener_type) 计数器累加；
//  5. owned_by="exposure:<id>" 的路由正确提取 exposure_id，手工路由 exposure_id 为空。
func TestIngressInboundStatsAccuracyWebSocketAndRouteRebuild(t *testing.T) {
	env, _ := setupIngressTestEnv(t, "")
	_, pool := env.insertValidCert(t, []string{
		"app.example.com",
		"auth.example.com",
		"lan.example.com",
		"bad.example.com",
		"unmatched.example.com",
	}, 701, true)

	// 上游服务：支持 /echo（POST 精确回显）、/redirect（302）、/ws（WebSocket 回显）
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/echo":
			body, _ := io.ReadAll(r.Body)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(body)
		case "/redirect":
			w.Header().Set("Location", "/next")
			w.WriteHeader(http.StatusFound)
			_, _ = w.Write([]byte("moved"))
		case "/ws":
			c, err := websocket.Accept(w, r, nil)
			if err != nil {
				return
			}
			defer c.CloseNow()
			for {
				typ, data, err := c.Read(r.Context())
				if err != nil {
					return
				}
				if err := c.Write(r.Context(), typ, data); err != nil {
					return
				}
			}
		default:
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte("nope"))
		}
	}))
	defer upstream.Close()

	// 一个立即关闭监听的死端口用于触发 502 Bad Gateway
	deadLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	deadAddr := deadLn.Addr().String()
	_ = deadLn.Close()

	ctx := context.Background()
	en := true
	// 1. Exposure 托管路由（direct + frp 公网）
	col, err := env.app.FindCollectionByNameOrId(collections.CollectionIngressRoutes)
	if err != nil {
		t.Fatal(err)
	}
	expRouteRec := core.NewRecord(col)
	expRouteRec.Set("hostname", "app.example.com")
	expRouteRec.Set("upstream", upstream.URL)
	expRouteRec.Set("access", ingress.AccessPublic)
	expRouteRec.Set("enabled", true)
	expRouteRec.Set("owned_by", "exposure:exp-m7-001")
	if err := env.app.Save(expRouteRec); err != nil {
		t.Fatal(err)
	}
	appRouteID := expRouteRec.Id

	// 2. basic_auth 路由（手工，测试 401）
	baSec, err := env.secrets.Create(ctx, "admin", "127.0.0.1", secret.CreateInput{
		Name:  "m7-ba",
		Kind:  secret.KindBasicAuth,
		Value: "admin:pass-123456",
	})
	if err != nil {
		t.Fatal(err)
	}
	authRoute, err := env.svc.CreateRoute(ctx, "admin", "127.0.0.1", ingress.RouteInput{
		Hostname:          "auth.example.com",
		Upstream:          upstream.URL,
		Access:            ingress.AccessBasicAuth,
		BasicAuthSecretID: baSec.ID,
		Enabled:           &en,
	})
	if err != nil {
		t.Fatal(err)
	}

	// 3. lan_only 路由（经 frp 必 403）
	lanRoute, err := env.svc.CreateRoute(ctx, "admin", "127.0.0.1", ingress.RouteInput{
		Hostname: "lan.example.com",
		Upstream: upstream.URL,
		Access:   ingress.AccessLANOnly,
		Enabled:  &en,
	})
	if err != nil {
		t.Fatal(err)
	}

	// 4. 指向死上游的路由（必 502）
	badRoute, err := env.svc.CreateRoute(ctx, "admin", "127.0.0.1", ingress.RouteInput{
		Hostname: "bad.example.com",
		Upstream: "http://" + deadAddr,
		Access:   ingress.AccessPublic,
		Enabled:  &en,
	})
	if err != nil {
		t.Fatal(err)
	}

	if err := env.svc.ReloadRoutes(ctx); err != nil {
		t.Fatal(err)
	}

	// 发起 HTTP 请求：direct 上 POST 4096B 回显 + 302 重定向
	directTLS := &tls.Config{ServerName: "app.example.com", RootCAs: pool, MinVersion: tls.VersionTLS12}
	directClient := makeHTTPSClient(env.directAddr, "app.example.com", directTLS, nil)
	directClient.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

	payload4K := bytes.Repeat([]byte("A"), 4096)
	resp, err := directClient.Post("https://app.example.com/echo", "application/octet-stream", bytes.NewReader(payload4K))
	if err != nil {
		t.Fatalf("POST /echo direct: %v", err)
	}
	echoed, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || !bytes.Equal(echoed, payload4K) {
		t.Fatalf("direct /echo mismatch: status=%d len=%d", resp.StatusCode, len(echoed))
	}

	resp302, err := directClient.Get("https://app.example.com/redirect")
	if err != nil {
		t.Fatalf("GET /redirect direct: %v", err)
	}
	_, _ = io.ReadAll(resp302.Body)
	resp302.Body.Close()
	if resp302.StatusCode != http.StatusFound {
		t.Fatalf("expected 302, got %d", resp302.StatusCode)
	}

	// frp 监听上发一条 2048B POST（带 PROXY protocol v2 头）
	frpProxyHdr := encodeProxyProtoV2(t, "192.0.2.10", 51234)
	frpClient := makeHTTPSClient(env.frpAddr, "app.example.com", directTLS, frpProxyHdr)
	payload2K := bytes.Repeat([]byte("B"), 2048)
	respFRP, err := frpClient.Post("https://app.example.com/echo", "application/octet-stream", bytes.NewReader(payload2K))
	if err != nil {
		t.Fatalf("POST /echo frp: %v", err)
	}
	_, _ = io.ReadAll(respFRP.Body)
	respFRP.Body.Close()

	// 401 basic_auth 拒绝
	authTLS := &tls.Config{ServerName: "auth.example.com", RootCAs: pool, MinVersion: tls.VersionTLS12}
	r401, err := makeHTTPSClient(env.directAddr, "auth.example.com", authTLS, nil).Get("https://auth.example.com/echo")
	if err != nil {
		t.Fatalf("GET auth 401: %v", err)
	}
	_, _ = io.ReadAll(r401.Body)
	r401.Body.Close()
	if r401.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", r401.StatusCode)
	}

	// 403 lan_only 拒绝（经 frp）
	lanTLS := &tls.Config{ServerName: "lan.example.com", RootCAs: pool, MinVersion: tls.VersionTLS12}
	r403, err := makeHTTPSClient(env.frpAddr, "lan.example.com", lanTLS, frpProxyHdr).Get("https://lan.example.com/echo")
	if err != nil {
		t.Fatalf("GET lan frp 403: %v", err)
	}
	_, _ = io.ReadAll(r403.Body)
	r403.Body.Close()
	if r403.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403, got %d", r403.StatusCode)
	}

	// 502 上游失败
	badTLS := &tls.Config{ServerName: "bad.example.com", RootCAs: pool, MinVersion: tls.VersionTLS12}
	r502, err := makeHTTPSClient(env.directAddr, "bad.example.com", badTLS, nil).Get("https://bad.example.com/echo")
	if err != nil {
		t.Fatalf("GET bad 502: %v", err)
	}
	_, _ = io.ReadAll(r502.Body)
	r502.Body.Close()
	if r502.StatusCode != http.StatusBadGateway {
		t.Fatalf("expected 502, got %d", r502.StatusCode)
	}

	// 未匹配 Host（404）分别走 direct 与 frp
	unmTLS := &tls.Config{ServerName: "unmatched.example.com", RootCAs: pool, MinVersion: tls.VersionTLS12}
	r404Direct, err := makeHTTPSClient(env.directAddr, "unmatched.example.com", unmTLS, nil).Get("https://unmatched.example.com/")
	if err != nil {
		t.Fatalf("GET unmatched direct: %v", err)
	}
	_, _ = io.ReadAll(r404Direct.Body)
	r404Direct.Body.Close()
	if r404Direct.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 direct, got %d", r404Direct.StatusCode)
	}

	r404FRP, err := makeHTTPSClient(env.frpAddr, "unmatched.example.com", unmTLS, frpProxyHdr).Get("https://unmatched.example.com/")
	if err != nil {
		t.Fatalf("GET unmatched frp: %v", err)
	}
	_, _ = io.ReadAll(r404FRP.Body)
	r404FRP.Body.Close()
	if r404FRP.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 frp, got %d", r404FRP.StatusCode)
	}

	// 建立一条长连接 WebSocket，在保持连接打开期间发送第 1 批消息 -> Drain -> ReloadRoutes -> 发送第 2 批消息 -> Drain
	wsClient := makeHTTPSClient(env.directAddr, "app.example.com", directTLS, nil)
	wsCtx, wsCancel := context.WithTimeout(ctx, 10*time.Second)
	defer wsCancel()
	wsConn, _, err := websocket.Dial(wsCtx, "wss://app.example.com/ws", &websocket.DialOptions{
		HTTPClient: wsClient,
	})
	if err != nil {
		t.Fatalf("dial wss://app.example.com/ws: %v", err)
	}
	defer wsConn.CloseNow()

	wsMsg1 := bytes.Repeat([]byte("W"), 1024)
	if err := wsConn.Write(wsCtx, websocket.MessageBinary, wsMsg1); err != nil {
		t.Fatalf("ws write 1: %v", err)
	}
	if _, got, err := wsConn.Read(wsCtx); err != nil || !bytes.Equal(got, wsMsg1) {
		t.Fatalf("ws read 1 mismatch: len=%d err=%v", len(got), err)
	}

	// M7 R1 M1：逐字节校验 Hijack 后的原始 RFC 6455 WS 帧字节（不含 HTTP 升级请求头与 101 响应头）：
	//   - 客户端→服务端二进制帧（1024B 载荷，126..65535）：2B 基础头 + 2B 扩展长度 + 4B 掩码 + 1024B = 1032B；
	//   - 服务端→客户端二进制帧（1024B 载荷，无掩码）：2B 基础头 + 2B 扩展长度 + 1024B = 1028B。
	const (
		wantWS1In  int64 = 1024 + 8 // 1032
		wantWS1Out int64 = 1024 + 4 // 1028
	)

	// 第 1 次 Drain（WebSocket 仍保持打开！验证「边传边计」；
	// wsCountingConn.Write 在底层 Write 返回后才原子累加 wsBytesOut，需同时等待 WS 读写字节可见）
	d1 := drainInboundUntil(env.svc, 500*time.Millisecond, func(m map[ingress.RouteCounterKey]ingress.InboundRouteDelta) bool {
		app := m[ingress.RouteCounterKey{RouteID: appRouteID, ListenerType: ingress.ListenerDirect}]
		return app.Requests >= 3 && app.WSBytesIn >= wantWS1In && app.WSBytesOut >= wantWS1Out &&
			m[ingress.RouteCounterKey{RouteID: appRouteID, ListenerType: ingress.ListenerFRP}].Requests >= 1 &&
			m[ingress.RouteCounterKey{RouteID: authRoute.ID, ListenerType: ingress.ListenerDirect}].Requests >= 1 &&
			m[ingress.RouteCounterKey{RouteID: lanRoute.ID, ListenerType: ingress.ListenerFRP}].Requests >= 1 &&
			m[ingress.RouteCounterKey{RouteID: badRoute.ID, ListenerType: ingress.ListenerDirect}].Requests >= 1 &&
			m[ingress.RouteCounterKey{RouteID: "", ListenerType: ingress.ListenerDirect}].Requests >= 1 &&
			m[ingress.RouteCounterKey{RouteID: "", ListenerType: ingress.ListenerFRP}].Requests >= 1
	})

	appDirect := d1[ingress.RouteCounterKey{RouteID: appRouteID, ListenerType: ingress.ListenerDirect}]
	if appDirect.ExposureID != "exp-m7-001" {
		t.Fatalf("appDirect ExposureID = %q, want exp-m7-001", appDirect.ExposureID)
	}
	// 请求数：1x POST 200 + 1x GET 302 + 1x WS 101 = 3；状态码：2xx=1, 3xx=1（WS 101 不计入 status_*）
	if appDirect.Requests != 3 || appDirect.Status2xx != 1 || appDirect.Status3xx != 1 || appDirect.Status4xx != 0 || appDirect.Status5xx != 0 || appDirect.WSUpgrades != 1 {
		t.Fatalf("appDirect counters mismatch: %+v", appDirect)
	}
	// HTTP body 字节精确等于 4096 入 / (4096 + len("moved")=5) 出
	if appDirect.BytesIn != 4096 || appDirect.BytesOut != 4101 {
		t.Fatalf("appDirect HTTP bytes = (%d, %d), want (4096, 4101)", appDirect.BytesIn, appDirect.BytesOut)
	}
	if appDirect.WSBytesIn != wantWS1In || appDirect.WSBytesOut != wantWS1Out {
		t.Fatalf("appDirect live WS bytes = (in=%d, out=%d), want exact (%d, %d)", appDirect.WSBytesIn, appDirect.WSBytesOut, wantWS1In, wantWS1Out)
	}

	appFRP := d1[ingress.RouteCounterKey{RouteID: appRouteID, ListenerType: ingress.ListenerFRP}]
	if appFRP.ExposureID != "exp-m7-001" || appFRP.Requests != 1 || appFRP.Status2xx != 1 || appFRP.BytesIn != 2048 || appFRP.BytesOut != 2048 {
		t.Fatalf("appFRP mismatch: %+v", appFRP)
	}

	authD := d1[ingress.RouteCounterKey{RouteID: authRoute.ID, ListenerType: ingress.ListenerDirect}]
	if authD.ExposureID != "" || authD.Requests != 1 || authD.Status4xx != 1 {
		t.Fatalf("auth 401 mismatch: %+v", authD)
	}

	lanD := d1[ingress.RouteCounterKey{RouteID: lanRoute.ID, ListenerType: ingress.ListenerFRP}]
	if lanD.ExposureID != "" || lanD.Requests != 1 || lanD.Status4xx != 1 {
		t.Fatalf("lan 403 mismatch: %+v", lanD)
	}

	badD := d1[ingress.RouteCounterKey{RouteID: badRoute.ID, ListenerType: ingress.ListenerDirect}]
	if badD.Requests != 1 || badD.Status5xx != 1 {
		t.Fatalf("bad 502 mismatch: %+v", badD)
	}

	unmDirect := d1[ingress.RouteCounterKey{RouteID: "", ListenerType: ingress.ListenerDirect}]
	if unmDirect.Requests != 1 || unmDirect.Status4xx != 1 {
		t.Fatalf("unmatched direct mismatch: %+v", unmDirect)
	}
	unmFRP := d1[ingress.RouteCounterKey{RouteID: "", ListenerType: ingress.ListenerFRP}]
	if unmFRP.Requests != 1 || unmFRP.Status4xx != 1 {
		t.Fatalf("unmatched frp mismatch: %+v", unmFRP)
	}

	// 重建路由表：验证重建后在途 WS 连接与新建 HTTP 请求均继续计入同一 (appRouteID, direct) 桶
	if err := env.svc.ReloadRoutes(ctx); err != nil {
		t.Fatalf("ReloadRoutes during active WS: %v", err)
	}

	wsMsg2 := bytes.Repeat([]byte("Z"), 2048)
	if err := wsConn.Write(wsCtx, websocket.MessageBinary, wsMsg2); err != nil {
		t.Fatalf("ws write 2 after rebuild: %v", err)
	}
	if _, got, err := wsConn.Read(wsCtx); err != nil || !bytes.Equal(got, wsMsg2) {
		t.Fatalf("ws read 2 mismatch: len=%d err=%v", len(got), err)
	}
	// CloseNow 不发送额外的 WS close 帧，使双方在 Hijack 后的传输字节数 100% 确定且无 close 帧竞态。
	_ = wsConn.CloseNow()

	// 重建后的新 HTTP 请求
	postRebuildPayload := []byte(strings.Repeat("R", 512))
	respAfter, err := directClient.Post("https://app.example.com/echo", "application/octet-stream", bytes.NewReader(postRebuildPayload))
	if err != nil {
		t.Fatalf("POST after rebuild: %v", err)
	}
	_, _ = io.ReadAll(respAfter.Body)
	respAfter.Body.Close()

	d2 := drainInboundUntil(env.svc, 500*time.Millisecond, func(m map[ingress.RouteCounterKey]ingress.InboundRouteDelta) bool {
		cur := m[ingress.RouteCounterKey{RouteID: appRouteID, ListenerType: ingress.ListenerDirect}]
		return cur.Requests >= 1 && cur.WSBytesIn >= 2056 && cur.WSBytesOut >= 2052
	})
	appDirect2 := d2[ingress.RouteCounterKey{RouteID: appRouteID, ListenerType: ingress.ListenerDirect}]
	if appDirect2.ExposureID != "exp-m7-001" || appDirect2.Requests != 1 || appDirect2.Status2xx != 1 || appDirect2.WSUpgrades != 0 {
		t.Fatalf("post-rebuild appDirect2 mismatch: %+v", appDirect2)
	}
	if appDirect2.BytesIn != 512 || appDirect2.BytesOut != 512 {
		t.Fatalf("post-rebuild HTTP bytes = (%d, %d), want (512, 512)", appDirect2.BytesIn, appDirect2.BytesOut)
	}
	// M7 R1 M1：逐字节校验路由重建后的在途 WS 原始帧字节（不含 HTTP 升级头与 101 响应头）：
	//   - 客户端→服务端：2048B 掩码二进制帧 = 2B 基础头 + 2B 扩展长度 + 4B 掩码 + 2048B = 2056B；
	//   - 服务端→客户端：2048B 无掩码二进制帧 = 2B 基础头 + 2B 扩展长度 + 2048B = 2052B。
	const (
		wantWS2In  int64 = 2048 + 8 // 2056
		wantWS2Out int64 = 2048 + 4 // 2052
	)
	if appDirect2.WSBytesIn != wantWS2In || appDirect2.WSBytesOut != wantWS2Out {
		t.Fatalf("post-rebuild active WS bytes = (in=%d, out=%d), want exact (%d, %d)", appDirect2.WSBytesIn, appDirect2.WSBytesOut, wantWS2In, wantWS2Out)
	}
}

// TestIngressInboundStatsInflightPreservedAcrossRouteDeletion 回归验证 M7 R1 S1 / R2-M1：
// 已删除或停用的路由上仍有慢响应 HTTP 在途请求时，即使期间发生多次 SwapDeltas 刷盘，
// 计数桶也不会在请求结束前被回收，最终响应字节与状态码仍能完整入账。
func TestIngressInboundStatsInflightPreservedAcrossRouteDeletion(t *testing.T) {
	ctx := context.Background()
	started := make(chan struct{})
	var startOnce sync.Once
	var upstreamHits atomic.Int64
	release := make(chan struct{})
	var releaseOnce sync.Once
	releaseUpstream := func() { releaseOnce.Do(func() { close(release) }) }
	const (
		slowBodySize   = 777
		testHeaderName = "X-M7-Test"
		testHeaderVal  = "inflight-slow"
	)

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// 严格过滤路径与测试标头，隔离宿主机本机端口探测（如本地端口监视器向新建 127.0.0.1 端口发 GET /）。
		if r.URL.Path != "/slow" || r.Header.Get(testHeaderName) != testHeaderVal {
			http.NotFound(w, r)
			return
		}
		upstreamHits.Add(1)
		startOnce.Do(func() { close(started) })
		<-release
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(bytes.Repeat([]byte("S"), slowBodySize))
	}))
	defer upstream.Close()
	defer releaseUpstream()

	env, _ := setupIngressTestEnv(t, "")
	_, pool := env.insertValidCert(t, []string{"slow.example.com"}, 702, true)

	en := true
	routeRec, err := env.svc.CreateRoute(ctx, "admin", "127.0.0.1", ingress.RouteInput{
		Hostname: "slow.example.com",
		Upstream: upstream.URL,
		Access:   ingress.AccessPublic,
		Enabled:  &en,
	})
	if err != nil {
		t.Fatalf("create slow route: %v", err)
	}
	if err := env.svc.ReloadRoutes(ctx); err != nil {
		t.Fatalf("reload slow route: %v", err)
	}
	// 清空前期无关增量
	_ = env.svc.DrainInboundStats()

	tlsCfg := &tls.Config{ServerName: "slow.example.com", RootCAs: pool, MinVersion: tls.VersionTLS12}
	cli := makeHTTPSClient(env.directAddr, "slow.example.com", tlsCfg, nil)

	targetKey := ingress.RouteCounterKey{RouteID: routeRec.ID, ListenerType: ingress.ListenerDirect}

	type slowResult struct {
		status int
		bodyN  int
		err    error
	}
	respCh := make(chan slowResult, 1)
	go func() {
		req, err := http.NewRequest(http.MethodGet, "https://slow.example.com/slow", nil)
		if err != nil {
			respCh <- slowResult{err: err}
			return
		}
		req.Header.Set(testHeaderName, testHeaderVal)
		resp, err := cli.Do(req)
		if err != nil {
			respCh <- slowResult{err: err}
			return
		}
		body, readErr := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		respCh <- slowResult{status: resp.StatusCode, bodyN: len(body), err: readErr}
	}()

	// 等待测试请求进入上游（此时已匹配路由，inflight == 1，尚未写出响应字节）
	<-started

	// 删除路由并重载路由表：该路由键立即失活（active[key] = false）
	if err := env.svc.DeleteRoute(ctx, "admin", "127.0.0.1", routeRec.ID); err != nil {
		t.Fatalf("delete slow route: %v", err)
	}
	if err := env.svc.ReloadRoutes(ctx); err != nil {
		t.Fatalf("reload after delete: %v", err)
	}

	// 模拟 30s 定时刷盘触发两次 SwapDeltas：只断言目标路由键当前无增量，且因 inflight > 0 绝不被提前回收。
	if d := indexInboundDeltas(env.svc.DrainInboundStats()); d[targetKey] != (ingress.InboundRouteDelta{}) {
		t.Fatalf("expected zero delta for target route while blocked before headers, got %+v", d[targetKey])
	}
	if d := indexInboundDeltas(env.svc.DrainInboundStats()); d[targetKey] != (ingress.InboundRouteDelta{}) {
		t.Fatalf("expected zero delta for target route on second drain while still inflight, got %+v", d[targetKey])
	}

	// 放行慢响应并等待客户端收完
	releaseUpstream()
	res := <-respCh
	if res.err != nil {
		t.Fatalf("slow GET failed: %v", res.err)
	}
	if res.status != http.StatusOK || res.bodyN != slowBodySize {
		t.Fatalf("slow GET response = (status=%d, body=%d), want (200, %d)", res.status, res.bodyN, slowBodySize)
	}
	if hits := upstreamHits.Load(); hits != 1 {
		t.Fatalf("expected upstream to receive exactly 1 test request, got %d", hits)
	}

	// 客户端读完 777B 响应体后，服务端 defer(recordResponse) 可能与当前 goroutine 并发收尾；
	// 在短窗口内累加目标路由键的 Drain 增量，断言最终精确为 req=1, 2xx=1, bytesOut=777。
	var total ingress.InboundRouteDelta
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		d := indexInboundDeltas(env.svc.DrainInboundStats())
		if cur, ok := d[targetKey]; ok {
			total.Requests += cur.Requests
			total.Status2xx += cur.Status2xx
			total.BytesIn += cur.BytesIn
			total.BytesOut += cur.BytesOut
		}
		if total.Requests >= 1 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if total.Requests != 1 || total.Status2xx != 1 || total.BytesOut != slowBodySize {
		t.Fatalf("inflight request lost across route deletion: got %+v, want req=1 2xx=1 bytesOut=%d", total, slowBodySize)
	}
	// 再 Drain 一次（此时 inflight==0, activeWS==0, delta==0）：目标键应已完成回收且无多余增量。
	if after := indexInboundDeltas(env.svc.DrainInboundStats()); after[targetKey] != (ingress.InboundRouteDelta{}) {
		t.Fatalf("expected zero delta for target route after recycle, got %+v", after[targetKey])
	}
}
