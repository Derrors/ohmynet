package server_test

// 按设备订阅 (/sub/{token}) 的并发轮换、限速防护、路径脱敏、Content-Disposition 与已部署记录清理安全测试。

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Derrors/ohmynet/internal/core/collections"
	"github.com/Derrors/ohmynet/internal/core/server"
	"github.com/Derrors/ohmynet/internal/proxy"

	"ganigeorgiev.com/pocketbase/pocketbase/apis"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

func fetchDeviceSub(t *testing.T, h http.Handler, token string) (int, string) {
	t.Helper()
	return fetchDeviceSubFromIP(t, h, token, "192.168.1.50:40000")
}

func fetchDeviceSubFromIP(t *testing.T, h http.Handler, token, remoteAddr string) (int, string) {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/sub/"+token, nil)
	req.RemoteAddr = remoteAddr
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec.Code, rec.Body.String()
}

func createTestDeviceSub(t *testing.T, e *fullModeTestEnv, name string) *proxy.DeviceSubscriptionWithTokenDTO {
	t.Helper()
	sub, err := e.svcs.Proxy.CreateDeviceSubscription(e.ctx, "admin1", "192.0.2.1", e.instID, proxy.DeviceSubscriptionInput{Name: name})
	if err != nil {
		t.Fatalf("CreateDeviceSubscription: %v", err)
	}
	return sub
}

func proxyApplyStateDeployedRef(app core.App, instanceID string) string {
	rec, err := app.FindFirstRecordByData(collections.CollectionProxyInstanceSettings, "instance", instanceID)
	if err != nil || rec == nil {
		return ""
	}
	var st struct {
		DeployedRef string `json:"deployed_ref"`
	}
	_ = rec.UnmarshalJSONField("last_apply_state", &st)
	return st.DeployedRef
}

// 并发拉取在编译后、定向统计更新前发生轮换时，本次并发拉取影响 0 行必须返回 404 且绝不复活旧 token。
func TestDeviceSubFetchDoesNotReviveRotatedToken(t *testing.T) {
	t.Parallel()
	e := setupFullModeServerEnv(t)
	sub := createTestDeviceSub(t, e, "phone-rotate")
	h := proxy.WrapSubHTTPHandler(nil, e.svcs.Proxy, nil)
	if code, _ := fetchDeviceSub(t, h, sub.Token); code != http.StatusOK {
		t.Fatalf("baseline fetch: %d", code)
	}

	var armed atomic.Bool
	armed.Store(true)
	var newToken string
	e.svcs.Proxy.SetBeforeSubFetchUpdateHookForTest(func(subID string) {
		if subID == sub.ID && armed.CompareAndSwap(true, false) {
			rot, err := e.svcs.Proxy.RotateDeviceSubscription(e.ctx, "admin1", "192.0.2.1", sub.ID)
			if err != nil {
				t.Errorf("rotate inside window: %v", err)
			} else {
				newToken = rot.Token
			}
		}
	})
	defer e.svcs.Proxy.SetBeforeSubFetchUpdateHookForTest(nil)

	if code, _ := fetchDeviceSub(t, h, sub.Token); code != http.StatusNotFound {
		t.Fatalf("racing fetch after concurrent rotate expected 404, got %d", code)
	}
	if newToken == "" {
		t.Fatalf("expected rotate hook to run during fetch window")
	}
	oldCode, _ := fetchDeviceSub(t, h, sub.Token)
	newCode, _ := fetchDeviceSub(t, h, newToken)
	if oldCode != http.StatusNotFound || newCode != http.StatusOK {
		t.Errorf("token rotation invariant violated: old token -> %d (want 404), new token -> %d (want 200)", oldCode, newCode)
	}
}

// 并发拉取在编译后、定向统计更新前订阅被停用，必须返回 404 且绝不把 enabled 改回 true。
func TestDeviceSubFetchDoesNotReviveDisabledSub(t *testing.T) {
	t.Parallel()
	e := setupFullModeServerEnv(t)
	sub := createTestDeviceSub(t, e, "tablet-disable")
	h := proxy.WrapSubHTTPHandler(nil, e.svcs.Proxy, nil)

	var armed atomic.Bool
	armed.Store(true)
	disabled := false
	e.svcs.Proxy.SetBeforeSubFetchUpdateHookForTest(func(subID string) {
		if subID == sub.ID && armed.CompareAndSwap(true, false) {
			if _, err := e.svcs.Proxy.UpdateDeviceSubscription(e.ctx, "admin1", "192.0.2.1", sub.ID, proxy.DeviceSubscriptionInput{
				Name: "tablet-disable", Enabled: &disabled,
			}); err != nil {
				t.Errorf("disable inside window: %v", err)
			}
		}
	})
	defer e.svcs.Proxy.SetBeforeSubFetchUpdateHookForTest(nil)

	if code, _ := fetchDeviceSub(t, h, sub.Token); code != http.StatusNotFound {
		t.Fatalf("racing fetch after concurrent disable expected 404, got %d", code)
	}
	r, err := e.app.FindRecordById(collections.CollectionProxyDeviceSubscriptions, sub.ID)
	if err != nil {
		t.Fatal(err)
	}
	code, _ := fetchDeviceSub(t, h, sub.Token)
	if code != http.StatusNotFound || r.GetBool("enabled") {
		t.Errorf("subscription disabled by admin must stay disabled (enabled=%v, code=%d)", r.GetBool("enabled"), code)
	}
}

// 真实并发压力：持续用旧 token 拉取的同时执行轮换，旧 token 不得复活、新 token 必须可用。
func TestDeviceSubFetchRotateRaceStress(t *testing.T) {
	t.Parallel()
	e := setupFullModeServerEnv(t)
	h := proxy.WrapSubHTTPHandler(nil, e.svcs.Proxy, nil)
	revived := 0
	const rounds = 20
	for i := 0; i < rounds; i++ {
		sub := createTestDeviceSub(t, e, "stress-"+string(rune('a'+i)))
		bgAddr := fmt.Sprintf("192.168.1.%d:40000", 10+i)
		verifyAddr := fmt.Sprintf("192.168.1.%d:40000", 100+i)
		var wg sync.WaitGroup
		stop := make(chan struct{})
		for g := 0; g < 4; g++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for {
					select {
					case <-stop:
						return
					default:
					}
					req := httptest.NewRequest(http.MethodGet, "/sub/"+sub.Token, nil)
					req.RemoteAddr = bgAddr
					h.ServeHTTP(httptest.NewRecorder(), req)
				}
			}()
		}
		rot, err := e.svcs.Proxy.RotateDeviceSubscription(e.ctx, "admin1", "192.0.2.1", sub.ID)
		close(stop)
		wg.Wait()
		if err != nil {
			t.Fatal(err)
		}
		oldCode, _ := fetchDeviceSubFromIP(t, h, sub.Token, verifyAddr)
		newCode, _ := fetchDeviceSubFromIP(t, h, rot.Token, verifyAddr)
		if oldCode == http.StatusOK || newCode != http.StatusOK {
			revived++
		}
	}
	if revived > 0 {
		t.Errorf("token rotation violated under real concurrency in %d/%d rounds", revived, rounds)
	}
}

// Apply 成功但加密写入已部署记录失败时，故障恢复后 /sub 必须经由哈希补建下发新规则而非永久下发旧内容。
func TestDeviceSubDeployedArtifactSaveFailureRecoversViaHashRebuild(t *testing.T) {
	t.Parallel()
	e := setupFullModeServerEnv(t)
	sub := createTestDeviceSub(t, e, "stale-check")
	h := proxy.WrapSubHTTPHandler(nil, e.svcs.Proxy, nil)

	var failArtifact atomic.Bool
	e.app.OnRecordUpdate(collections.CollectionSecrets).BindFunc(func(ev *core.RecordEvent) error {
		if failArtifact.Load() && strings.HasPrefix(ev.Record.GetString("name"), "proxy-deployed-") {
			return errors.New("injected secret store failure")
		}
		return ev.Next()
	})

	const marker = "after-apply-marker.example.com"
	if _, err := e.svcs.Proxy.CreateRule(e.ctx, "admin1", "192.0.2.1", e.instID, proxy.RuleInput{Raw: "DOMAIN-SUFFIX," + marker + ",DIRECT"}); err != nil {
		t.Fatal(err)
	}
	prev, err := e.svcs.Proxy.PreviewApply(e.ctx, e.instID)
	if err != nil {
		t.Fatal(err)
	}
	failArtifact.Store(true)
	res, applyErr := e.svcs.Proxy.ApplyPlan(e.ctx, "admin1", "192.0.2.1", e.instID, prev.PlanID)
	failArtifact.Store(false)
	if applyErr != nil || res == nil || !res.Success {
		t.Fatalf("expected ApplyPlan config write to succeed despite artifact save warning, got res=%+v err=%v", res, applyErr)
	}

	code, body := fetchDeviceSub(t, h, sub.Token)
	if code != http.StatusOK {
		t.Fatalf("fetch: %d", code)
	}
	if !strings.Contains(body, marker) {
		pv, _ := e.svcs.Proxy.PreviewDeviceSubscription(e.ctx, sub.ID, nil)
		drift := ""
		if pv != nil {
			drift = pv.DriftWarning
		}
		t.Errorf("NAS runs rule %q but /sub still serves stale deployed record (preview drift=%q)", marker, drift)
	}
}

// 删除 mihomo 实例后，关联的加密已部署记录密钥必须一并清理，不得残留在密钥库。
func TestDeleteInstanceCleansUpDeployedArtifactSecret(t *testing.T) {
	t.Parallel()
	e := setupFullModeServerEnv(t)
	ref := proxyApplyStateDeployedRef(e.app, e.instID)
	if ref == "" {
		t.Fatal("expected deployed_ref after initial apply")
	}
	if err := e.svcs.Mihomo.DeleteInstance(e.ctx, "admin1", "192.0.2.1", e.instID, false); err != nil {
		t.Fatalf("DeleteInstance: %v", err)
	}
	if rec, err := e.app.FindRecordById(collections.CollectionSecrets, ref); err == nil {
		t.Errorf("deployed artifact secret %q (name=%q kind=%q) survives instance deletion", rec.Id, rec.GetString("name"), rec.GetString("kind"))
	}
}

// IP 被封禁（429）后，其他大量来源 IP 灌入不得将已封禁条目挤出限速表。
func TestDeviceSubRateLimiterPreservesBannedKeyUnderChurn(t *testing.T) {
	t.Parallel()
	e := setupFullModeServerEnv(t)
	h := proxy.WrapSubHTTPHandler(nil, e.svcs.Proxy, nil)
	hit := func(ip string) int {
		req := httptest.NewRequest(http.MethodGet, "/sub/unknown-token-churn", nil)
		req.RemoteAddr = ip + ":40000"
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec.Code
	}
	for i := 0; i < 11; i++ {
		hit("192.168.1.66")
	}
	if c := hit("192.168.1.66"); c != http.StatusTooManyRequests {
		t.Fatalf("expected IP banned with 429, got %d", c)
	}
	for i := 0; i < 4096; i++ {
		hit(fmt.Sprintf("2001:db8::%x", i+1))
	}
	if c := hit("192.168.1.66"); c != http.StatusTooManyRequests {
		t.Errorf("banned IP unbanned by key-table churn from other source IPs; got %d (keys=%d)", c, e.svcs.Proxy.SubRateLimiterKeyCount())
	}
}

// full -> off -> 修改磁盘并重新导入 -> 切回 full（尚未 Apply）时，/sub 不得继续下发重新导入前的旧已部署记录。
func TestDeviceSubReimportInvalidatesStaleDeployedArtifact(t *testing.T) {
	t.Parallel()
	e := setupFullModeServerEnv(t)
	sub := createTestDeviceSub(t, e, "reimport-check")
	h := proxy.WrapSubHTTPHandler(nil, e.svcs.Proxy, nil)
	if _, err := e.svcs.Proxy.SwitchProxyMode(e.ctx, "admin1", "192.0.2.1", e.instID, proxy.ProxyModeOff); err != nil {
		t.Fatal(err)
	}
	cfg, err := os.ReadFile(e.cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	const marker = "reimport-marker.example.com"
	edited := strings.Replace(string(cfg), "rules:\n", "rules:\n  - DOMAIN-SUFFIX,"+marker+",DIRECT\n", 1)
	if edited == string(cfg) {
		t.Fatal("could not edit rules section")
	}
	if err := os.WriteFile(e.cfgPath, []byte(edited), 0o640); err != nil {
		t.Fatal(err)
	}
	if imp, err := e.svcs.Proxy.ImportInstanceConfig(e.ctx, "admin1", "192.0.2.1", e.instID, proxy.ImportOptions{}); err != nil || !imp.RoundTripOK {
		t.Fatalf("reimport: %v", err)
	}
	if _, err := e.svcs.Proxy.SwitchProxyMode(e.ctx, "admin1", "192.0.2.1", e.instID, proxy.ProxyModeFull); err != nil {
		t.Fatal(err)
	}
	code, body := fetchDeviceSub(t, h, sub.Token)
	if code == http.StatusOK && !strings.Contains(body, marker) {
		t.Errorf("after re-import + switch to full, /sub served pre-import deployed record missing rule %q", marker)
	}
	if code != http.StatusNotFound && !strings.Contains(body, marker) {
		t.Errorf("expected 404 (artifact invalidated until Apply) or updated rule, got code=%d", code)
	}
}

// 各类异常 /sub 路径变体均不得将订阅令牌哨兵写入 PocketBase _logs 表。
func TestDeviceSubLogsScrubPathVariants(t *testing.T) {
	t.Parallel()
	e := setupFullModeServerEnv(t)
	e.app.Settings().Logs.MaxDays = 7
	e.app.Settings().Logs.MinLevel = -8
	pbRouter, err := apis.NewRouter(e.app)
	if err != nil {
		t.Fatal(err)
	}
	se := &core.ServeEvent{App: e.app, Router: pbRouter}
	server.RegisterRoutesWithOptions(se, e.svcs, nil, server.RouteOptions{})
	mux, err := pbRouter.BuildMux()
	if err != nil {
		t.Fatal(err)
	}
	var muxHits atomic.Int64
	var muxMu sync.Mutex
	var muxPaths []string
	observedMux := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		muxHits.Add(1)
		muxMu.Lock()
		muxPaths = append(muxPaths, r.RequestURI)
		muxMu.Unlock()
		mux.ServeHTTP(w, r)
	})
	srv := httptest.NewServer(proxy.WrapSubHTTPHandler(observedMux, e.svcs.Proxy, nil))
	defer srv.Close()
	addr := strings.TrimPrefix(srv.URL, "http://")

	variants := map[string]string{
		"semicolon":     "/sub;x/SENTINEL_SEMI_TOKEN_01",
		"double-enc":    "/%2573ub/SENTINEL_DOUBLE_TOKEN_02",
		"triple-enc":    "/%252573ub/SENTINEL_TRIPLE_TOKEN_03",
		"dotdot":        "/api/../sub/SENTINEL_DOTDOT_TOKEN_04",
		"dslash":        "//sub/SENTINEL_DSLASH_TOKEN_05",
		"dot":           "/./sub/SENTINEL_DOT_TOKEN_06",
		"enc-slash-pre": "/%2fsub/SENTINEL_ENCSLASH_TOKEN_07",
		"absolute":      "http://h.example.com/sub/SENTINEL_ABS_TOKEN_08",
		"fragment":      "/sub/SENTINEL_FRAG_TOKEN_09#x",
	}
	for name, target := range variants {
		code, _ := sendRawHTTPRequest(t, addr, "GET "+target+" HTTP/1.1\r\nHost: h.example.com\r\nConnection: close\r\n\r\n")
		if code == http.StatusOK {
			t.Errorf("variant %s unexpectedly returned 200", name)
		}
	}
	// 同步边界断言：所有 /sub 路径变体必须在 PocketBase mux / activityLogger 之前被 WrapSubHTTPHandler 拦截，
	// 从根源证明不会触发异步 logRequest，而非依赖后置日志刷盘竞态。
	if hits := muxHits.Load(); hits != 0 {
		muxMu.Lock()
		leakedPaths := append([]string(nil), muxPaths...)
		muxMu.Unlock()
		t.Fatalf("expected WrapSubHTTPHandler to intercept all /sub path variants before PocketBase mux, got %d mux hit(s): %v", hits, leakedPaths)
	}
	// 正对照：发送一条正常 API 请求验证 observedMux 与 PocketBase _logs 链路确实连通并落盘。
	const canary = "sub-variants-control-canary-99101"
	_, adminTok := createStreamTestUserWithToken(t, e.app, "sub-variants-admin@example.com", "admin")
	canaryReq, _ := http.NewRequest(http.MethodGet, srv.URL+"/api/proxy/instances/"+canary+"/status", nil)
	canaryReq.Header.Set("Authorization", "Bearer "+adminTok)
	canaryResp, err := srv.Client().Do(canaryReq)
	if err != nil {
		t.Fatalf("control canary request failed: %v", err)
	}
	_ = canaryResp.Body.Close()
	if hits := muxHits.Load(); hits != 1 {
		t.Fatalf("expected normal control API request to reach PocketBase mux once, got %d", hits)
	}
	cnt, text := waitForPBLogContaining(t, e.app, canary, 5*time.Second)
	if cnt == 0 || !strings.Contains(text, canary) {
		t.Fatalf("control canary %q did not land in PocketBase _logs (count=%d)", canary, cnt)
	}
	for name, target := range variants {
		tok := target[strings.Index(target, "SENTINEL_"):]
		tok = strings.TrimSuffix(tok, "#x")
		if strings.Contains(text, tok) {
			t.Errorf("path variant %s leaked token sentinel %q into PocketBase _logs", name, tok)
		}
	}
}

// Content-Disposition 的 filename* 必须遵守 RFC 5987 attr-char 编码且防止 CRLF 响应头注入。
func TestDeviceSubContentDispositionFilenameStarRFC5987(t *testing.T) {
	t.Parallel()
	e := setupFullModeServerEnv(t)
	sub, err := e.svcs.Proxy.CreateDeviceSubscription(e.ctx, "admin1", "192.0.2.1", e.instID, proxy.DeviceSubscriptionInput{Name: "手机'a,b=c(1)\"\r\nX-Inj: y"})
	if err != nil {
		t.Fatal(err)
	}
	h := proxy.WrapSubHTTPHandler(nil, e.svcs.Proxy, nil)
	req := httptest.NewRequest(http.MethodGet, "/sub/"+sub.Token, nil)
	req.RemoteAddr = "192.168.1.50:40000"
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 OK from LAN peer, got %d body=%q", rec.Code, rec.Body.String())
	}
	if inj := rec.Header().Get("X-Inj"); inj != "" {
		t.Fatalf("CRLF header injection succeeded: X-Inj=%q", inj)
	}
	cd := rec.Header().Get("Content-Disposition")
	idx := strings.Index(cd, "filename*=UTF-8''")
	if idx < 0 {
		t.Fatalf("expected RFC 5987 filename*=UTF-8'' in Content-Disposition, got %q", cd)
	}
	v := cd[idx+len("filename*=UTF-8''"):]
	for _, c := range v {
		if strings.ContainsRune("'(),=*", c) {
			t.Errorf("filename* value contains non attr-char %q: %q", c, v)
			break
		}
	}
}
