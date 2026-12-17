package server_test

// 审阅探针（M4b 后端预审）：/sub/{token} 与已部署记录（A3）。全部调用真实 Service / WrapSubHTTPHandler。

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/Derrors/ohmynet/internal/core/collections"
	"github.com/Derrors/ohmynet/internal/proxy"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

func zzM4bFetch(t *testing.T, h http.Handler, token string) (int, string) {
	t.Helper()
	return zzM4bFetchFromIP(t, h, token, "192.168.1.50:40000")
}

func zzM4bFetchFromIP(t *testing.T, h http.Handler, token, remoteAddr string) (int, string) {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/sub/"+token, nil)
	req.RemoteAddr = remoteAddr
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec.Code, rec.Body.String()
}

func zzM4bCreateSub(t *testing.T, e *zzEnv, name string) *proxy.DeviceSubscriptionWithTokenDTO {
	t.Helper()
	sub, err := e.svcs.Proxy.CreateDeviceSubscription(e.ctx, "admin1", "192.0.2.1", e.instID, proxy.DeviceSubscriptionInput{Name: name})
	if err != nil {
		t.Fatalf("CreateDeviceSubscription: %v", err)
	}
	return sub
}

// 探针 S1（B2 修复后适配）：拉取统计已改为带 token_hash/enabled 条件的定向 SQL UPDATE（不再走 app.Save，
// 因此不再触发 OnRecordUpdate 钩子）；改用 SetBeforeSubFetchUpdateHookForTest 把「轮换」精确插到
// 编译之后、定向 UPDATE 之前：按 B2 要求，本次并发拉取影响 0 行必须返回 404（且不复活旧 token），
// 之后旧 token 返回 404、新 token 返回 200。
func TestZZReviewM4bFetchSaveRevivesRotatedToken(t *testing.T) {
	t.Parallel()
	e := zzSetupFull(t)
	sub := zzM4bCreateSub(t, e, "zz-phone")
	h := proxy.WrapSubHTTPHandler(nil, e.svcs.Proxy, nil)
	if code, _ := zzM4bFetch(t, h, sub.Token); code != http.StatusOK {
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

	if code, _ := zzM4bFetch(t, h, sub.Token); code != http.StatusNotFound {
		t.Fatalf("racing fetch after concurrent rotate expected 404 (0 rows affected), got %d", code)
	}
	if newToken == "" {
		t.Fatalf("expected rotate hook to run during fetch window")
	}
	oldCode, _ := zzM4bFetch(t, h, sub.Token)
	newCode, _ := zzM4bFetch(t, h, newToken)
	t.Logf("after rotate: old token -> %d, new token -> %d", oldCode, newCode)
	if oldCode == http.StatusOK || newCode != http.StatusOK {
		t.Errorf("§3.5 violated: old token -> %d (want 404), new token -> %d (want 200)", oldCode, newCode)
	}
}

// 探针 S1b（B2 修复后适配）：同一窗口内停用订阅，定向 UPDATE 影响 0 行返回 404，绝不把 enabled 改回 true。
func TestZZReviewM4bFetchSaveRevivesDisabledSub(t *testing.T) {
	t.Parallel()
	e := zzSetupFull(t)
	sub := zzM4bCreateSub(t, e, "zz-tablet")
	h := proxy.WrapSubHTTPHandler(nil, e.svcs.Proxy, nil)

	var armed atomic.Bool
	armed.Store(true)
	disabled := false
	e.svcs.Proxy.SetBeforeSubFetchUpdateHookForTest(func(subID string) {
		if subID == sub.ID && armed.CompareAndSwap(true, false) {
			if _, err := e.svcs.Proxy.UpdateDeviceSubscription(e.ctx, "admin1", "192.0.2.1", sub.ID, proxy.DeviceSubscriptionInput{
				Name: "zz-tablet", Enabled: &disabled,
			}); err != nil {
				t.Errorf("disable inside window: %v", err)
			}
		}
	})
	defer e.svcs.Proxy.SetBeforeSubFetchUpdateHookForTest(nil)

	if code, _ := zzM4bFetch(t, h, sub.Token); code != http.StatusNotFound {
		t.Fatalf("racing fetch after concurrent disable expected 404 (0 rows affected), got %d", code)
	}
	r, _ := e.app.FindRecordById(collections.CollectionProxyDeviceSubscriptions, sub.ID)
	code, _ := zzM4bFetch(t, h, sub.Token)
	t.Logf("after disable: enabled(db)=%v fetch -> %d", r.GetBool("enabled"), code)
	if code == http.StatusOK || r.GetBool("enabled") {
		t.Errorf("§3.5 violated: subscription disabled by admin but still served (enabled in DB=%v, code=%d)", r.GetBool("enabled"), code)
	}
}

// 探针 S1-stress：不用钩子，真实并发：持续用旧 token 拉取的同时轮换一次。
// B2 修复后全部 20 轮的旧 token 均返回 404，每轮使用独立来源 IP 避免跨轮次触发 §3.4 每 IP 10 次/分限速封禁。
func TestZZReviewM4bFetchRotateRaceStress(t *testing.T) {
	t.Parallel()
	e := zzSetupFull(t)
	h := proxy.WrapSubHTTPHandler(nil, e.svcs.Proxy, nil)
	revived := 0
	const rounds = 20
	for i := 0; i < rounds; i++ {
		sub := zzM4bCreateSub(t, e, "zz-stress-"+string(rune('a'+i)))
		bgAddr := fmt.Sprintf("192.0.2.%d:40000", 10+i)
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
		oldCode, _ := zzM4bFetchFromIP(t, h, sub.Token, verifyAddr)
		newCode, _ := zzM4bFetchFromIP(t, h, rot.Token, verifyAddr)
		if oldCode == http.StatusOK || newCode != http.StatusOK {
			t.Logf("round %d: old=%d new=%d", i, oldCode, newCode)
			revived++
		}
	}
	t.Logf("rounds=%d, rounds where old token still worked or new token failed=%d", rounds, revived)
	if revived > 0 {
		t.Errorf("§3.5 violated under real concurrency in %d/%d rounds", revived, rounds)
	}
}

// 探针 S2：Apply 成功但加密写入已部署记录失败时，ApplyPlan 只记 Warn 并返回成功；
// deployed_ref 仍指向上一份记录，/sub 永久下发旧内容（直到下一次 Apply），哈希补建路径不会触发。
func TestZZReviewM4bDeployedArtifactSaveFailureServesStaleForever(t *testing.T) {
	t.Parallel()
	e := zzSetupFull(t)
	sub := zzM4bCreateSub(t, e, "zz-stale")
	h := proxy.WrapSubHTTPHandler(nil, e.svcs.Proxy, nil)

	var failArtifact atomic.Bool
	e.app.OnRecordUpdate(collections.CollectionSecrets).BindFunc(func(ev *core.RecordEvent) error {
		if failArtifact.Load() && strings.HasPrefix(ev.Record.GetString("name"), "proxy-deployed-") {
			return errors.New("zz injected secret store failure")
		}
		return ev.Next()
	})

	const marker = "zz-after-apply-marker.example.com"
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
	t.Logf("ApplyPlan err=%v success=%v", applyErr, res != nil && res.Success)

	// 故障已恢复；NAS 上 config.yaml 的哈希 == last_proxy_apply_sha256，理应能从文件补建或已有新记录。
	code, body := zzM4bFetch(t, h, sub.Token)
	if code != http.StatusOK {
		t.Fatalf("fetch: %d", code)
	}
	if !strings.Contains(body, marker) {
		pv, _ := e.svcs.Proxy.PreviewDeviceSubscription(e.ctx, sub.ID, nil)
		drift := ""
		if pv != nil {
			drift = pv.DriftWarning
		}
		t.Errorf("A3: NAS now runs the rule %q but /sub still serves the previous deployed record (apply reported success=%v err=%v; preview drift=%q)",
			marker, res != nil && res.Success, applyErr, drift)
	}
}

// 探针 S3：删除 mihomo 实例后，加密已部署记录（含节点密码、上游订阅 URL）仍留在密钥库。
func TestZZReviewM4bDeleteInstanceLeavesDeployedArtifactSecret(t *testing.T) {
	t.Parallel()
	e := zzSetupFull(t)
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
