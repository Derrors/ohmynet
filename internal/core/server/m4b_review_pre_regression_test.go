package server_test

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/Derrors/ohmynet/internal/core/audit"
	"github.com/Derrors/ohmynet/internal/core/collections"
	"github.com/Derrors/ohmynet/internal/core/secret"
	"github.com/Derrors/ohmynet/internal/core/server"
	"github.com/Derrors/ohmynet/internal/mihomo/managed"
	"github.com/Derrors/ohmynet/internal/proxy"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

func countAuditByAction(t *testing.T, svcs *server.Services, action string) int {
	t.Helper()
	res, err := svcs.Audit.Query(t.Context(), audit.QueryFilter{Action: action, Page: 1, PerPage: 200})
	if err != nil {
		t.Fatalf("audit query %s: %v", action, err)
	}
	return res.TotalItems
}

func countDeployedSecrets(t *testing.T, svcs *server.Services) int {
	t.Helper()
	metas, err := svcs.Secret.List(t.Context())
	if err != nil {
		t.Fatalf("secret list: %v", err)
	}
	n := 0
	for _, m := range metas {
		if m.Kind == secret.KindProxy && strings.HasPrefix(m.Name, "proxy-deployed-") {
			n++
		}
	}
	return n
}

// TestM4bB2UpdateAndRotateDisjointColumnsAndNoFetchAuditOnReject 覆盖 B2：
//  1. 并发 UpdateDeviceSubscription（改 template/enabled）与 RotateDeviceSubscription 互不覆盖各自列；
//  2. 编译期间被轮换导致定向 UPDATE 影响 0 行的并发拉取返回 404 且绝不写 proxy.device_sub.fetch 审计。
func TestM4bB2UpdateAndRotateDisjointColumnsAndNoFetchAuditOnReject(t *testing.T) {
	t.Parallel()
	e := zzSetupFull(t)
	sub := zzM4bCreateSub(t, e, "b2-disjoint")
	h := server.WrapSubHTTPHandler(nil, e.svcs.Proxy, nil)

	// 1. 并发 Update 与 Rotate，验证彼此修改的列全部保留。
	const wantTemplate = "mixed-port: 17890\nmode: rule\n"
	var (
		wg     sync.WaitGroup
		rotRes *proxy.DeviceSubscriptionWithTokenDTO
		rotErr error
		updErr error
	)
	wg.Add(2)
	go func() {
		defer wg.Done()
		rotRes, rotErr = e.svcs.Proxy.RotateDeviceSubscription(e.ctx, "admin1", "192.0.2.1", sub.ID)
	}()
	go func() {
		defer wg.Done()
		_, updErr = e.svcs.Proxy.UpdateDeviceSubscription(e.ctx, "admin1", "192.0.2.1", sub.ID, proxy.DeviceSubscriptionInput{
			Name:     "b2-disjoint",
			Format:   proxy.DeviceSubFormatProfile,
			Template: wantTemplate,
		})
	}()
	wg.Wait()
	if rotErr != nil || updErr != nil {
		t.Fatalf("concurrent rotate/update errors: rot=%v upd=%v", rotErr, updErr)
	}
	rec, err := e.app.FindRecordById(collections.CollectionProxyDeviceSubscriptions, sub.ID)
	if err != nil {
		t.Fatal(err)
	}
	if rec.GetString("template") != wantTemplate {
		t.Fatalf("B2: template overwritten by concurrent rotate: got %q", rec.GetString("template"))
	}
	if code, _ := zzM4bFetchFromIP(t, h, sub.Token, "192.168.1.71:40000"); code != http.StatusNotFound {
		t.Fatalf("B2: old token expected 404, got %d", code)
	}
	if code, body := zzM4bFetchFromIP(t, h, rotRes.Token, "192.168.1.72:40000"); code != http.StatusOK || !strings.Contains(body, "mixed-port: 17890") {
		t.Fatalf("B2: new token expected 200 with updated template, got code=%d", code)
	}

	// 2. 并发拉取在定向 UPDATE 前被轮换 -> 返回 404 且不写 proxy.device_sub.fetch 审计。
	beforeAudits := countAuditByAction(t, e.svcs, "proxy.device_sub.fetch")
	var armed atomic.Bool
	armed.Store(true)
	e.svcs.Proxy.SetBeforeSubFetchUpdateHookForTest(func(subID string) {
		if subID == sub.ID && armed.CompareAndSwap(true, false) {
			if _, rErr := e.svcs.Proxy.RotateDeviceSubscription(e.ctx, "admin1", "192.0.2.1", sub.ID); rErr != nil {
				t.Errorf("rotate in hook: %v", rErr)
			}
		}
	})
	defer e.svcs.Proxy.SetBeforeSubFetchUpdateHookForTest(nil)

	if code, _ := zzM4bFetchFromIP(t, h, rotRes.Token, "192.168.1.73:40000"); code != http.StatusNotFound {
		t.Fatalf("expected 404 on rejected racing fetch, got %d", code)
	}
	afterAudits := countAuditByAction(t, e.svcs, "proxy.device_sub.fetch")
	if afterAudits != beforeAudits {
		t.Fatalf("B2: rejected racing fetch must NOT record proxy.device_sub.fetch audit (before=%d after=%d)", beforeAudits, afterAudits)
	}
}

// TestM4bDeployedArtifactSaveFailureAllFourPaths 覆盖 M2 全部 4 条路径：
// 手动 Apply、历史回滚、订阅自动应用、托管规则自动应用在写入已部署记录失败时：
//   - 清空 deployed_ref 并写 proxy.deployed_artifact.save_failed 审计；
//   - 响应/结果带告警；
//   - 故障恢复后 /sub 立即经由哈希补建下发最新配置（绝不永久下发旧内容）。
func TestM4bDeployedArtifactSaveFailureAllFourPaths(t *testing.T) {
	t.Parallel()
	e := zzSetupFull(t)
	sub := zzM4bCreateSub(t, e, "m2-all-four")
	h := server.WrapSubHTTPHandler(nil, e.svcs.Proxy, nil)

	// 准备一个由本地 httptest 提供的 subscription 来源用于路径 3（订阅自动应用）。
	var subBody atomic.Value
	subBody.Store(`proxies:
  - {name: SubNode-1, type: ss, server: 198.51.100.51, port: 8388, cipher: aes-128-gcm, password: pw1}
  - {name: SubNode-2, type: ss, server: 198.51.100.52, port: 8388, cipher: aes-128-gcm, password: pw2}
  - {name: SubNode-3, type: ss, server: 198.51.100.53, port: 8388, cipher: aes-128-gcm, password: pw3}
  - {name: SubNode-4, type: ss, server: 198.51.100.54, port: 8388, cipher: aes-128-gcm, password: pw4}
`)
	subSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(subBody.Load().(string)))
	}))
	defer subSrv.Close()

	u := subSrv.URL
	allowPriv := true
	src, err := e.svcs.Proxy.CreateSource(e.ctx, "admin1", "192.0.2.1", e.instID, proxy.SourceInput{
		Name:         "auto-sub",
		Kind:         proxy.SourceKindSubscription,
		URL:          &u,
		AllowPrivate: &allowPriv,
	})
	if err != nil {
		t.Fatalf("CreateSource: %v", err)
	}
	if _, err := e.svcs.Proxy.RefreshSource(e.ctx, "admin1", "192.0.2.1", src.ID); err != nil {
		t.Fatalf("initial RefreshSource: %v", err)
	}
	pInit, err := e.svcs.Proxy.PreviewApply(e.ctx, e.instID)
	if err != nil {
		t.Fatalf("PreviewApply init: %v", err)
	}
	if _, err := e.svcs.Proxy.ApplyPlan(e.ctx, "admin1", "192.0.2.1", e.instID, pInit.PlanID); err != nil {
		t.Fatalf("ApplyPlan init: %v", err)
	}
	// 开启 auto_apply_subscriptions 与 auto_apply_owned。
	if _, err := e.svcs.Proxy.UpdateInstanceSettings(e.ctx, "admin1", "192.0.2.1", e.instID, true); err != nil {
		t.Fatalf("enable auto_apply_subscriptions: %v", err)
	}
	instRec, _ := e.app.FindRecordById(collections.CollectionMihomoInstances, e.instID)
	instRec.Set("auto_apply_owned", true)
	if err := e.app.Save(instRec); err != nil {
		t.Fatal(err)
	}

	// 注入密钥库故障钩子（同时拦截 Update 与 Create，以覆盖已有与新建两种情况）。
	var failArtifact atomic.Bool
	e.app.OnRecordUpdate(collections.CollectionSecrets).BindFunc(func(ev *core.RecordEvent) error {
		if failArtifact.Load() && strings.HasPrefix(ev.Record.GetString("name"), "proxy-deployed-") {
			return errors.New("injected secret update failure")
		}
		return ev.Next()
	})
	e.app.OnRecordCreate(collections.CollectionSecrets).BindFunc(func(ev *core.RecordEvent) error {
		if failArtifact.Load() && strings.HasPrefix(ev.Record.GetString("name"), "proxy-deployed-") {
			return errors.New("injected secret create failure")
		}
		return ev.Next()
	})

	assertClearedAndAudited := func(pathName string, prevAudits int) {
		t.Helper()
		instNow, _ := e.app.FindRecordById(collections.CollectionMihomoInstances, e.instID)
		if ref := proxyApplyStateDeployedRef(instNow); ref != "" {
			t.Fatalf("%s: expected deployed_ref cleared on save failure, still got %q", pathName, ref)
		}
		if got := countAuditByAction(t, e.svcs, "proxy.deployed_artifact.save_failed"); got <= prevAudits {
			t.Fatalf("%s: expected proxy.deployed_artifact.save_failed audit recorded (before=%d after=%d)", pathName, prevAudits, got)
		}
	}

	// --- 路径 1：手动 Apply ---
	const marker1 = "m2-path1-manual.example.com"
	if _, err := e.svcs.Proxy.CreateRule(e.ctx, "admin1", "192.0.2.1", e.instID, proxy.RuleInput{Raw: "DOMAIN-SUFFIX," + marker1 + ",DIRECT"}); err != nil {
		t.Fatal(err)
	}
	p1, err := e.svcs.Proxy.PreviewApply(e.ctx, e.instID)
	if err != nil {
		t.Fatal(err)
	}
	auditsBefore := countAuditByAction(t, e.svcs, "proxy.deployed_artifact.save_failed")
	failArtifact.Store(true)
	res1, err := e.svcs.Proxy.ApplyPlan(e.ctx, "admin1", "192.0.2.1", e.instID, p1.PlanID)
	failArtifact.Store(false)
	if err != nil || !res1.Success {
		t.Fatalf("path1 ApplyPlan: err=%v res=%+v", err, res1)
	}
	if len(res1.Warnings) == 0 {
		t.Fatalf("path1: expected warning on ApplyResponse when deployed artifact save fails")
	}
	assertClearedAndAudited("path1-manual", auditsBefore)
	if code, body := zzM4bFetchFromIP(t, h, sub.Token, "192.168.1.81:40000"); code != http.StatusOK || !strings.Contains(body, marker1) {
		t.Fatalf("path1 backfill failed: code=%d hasMarker=%v", code, strings.Contains(body, marker1))
	}

	// --- 路径 2：历史回滚（回滚到路径 1 之前的快照，应去掉 marker1） ---
	snaps, err := e.svcs.Proxy.ListConfigSnapshots(e.ctx, e.instID)
	if err != nil || len(snaps) == 0 {
		t.Fatalf("ListConfigSnapshots: len=%d err=%v", len(snaps), err)
	}
	p2, err := e.svcs.Proxy.PreviewRollback(e.ctx, e.instID, snaps[0].ID, "proxy_keys")
	if err != nil {
		t.Fatalf("PreviewRollback: %v", err)
	}
	auditsBefore = countAuditByAction(t, e.svcs, "proxy.deployed_artifact.save_failed")
	failArtifact.Store(true)
	res2, err := e.svcs.Proxy.ApplyPlan(e.ctx, "admin1", "192.0.2.1", e.instID, p2.PlanID)
	failArtifact.Store(false)
	if err != nil || !res2.Success {
		t.Fatalf("path2 rollback ApplyPlan: err=%v res=%+v", err, res2)
	}
	if len(res2.Warnings) == 0 {
		t.Fatalf("path2: expected warning on rollback ApplyResponse when deployed artifact save fails")
	}
	assertClearedAndAudited("path2-rollback", auditsBefore)
	if code, body := zzM4bFetchFromIP(t, h, sub.Token, "192.168.1.82:40000"); code != http.StatusOK || strings.Contains(body, marker1) {
		t.Fatalf("path2 rollback backfill failed: code=%d stillHasMarker1=%v", code, strings.Contains(body, marker1))
	}

	// 先重新 Apply 一次当前 DB（让 DB 与磁盘一致，便于路径 3/4 满足自动应用条件）
	pSync, err := e.svcs.Proxy.PreviewApply(e.ctx, e.instID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.svcs.Proxy.ApplyPlan(e.ctx, "admin1", "192.0.2.1", e.instID, pSync.PlanID); err != nil {
		t.Fatal(err)
	}

	// --- 路径 3：订阅自动应用（4 -> 5 节点，变化 25% <= 50%） ---
	subBody.Store(`proxies:
  - {name: SubNode-1, type: ss, server: 198.51.100.51, port: 8388, cipher: aes-128-gcm, password: pw1}
  - {name: SubNode-2, type: ss, server: 198.51.100.52, port: 8388, cipher: aes-128-gcm, password: pw2}
  - {name: SubNode-3, type: ss, server: 198.51.100.53, port: 8388, cipher: aes-128-gcm, password: pw3}
  - {name: SubNode-4, type: ss, server: 198.51.100.54, port: 8388, cipher: aes-128-gcm, password: pw4}
  - {name: SubNode-M2-Path3, type: ss, server: 198.51.100.55, port: 8388, cipher: aes-128-gcm, password: pw5}
`)
	auditsBefore = countAuditByAction(t, e.svcs, "proxy.deployed_artifact.save_failed")
	failArtifact.Store(true)
	refRes, err := e.svcs.Proxy.RefreshSource(e.ctx, "admin1", "192.0.2.1", src.ID)
	failArtifact.Store(false)
	if err != nil || refRes.AutoApply == nil || !refRes.AutoApply.Applied {
		t.Fatalf("path3 subscription auto-apply failed: err=%v res=%+v", err, refRes)
	}
	if len(refRes.AutoApply.Warnings) == 0 {
		t.Fatalf("path3: expected AutoApply.Warnings when deployed artifact save fails")
	}
	assertClearedAndAudited("path3-sub-auto-apply", auditsBefore)
	if code, body := zzM4bFetchFromIP(t, h, sub.Token, "192.168.1.83:40000"); code != http.StatusOK || !strings.Contains(body, "SubNode-M2-Path3") {
		t.Fatalf("path3 backfill failed: code=%d hasNewNode=%v", code, strings.Contains(body, "SubNode-M2-Path3"))
	}

	// --- 路径 4：托管规则（rule_direct）自动应用 ---
	const marker4 = "m2-path4-owned.example.com"
	auditsBefore = countAuditByAction(t, e.svcs, "proxy.deployed_artifact.save_failed")
	failArtifact.Store(true)
	ownerRes, err := e.svcs.MihomoManaged.OwnerSync(e.ctx, "system:exposure", "exposure:m2-path4", []managed.OwnerEntrySpec{
		{Kind: managed.KindRuleDirect, Value: marker4},
	})
	failArtifact.Store(false)
	if err != nil || ownerRes == nil || len(ownerRes.Instances) == 0 || !ownerRes.Instances[0].AutoApplied {
		t.Fatalf("path4 owned auto-apply failed: err=%v res=%+v", err, ownerRes)
	}
	assertClearedAndAudited("path4-owned-auto-apply", auditsBefore)
	if code, body := zzM4bFetchFromIP(t, h, sub.Token, "192.168.1.84:40000"); code != http.StatusOK || !strings.Contains(body, marker4) {
		t.Fatalf("path4 backfill failed: code=%d hasMarker4=%v", code, strings.Contains(body, marker4))
	}
}

// TestM4bM3DeployedArtifactInterleavingCASGuard 覆盖 M3：
// 通过 SetBeforeSaveDeployedHookForTest 模拟在保存 C1 的已部署记录前，实例的 last_proxy_apply_sha256
// 已被并发推进到更新的 C2 -> saveDeployedArtifactLocked 拒绝用 C1 覆盖，清空 deployed_ref 并写审计，
// 后续 /sub 通过哈希补建拿到 C2 而非旧的 C1。
func TestM4bM3DeployedArtifactInterleavingCASGuard(t *testing.T) {
	t.Parallel()
	e := zzSetupFull(t)
	sub := zzM4bCreateSub(t, e, "m3-cas")
	h := server.WrapSubHTTPHandler(nil, e.svcs.Proxy, nil)

	const markerC1 = "m3-c1-older.example.com"
	const markerC2 = "m3-c2-newer.example.com"

	if _, err := e.svcs.Proxy.CreateRule(e.ctx, "admin1", "192.0.2.1", e.instID, proxy.RuleInput{Raw: "DOMAIN-SUFFIX," + markerC1 + ",DIRECT"}); err != nil {
		t.Fatal(err)
	}
	p1, err := e.svcs.Proxy.PreviewApply(e.ctx, e.instID)
	if err != nil {
		t.Fatal(err)
	}

	var hookFired atomic.Bool
	e.svcs.Proxy.SetBeforeSaveDeployedHookForTest(func(instID string) {
		if instID != e.instID || !hookFired.CompareAndSwap(false, true) {
			return
		}
		// 模拟另一个并发写盘已将磁盘 config.yaml 与 last_proxy_apply_sha256 推进到更新的 C2。
		curBytes, rErr := os.ReadFile(e.cfgPath)
		if rErr != nil {
			t.Errorf("read cfg in hook: %v", rErr)
			return
		}
		c2Bytes := []byte(strings.Replace(string(curBytes), markerC1, markerC2, 1))
		if wErr := os.WriteFile(e.cfgPath, c2Bytes, 0o640); wErr != nil {
			t.Errorf("write c2 in hook: %v", wErr)
			return
		}
		instNow, fErr := e.app.FindRecordById(collections.CollectionMihomoInstances, e.instID)
		if fErr != nil {
			t.Errorf("find inst in hook: %v", fErr)
			return
		}
		instNow.Set("last_proxy_apply_sha256", managed.SHA256Hex(c2Bytes))
		if sErr := e.app.Save(instNow); sErr != nil {
			t.Errorf("save inst sha in hook: %v", sErr)
		}
	})
	defer e.svcs.Proxy.SetBeforeSaveDeployedHookForTest(nil)

	res, err := e.svcs.Proxy.ApplyPlan(e.ctx, "admin1", "192.0.2.1", e.instID, p1.PlanID)
	if err != nil || !res.Success {
		t.Fatalf("ApplyPlan: err=%v res=%+v", err, res)
	}
	if !hookFired.Load() {
		t.Fatalf("expected M3 interleaving hook to fire")
	}
	if len(res.Warnings) == 0 {
		t.Fatalf("M3: expected warning when CAS rejected stale C1 deployed artifact")
	}
	instAfter, _ := e.app.FindRecordById(collections.CollectionMihomoInstances, e.instID)
	if ref := proxyApplyStateDeployedRef(instAfter); ref != "" {
		t.Fatalf("M3: expected deployed_ref cleared on CAS mismatch, got %q", ref)
	}

	// /sub 应通过哈希补建返回 C2，而非旧的 C1！
	code, body := zzM4bFetchFromIP(t, h, sub.Token, "192.168.1.85:40000")
	if code != http.StatusOK {
		t.Fatalf("fetch after CAS mismatch expected 200 (backfill C2), got %d", code)
	}
	if !strings.Contains(body, markerC2) || strings.Contains(body, markerC1) {
		t.Fatalf("M3 violated: expected C2 (%q) without stale C1 (%q)", markerC2, markerC1)
	}
}

// TestM4bM9SecretCountMatchesInstancesAndM10ReimportNoopApply 覆盖 M9 与 M10：
//   - M9：多实例创建、多次 Apply、切出/重导/noop Apply、删除实例全周期中，
//     密钥库 kind="proxy"、名称前缀 "proxy-deployed-" 的数量始终与存活已部署实例数严格一致；
//   - M10：full -> off -> 修改磁盘并重导 -> full 时，/sub 返回 404 且 Preview 报 ErrDeployedArtifactMissing；
//     执行 noop Apply 后写出新记录，/sub 返回 200 且含新规则。
func TestM4bM9SecretCountMatchesInstancesAndM10ReimportNoopApply(t *testing.T) {
	t.Parallel()
	e := zzSetupFull(t)
	h := server.WrapSubHTTPHandler(nil, e.svcs.Proxy, nil)
	sub1 := zzM4bCreateSub(t, e, "m9-inst1")

	if got := countDeployedSecrets(t, e.svcs); got != 1 {
		t.Fatalf("M9: expected 1 deployed secret for 1 instance, got %d", got)
	}

	// 创建第二个 full 模式实例，验证密钥数 == 2。
	cfgDir2 := filepath.Join(t.TempDir(), "mihomo2")
	_ = os.MkdirAll(cfgDir2, 0o750)
	cfgPath2 := filepath.Join(cfgDir2, "config.yaml")
	if err := os.WriteFile(cfgPath2, []byte(`mixed-port: 7890
proxies:
  - {name: N2, type: ss, server: 198.51.100.88, port: 8388, cipher: aes-128-gcm, password: pw2}
proxy-groups:
  - {name: Proxy, type: select, proxies: [N2, DIRECT]}
rules:
  - MATCH,Proxy
`), 0o640); err != nil {
		t.Fatal(err)
	}
	_, ctrlSrv2 := newFakeMihomoController(t, "zz-sec-2", cfgDir2, map[string]string{"Proxy": "N2"})
	sec2, err := e.svcs.Secret.Create(e.ctx, "admin1", "192.0.2.1", secret.CreateInput{Name: "zz2", Kind: secret.KindMihomo, Value: "zz-sec-2"})
	if err != nil {
		t.Fatal(err)
	}
	col, _ := e.app.FindCollectionByNameOrId(collections.CollectionMihomoInstances)
	inst2 := core.NewRecord(col)
	inst2.Set("name", "zz2")
	inst2.Set("controller_url", ctrlSrv2.URL)
	inst2.Set("secret", sec2.ID)
	inst2.Set("config_path", cfgPath2)
	inst2.Set("reload_path", cfgPath2)
	inst2.Set("manage_config", true)
	inst2.Set("proxy_mode", "off")
	inst2.Set("enabled", true)
	if err := e.app.Save(inst2); err != nil {
		t.Fatal(err)
	}
	if imp2, err := e.svcs.Proxy.ImportInstanceConfig(e.ctx, "admin1", "192.0.2.1", inst2.Id, proxy.ImportOptions{}); err != nil || !imp2.RoundTripOK {
		t.Fatalf("import inst2: %v %+v", err, imp2)
	}
	if _, err := e.svcs.Proxy.SwitchProxyMode(e.ctx, "admin1", "192.0.2.1", inst2.Id, proxy.ProxyModeFull); err != nil {
		t.Fatal(err)
	}
	p2, err := e.svcs.Proxy.PreviewApply(e.ctx, inst2.Id)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.svcs.Proxy.ApplyPlan(e.ctx, "admin1", "192.0.2.1", inst2.Id, p2.PlanID); err != nil {
		t.Fatal(err)
	}
	if got := countDeployedSecrets(t, e.svcs); got != 2 {
		t.Fatalf("M9: expected 2 deployed secrets for 2 instances, got %d", got)
	}

	// M10：inst1 切 off（密钥立刻减少到 1）-> 编辑磁盘 -> 重新导入 -> 切回 full（不 Apply）-> /sub 404 且 Preview 提示需先 Apply。
	if _, err := e.svcs.Proxy.SwitchProxyMode(e.ctx, "admin1", "192.0.2.1", e.instID, proxy.ProxyModeOff); err != nil {
		t.Fatal(err)
	}
	if got := countDeployedSecrets(t, e.svcs); got != 1 {
		t.Fatalf("M9/M10: expected 1 deployed secret after inst1 switched off, got %d", got)
	}
	const m10Marker = "m10-noop-apply-marker.example.com"
	rawCfg, _ := os.ReadFile(e.cfgPath)
	edited := strings.Replace(string(rawCfg), "  - MATCH,Proxy\n", "  - DOMAIN-SUFFIX,"+m10Marker+",DIRECT\n  - MATCH,Proxy\n", 1)
	if edited == string(rawCfg) {
		t.Fatal("failed to inject m10Marker before MATCH,Proxy")
	}
	if err := os.WriteFile(e.cfgPath, []byte(edited), 0o640); err != nil {
		t.Fatal(err)
	}
	if imp, err := e.svcs.Proxy.ImportInstanceConfig(e.ctx, "admin1", "192.0.2.1", e.instID, proxy.ImportOptions{}); err != nil || !imp.RoundTripOK {
		t.Fatalf("reimport inst1: %v", err)
	}
	if _, err := e.svcs.Proxy.SwitchProxyMode(e.ctx, "admin1", "192.0.2.1", e.instID, proxy.ProxyModeFull); err != nil {
		t.Fatal(err)
	}
	if code, _ := zzM4bFetchFromIP(t, h, sub1.Token, "192.168.1.91:40000"); code != http.StatusNotFound {
		t.Fatalf("M10: expected 404 after reimport+full before Apply, got %d", code)
	}
	if _, pErr := e.svcs.Proxy.PreviewDeviceSubscription(e.ctx, sub1.ID, nil); !errors.Is(pErr, proxy.ErrDeployedArtifactMissing) {
		t.Fatalf("M10: expected ErrDeployedArtifactMissing on preview before Apply, got %v", pErr)
	}

	// M10：导入后第一次 Preview 为 noop，执行 noop Apply 必须能写出新记录，且 /sub 立即返回含 m10Marker 的 200！
	noopPrev, err := e.svcs.Proxy.PreviewApply(e.ctx, e.instID)
	if err != nil {
		t.Fatal(err)
	}
	if !noopPrev.Noop {
		t.Fatalf("M10: expected first preview after reimport to be noop; summary=%+v diff:\n%s", noopPrev.Summary, noopPrev.RedactedConfigDiff)
	}
	if _, err := e.svcs.Proxy.ApplyPlan(e.ctx, "admin1", "192.0.2.1", e.instID, noopPrev.PlanID); err != nil {
		t.Fatalf("M10: noop ApplyPlan failed: %v", err)
	}
	if got := countDeployedSecrets(t, e.svcs); got != 2 {
		t.Fatalf("M9: expected 2 deployed secrets after inst1 noop apply, got %d", got)
	}
	if code, body := zzM4bFetchFromIP(t, h, sub1.Token, "192.168.1.92:40000"); code != http.StatusOK || !strings.Contains(body, m10Marker) {
		t.Fatalf("M10: expected 200 with %q after noop apply, got code=%d hasMarker=%v", m10Marker, code, strings.Contains(body, m10Marker))
	}

	// M9：依次删除两台实例，密钥库中 proxy-deployed-* 数量严格降至 1 -> 0。
	if err := e.svcs.Mihomo.DeleteInstance(e.ctx, "admin1", "192.0.2.1", e.instID, false); err != nil {
		t.Fatalf("delete inst1: %v", err)
	}
	if got := countDeployedSecrets(t, e.svcs); got != 1 {
		t.Fatalf("M9: expected 1 deployed secret after deleting inst1, got %d", got)
	}
	if err := e.svcs.Mihomo.DeleteInstance(e.ctx, "admin1", "192.0.2.1", inst2.Id, false); err != nil {
		t.Fatalf("delete inst2: %v", err)
	}
	if got := countDeployedSecrets(t, e.svcs); got != 0 {
		t.Fatalf("M9: expected 0 deployed secrets after deleting both instances, got %d", got)
	}
}

// TestM4bS5RateLimiterDistinctIPv4ChurnAndIPv6Slash64Bucketing 覆盖 S5：
//  1. 即使遭遇 4096 个互不相同的 IPv4 地址灌入，已被封禁的条目绝不被淘汰且键表总数 <= 4096；
//  2. 同一 IPv6 /64 子网内不同主机地址共享同一限速键，第 11 次起返回 429。
func TestM4bS5RateLimiterDistinctIPv4ChurnAndIPv6Slash64Bucketing(t *testing.T) {
	t.Parallel()
	e := zzSetupFull(t)
	h := server.WrapSubHTTPHandler(nil, e.svcs.Proxy, nil)
	hit := func(ip string) int {
		req := httptest.NewRequest(http.MethodGet, "/sub/s5-unknown-token", nil)
		if strings.Contains(ip, ":") {
			req.RemoteAddr = "[" + ip + "]:40000"
		} else {
			req.RemoteAddr = ip + ":40000"
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec.Code
	}

	// 1. 封禁 192.168.1.66，再用 4100 个不同 /64 桶（fd00:db8:1::1 ~ fd00:db8:1004::1）灌满限速表。
	for i := 0; i < 11; i++ {
		hit("192.168.1.66")
	}
	if c := hit("192.168.1.66"); c != http.StatusTooManyRequests {
		t.Fatalf("expected 192.168.1.66 banned (429), got %d", c)
	}
	for i := 1; i <= 4100; i++ {
		hit(fmt.Sprintf("fd00:db8:%x::1", i))
	}
	if keys := e.svcs.Proxy.SubRateLimiterKeyCount(); keys > 4096 {
		t.Fatalf("S5: rate limiter exceeded 4096 key cap: %d", keys)
	}
	if c := hit("192.168.1.66"); c != http.StatusTooManyRequests {
		t.Fatalf("S5: banned IPv4 was evicted by 4100 distinct /64 keys; got %d", c)
	}

	// 2. 同一 IPv6 /64 子网内 11 个不同主机地址共享一个桶，第 11 次触发 429。
	for i := 1; i <= 10; i++ {
		if c := hit(fmt.Sprintf("fd00:db8:cafe::%x", i)); c != http.StatusNotFound {
			t.Fatalf("IPv6 /64 hit #%d expected 404, got %d", i, c)
		}
	}
	if c := hit("fd00:db8:cafe::ffff"); c != http.StatusTooManyRequests {
		t.Fatalf("S5: 11th failure in same IPv6 /64 expected 429, got %d", c)
	}
}
