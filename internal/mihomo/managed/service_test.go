package managed_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/Derrors/ohmynet/internal/core/audit"
	"github.com/Derrors/ohmynet/internal/core/reconcile"
	"github.com/Derrors/ohmynet/internal/core/secret"
	"github.com/Derrors/ohmynet/internal/core/snapshot"
	"github.com/Derrors/ohmynet/internal/mihomo"
	"github.com/Derrors/ohmynet/internal/mihomo/managed"
	"github.com/Derrors/ohmynet/internal/netx"
	"github.com/Derrors/ohmynet/migrations"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
	_ "ganigeorgiev.com/pocketbase/pocketbase/migrations"
	"gopkg.in/yaml.v3"
)

const (
	sentinelNodePassword = "SENTINEL-NODE-PASSWORD-8821"
	sentinelCtrlSecret   = "SENTINEL-CTRL-SECRET-4419"
)

type fakeMihomoController struct {
	mu                 sync.Mutex
	configPath         string
	expectedSecret     string
	requests           []string
	selectorNow        string
	resetSelectorOnRel bool
	failReload         bool
	failSelectRestore  bool
	staleRulesOnReload bool // 模拟单文件挂载：重载后 mihomo 仍读到旧规则
	loadedRules        []managed.RuleInfo
	lastReloadPayload  map[string]string
}

func newFakeMihomoController(t *testing.T, configPath, secretVal string) (*fakeMihomoController, *httptest.Server) {
	t.Helper()
	fc := &fakeMihomoController{
		configPath:         configPath,
		expectedSecret:     secretVal,
		selectorNow:        "Node-B",
		resetSelectorOnRel: true,
	}
	fc.loadRulesFromDisk(configPath)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if fc.expectedSecret != "" && r.Header.Get("Authorization") != "Bearer "+fc.expectedSecret {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		fc.mu.Lock()
		fc.requests = append(fc.requests, r.Method+" "+r.URL.RequestURI())
		fc.mu.Unlock()

		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/proxies":
			fc.mu.Lock()
			now := fc.selectorNow
			fc.mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{
				"proxies": map[string]any{
					"Proxy": map[string]any{
						"name": "Proxy",
						"type": "Selector",
						"now":  now,
						"all":  []string{"Node-A", "Node-B", "DIRECT"},
					},
					"Auto": map[string]any{
						"name": "Auto",
						"type": "URLTest",
						"now":  "Node-A",
						"all":  []string{"Node-A", "Node-B"},
					},
				},
			})

		case r.Method == http.MethodPut && r.URL.Path == "/configs":
			var body map[string]string
			_ = json.NewDecoder(r.Body).Decode(&body)
			fc.mu.Lock()
			fc.lastReloadPayload = body
			failRel := fc.failReload
			stale := fc.staleRulesOnReload
			resetSel := fc.resetSelectorOnRel
			fc.mu.Unlock()
			if failRel {
				http.Error(w, `{"message":"invalid yaml"}`, http.StatusBadRequest)
				return
			}
			if !stale {
				fc.loadRulesFromDisk(fc.configPath)
			}
			if resetSel {
				fc.mu.Lock()
				fc.selectorNow = "Node-A"
				fc.mu.Unlock()
			}
			w.WriteHeader(http.StatusNoContent)

		case r.Method == http.MethodGet && r.URL.Path == "/rules":
			fc.mu.Lock()
			rules := append([]managed.RuleInfo(nil), fc.loadedRules...)
			fc.mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{"rules": rules})

		case r.Method == http.MethodPut && strings.HasPrefix(r.URL.Path, "/proxies/"):
			var body struct {
				Name string `json:"name"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			fc.mu.Lock()
			failSel := fc.failSelectRestore
			if !failSel {
				fc.selectorNow = body.Name
			}
			fc.mu.Unlock()
			if failSel {
				http.Error(w, "selector update failed", http.StatusInternalServerError)
				return
			}
			w.WriteHeader(http.StatusNoContent)

		default:
			http.Error(w, "not found", http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)
	return fc, srv
}

func (fc *fakeMihomoController) loadRulesFromDisk(path string) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return
	}
	var doc struct {
		Rules []string `yaml:"rules"`
	}
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		return
	}
	var rules []managed.RuleInfo
	for _, r := range doc.Rules {
		parts := strings.Split(r, ",")
		if len(parts) >= 3 {
			rules = append(rules, managed.RuleInfo{
				Type:    strings.TrimSpace(parts[0]),
				Payload: strings.TrimSpace(parts[1]),
				Proxy:   strings.TrimSpace(parts[2]),
			})
		} else if len(parts) == 2 {
			rules = append(rules, managed.RuleInfo{
				Type:  strings.TrimSpace(parts[0]),
				Proxy: strings.TrimSpace(parts[1]),
			})
		}
	}
	fc.mu.Lock()
	fc.loadedRules = rules
	fc.mu.Unlock()
}

func (fc *fakeMihomoController) getRequests() []string {
	fc.mu.Lock()
	defer fc.mu.Unlock()
	return append([]string(nil), fc.requests...)
}

func (fc *fakeMihomoController) getSelectorNow() string {
	fc.mu.Lock()
	defer fc.mu.Unlock()
	return fc.selectorNow
}

type managedTestEnv struct {
	app        core.App
	auditSvc   *audit.Service
	secretSvc  *secret.Service
	snapSvc    *snapshot.Service
	reconciler *reconcile.Executor
	mihomoSvc  *mihomo.Service
	managedSvc *managed.Service
	configPath string
	origConfig []byte
	instanceID string
	fakeCtrl   *fakeMihomoController
	ctrlSrv    *httptest.Server
}

func setupManagedTestEnv(t *testing.T, manageConfig bool) *managedTestEnv {
	t.Helper()
	app := core.NewBaseApp(core.BaseAppConfig{DataDir: t.TempDir()})
	if err := app.Bootstrap(); err != nil {
		t.Fatalf("bootstrap: %v", err)
	}
	if err := app.RunAllMigrations(); err != nil {
		t.Fatalf("migrations: %v", err)
	}
	t.Cleanup(func() { _ = app.ClearBootstrap() })

	keyBytes := make([]byte, secret.MasterKeySize)
	if _, err := rand.Read(keyBytes); err != nil {
		t.Fatal(err)
	}
	mk := &secret.MasterKey{Bytes: keyBytes, Version: 1, Source: "test"}

	auditSvc := audit.NewService(app, nil)
	secretSvc, err := secret.NewService(app, mk, auditSvc)
	if err != nil {
		t.Fatal(err)
	}
	snapSvc := snapshot.NewServiceWithKey(app, mk)
	rec := reconcile.NewExecutor(auditSvc)
	netMgr := netx.NewManager(netx.Config{})

	mihomoSvc, err := mihomo.NewService(mihomo.ServiceConfig{
		App:     app,
		NetMgr:  netMgr,
		Secrets: secretSvc,
		Audit:   auditSvc,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(mihomoSvc.Stop)

	managedSvc, err := managed.NewService(managed.ServiceConfig{
		App:        app,
		NetMgr:     netMgr,
		Secrets:    secretSvc,
		Snapshots:  snapSvc,
		Audit:      auditSvc,
		Reconciler: rec,
	})
	if err != nil {
		t.Fatal(err)
	}
	mihomoSvc.RegisterHooks(mihomo.InstanceHooks{
		OnAfterDelete: managedSvc.OnAfterDeleteInstance,
	})

	origConfig := []byte(
		"# Test mihomo config\n" +
			"mixed-port: 7890\n" +
			"secret: " + sentinelCtrlSecret + "\n" +
			"proxies:\n" +
			"  - name: Node-A\n" +
			"    type: ss\n" +
			"    server: 198.51.100.1\n" +
			"    port: 443\n" +
			"    password: " + sentinelNodePassword + "\n" +
			"dns:\n" +
			"  enable: true\n" +
			"  enhanced-mode: fake-ip\n" +
			"  fake-ip-filter:\n" +
			"    - '*.lan'\n" +
			"tun:\n" +
			"  enable: true\n" +
			"  route-exclude-address:\n" +
			"    - 192.0.2.0/24\n" +
			"rules:\n" +
			"  - DOMAIN,existing.example.com,Proxy\n" +
			"  - MATCH,Proxy\n",
	)
	cfgDir := t.TempDir()
	cfgPath := filepath.Join(cfgDir, "config.yaml")
	if err := os.WriteFile(cfgPath, origConfig, 0o640); err != nil {
		t.Fatal(err)
	}

	fc, srv := newFakeMihomoController(t, cfgPath, sentinelCtrlSecret)

	secMeta, err := secretSvc.Create(context.Background(), "admin1", "192.0.2.1", secret.CreateInput{
		Name:  "mihomo-test-secret",
		Kind:  secret.KindMihomo,
		Value: sentinelCtrlSecret,
	})
	if err != nil {
		t.Fatal(err)
	}

	enabled := true
	inst, err := mihomoSvc.CreateInstance(context.Background(), "admin1", "192.0.2.1", mihomo.InstanceInput{
		Name:          "lab",
		ControllerURL: srv.URL,
		Secret:        mihomo.StringOpt(secMeta.ID),
		ConfigPath:    mihomo.StringOpt(cfgPath),
		ReloadPath:    mihomo.StringOpt("/etc/mihomo/config.yaml"),
		ManageConfig:  &manageConfig,
		Enabled:       &enabled,
	})
	if err != nil {
		t.Fatal(err)
	}

	return &managedTestEnv{
		app:        app,
		auditSvc:   auditSvc,
		secretSvc:  secretSvc,
		snapSvc:    snapSvc,
		reconciler: rec,
		mihomoSvc:  mihomoSvc,
		managedSvc: managedSvc,
		configPath: cfgPath,
		origConfig: origConfig,
		instanceID: inst.ID,
		fakeCtrl:   fc,
		ctrlSrv:    srv,
	}
}

func TestManageConfigDisabledRejected(t *testing.T) {
	env := setupManagedTestEnv(t, false)
	ctx := context.Background()

	if _, err := env.managedSvc.PreviewApply(ctx, env.instanceID); !errors.Is(err, managed.ErrManageConfigDisabled) {
		t.Fatalf("expected ErrManageConfigDisabled on PreviewApply, got: %v", err)
	}
}

func TestApplyFlowEncryptedSnapshotPermissionsSelectorRestoreAndSentinelRedaction(t *testing.T) {
	env := setupManagedTestEnv(t, true)
	ctx := context.Background()

	// 创建 3 类托管条目
	for _, in := range []managed.EntryInput{
		{Kind: managed.KindRuleDirect, Value: "app.example.com", Note: "direct app"},
		{Kind: managed.KindFakeIPFilter, Value: "+.app.example.com"},
		{Kind: managed.KindRouteExclude, Value: "203.0.113.20"},
	} {
		if _, err := env.managedSvc.CreateEntry(ctx, "admin1", "192.0.2.1", env.instanceID, in); err != nil {
			t.Fatalf("CreateEntry %v: %v", in, err)
		}
	}

	// 1. 预览
	preview, err := env.managedSvc.PreviewApply(ctx, env.instanceID)
	if err != nil {
		t.Fatalf("PreviewApply: %v", err)
	}
	if preview.Noop || len(preview.Changes) != 3 {
		t.Fatalf("expected 3 preview changes, got: %+v", preview)
	}

	// 2. 应用
	res, err := env.managedSvc.ApplyPlan(ctx, "admin1", "192.0.2.1", env.instanceID, preview.PlanID)
	if err != nil || !res.Success {
		t.Fatalf("ApplyPlan failed: err=%v res=%+v", err, res)
	}

	// 验证请求序列：GET /proxies -> PUT /configs?force=true -> GET /rules -> GET /proxies -> PUT /proxies/Proxy
	reqs := env.fakeCtrl.getRequests()
	wantReqs := []string{
		"GET /proxies",
		"PUT /configs?force=true",
		"GET /rules",
		"GET /proxies",
		"PUT /proxies/Proxy",
	}
	if len(reqs) != len(wantReqs) {
		t.Fatalf("unexpected controller request sequence:\ngot:  %v\nwant: %v", reqs, wantReqs)
	}
	for i := range wantReqs {
		if reqs[i] != wantReqs[i] {
			t.Fatalf("request[%d] = %q, want %q", i, reqs[i], wantReqs[i])
		}
	}
	if env.fakeCtrl.lastReloadPayload["path"] != "/etc/mihomo/config.yaml" {
		t.Fatalf("unexpected reload payload: %+v", env.fakeCtrl.lastReloadPayload)
	}

	// 验证策略组选择恢复为重载前的 Node-B
	if got := env.fakeCtrl.getSelectorNow(); got != "Node-B" {
		t.Fatalf("expected selector Proxy restored to Node-B, got %q", got)
	}

	// 验证原子写回保留原权限 0640
	st, err := os.Stat(env.configPath)
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm() != 0o640 {
		t.Fatalf("expected preserved mode 0640, got %#o", st.Mode().Perm())
	}

	// 验证数据库 snapshots 集合中加密保存，绝不含哨兵明文密码
	col, err := env.app.FindCollectionByNameOrId(migrations.CollectionSnapshots)
	if err != nil {
		t.Fatal(err)
	}
	var snapRecs []*core.Record
	if err := env.app.RecordQuery(col).All(&snapRecs); err != nil {
		t.Fatal(err)
	}
	if len(snapRecs) != 1 {
		t.Fatalf("expected 1 backup snapshot in DB, got %d", len(snapRecs))
	}
	if !snapRecs[0].GetBool("encrypted") || snapRecs[0].GetString("nonce") == "" {
		t.Fatalf("expected encrypted=true and non-empty nonce on snapshot")
	}
	rawSnapContent := snapRecs[0].GetString("content")
	if strings.Contains(rawSnapContent, sentinelNodePassword) || strings.Contains(rawSnapContent, sentinelCtrlSecret) {
		t.Fatalf("DB snapshot content contains plaintext sentinel!")
	}

	// 哨兵泄露全面检测（C3）：Preview、ApplyResult、Snapshots List、Drift、Audit Logs 均不得出现任何密码或 secret
	snaps, err := env.managedSvc.ListSnapshots(ctx, env.instanceID)
	if err != nil || len(snaps) != 1 {
		t.Fatalf("ListSnapshots: %v len=%d", err, len(snaps))
	}
	drift, err := env.managedSvc.ObserveInstance(ctx, env.instanceID)
	if err != nil || !drift.InSync {
		t.Fatalf("ObserveInstance after apply: err=%v drift=%+v", err, drift)
	}
	audits, err := env.auditSvc.Query(ctx, audit.QueryFilter{Page: 1, PerPage: 100})
	if err != nil {
		t.Fatal(err)
	}

	allOutputs := []struct {
		label string
		val   any
	}{
		{"preview", preview},
		{"apply_result", res},
		{"snapshots", snaps},
		{"drift", drift},
		{"audits", audits},
	}
	for _, out := range allOutputs {
		b, _ := json.Marshal(out.val)
		s := string(b)
		if strings.Contains(s, sentinelNodePassword) || strings.Contains(s, sentinelCtrlSecret) || strings.Contains(s, "mixed-port") {
			t.Fatalf("output %q leaked config content or secret sentinel: %s", out.label, s)
		}
	}

	// 3. 通过历史快照回滚（PreviewRollback -> ApplyPlan）
	rbPreview, err := env.managedSvc.PreviewRollback(ctx, env.instanceID, snaps[0].ID)
	if err != nil {
		t.Fatalf("PreviewRollback: %v", err)
	}
	rbRes, err := env.managedSvc.ApplyPlan(ctx, "admin1", "192.0.2.1", env.instanceID, rbPreview.PlanID)
	if err != nil || !rbRes.Success {
		t.Fatalf("ApplyPlan rollback failed: err=%v res=%+v", err, rbRes)
	}
	afterRB, err := os.ReadFile(env.configPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(afterRB, env.origConfig) {
		t.Fatalf("expected rollback to restore original config byte-for-byte")
	}
}

func TestApplyPreconditionHashMismatchFailsWithoutTouchingFile(t *testing.T) {
	env := setupManagedTestEnv(t, true)
	ctx := context.Background()

	if _, err := env.managedSvc.CreateEntry(ctx, "admin1", "192.0.2.1", env.instanceID, managed.EntryInput{
		Kind: managed.KindRuleDirect, Value: "hash-test.example.com",
	}); err != nil {
		t.Fatal(err)
	}
	preview, err := env.managedSvc.PreviewApply(ctx, env.instanceID)
	if err != nil {
		t.Fatal(err)
	}

	// 外部修改文件
	modified := append(append([]byte(nil), env.origConfig...), []byte("# external edit\n")...)
	if err := os.WriteFile(env.configPath, modified, 0o640); err != nil {
		t.Fatal(err)
	}

	_, err = env.managedSvc.ApplyPlan(ctx, "admin1", "192.0.2.1", env.instanceID, preview.PlanID)
	if !errors.Is(err, managed.ErrConfigModifiedExternally) {
		t.Fatalf("expected ErrConfigModifiedExternally, got: %v", err)
	}
	cur, _ := os.ReadFile(env.configPath)
	if !bytes.Equal(cur, modified) {
		t.Fatalf("file should not be overwritten on precondition mismatch")
	}
}

func TestVerifyFailureTriggersRollbackAndExternalEditProducesManualAction(t *testing.T) {
	t.Run("GET /rules verify failure auto rolls back", func(t *testing.T) {
		env := setupManagedTestEnv(t, true)
		ctx := context.Background()
		env.fakeCtrl.staleRulesOnReload = true // 模拟单文件挂载导致 mihomo 未读到新规则

		if _, err := env.managedSvc.CreateEntry(ctx, "admin1", "192.0.2.1", env.instanceID, managed.EntryInput{
			Kind: managed.KindRuleDirect, Value: "verify-fail.example.com",
		}); err != nil {
			t.Fatal(err)
		}
		preview, err := env.managedSvc.PreviewApply(ctx, env.instanceID)
		if err != nil {
			t.Fatal(err)
		}
		res, err := env.managedSvc.ApplyPlan(ctx, "admin1", "192.0.2.1", env.instanceID, preview.PlanID)
		if !errors.Is(err, managed.ErrVerifyFailed) {
			t.Fatalf("expected ErrVerifyFailed, got: %v", err)
		}
		if res.Steps[0].Status != reconcile.StatusReverted {
			t.Fatalf("expected step rolled back (reverted), got status=%s rollback_err=%s", res.Steps[0].Status, res.Steps[0].RollbackError)
		}
		cur, _ := os.ReadFile(env.configPath)
		if !bytes.Equal(cur, env.origConfig) {
			t.Fatalf("expected file auto-reverted byte-for-byte to original")
		}
	})

	t.Run("external modification before rollback yields ManualAction", func(t *testing.T) {
		env := setupManagedTestEnv(t, true)
		ctx := context.Background()
		env.fakeCtrl.staleRulesOnReload = true

		if _, err := env.managedSvc.CreateEntry(ctx, "admin1", "192.0.2.1", env.instanceID, managed.EntryInput{
			Kind: managed.KindRuleDirect, Value: "manual-action.example.com",
		}); err != nil {
			t.Fatal(err)
		}
		preview, err := env.managedSvc.PreviewApply(ctx, env.instanceID)
		if err != nil {
			t.Fatal(err)
		}

		// 在 RevertChange 读取文件前模拟外部写入篡改
		tampered := []byte("mixed-port: 9999 # external overwrite\n")
		env.managedSvc.SetBeforeRevertHook(func(cfgPath string) {
			_ = os.WriteFile(cfgPath, tampered, 0o640)
		})

		res, err := env.managedSvc.ApplyPlan(ctx, "admin1", "192.0.2.1", env.instanceID, preview.PlanID)
		if err == nil {
			t.Fatalf("expected apply error")
		}
		if res.Steps[0].Status != reconcile.StatusRevertFailed || len(res.ManualActions) == 0 {
			t.Fatalf("expected StatusRevertFailed and ManualActions, got res=%+v", res)
		}
		if res.Steps[0].ErrorCode != managed.ErrCodeVerifyMissingDirectRules {
			t.Fatalf("R3: expected step ErrorCode=%q, got %q (step=%+v)", managed.ErrCodeVerifyMissingDirectRules, res.Steps[0].ErrorCode, res.Steps[0])
		}
		if res.ManualActions[0].Code != managed.ErrCodeManualRollbackExternalEdit {
			t.Fatalf("R3: expected ManualAction Code=%q, got %+v", managed.ErrCodeManualRollbackExternalEdit, res.ManualActions[0])
		}
		if res.ManualActions[0].Params["snapshot_id"] == "" {
			t.Fatalf("R3: expected snapshot_id param in ManualAction, got %+v", res.ManualActions[0])
		}
		cur, _ := os.ReadFile(env.configPath)
		if !bytes.Equal(cur, tampered) {
			t.Fatalf("RevertChange must NOT overwrite externally modified file")
		}
	})

	t.Run("selector restore failure only warns without rollback", func(t *testing.T) {
		env := setupManagedTestEnv(t, true)
		ctx := context.Background()
		env.fakeCtrl.failSelectRestore = true

		if _, err := env.managedSvc.CreateEntry(ctx, "admin1", "192.0.2.1", env.instanceID, managed.EntryInput{
			Kind: managed.KindRuleDirect, Value: "sel-warn.example.com",
		}); err != nil {
			t.Fatal(err)
		}
		preview, err := env.managedSvc.PreviewApply(ctx, env.instanceID)
		if err != nil {
			t.Fatal(err)
		}
		res, err := env.managedSvc.ApplyPlan(ctx, "admin1", "192.0.2.1", env.instanceID, preview.PlanID)
		if err != nil || !res.Success {
			t.Fatalf("selector restore failure must not fail apply, got err=%v res=%+v", err, res)
		}
		if len(res.Steps[0].WarningCodes) == 0 || res.Steps[0].WarningCodes[0].Code != managed.WarnSelectorRestoreFailed {
			t.Fatalf("R3: expected structured WarningCodes[%q] when selector restore fails, got %+v", managed.WarnSelectorRestoreFailed, res.Steps[0].WarningCodes)
		}
		if len(res.Steps[0].Warnings) != 0 {
			t.Fatalf("R3: expected no hardcoded raw Warnings strings, got %+v", res.Steps[0].Warnings)
		}
	})
}

func TestObserveDriftAllThreeCategories(t *testing.T) {
	env := setupManagedTestEnv(t, true)
	ctx := context.Background()

	// DB 中添加两条条目
	if _, err := env.managedSvc.CreateEntry(ctx, "admin1", "192.0.2.1", env.instanceID, managed.EntryInput{
		Kind: managed.KindRuleDirect, Value: "missing.example.com",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := env.managedSvc.CreateEntry(ctx, "admin1", "192.0.2.1", env.instanceID, managed.EntryInput{
		Kind: managed.KindRuleDirect, Value: "edited.example.com",
	}); err != nil {
		t.Fatal(err)
	}

	// 手工向文件写入：1) 被外部改坏目标的 edited.example.com；2) 数据库没有的 orphan.example.com；3) 缺少 missing.example.com
	driftedCfg := strings.Replace(string(env.origConfig),
		"rules:\n",
		"rules:\n  - DOMAIN,edited.example.com,PROXY # ohmynet:managed\n  - DOMAIN,orphan.example.com,DIRECT # ohmynet:managed\n",
		1,
	)
	if err := os.WriteFile(env.configPath, []byte(driftedCfg), 0o640); err != nil {
		t.Fatal(err)
	}

	rep, err := env.managedSvc.ObserveInstance(ctx, env.instanceID)
	if err != nil {
		t.Fatal(err)
	}
	if rep.InSync {
		t.Fatalf("expected InSync=false for drifted config")
	}
	seen := map[string]bool{}
	for _, d := range rep.Drifts {
		seen[d.Type] = true
		if d.Code == "" {
			t.Fatalf("expected structured drift code on %+v", d)
		}
	}
	for _, want := range []string{"missing_in_file", "modified_externally", "orphan_in_file"} {
		if !seen[want] {
			t.Fatalf("expected drift type %q, got drifts=%+v", want, rep.Drifts)
		}
	}
}

func TestRollbackPreviewWarnsOnUnmanagedEdits(t *testing.T) {
	env := setupManagedTestEnv(t, true)
	ctx := context.Background()

	// 先添加并应用一条托管条目，生成加密快照
	if _, err := env.managedSvc.CreateEntry(ctx, "admin1", "192.0.2.1", env.instanceID, managed.EntryInput{
		Kind: managed.KindRuleDirect, Value: "svc.example.com",
	}); err != nil {
		t.Fatal(err)
	}
	prev1, err := env.managedSvc.PreviewApply(ctx, env.instanceID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := env.managedSvc.ApplyPlan(ctx, "admin1", "192.0.2.1", env.instanceID, prev1.PlanID); err != nil {
		t.Fatal(err)
	}
	// 再做一次 apply 生成带托管条目的快照，然后手工改动非托管行（不改托管行）
	if _, err := env.managedSvc.CreateEntry(ctx, "admin1", "192.0.2.1", env.instanceID, managed.EntryInput{
		Kind: managed.KindFakeIPFilter, Value: "+.svc.example.com",
	}); err != nil {
		t.Fatal(err)
	}
	prev2, err := env.managedSvc.PreviewApply(ctx, env.instanceID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := env.managedSvc.ApplyPlan(ctx, "admin1", "192.0.2.1", env.instanceID, prev2.PlanID); err != nil {
		t.Fatal(err)
	}

	// 找到第 2 条快照（快照里恰好只有 svc.example.com），先手工改文件把节点密码和非托管规则改掉，同时保持托管条目完全一致
	snaps, err := env.managedSvc.ListSnapshots(ctx, env.instanceID)
	if err != nil || len(snaps) < 2 {
		t.Fatalf("expected >= 2 snapshots, got %+v err=%v", snaps, err)
	}
	targetSnap := snaps[0] // 最新备份快照（第 2 次 apply 前的全文）

	// 把磁盘文件恢复为与 targetSnap 托管条目一致，但额外插入 2 行非托管手工修改（含哨兵密码）
	_, snapContent, err := env.snapSvc.GetDecrypted(ctx, targetSnap.ID)
	if err != nil {
		t.Fatal(err)
	}
	manualSentinel := "SENTINEL-MANUAL-EDIT-3301"
	manuallyEdited := snapContent + "# manual comment " + manualSentinel + "\n"
	if err := os.WriteFile(env.configPath, []byte(manuallyEdited), 0o640); err != nil {
		t.Fatal(err)
	}

	rbPrev, err := env.managedSvc.PreviewRollback(ctx, env.instanceID, targetSnap.ID)
	if err != nil {
		t.Fatalf("PreviewRollback failed: %v", err)
	}
	if rbPrev.Noop {
		t.Fatalf("expected noop=false when unmanaged lines differ")
	}
	if len(rbPrev.Changes) != 0 {
		t.Fatalf("expected 0 managed entry changes, got %+v", rbPrev.Changes)
	}
	if rbPrev.UnmanagedChangedLines <= 0 {
		t.Fatalf("expected UnmanagedChangedLines > 0, got %d", rbPrev.UnmanagedChangedLines)
	}
	hasUnmanagedWarn := false
	hasDBSyncWarn := false
	for _, w := range rbPrev.Warnings {
		if w.Code == managed.WarnRollbackRevertsUnmanaged {
			hasUnmanagedWarn = true
			if w.Params["lines"] != rbPrev.UnmanagedChangedLines {
				t.Fatalf("expected lines param=%d, got %+v", rbPrev.UnmanagedChangedLines, w.Params)
			}
		}
		if w.Code == managed.WarnRollbackDBOutOfSync {
			hasDBSyncWarn = true
		}
	}
	if !hasUnmanagedWarn || !hasDBSyncWarn {
		t.Fatalf("expected both unmanaged & db-out-of-sync rollback warnings, got %+v", rbPrev.Warnings)
	}

	// 哨兵文本不得泄露到回滚预览 JSON 中
	blob, _ := json.Marshal(rbPrev)
	if strings.Contains(string(blob), manualSentinel) || strings.Contains(string(blob), sentinelNodePassword) {
		t.Fatalf("rollback preview leaked config text: %s", string(blob))
	}
}

func TestSnapshotScopedByInstanceIDRenameAndDeleteCascade(t *testing.T) {
	env := setupManagedTestEnv(t, true)
	ctx := context.Background()

	// 为实例 lab 创建条目并应用，产生快照
	if _, err := env.managedSvc.CreateEntry(ctx, "admin1", "192.0.2.1", env.instanceID, managed.EntryInput{
		Kind: managed.KindRuleDirect, Value: "m3-test.example.com",
	}); err != nil {
		t.Fatal(err)
	}
	prev, err := env.managedSvc.PreviewApply(ctx, env.instanceID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := env.managedSvc.ApplyPlan(ctx, "admin1", "192.0.2.1", env.instanceID, prev.PlanID); err != nil {
		t.Fatal(err)
	}

	snapsBefore, err := env.managedSvc.ListSnapshots(ctx, env.instanceID)
	if err != nil || len(snapsBefore) != 1 {
		t.Fatalf("expected 1 snapshot before rename, got %+v err=%v", snapsBefore, err)
	}
	snapID := snapsBefore[0].ID

	// 1. 重命名实例后，快照历史仍然存在且归属同一实例 ID（M3），且 manage_config 变更审计记录 {from, to}（S14）
	mcFalse := false
	if _, err := env.mihomoSvc.UpdateInstance(ctx, "admin1", "192.0.2.1", env.instanceID, mihomo.InstanceInput{
		Name:         "lab-renamed",
		ManageConfig: &mcFalse,
	}); err != nil {
		t.Fatalf("rename instance: %v", err)
	}
	snapsAfterRename, err := env.managedSvc.ListSnapshots(ctx, env.instanceID)
	if err != nil || len(snapsAfterRename) != 1 || snapsAfterRename[0].ID != snapID {
		t.Fatalf("expected snapshot history preserved after rename, got %+v err=%v", snapsAfterRename, err)
	}

	// 验证 S14：审计中记录 manage_config: {from: true, to: false}
	auditLogs, err := env.auditSvc.Query(ctx, audit.QueryFilter{Action: "mihomo.instance.update", Page: 1, PerPage: 5})
	if err != nil || len(auditLogs.Items) == 0 {
		t.Fatalf("expected mihomo.instance.update audit log, got %+v err=%v", auditLogs, err)
	}
	mcMap, ok := auditLogs.Items[0].Detail["manage_config"].(map[string]any)
	if !ok || mcMap["from"] != true || mcMap["to"] != false {
		t.Fatalf("expected audit manage_config {from:true, to:false}, got %#v", auditLogs.Items[0].Detail["manage_config"])
	}

	// 2. 删除实例 A：应级联清理该实例的托管条目和快照，并写审计
	if err := env.mihomoSvc.DeleteInstance(ctx, "admin1", "192.0.2.1", env.instanceID, false); err != nil {
		t.Fatalf("delete instance: %v", err)
	}
	// 旧快照已从数据库删除
	if _, err := env.snapSvc.Get(ctx, snapID); !errors.Is(err, snapshot.ErrNotFound) {
		t.Fatalf("expected snapshot %s deleted on instance deletion, got err=%v", snapID, err)
	}

	// 3. 用相同名称新建实例 B（指向另一个配置文件）：看不到 A 的快照，也不能回滚到 A 的快照
	cfgB := filepath.Join(t.TempDir(), "config-b.yaml")
	if err := os.WriteFile(cfgB, []byte("rules:\n  - MATCH,DIRECT\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	mcTrue := true
	enabled := true
	instB, err := env.mihomoSvc.CreateInstance(ctx, "admin1", "192.0.2.1", mihomo.InstanceInput{
		Name:          "lab-renamed",
		ControllerURL: env.ctrlSrv.URL,
		ConfigPath:    mihomo.StringOpt(cfgB),
		ManageConfig:  &mcTrue,
		Enabled:       &enabled,
	})
	if err != nil {
		t.Fatalf("recreate instance with same name: %v", err)
	}
	snapsB, err := env.managedSvc.ListSnapshots(ctx, instB.ID)
	if err != nil || len(snapsB) != 0 {
		t.Fatalf("new instance with same name must not see old snapshots, got %+v err=%v", snapsB, err)
	}
	if _, err := env.managedSvc.PreviewRollback(ctx, instB.ID, snapID); err == nil {
		t.Fatalf("expected rollback to deleted instance's snapshot to fail")
	}
}

func TestConfigPathSymlinkRejected(t *testing.T) {
	env := setupManagedTestEnv(t, true)
	ctx := context.Background()

	symPath := filepath.Join(t.TempDir(), "symlink-config.yaml")
	if err := os.Symlink(env.configPath, symPath); err != nil {
		t.Fatalf("create symlink: %v", err)
	}
	if _, err := env.mihomoSvc.UpdateInstance(ctx, "admin1", "192.0.2.1", env.instanceID, mihomo.InstanceInput{
		ConfigPath: mihomo.StringOpt(symPath),
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := env.managedSvc.PreviewApply(ctx, env.instanceID); !errors.Is(err, managed.ErrInvalidInput) || !strings.Contains(err.Error(), "symlink") {
		t.Fatalf("expected symlink config_path rejected with ErrInvalidInput, got %v", err)
	}
}

func TestOwnerSyncManagedUnmanagedAutoApplyAndConflict(t *testing.T) {
	env := setupManagedTestEnv(t, true)
	ctx := context.Background()

	// 再建一个 manage_config=false 的实例，OwnerSync 不应向其写条目
	unmanagedCfg := filepath.Join(t.TempDir(), "unmanaged.yaml")
	if err := os.WriteFile(unmanagedCfg, []byte("tun:\n  enable: true\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	mcFalse := false
	enabled := true
	unmanagedInst, err := env.mihomoSvc.CreateInstance(ctx, "admin1", "192.0.2.1", mihomo.InstanceInput{
		Name:          "unmanaged-lab",
		ControllerURL: env.ctrlSrv.URL,
		ConfigPath:    mihomo.StringOpt(unmanagedCfg),
		ManageConfig:  &mcFalse,
		Enabled:       &enabled,
	})
	if err != nil {
		t.Fatal(err)
	}

	// 手动条目先占一个 IP，OwnerSync 不得覆盖手动条目
	if _, err := env.managedSvc.CreateEntry(ctx, "admin1", "192.0.2.1", env.instanceID, managed.EntryInput{
		Kind:  managed.KindRouteExclude,
		Value: "198.51.100.1/32",
		Note:  "manual entry",
	}); err != nil {
		t.Fatal(err)
	}

	// 1. 默认 auto_apply_owned=false：OwnerSync 只写库并生成 Plan，不自动修改配置文件
	origBytes, _ := os.ReadFile(env.configPath)
	syncRes, err := env.managedSvc.OwnerSync(ctx, "system:tunnel", "frp_server:srv1", []managed.OwnerEntrySpec{
		{Kind: managed.KindRouteExclude, Value: "198.51.100.1/32", Note: "shared with manual"},
		{Kind: managed.KindRouteExclude, Value: "198.51.100.20/32", Note: "vps1"},
	})
	if err != nil {
		t.Fatalf("OwnerSync failed: %v", err)
	}
	if syncRes.ManagedCount != 1 || syncRes.UnmanagedCount != 1 {
		t.Fatalf("expected 1 managed + 1 unmanaged, got %+v", syncRes)
	}
	if len(syncRes.Instances) != 1 || syncRes.Instances[0].Added != 1 || syncRes.Instances[0].SkippedConflict != 1 || !syncRes.Instances[0].HasChanges || syncRes.Instances[0].AutoApplied {
		t.Fatalf("unexpected sync instance result: %+v", syncRes.Instances)
	}
	afterSyncBytes, _ := os.ReadFile(env.configPath)
	if string(afterSyncBytes) != string(origBytes) {
		t.Fatalf("auto_apply_owned=false must NOT modify config file on OwnerSync")
	}
	// unmanaged 实例不得有任何条目
	unmanagedEntries, _ := env.managedSvc.ListEntries(ctx, unmanagedInst.ID)
	if len(unmanagedEntries) != 0 {
		t.Fatalf("unmanaged instance should have 0 entries, got %d", len(unmanagedEntries))
	}

	// StatusSummary 应报告有待应用变更与未托管实例
	sum, err := env.managedSvc.ManagedStatusSummary(ctx)
	if err != nil {
		t.Fatalf("ManagedStatusSummary failed: %v", err)
	}
	if !sum.HasAnyPendingChanges || sum.PendingInstances != 1 || sum.UnmanagedInstances != 1 {
		t.Fatalf("unexpected status summary: %+v", sum)
	}

	// 2a. M6：存在未确认的手动条目 198.51.100.1/32 时，即使开启 auto_apply_owned=true 也不得自动应用
	aaTrue := true
	if _, err := env.mihomoSvc.UpdateInstance(ctx, "admin1", "192.0.2.1", env.instanceID, mihomo.InstanceInput{
		AutoApplyOwned: &aaTrue,
	}); err != nil {
		t.Fatal(err)
	}
	syncPending, err := env.managedSvc.OwnerSync(ctx, "system:tunnel", "frp_server:srv1", []managed.OwnerEntrySpec{
		{Kind: managed.KindRouteExclude, Value: "198.51.100.20/32", Note: "vps1-still-pending"},
	})
	if err != nil {
		t.Fatalf("OwnerSync with pending manual entry failed: %v", err)
	}
	if syncPending.Instances[0].AutoApplied || !syncPending.Instances[0].AutoApplySkipped || syncPending.Instances[0].AutoApplySkipReason != "pending_unconfirmed_changes" {
		t.Fatalf("M6: expected auto-apply skipped when unconfirmed manual entry exists, got %+v", syncPending.Instances[0])
	}
	stillOrigBytes, _ := os.ReadFile(env.configPath)
	if string(stillOrigBytes) != string(origBytes) {
		t.Fatalf("M6: auto_apply_owned must NOT write unconfirmed manual entries into config.yaml")
	}

	// 用户显式预览并确认应用后，配置恢复与 DB 同步
	manualPlan, err := env.managedSvc.PreviewApply(ctx, env.instanceID)
	if err != nil {
		t.Fatalf("PreviewApply manual entries: %v", err)
	}
	if _, err := env.managedSvc.ApplyPlan(ctx, "admin1", "192.0.2.1", env.instanceID, manualPlan.PlanID); err != nil {
		t.Fatalf("ApplyPlan manual entries: %v", err)
	}

	// 2b. 无待确认手动改动时，auto_apply_owned=true 应经由 Reconciler 仅自动应用本 owner 变更
	syncRes2, err := env.managedSvc.OwnerSync(ctx, "system:tunnel", "frp_server:srv1", []managed.OwnerEntrySpec{
		{Kind: managed.KindRouteExclude, Value: "198.51.100.21/32", Note: "vps1-updated"},
	})
	if err != nil {
		t.Fatalf("OwnerSync with auto_apply_owned failed: %v", err)
	}
	if !syncRes2.Instances[0].AutoApplied || syncRes2.Instances[0].HasChanges {
		t.Fatalf("expected auto_applied=true and has_changes=false, got %+v", syncRes2.Instances[0])
	}
	appliedBytes, _ := os.ReadFile(env.configPath)
	if !strings.Contains(string(appliedBytes), "198.51.100.21/32 # ohmynet:managed owner=frp_server:srv1") {
		t.Fatalf("expected auto-applied route_exclude in config.yaml, got:\n%s", string(appliedBytes))
	}
	if strings.Contains(string(appliedBytes), "198.51.100.20/32") {
		t.Fatalf("old IP 198.51.100.20/32 should have been removed")
	}

	// ListOwnersByPrefix（B3/S4）：返回去重后的 frp_server:* 所有者列表
	owners, err := env.managedSvc.ListOwnersByPrefix(ctx, "frp_server:")
	if err != nil || len(owners) != 1 || owners[0] != "frp_server:srv1" {
		t.Fatalf("expected ListOwnersByPrefix=[frp_server:srv1], got %v err=%v", owners, err)
	}

	// 3. 删除 owner 条目（传空列表）：自动应用并移除；手动条目 198.51.100.1/32 必须保留
	syncRes3, err := env.managedSvc.OwnerSync(ctx, "system:tunnel", "frp_server:srv1", nil)
	if err != nil {
		t.Fatalf("OwnerSync delete failed: %v", err)
	}
	if syncRes3.Instances[0].Removed != 1 || !syncRes3.Instances[0].AutoApplied {
		t.Fatalf("expected removed=1 and auto_applied=true, got %+v", syncRes3.Instances[0])
	}
	afterDelBytes, _ := os.ReadFile(env.configPath)
	if strings.Contains(string(afterDelBytes), "198.51.100.21/32") {
		t.Fatalf("deleted owner entry still in config.yaml")
	}
	if !strings.Contains(string(afterDelBytes), "198.51.100.1/32") {
		t.Fatalf("manual entry 198.51.100.1/32 must be preserved")
	}

	// 4. M6 补充：用户再次新增未确认手动条目后，OwnerSync 必须再次跳过自动应用
	if _, err := env.managedSvc.CreateEntry(ctx, "admin1", "192.0.2.1", env.instanceID, managed.EntryInput{
		Kind:  managed.KindRouteExclude,
		Value: "198.51.100.99/32",
		Note:  "unconfirmed manual entry 2",
	}); err != nil {
		t.Fatal(err)
	}
	beforeSecondSync, _ := os.ReadFile(env.configPath)
	syncRes4, err := env.managedSvc.OwnerSync(ctx, "system:tunnel", "frp_server:srv2", []managed.OwnerEntrySpec{
		{Kind: managed.KindRouteExclude, Value: "198.51.100.22/32", Note: "vps2"},
	})
	if err != nil {
		t.Fatalf("OwnerSync with second unconfirmed manual entry: %v", err)
	}
	if syncRes4.Instances[0].AutoApplied || !syncRes4.Instances[0].AutoApplySkipped {
		t.Fatalf("M6: expected second unconfirmed manual entry to block auto-apply, got %+v", syncRes4.Instances[0])
	}
	afterSecondSync, _ := os.ReadFile(env.configPath)
	if string(afterSecondSync) != string(beforeSecondSync) {
		t.Fatalf("M6: config.yaml must remain unchanged when unconfirmed manual entry exists")
	}
}

func TestOwnerManagedStatusPerOwnerTracking(t *testing.T) {
	env := setupManagedTestEnv(t, true)
	ctx := context.Background()

	ownerA := "exposure:expA"
	entriesA := []managed.OwnerEntrySpec{
		{Kind: managed.KindRuleDirect, Value: "a.example.com", Note: "expA"},
		{Kind: managed.KindFakeIPFilter, Value: "a.example.com", Note: "expA"},
	}
	ownerB := "exposure:expB"
	entriesB := []managed.OwnerEntrySpec{
		{Kind: managed.KindRuleDirect, Value: "b.example.com", Note: "expB"},
		{Kind: managed.KindFakeIPFilter, Value: "b.example.com", Note: "expB"},
	}

	// 1. 尚未同步时，OwnerManagedStatus 必须报告 missing
	st0, err := env.managedSvc.OwnerManagedStatus(ctx, ownerA, entriesA)
	if err != nil {
		t.Fatalf("OwnerManagedStatus before sync: %v", err)
	}
	if st0.ManagedInstances != 1 || len(st0.MissingInstances) != 1 || st0.PendingInstances != 0 || st0.SyncedInstances != 0 {
		t.Fatalf("expected missing=1 before sync, got %+v", st0)
	}

	// 2. OwnerSync 写库但未 ApplyPlan：报告 pending=1、missing=0
	if _, err := env.managedSvc.OwnerSync(ctx, "system:exposure", ownerA, entriesA); err != nil {
		t.Fatalf("OwnerSync A: %v", err)
	}
	st1, err := env.managedSvc.OwnerManagedStatus(ctx, ownerA, entriesA)
	if err != nil {
		t.Fatalf("OwnerManagedStatus after sync: %v", err)
	}
	if len(st1.MissingInstances) != 0 || st1.PendingInstances != 1 || st1.SyncedInstances != 0 {
		t.Fatalf("expected pending=1 after OwnerSync, got %+v", st1)
	}

	// 3. ApplyPlan 落盘：报告 synced=1、pending=0
	prev, err := env.managedSvc.PreviewApply(ctx, env.instanceID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := env.managedSvc.ApplyPlan(ctx, "admin1", "192.0.2.1", env.instanceID, prev.PlanID); err != nil {
		t.Fatal(err)
	}
	st2, err := env.managedSvc.OwnerManagedStatus(ctx, ownerA, entriesA)
	if err != nil {
		t.Fatalf("OwnerManagedStatus after apply: %v", err)
	}
	if len(st2.MissingInstances) != 0 || st2.PendingInstances != 0 || st2.SyncedInstances != 1 {
		t.Fatalf("expected synced=1 after ApplyPlan, got %+v", st2)
	}

	// 4. 另一个 ownerB 有待确认变更，不应把已应用的 ownerA 误判为 pending
	if _, err := env.managedSvc.OwnerSync(ctx, "system:exposure", ownerB, entriesB); err != nil {
		t.Fatalf("OwnerSync B: %v", err)
	}
	stAWithB, err := env.managedSvc.OwnerManagedStatus(ctx, ownerA, entriesA)
	if err != nil {
		t.Fatal(err)
	}
	if stAWithB.SyncedInstances != 1 || stAWithB.PendingInstances != 0 {
		t.Fatalf("unrelated ownerB pending must not affect applied ownerA, got %+v", stAWithB)
	}
	stB, err := env.managedSvc.OwnerManagedStatus(ctx, ownerB, entriesB)
	if err != nil {
		t.Fatal(err)
	}
	if stB.PendingInstances != 1 || stB.SyncedInstances != 0 {
		t.Fatalf("expected ownerB pending=1, got %+v", stB)
	}
}
