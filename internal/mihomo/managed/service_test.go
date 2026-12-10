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
		if !strings.Contains(res.ManualActions[0].Reason, "加密快照") {
			t.Fatalf("expected ManualAction naming backup snapshot, got: %+v", res.ManualActions[0])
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
		if len(res.Steps[0].Warnings) == 0 {
			t.Fatalf("expected warning in StepResult when selector restore fails")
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
	}
	for _, want := range []string{"missing_in_file", "modified_externally", "orphan_in_file"} {
		if !seen[want] {
			t.Fatalf("expected drift type %q, got drifts=%+v", want, rep.Drifts)
		}
	}
}
