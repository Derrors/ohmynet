package managed_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Derrors/ohmynet/internal/core/audit"
	"github.com/Derrors/ohmynet/internal/core/collections"
	"github.com/Derrors/ohmynet/internal/core/reconcile"
	"github.com/Derrors/ohmynet/internal/core/secret"
	"github.com/Derrors/ohmynet/internal/core/snapshot"
	"github.com/Derrors/ohmynet/internal/mihomo/managed"
	"github.com/Derrors/ohmynet/internal/proxy"
	"github.com/Derrors/ohmynet/internal/testutil/pbtest"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

func hasStepWarningCode(res *reconcile.Result, code string) bool {
	if res == nil {
		return false
	}
	for _, st := range res.Steps {
		for _, w := range st.WarningCodes {
			if w.Code == code {
				return true
			}
		}
	}
	return false
}

// TestManagedRequiresProxyStateBridge 验证 ProxyStateBridge 为必需依赖：未注入时 ValidateRequiredDeps 及所有依赖它的入口均返回 ErrDependencyMissing，不得静默降级。
func TestManagedRequiresProxyStateBridge(t *testing.T) {
	ctx := context.Background()
	handler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	_, svc, _, _, instID, _, _ := setupProxyManagedTestEnvWithState(t, handler)
	svc.SetProxyStateBridge(nil)

	if err := svc.ValidateRequiredDeps(); !errors.Is(err, managed.ErrDependencyMissing) {
		t.Fatalf("ValidateRequiredDeps = %v, want ErrDependencyMissing", err)
	}
	if _, err := svc.PreviewApply(ctx, instID); !errors.Is(err, managed.ErrDependencyMissing) {
		t.Fatalf("PreviewApply = %v, want ErrDependencyMissing", err)
	}
	if _, err := svc.PreviewRollback(ctx, instID, "snap1"); !errors.Is(err, managed.ErrDependencyMissing) {
		t.Fatalf("PreviewRollback = %v, want ErrDependencyMissing", err)
	}
	if _, err := svc.ListUnknownProviderFiles(ctx, instID, nil); !errors.Is(err, managed.ErrDependencyMissing) {
		t.Fatalf("ListUnknownProviderFiles = %v, want ErrDependencyMissing", err)
	}
	if _, err := svc.ExecuteProxyFull(ctx, "admin", "127.0.0.1", managed.ProxyFullApplySpec{
		InstanceID:     instID,
		NewConfigBytes: []byte("mixed-port: 7890\n"),
	}); !errors.Is(err, managed.ErrDependencyMissing) {
		t.Fatalf("ExecuteProxyFull = %v, want ErrDependencyMissing", err)
	}
	if _, err := svc.OwnerManagedStatus(ctx, "exposure:e1", []managed.OwnerEntrySpec{
		{Kind: managed.KindFakeIPFilter, Value: "app.example.com"},
	}); !errors.Is(err, managed.ErrDependencyMissing) {
		t.Fatalf("OwnerManagedStatus = %v, want ErrDependencyMissing", err)
	}
}

// TestManagedApplyStateSaveFailureReturnsStructuredWarning 验证三处已部署状态持久化失败时，
// Apply 结果均返回结构化告警 WarnProxyApplyStateSaveFailed（不得仅写日志吞掉）。
func TestManagedApplyStateSaveFailureReturnsStructuredWarning(t *testing.T) {
	ctx := context.Background()
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/proxies":
			_ = json.NewEncoder(w).Encode(map[string]any{"proxies": map[string]any{}})
		case r.Method == http.MethodPut && r.URL.Path == "/configs":
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodGet && r.URL.Path == "/providers/proxies":
			_ = json.NewEncoder(w).Encode(map[string]any{"providers": map[string]any{}})
		case r.Method == http.MethodGet && r.URL.Path == "/rules":
			_ = json.NewEncoder(w).Encode(map[string]any{"rules": []map[string]any{
				{"type": "Match", "proxy": "DIRECT"},
			}})
		default:
			w.WriteHeader(http.StatusOK)
		}
	})

	t.Run("execute_proxy_full_write_save_failure", func(t *testing.T) {
		_, svc, _, proxyState, instID, cfgPath, _ := setupProxyManagedTestEnvWithState(t, handler)
		origCfg, _ := os.ReadFile(cfgPath)
		newCfg := []byte("mixed-port: 7890\nlog-level: info\nrules:\n  - MATCH,DIRECT\n")
		proxyState.saveErr = errors.New("simulated db write failure on full apply")

		res, err := svc.ExecuteProxyFull(ctx, "admin", "127.0.0.1", managed.ProxyFullApplySpec{
			InstanceID:             instID,
			ExpectedConfigSHA256:   managed.SHA256Hex(origCfg),
			ExpectedProviderSHA256: map[string]string{},
			NewConfigBytes:         newCfg,
			DesiredProviderFiles:   map[string][]byte{},
			ExpectedRuleCount:      1,
		})
		if err != nil {
			t.Fatalf("ExecuteProxyFull should succeed on file write even when state save warns, got err=%v", err)
		}
		if !hasStepWarningCode(res, managed.WarnProxyApplyStateSaveFailed) {
			t.Fatalf("expected structured warning %q in Apply result, got steps=%+v", managed.WarnProxyApplyStateSaveFailed, res.Steps)
		}
	})

	t.Run("execute_proxy_full_noop_save_failure", func(t *testing.T) {
		_, svc, _, proxyState, instID, cfgPath, _ := setupProxyManagedTestEnvWithState(t, handler)
		origCfg, _ := os.ReadFile(cfgPath)
		proxyState.saveErr = errors.New("simulated db write failure on noop sync")

		res, err := svc.ExecuteProxyFull(ctx, "admin", "127.0.0.1", managed.ProxyFullApplySpec{
			InstanceID:             instID,
			ExpectedConfigSHA256:   managed.SHA256Hex(origCfg),
			ExpectedProviderSHA256: map[string]string{},
			NewConfigBytes:         origCfg,
			DesiredProviderFiles:   map[string][]byte{},
			ExpectedRuleCount:      1,
		})
		if err != nil {
			t.Fatalf("ExecuteProxyFull noop failed: %v", err)
		}
		if !hasStepWarningCode(res, managed.WarnProxyApplyStateSaveFailed) {
			t.Fatalf("expected structured warning %q on noop state save failure, got steps=%+v", managed.WarnProxyApplyStateSaveFailed, res.Steps)
		}
	})

	t.Run("managed_block_apply_advance_sha_failure", func(t *testing.T) {
		_, svc, _, proxyState, instID, cfgPath, _ := setupProxyManagedTestEnvWithState(t, handler)
		baseYAML := "mixed-port: 7890\ndns:\n  enable: true\n  enhanced-mode: fake-ip\n  fake-ip-filter:\n    - '*.lan'\nrules:\n  - MATCH,DIRECT\n"
		if err := os.WriteFile(cfgPath, []byte(baseYAML), 0o640); err != nil {
			t.Fatal(err)
		}
		proxyState.setState(instID, managed.ProxyInstanceState{
			ProxyMode:       "full",
			LastApplySHA256: managed.SHA256Hex([]byte(baseYAML)),
		})
		proxyState.advErr = errors.New("simulated db write failure on advance sha")

		if _, err := svc.CreateEntry(ctx, "admin", "127.0.0.1", instID, managed.EntryInput{
			Kind:  managed.KindFakeIPFilter,
			Value: "app.example.com",
		}); err != nil {
			t.Fatal(err)
		}
		prev, err := svc.PreviewApply(ctx, instID)
		if err != nil {
			t.Fatal(err)
		}
		res, err := svc.ApplyPlan(ctx, "admin", "127.0.0.1", instID, prev.PlanID)
		if err != nil {
			t.Fatalf("ApplyPlan failed: %v", err)
		}
		if !hasStepWarningCode(res, managed.WarnProxyApplyStateSaveFailed) {
			t.Fatalf("expected structured warning %q on managed block advance SHA failure, got steps=%+v", managed.WarnProxyApplyStateSaveFailed, res.Steps)
		}
	})

	t.Run("noop_read_failure_uses_distinct_code_and_reaches_executor_audit", func(t *testing.T) {
		rootDir := t.TempDir()
		app := pbtest.NewAppAt(t, filepath.Join(rootDir, "pb_data"))
		auditSvc := audit.NewService(app, nil)
		mk, err := secret.LoadOrGenerateMasterKey(secret.KeyConfig{DataRootDir: rootDir, UseExplicitEnv: true})
		if err != nil {
			t.Fatal(err)
		}
		secSvc, err := secret.NewService(app, mk, nil)
		if err != nil {
			t.Fatal(err)
		}
		secMeta, err := secSvc.Create(ctx, "admin", "127.0.0.1", secret.CreateInput{
			Name:  "mihomo-audit-sec",
			Kind:  secret.KindMihomo,
			Value: "ctrl-secret",
		})
		if err != nil {
			t.Fatal(err)
		}
		snapSvc := snapshot.NewServiceWithKey(app, mk)
		recExec := reconcile.NewExecutor(auditSvc)
		cfgDir := filepath.Join(rootDir, "mihomo")
		if err := os.MkdirAll(cfgDir, 0o750); err != nil {
			t.Fatal(err)
		}
		cfgPath := filepath.Join(cfgDir, "config.yaml")
		origCfg := []byte("mixed-port: 7890\nrules:\n  - MATCH,DIRECT\n")
		if err := os.WriteFile(cfgPath, origCfg, 0o640); err != nil {
			t.Fatal(err)
		}
		instCol, _ := app.FindCollectionByNameOrId(collections.CollectionMihomoInstances)
		inst := core.NewRecord(instCol)
		inst.Set("name", "audit-mihomo")
		inst.Set("controller_url", "http://127.0.0.1:9090")
		inst.Set("secret", secMeta.ID)
		inst.Set("config_path", cfgPath)
		inst.Set("manage_config", true)
		inst.Set("enabled", true)
		if err := app.Save(inst); err != nil {
			t.Fatal(err)
		}
		proxyState := newFakeProxyStateBridge()
		proxyState.getErr = errors.New("simulated db read failure on noop")
		svc, err := managed.NewService(managed.ServiceConfig{
			App:        app,
			Secrets:    secSvc,
			Snapshots:  snapSvc,
			Audit:      auditSvc,
			Reconciler: recExec,
			ProxyState: proxyState,
		})
		if err != nil {
			t.Fatal(err)
		}

		res, err := svc.ExecuteProxyFull(ctx, "admin", "127.0.0.1", managed.ProxyFullApplySpec{
			InstanceID:             inst.Id,
			ExpectedConfigSHA256:   managed.SHA256Hex(origCfg),
			ExpectedProviderSHA256: map[string]string{},
			NewConfigBytes:         origCfg,
			DesiredProviderFiles:   map[string][]byte{},
			ExpectedRuleCount:      1,
		})
		if err != nil {
			t.Fatalf("ExecuteProxyFull noop: %v", err)
		}
		const wantReadCode = "mihomo.proxy_apply_state_read_failed"
		if !hasStepWarningCode(res, wantReadCode) {
			t.Fatalf("expected distinct warning code %q on noop read failure, got steps=%+v", wantReadCode, res.Steps)
		}
		// 确认 executor 写入的 reconcile.execute 审计记录也包含该告警码。
		auditRecs, err := app.FindAllRecords(collections.CollectionAuditLogs)
		if err != nil {
			t.Fatal(err)
		}
		foundInExecAudit := false
		for _, rec := range auditRecs {
			if rec.GetString("action") == audit.ActionReconcileExecute && strings.Contains(rec.GetString("detail"), wantReadCode) {
				foundInExecAudit = true
				break
			}
		}
		if !foundInExecAudit {
			t.Fatalf("expected reconcile.execute audit record to contain warning code %q", wantReadCode)
		}
	})

	t.Run("owner_sync_auto_apply_owned_propagates_apply_warning", func(t *testing.T) {
		app, svc, _, proxyState, instID, cfgPath, _ := setupProxyManagedTestEnvWithState(t, handler)
		baseYAML := "mixed-port: 7890\ndns:\n  enable: true\n  enhanced-mode: fake-ip\n  fake-ip-filter:\n    - '*.lan'\nrules:\n  - MATCH,DIRECT\n"
		if err := os.WriteFile(cfgPath, []byte(baseYAML), 0o640); err != nil {
			t.Fatal(err)
		}
		instRec, err := app.FindRecordById(collections.CollectionMihomoInstances, instID)
		if err != nil {
			t.Fatal(err)
		}
		instRec.Set("auto_apply_owned", true)
		if err := app.Save(instRec); err != nil {
			t.Fatal(err)
		}
		proxyState.setState(instID, managed.ProxyInstanceState{
			ProxyMode:       "full",
			LastApplySHA256: managed.SHA256Hex([]byte(baseYAML)),
		})
		proxyState.advErr = errors.New("simulated advance sha failure in owner sync")

		syncRes, err := svc.OwnerSync(ctx, "system:exposure", "exposure:e1", []managed.OwnerEntrySpec{
			{Kind: managed.KindFakeIPFilter, Value: "app.example.com", Note: "test"},
		})
		if err != nil {
			t.Fatalf("OwnerSync: %v", err)
		}
		if len(syncRes.Instances) != 1 || !syncRes.Instances[0].AutoApplied {
			t.Fatalf("expected auto-applied instance result, got %+v", syncRes)
		}
		foundWarn := false
		for _, w := range syncRes.Instances[0].Warnings {
			if w.Code == managed.WarnProxyApplyStateSaveFailed {
				foundWarn = true
				break
			}
		}
		if !foundWarn {
			t.Fatalf("expected OwnerSync auto_apply_owned result to include warning %q, got warnings=%+v", managed.WarnProxyApplyStateSaveFailed, syncRes.Instances[0].Warnings)
		}
		// 校验后台自动应用告警已通过 RecordApplyWarnings 持久化至 proxy 状态。
		proxyState.mu.Lock()
		persistedWarns := append([]reconcile.StepWarning(nil), proxyState.lastWarns[instID]...)
		proxyState.mu.Unlock()
		foundPersisted := false
		for _, w := range persistedWarns {
			if w.Code == managed.WarnProxyApplyStateSaveFailed {
				foundPersisted = true
				break
			}
		}
		if !foundPersisted {
			t.Fatalf("expected OwnerSync auto_apply_owned to persist warning %q via RecordApplyWarnings, got %+v", managed.WarnProxyApplyStateSaveFailed, persistedWarns)
		}

		// 下一次无告警的自动应用成功后，历史告警必须被清除。
		proxyState.advErr = nil
		syncRes2, err := svc.OwnerSync(ctx, "system:exposure", "exposure:e1", []managed.OwnerEntrySpec{
			{Kind: managed.KindFakeIPFilter, Value: "app.example.com", Note: "test"},
			{Kind: managed.KindFakeIPFilter, Value: "app2.example.com", Note: "test2"},
		})
		if err != nil {
			t.Fatalf("second OwnerSync: %v", err)
		}
		if len(syncRes2.Instances) != 1 || !syncRes2.Instances[0].AutoApplied {
			t.Fatalf("expected second OwnerSync auto-applied, got %+v", syncRes2)
		}
		proxyState.mu.Lock()
		remainingWarns := len(proxyState.lastWarns[instID])
		proxyState.mu.Unlock()
		if remainingWarns != 0 {
			t.Fatalf("expected clean auto-apply to clear persisted warnings, got %d remaining", remainingWarns)
		}
	})

	t.Run("manual_apply_plan_records_and_clears_warnings_including_off_mode", func(t *testing.T) {
		app, svc, _, proxyState, instID, cfgPath, _ := setupProxyManagedTestEnvWithState(t, handler)
		baseYAML := "mixed-port: 7890\ndns:\n  enable: true\n  enhanced-mode: fake-ip\n  fake-ip-filter:\n    - '*.lan'\nrules:\n  - MATCH,DIRECT\n"
		if err := os.WriteFile(cfgPath, []byte(baseYAML), 0o640); err != nil {
			t.Fatal(err)
		}
		_ = app

		// 场景 1：proxy_mode=off 且存在历史告警时，手动执行一次无告警的托管块 ApplyPlan 必须清除旧告警。
		proxyState.setState(instID, managed.ProxyInstanceState{ProxyMode: "off"})
		if err := proxyState.RecordApplyWarnings(ctx, instID, []reconcile.StepWarning{
			{Code: managed.WarnProxyApplyStateSaveFailed, Params: map[string]any{"error": "old warning"}},
		}, managed.ApplyWarningsBaseline{}); err != nil {
			t.Fatal(err)
		}

		prevOff, err := svc.PreviewApply(ctx, instID)
		if err != nil {
			t.Fatalf("PreviewApply (off mode): %v", err)
		}
		if _, err := svc.ApplyPlan(ctx, "admin1", "192.0.2.1", instID, prevOff.PlanID); err != nil {
			t.Fatalf("ApplyPlan (off mode): %v", err)
		}
		proxyState.mu.Lock()
		remainingAfterOffApply := append([]reconcile.StepWarning(nil), proxyState.lastWarns[instID]...)
		proxyState.mu.Unlock()
		if len(remainingAfterOffApply) != 0 {
			t.Fatalf("expected clean manual ApplyPlan in proxy_mode=off to clear persisted warnings, got %+v", remainingAfterOffApply)
		}

		// 场景 2：手动 ApplyPlan 产生步骤告警时必须通过 RecordApplyWarnings 持久化。
		if _, err := svc.CreateEntry(ctx, "admin1", "192.0.2.1", instID, managed.EntryInput{
			Kind:  managed.KindFakeIPFilter,
			Value: "manual.example.com",
		}); err != nil {
			t.Fatalf("CreateEntry: %v", err)
		}
		proxyState.setState(instID, managed.ProxyInstanceState{
			ProxyMode:       "full",
			LastApplySHA256: managed.SHA256Hex([]byte(baseYAML)),
		})
		proxyState.advErr = errors.New("simulated advance sha failure on manual apply")

		prevWarn, err := svc.PreviewApply(ctx, instID)
		if err != nil {
			t.Fatalf("PreviewApply (warn): %v", err)
		}
		if _, err := svc.ApplyPlan(ctx, "admin1", "192.0.2.1", instID, prevWarn.PlanID); err != nil {
			t.Fatalf("ApplyPlan (warn): %v", err)
		}
		proxyState.mu.Lock()
		recordedWarns := append([]reconcile.StepWarning(nil), proxyState.lastWarns[instID]...)
		proxyState.mu.Unlock()
		if len(recordedWarns) != 1 || recordedWarns[0].Code != managed.WarnProxyApplyStateSaveFailed {
			t.Fatalf("expected manual ApplyPlan to persist step warning %q, got %+v", managed.WarnProxyApplyStateSaveFailed, recordedWarns)
		}
	})

	t.Run("owner_sync_merged_warnings_requires_full_mode_baseline", func(t *testing.T) {
		app, svc, _, proxyState, instID, cfgPath, _ := setupProxyManagedTestEnvWithState(t, handler)
		baseYAML := "mixed-port: 7890\ndns:\n  enable: true\n  enhanced-mode: fake-ip\n  fake-ip-filter:\n    - '*.lan'\nrules:\n  - MATCH,DIRECT\n"
		if err := os.WriteFile(cfgPath, []byte(baseYAML), 0o640); err != nil {
			t.Fatal(err)
		}
		instRec, err := app.FindRecordById(collections.CollectionMihomoInstances, instID)
		if err != nil {
			t.Fatal(err)
		}
		instRec.Set("auto_apply_owned", true)
		if err := app.Save(instRec); err != nil {
			t.Fatal(err)
		}
		proxyState.setState(instID, managed.ProxyInstanceState{
			ProxyMode:       "full",
			LastApplySHA256: managed.SHA256Hex([]byte(baseYAML)),
		})
		svc.SetFullModeProxyBridge(&stubFullModeProxyBridge{
			res: &managed.FullModeOwnerSyncResult{
				AutoApplied: true,
				WarningCodes: []reconcile.StepWarning{
					{Code: "mihomo.selector_restore_failed", Params: map[string]any{"group": "PROXY", "option": "NodeA", "error": "timeout"}},
				},
			},
		})

		syncRes, err := svc.OwnerSync(ctx, "system:exposure", "exposure:dual-apply", []managed.OwnerEntrySpec{
			{Kind: managed.KindFakeIPFilter, Value: "dual.example.com", Note: "test"},
		})
		if err != nil {
			t.Fatalf("OwnerSync: %v", err)
		}
		if len(syncRes.Instances) != 1 || !syncRes.Instances[0].AutoApplied {
			t.Fatalf("expected OwnerSync dual auto-apply to succeed, got %+v", syncRes)
		}
		proxyState.mu.Lock()
		gotBaseline := proxyState.lastBaselines[instID]
		proxyState.mu.Unlock()
		if !gotBaseline.CheckPaths || !gotBaseline.RequireFullMode {
			t.Fatalf("expected merged OwnerSync RecordApplyWarnings baseline to enforce CheckPaths=true and RequireFullMode=true, got %+v", gotBaseline)
		}
	})

	t.Run("noop_apply_rechecks_managed_instance_paths_and_disk_hash_and_rollback_noop_omits_reload_warn", func(t *testing.T) {
		app, svc, snapSvc, proxyState, instID, cfgPath, _ := setupProxyManagedTestEnvWithState(t, handler)
		baseYAML := "mixed-port: 7890\ndns:\n  enable: true\n  enhanced-mode: fake-ip\n  fake-ip-filter:\n    - '*.lan'\nrules:\n  - MATCH,DIRECT\n"
		if err := os.WriteFile(cfgPath, []byte(baseYAML), 0o640); err != nil {
			t.Fatal(err)
		}

		// 1. PreviewRollback 在 noop 时不得附带 WarnReloadTunInterrupt。
		proxyState.setState(instID, managed.ProxyInstanceState{ProxyMode: "off"})
		snapRec, _, err := snapSvc.Save(ctx, snapshot.SaveInput{
			Module:    managed.ModuleName,
			Target:    "mihomo_config:" + instID,
			Content:   baseYAML,
			Encrypted: true,
			CreatedBy: "admin1",
			Note:      "identical snapshot",
		})
		if err != nil {
			t.Fatalf("create identical snapshot: %v", err)
		}
		rbPrev, err := svc.PreviewRollback(ctx, instID, snapRec.ID)
		if err != nil {
			t.Fatalf("PreviewRollback(noop): %v", err)
		}
		if !rbPrev.Noop {
			t.Fatalf("expected rollback preview to be noop")
		}
		for _, w := range rbPrev.Warnings {
			if w.Code == managed.WarnReloadTunInterrupt {
				t.Errorf("expected noop PreviewRollback to omit %s, got %+v", managed.WarnReloadTunInterrupt, rbPrev.Warnings)
			}
		}

		seedWarn := []reconcile.StepWarning{{Code: managed.WarnProxyApplyStateSaveFailed, Params: map[string]any{"error": "fresh concurrent warning"}}}

		// 2. 磁盘配置被外部篡改：提交过期 noop 计划必须返 409 ErrConfigModifiedExternally，且不得清空并发新告警。
		prevDisk, err := svc.PreviewApply(ctx, instID)
		if err != nil || !prevDisk.Noop {
			t.Fatalf("PreviewApply(noop disk): prev=%+v err=%v", prevDisk, err)
		}
		if err := os.WriteFile(cfgPath, []byte(baseYAML+"# externally modified\n"), 0o640); err != nil {
			t.Fatal(err)
		}
		_ = proxyState.RecordApplyWarnings(ctx, instID, seedWarn, managed.ApplyWarningsBaseline{})
		if _, err := svc.ApplyPlan(ctx, "admin1", "192.0.2.1", instID, prevDisk.PlanID); !errors.Is(err, managed.ErrConfigModifiedExternally) {
			t.Fatalf("expected ErrConfigModifiedExternally for stale noop apply after disk edit, got %v", err)
		}
		proxyState.mu.Lock()
		warnsAfterDisk := len(proxyState.lastWarns[instID])
		proxyState.mu.Unlock()
		if warnsAfterDisk != 1 {
			t.Fatalf("stale noop apply after disk edit must not clear warnings, got %d", warnsAfterDisk)
		}

		// 3. 实例路径已变更：提交过期 noop 计划必须返 409 ErrConfigModifiedExternally，且不得清空告警。
		if err := os.WriteFile(cfgPath, []byte(baseYAML), 0o640); err != nil {
			t.Fatal(err)
		}
		prevPath, err := svc.PreviewApply(ctx, instID)
		if err != nil || !prevPath.Noop {
			t.Fatalf("PreviewApply(noop path): prev=%+v err=%v", prevPath, err)
		}
		altPath := filepath.Join(filepath.Dir(cfgPath), "config-alt.yaml")
		if err := os.WriteFile(altPath, []byte(baseYAML), 0o640); err != nil {
			t.Fatal(err)
		}
		instRec, err := app.FindRecordById(collections.CollectionMihomoInstances, instID)
		if err != nil {
			t.Fatal(err)
		}
		instRec.Set("config_path", altPath)
		if err := app.Save(instRec); err != nil {
			t.Fatal(err)
		}
		_ = proxyState.RecordApplyWarnings(ctx, instID, seedWarn, managed.ApplyWarningsBaseline{})
		if _, err := svc.ApplyPlan(ctx, "admin1", "192.0.2.1", instID, prevPath.PlanID); !errors.Is(err, managed.ErrConfigModifiedExternally) {
			t.Fatalf("expected ErrConfigModifiedExternally for stale noop apply after path change, got %v", err)
		}
		proxyState.mu.Lock()
		warnsAfterPath := len(proxyState.lastWarns[instID])
		proxyState.mu.Unlock()
		if warnsAfterPath != 1 {
			t.Fatalf("stale noop apply after path change must not clear warnings, got %d", warnsAfterPath)
		}

		// 4. 实例关闭 manage_config：提交过期 noop 计划必须返 ErrManageConfigDisabled，且不得清空告警。
		prevOff, err := svc.PreviewApply(ctx, instID)
		if err != nil || !prevOff.Noop {
			t.Fatalf("PreviewApply(noop manage off): prev=%+v err=%v", prevOff, err)
		}
		instRec.Set("manage_config", false)
		if err := app.Save(instRec); err != nil {
			t.Fatal(err)
		}
		_ = proxyState.RecordApplyWarnings(ctx, instID, seedWarn, managed.ApplyWarningsBaseline{})
		if _, err := svc.ApplyPlan(ctx, "admin1", "192.0.2.1", instID, prevOff.PlanID); !errors.Is(err, managed.ErrManageConfigDisabled) {
			t.Fatalf("expected ErrManageConfigDisabled for noop apply after manage_config disabled, got %v", err)
		}
		proxyState.mu.Lock()
		warnsAfterOff := len(proxyState.lastWarns[instID])
		proxyState.mu.Unlock()
		if warnsAfterOff != 1 {
			t.Fatalf("noop apply after manage_config disabled must not clear warnings, got %d", warnsAfterOff)
		}
	})

	t.Run("owner_sync_zero_warnings_skips_unlocked_merged_record_apply_warnings", func(t *testing.T) {
		app, svc, _, proxyState, instID, cfgPath, _ := setupProxyManagedTestEnvWithState(t, handler)
		baseYAML := "mixed-port: 7890\ndns:\n  enable: true\n  enhanced-mode: fake-ip\n  fake-ip-filter:\n    - '*.lan'\nrules:\n  - MATCH,DIRECT\n"
		if err := os.WriteFile(cfgPath, []byte(baseYAML), 0o640); err != nil {
			t.Fatal(err)
		}
		instRec, err := app.FindRecordById(collections.CollectionMihomoInstances, instID)
		if err != nil {
			t.Fatal(err)
		}
		instRec.Set("auto_apply_owned", true)
		if err := app.Save(instRec); err != nil {
			t.Fatal(err)
		}
		proxyState.setState(instID, managed.ProxyInstanceState{
			ProxyMode:       "full",
			LastApplySHA256: managed.SHA256Hex([]byte(baseYAML)),
		})
		svc.SetFullModeProxyBridge(&stubFullModeProxyBridge{
			res: &managed.FullModeOwnerSyncResult{
				AutoApplied: true,
			},
		})

		syncRes, err := svc.OwnerSync(ctx, "system:exposure", "exposure:dual-clean", []managed.OwnerEntrySpec{
			{Kind: managed.KindFakeIPFilter, Value: "dual-clean.example.com", Note: "test"},
		})
		if err != nil || len(syncRes.Instances) != 1 || !syncRes.Instances[0].AutoApplied {
			t.Fatalf("OwnerSync(clean dual): res=%+v err=%v", syncRes, err)
		}
		proxyState.mu.Lock()
		calls := append([]recordedWarnCall(nil), proxyState.recordCalls...)
		proxyState.mu.Unlock()
		for _, c := range calls {
			if c.baseline.RequireFullMode && len(c.warnings) == 0 {
				t.Fatalf("OwnerSync with zero step warnings must not issue unlocked merged clear call, got call=%+v", c)
			}
		}
	})
}

type stubFullModeProxyBridge struct {
	res *managed.FullModeOwnerSyncResult
	err error
}

func (b *stubFullModeProxyBridge) OnManagedDirectRulesChanged(_ context.Context, _, _, _ string, _ bool) (*managed.FullModeOwnerSyncResult, error) {
	return b.res, b.err
}

// 用户规则中已存在同值的非托管 DOMAIN,x,DIRECT 时，proxy 编译器与托管编辑器输出保持逐字节一致，full <-> off 互切零 diff。
func TestFullOffModeSwitchZeroDiffWithUnmanagedDuplicateRule(t *testing.T) {
	entries := []managed.Entry{{Kind: managed.KindRuleDirect, Value: "nas.example.com", OwnedBy: "exposure:e1", Enabled: true}}
	offCfg := "rules:\n  - DOMAIN,nas.example.com,DIRECT\n  - MATCH,DIRECT\n"
	offRes, err := managed.EditConfig([]byte(offCfg), entries)
	if err != nil {
		t.Fatal(err)
	}
	if len(offRes.Changes) != 0 {
		t.Fatalf("expected off-mode managed edit changes=0, got %d", len(offRes.Changes))
	}

	compiled, err := proxy.Compile(proxy.CompileInput{
		ManagedDirectRules: []proxy.ManagedDirectRule{
			{Value: "nas.example.com", OwnedBy: "exposure:e1"},
		},
		Rules: []proxy.CompileRuleInput{
			{ID: "r1", Order: 1, Raw: "DOMAIN,nas.example.com,DIRECT", Enabled: true},
			{ID: "r2", Order: 2, Raw: "MATCH,DIRECT", Enabled: true},
		},
	})
	if err != nil {
		t.Fatalf("proxy.Compile failed: %v", err)
	}
	hasDupWarn := false
	for _, w := range compiled.Warnings {
		if w.Code == "unmanaged_duplicate_skipped" {
			hasDupWarn = true
		}
	}
	if !hasDupWarn {
		t.Errorf("expected unmanaged_duplicate_skipped compile warning, got: %+v", compiled.Warnings)
	}
	fullReplaced, err := managed.ReplaceTopLevelSections([]byte(offCfg), compiled.Sections, compiled.SectionPresent)
	if err != nil {
		t.Fatalf("ReplaceTopLevelSections failed: %v", err)
	}
	fullCfg := string(fullReplaced.NewBytes)

	back, err := managed.EditConfig([]byte(fullCfg), entries)
	if err != nil {
		t.Fatal(err)
	}
	if string(offRes.NewBytes) != fullCfg || string(back.NewBytes) != fullCfg || len(back.Changes) != 0 {
		t.Errorf("full<->off not zero-diff when user rules already contain DOMAIN,x,DIRECT:\noff =%q\nfull=%q\nback=%q (changes=%d)",
			offRes.NewBytes, fullCfg, back.NewBytes, len(back.Changes))
	}
}
