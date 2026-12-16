package managed_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"testing"

	"github.com/Derrors/ohmynet/internal/core/reconcile"
	"github.com/Derrors/ohmynet/internal/mihomo/managed"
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
}
