package proxy

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Derrors/ohmynet/internal/core/audit"
	"github.com/Derrors/ohmynet/internal/core/collections"
	"github.com/Derrors/ohmynet/internal/core/reconcile"
	"github.com/Derrors/ohmynet/internal/core/secret"
	"github.com/Derrors/ohmynet/internal/mihomo"
	"github.com/Derrors/ohmynet/internal/netx"
	"github.com/Derrors/ohmynet/internal/testutil/pbtest"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

type schedWarnBridge struct {
	mu           sync.Mutex
	svc          *Service
	configPath   string
	providerDir  string
	stepWarnings []reconcile.StepWarning
}

func (b *schedWarnBridge) shaHex(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func (b *schedWarnBridge) ReadConfigAndProviders(_ context.Context, _ string) ([]byte, string, map[string][]byte, map[string]string, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	cfg, err := os.ReadFile(b.configPath)
	if err != nil {
		return nil, "", nil, nil, err
	}
	provs := map[string][]byte{}
	shas := map[string]string{}
	if ents, err := os.ReadDir(b.providerDir); err == nil {
		for _, e := range ents {
			if e.IsDir() || !strings.HasSuffix(e.Name(), ".yaml") {
				continue
			}
			raw, rErr := os.ReadFile(filepath.Join(b.providerDir, e.Name()))
			if rErr == nil {
				provs[e.Name()] = raw
				shas[e.Name()] = b.shaHex(raw)
			}
		}
	}
	return cfg, b.shaHex(cfg), provs, shas, nil
}

func (b *schedWarnBridge) ReadConfigAndProviderSHAs(ctx context.Context, instID string) (string, map[string]string, error) {
	_, sha, _, shas, err := b.ReadConfigAndProviders(ctx, instID)
	return sha, shas, err
}

func (b *schedWarnBridge) ReplaceTopLevelSections(cur []byte, desired map[string]string, present map[string]bool) ([]byte, string, error) {
	lines := strings.Split(string(cur), "\n")
	managedSet := map[string]bool{}
	for _, k := range ManagedTopLevelKeys {
		managedSet[k] = true
	}
	var kept []string
	skipping := false
	for _, ln := range lines {
		if len(ln) > 0 && ln[0] != ' ' && ln[0] != '\t' && ln[0] != '#' {
			if idx := strings.IndexByte(ln, ':'); idx > 0 {
				key := strings.TrimSpace(ln[:idx])
				skipping = managedSet[key]
			} else {
				skipping = false
			}
		}
		if !skipping {
			kept = append(kept, ln)
		}
	}
	out := strings.TrimRight(strings.Join(kept, "\n"), "\n") + "\n"
	for _, k := range ManagedTopLevelKeys {
		if present[k] && strings.TrimSpace(desired[k]) != "" {
			out += strings.TrimRight(desired[k], "\n") + "\n"
		}
	}
	res := []byte(out)
	return res, b.shaHex(res), nil
}

func (b *schedWarnBridge) ExtractTopLevelSections(_ []byte, _ []string) (map[string]string, map[string]bool, error) {
	return map[string]string{}, map[string]bool{}, nil
}

func (b *schedWarnBridge) ExecuteProxyFull(_ context.Context, _, _ string, spec ConfigApplySpec) (*reconcile.Result, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if err := os.MkdirAll(b.providerDir, 0o750); err != nil {
		return nil, err
	}
	managedFiles := make([]string, 0, len(spec.DesiredProviderFiles))
	nodeCounts := make(map[string]int, len(spec.DesiredProviderFiles))
	for fn, data := range spec.DesiredProviderFiles {
		if err := os.WriteFile(filepath.Join(b.providerDir, fn), data, 0o640); err != nil {
			return nil, err
		}
		managedFiles = append(managedFiles, fn)
		if parsed, pErr := ParseSubscription(data); pErr == nil {
			nodeCounts[fn] = len(parsed.Nodes)
		}
	}
	if err := os.WriteFile(b.configPath, spec.NewConfigBytes, 0o640); err != nil {
		return nil, err
	}
	if b.svc != nil {
		_ = b.svc.SaveProxyFullApplyState(context.Background(), spec.InstanceID, b.shaHex(spec.NewConfigBytes), &ProxyApplyState{
			ManagedProviderFiles: managedFiles,
			ProviderNodeCounts:   nodeCounts,
		})
	}
	res := &reconcile.Result{PlanID: spec.PlanID, Success: true}
	if len(b.stepWarnings) > 0 {
		res.Steps = []reconcile.StepResult{{
			Status:       reconcile.StatusApplied,
			WarningCodes: append([]reconcile.StepWarning(nil), b.stepWarnings...),
		}}
	}
	return res, nil
}

func (b *schedWarnBridge) ListSnapshots(_ context.Context, _ string) ([]ConfigSnapshotSummary, error) {
	return nil, nil
}

func (b *schedWarnBridge) ReadSnapshotBundle(_ context.Context, _, _ string) (*ConfigSnapshotBundle, *ConfigSnapshotSummary, error) {
	return nil, nil, ErrNotFound
}

func (b *schedWarnBridge) ListEnabledDirectRules(_ context.Context, _ string) ([]ManagedDirectRule, error) {
	return nil, nil
}

func (b *schedWarnBridge) ListUnknownProviderFiles(_ context.Context, _ string, _ map[string]bool) ([]string, error) {
	return nil, nil
}

// TestScheduledRefreshAutoApplyPersistsAndLogsWarnings 验证定时刷新调度路径 runDueRefreshes
// 在自动应用产生结构化告警时：持久化至 proxy_instance_settings 并输出告警日志，供接管页展示，
// 且在下一次无告警成功应用后自动清除。
func TestScheduledRefreshAutoApplyPersistsAndLogsWarnings(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	tmpDir := t.TempDir()
	app := pbtest.NewAppAt(t, filepath.Join(tmpDir, "pb_data"))

	var logBuf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelDebug}))

	mk, err := secret.LoadOrGenerateMasterKey(secret.KeyConfig{
		DataRootDir:    tmpDir,
		UseExplicitEnv: true,
		Logger:         logger,
	})
	if err != nil {
		t.Fatal(err)
	}
	auditSvc := audit.NewService(app, logger)
	secretSvc, err := secret.NewService(app, mk, auditSvc)
	if err != nil {
		t.Fatal(err)
	}
	mihomoSvc, err := mihomo.NewService(mihomo.ServiceConfig{App: app, Audit: auditSvc, Logger: logger})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(mihomoSvc.Stop)

	cfgDir := filepath.Join(tmpDir, "mihomo")
	if err := os.MkdirAll(cfgDir, 0o750); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(cfgDir, "config.yaml")
	baseYAML := "mixed-port: 7890\nproxies:\n  - {name: N1, type: ss, server: 198.51.100.1, port: 443, cipher: aes-128-gcm, password: p}\nproxy-groups:\n  - {name: PROXY, type: select, proxies: [N1, DIRECT]}\nrules:\n  - MATCH,PROXY\n"
	if err := os.WriteFile(cfgPath, []byte(baseYAML), 0o640); err != nil {
		t.Fatal(err)
	}

	instCol, _ := app.FindCollectionByNameOrId(collections.CollectionMihomoInstances)
	instRec := core.NewRecord(instCol)
	instRec.Set("name", "sched-inst")
	instRec.Set("controller_url", "http://127.0.0.1:9090")
	instRec.Set("config_path", cfgPath)
	instRec.Set("manage_config", true)
	instRec.Set("enabled", true)
	if err := app.Save(instRec); err != nil {
		t.Fatal(err)
	}

	var mu sync.Mutex
	subBody := "proxies:\n  - {name: S1, type: ss, server: 198.51.100.11, port: 443, cipher: aes-128-gcm, password: p1}\n  - {name: S2, type: ss, server: 198.51.100.12, port: 443, cipher: aes-128-gcm, password: p2}\n"
	subSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		mu.Lock()
		body := subBody
		mu.Unlock()
		_, _ = w.Write([]byte(body))
	}))
	defer subSrv.Close()

	now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	bridge := &schedWarnBridge{
		configPath:  cfgPath,
		providerDir: filepath.Join(cfgDir, "ohmynet-providers"),
	}
	netMgr := netx.NewManager(netx.Config{})
	svc, err := NewService(ServiceConfig{
		App:             app,
		MasterKey:       mk,
		NetMgr:          netMgr,
		Secrets:         secretSvc,
		Audit:           auditSvc,
		MihomoInstances: mihomoSvc,
		MihomoConfig:    bridge,
		UserLookup:      func(string) (string, bool, error) { return "", true, nil },
		Logger:          logger,
		Now:             func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	bridge.svc = svc

	imp, err := svc.ImportInstanceConfig(ctx, "admin1", "192.0.2.1", instRec.Id, ImportOptions{})
	if err != nil || !imp.RoundTripOK {
		t.Fatalf("ImportInstanceConfig: err=%v dto=%+v", err, imp)
	}
	if _, err := svc.SwitchProxyMode(ctx, "admin1", "192.0.2.1", instRec.Id, ProxyModeFull); err != nil {
		t.Fatal(err)
	}
	autoOn := true
	if _, err := svc.ApplyInstanceSettings(ctx, "admin1", "192.0.2.1", instRec.Id, InstanceSettingsInput{
		AutoApplySubscriptions: &autoOn,
	}); err != nil {
		t.Fatal(err)
	}
	subURL := subSrv.URL + "/sub.yaml"
	allowPriv := true
	interval := MinRefreshIntervalSec
	src, err := svc.CreateSource(ctx, "admin1", "192.0.2.1", instRec.Id, SourceInput{
		Name:               "sched-sub",
		Kind:               SourceKindSubscription,
		URL:                &subURL,
		AllowPrivate:       &allowPriv,
		RefreshIntervalSec: &interval,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.RefreshSource(ctx, "admin1", "192.0.2.1", src.ID); err != nil {
		t.Fatal(err)
	}
	prev0, err := svc.PreviewApply(ctx, instRec.Id)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.ApplyPlan(ctx, "admin1", "192.0.2.1", instRec.Id, prev0.PlanID); err != nil {
		t.Fatal(err)
	}

	// 推进时间超过刷新间隔+最大抖动，并更新订阅内容与注入状态保存失败告警。
	now = now.Add(time.Duration(interval*2) * time.Second)
	mu.Lock()
	subBody = "proxies:\n  - {name: S1, type: ss, server: 198.51.100.31, port: 443, cipher: aes-128-gcm, password: p1}\n  - {name: S2, type: ss, server: 198.51.100.32, port: 443, cipher: aes-128-gcm, password: p2}\n"
	mu.Unlock()
	bridge.mu.Lock()
	bridge.stepWarnings = []reconcile.StepWarning{
		{Code: "mihomo.proxy_apply_state_save_failed", Params: map[string]any{"error": "simulated scheduled write err"}},
	}
	bridge.mu.Unlock()

	svc.runDueRefreshes(ctx)

	stWarn, err := svc.GetInstanceStatus(ctx, instRec.Id)
	if err != nil {
		t.Fatal(err)
	}
	if len(stWarn.LastApplyWarnings) != 1 || stWarn.LastApplyWarnings[0].Code != "mihomo.proxy_apply_state_save_failed" || stWarn.LastApplyWarningsAt == "" {
		t.Fatalf("expected scheduled refresh auto-apply warning persisted in instance status, got warnings=%+v at=%q", stWarn.LastApplyWarnings, stWarn.LastApplyWarningsAt)
	}
	if !strings.Contains(logBuf.String(), "scheduled subscription auto-apply completed with warnings") {
		t.Fatalf("expected scheduled refresh warning log entry, got log:\n%s", logBuf.String())
	}

	// 再次定时刷新成功且无告警后，历史告警被清除。
	now = now.Add(time.Duration(interval*2) * time.Second)
	mu.Lock()
	subBody = "proxies:\n  - {name: S1, type: ss, server: 198.51.100.41, port: 443, cipher: aes-128-gcm, password: p1}\n  - {name: S2, type: ss, server: 198.51.100.42, port: 443, cipher: aes-128-gcm, password: p2}\n"
	mu.Unlock()
	bridge.mu.Lock()
	bridge.stepWarnings = nil
	bridge.mu.Unlock()

	svc.runDueRefreshes(ctx)

	stClean, err := svc.GetInstanceStatus(ctx, instRec.Id)
	if err != nil {
		t.Fatal(err)
	}
	if len(stClean.LastApplyWarnings) != 0 || stClean.LastApplyWarningsAt != "" {
		t.Fatalf("expected clean scheduled auto-apply to clear persisted warnings, got warnings=%+v at=%q", stClean.LastApplyWarnings, stClean.LastApplyWarningsAt)
	}
}
